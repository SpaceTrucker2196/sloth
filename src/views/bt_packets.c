#include <stdio.h>
#include <string.h>
#include <time.h>
#include "sloth.h"
#include "tui.h"
#include "views/view_page.h"
#include "views/bt_packets.h"
#include "bt_pkt_log.h"
#include "bt_stream.h"
#include "btle_ll.h"
#include "filter.h"

/* [^] BT packets: the newest packets off the Ubertooth stream
 * (--bt-capture), newest first, one row per packet (src/bt_pkt_log.h).
 *
 * Read-only. sloth does not drive the dongle: the rows are what the
 * operator's own ubertooth-btle / ubertooth-rx wrote. The dongle hears
 * one RF channel at a time, and the header says how many there are, so
 * the list is never read as all of the air.
 *
 * '^' because every letter and digit selects a view or is a global; it
 * has been free since the ADS-B view left at the cutover (#216). */

static int bt_cols(void) {
#ifdef WITH_NCURSES
    return COLS > 0 ? COLS : 100;
#else
    return 100;
#endif
}

#define BT_PKT_PAGE 30

/* marker, time, channel, RSSI, PDU, address + type, peer; the name
 * takes what is left. */
#define BT_FIXED (1 + 8 + 2 + 3 + 2 + 4 + 2 + 15 + 2 + 19 + 2 + 19 + 2)

static void addr_cell(const uint8_t a[6], int random, char *out, size_t n) {
    /* P public, R random: TxAdd / RxAdd, Core Specification v5.4
     * Vol 6 Part B §2.3. */
    snprintf(out, n, "%02x:%02x:%02x:%02x:%02x:%02x %c",
             a[0], a[1], a[2], a[3], a[4], a[5], random ? 'R' : 'P');
}

static void row_cells(const bt_pkt_t *e, char *chan, size_t chan_n,
                      char *rssi, size_t rssi_n, char *addr, size_t addr_n,
                      char *peer, size_t peer_n) {
    if (e->phy == BT_PKT_BREDR)  snprintf(chan, chan_n, "%d", (int)e->rf_channel);
    else if (e->ch_index >= 0)   snprintf(chan, chan_n, "%d", (int)e->ch_index);
    else                         snprintf(chan, chan_n, "-");
    if (e->has_rssi) snprintf(rssi, rssi_n, "%d", (int)e->rssi);
    else             snprintf(rssi, rssi_n, "-");
    if (e->phy == BT_PKT_BREDR)
        snprintf(addr, addr_n, "LAP %06x", (unsigned)(e->lap & 0xFFFFFFu));
    else if (e->has_addr) addr_cell(e->addr, e->addr_random, addr, addr_n);
    else if (e->has_aa)   snprintf(addr, addr_n, "AA %08x", (unsigned)e->aa);
    else                  snprintf(addr, addr_n, "-");
    if (e->has_peer) addr_cell(e->peer, e->peer_random, peer, peer_n);
    else             snprintf(peer, peer_n, "-");
}

static void draw_header(const sloth_state_t *s) {
    tui_normal(); TPRINT(" BT packets: ");
    tui_bright();  TPRINT("%llu", (unsigned long long)s->bt_pkt_total);
    tui_dim();     TPRINT("  stream ");
    tui_normal();  TPRINT("%s", s->btcap.configured
                                    ? bt_cap_state_name(s->btcap.state) : "off");
    if (s->btcap.channels_of > 0) {
        /* One RF channel at a time: the rows are a sample of the air. */
        tui_dim(); TPRINT("  1 of %d channels", s->btcap.channels_of);
    }
    if (s->bt_pkt_paused) { tui_bright(); TPRINT("  [PAUSED]"); }
    tui_dim();
    TPRINT("  [p] pause  [up/dn] move  [c] clear");
    tui_filter_status(s);
    TPRINT("\n");
}

void view_bt_packets_draw(const sloth_state_t *s) {
    draw_header(s);

    int name_w = bt_cols() - 1 - BT_FIXED;
    if (name_w < 4)  name_w = 4;
    if (name_w > BT_PKT_NAME_MAX) name_w = BT_PKT_NAME_MAX;

    tui_clip_rows(1);   /* the table only: the header above it wraps */
    tui_dim();
    TPRINT(" %-8s  %3s  %4s  %-15s  %-19s  %-19s  %s\n",
           "Time", "Ch", "RSSI", "PDU", "Address", "Peer", "Name");
    tui_normal();

    if (s->bt_pkt_count == 0) {
        tui_dim();
        if (!s->btcap.configured)
            TPRINT("  (no Ubertooth stream: --bt-capture PATH, docs/wiki/ubertooth.md)\n");
        else
            TPRINT("  (no packets yet)\n");
        tui_normal();
        return;
    }

    int page = view_page_budget(VIEW_NO_TAIL, BT_PKT_PAGE);
    /* Live, the page is the newest rows. Held, it follows the selection. */
    int top = s->bt_pkt_paused ? s->bt_pkt_sel - page / 2 : 0;
    if (top + page > s->bt_pkt_count) top = s->bt_pkt_count - page;
    if (top < 0) top = 0;
    int end = top + page;
    if (end > s->bt_pkt_count) end = s->bt_pkt_count;

    for (int row = top; row < end; row++) {
        const bt_pkt_t *e = &s->bt_pkts[row];
        char chan[8], rssi[8], addr[24], peer[24], ts_buf[10];
        row_cells(e, chan, sizeof(chan), rssi, sizeof(rssi),
                  addr, sizeof(addr), peer, sizeof(peer));
        const char *kind = bt_pkt_kind_name(e);
        if (s->filter[0] &&
            !filter_match_any(s->filter, addr, peer, kind, e->name, NULL))
            continue;

        struct tm tm_buf;
        struct tm *tm = localtime_r(&e->ts, &tm_buf);
        if (tm) strftime(ts_buf, sizeof(ts_buf), "%H:%M:%S", tm);
        else    snprintf(ts_buf, sizeof(ts_buf), "??:??:??");

        int sel = s->bt_pkt_paused && row == s->bt_pkt_sel;
        if (sel) tui_sel(); else tui_dim();
        TPRINT(" %-8s  %3s  %4s", ts_buf, chan, rssi);
        if (!sel) {
            /* A packet that cannot be believed is heat; a connection
             * being set up or a scanner asking is bright; the ordinary
             * advertising is normal. */
            int bad = e->phy == BT_PKT_LE &&
                      (e->verdict == BTLE_V_CRC_BAD || e->verdict == BTLE_V_MALFORMED);
            int act = e->phy == BT_PKT_LE &&
                      (e->verdict == BTLE_V_CONNECT_IND || e->verdict == BTLE_V_SCAN_REQ);
            if      (bad) tui_heat(0.7);
            else if (act) tui_bright();
            else          tui_normal();
        }
        TPRINT("  %-15.15s", kind);
        if (!sel) tui_normal();
        TPRINT("  %-19.19s", addr);
        if (!sel) tui_dim();
        TPRINT("  %-19.19s", peer);
        if (!sel) tui_normal();
        TPRINT("  %.*s%s\n", name_w, e->name[0] ? e->name : "",
               e->truncated ? " ~" : "");
        if (sel) tui_reset();
    }
    tui_normal();
}

void view_bt_packets_key(sloth_state_t *s, int key) {
    switch (key) {
    case 'p': case 'P': case ' ':
        s->bt_pkt_paused = !s->bt_pkt_paused;
        s->bt_pkt_sel = 0;
        break;
    case SLOTH_KEY_UP:
        if (s->bt_pkt_paused && s->bt_pkt_sel > 0) s->bt_pkt_sel--;
        break;
    case SLOTH_KEY_DOWN:
        if (s->bt_pkt_paused && s->bt_pkt_count > 0 &&
            s->bt_pkt_sel < s->bt_pkt_count - 1)
            s->bt_pkt_sel++;
        break;
    case 'c': case 'C':
        bt_pkt_log_drop_rows();
        s->bt_pkt_count  = 0;
        s->bt_pkt_sel    = 0;
        s->bt_pkt_paused = 0;
        break;
    default:
        break;
    }
}
