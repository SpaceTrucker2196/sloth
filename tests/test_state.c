#include <string.h>
#include "runner.h"
#include "sloth.h"
#include "history.h"
#include "sensor_health.h"

/* Tests for sloth_state_t logic — view switching, ring buffer, etc. */

/* ── view switching ──────────────────────────────────────── */

void test_view_tab_cycles_forward(void) {
    view_t v = VIEW_IFACE;
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_CONNS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_WIFI);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_PACKETS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_PROCS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_STATS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_PROBE);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_ARP);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_MDNS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_NBNS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_DHCP);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_SSDP);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_BEACON);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_DEAUTH);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_HTTP);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_TLS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_QUIC);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_DNS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_NTP);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_ICMP);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_ALERTS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_DEVICES);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_HELP);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_DASH);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_PNL);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_EAPOL);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_SEQNUM);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_ASSOC);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_CHANNEL);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_OSI);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_TWINS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_KARMA);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_ROGUE_RADIUS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_RESEARCH);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_FRAGATTACK);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_BLE);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_GNSS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_QUESTIONS);
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_BT_PACKETS);
    /* VIEW_ADSB stood here, last, until the cutover (#216). */
    v = (view_t)((v + 1) % VIEW_COUNT);  ASSERT_EQ(v, VIEW_IFACE);   /* wraps */
}

/* view_for_key() is the global view-select that src/main.c::handle_key
 * runs once the absolute globals and the active view's claims have had
 * their turn (#117). Before it, these were 34 hand-kept `case` arms
 * beside a separately hand-kept label table. */
void test_view_for_key_selects(void) {
    ASSERT_EQ(view_for_key('1'), VIEW_IFACE);
    ASSERT_EQ(view_for_key('4'), VIEW_PACKETS);
    ASSERT_EQ(view_for_key('0'), VIEW_NBNS);
    ASSERT_EQ(view_for_key('d'), VIEW_DHCP);
    ASSERT_EQ(view_for_key('D'), VIEW_DHCP);   /* letters fold */
    ASSERT_EQ(view_for_key('o'), VIEW_DASH);
    ASSERT_EQ(view_for_key('O'), VIEW_DASH);
    ASSERT_EQ(view_for_key('c'), VIEW_FRAGATTACK);
    ASSERT_EQ(view_for_key('z'), VIEW_ROGUE_RADIUS);
    ASSERT_EQ(view_for_key('?'), VIEW_HELP);
    /* #144 slice 4: the first punctuation view key, because every letter
     * and digit was taken. Pinned so a later row cannot quietly take it. */
    ASSERT_EQ(view_for_key('*'), VIEW_BLE);
    ASSERT_EQ(view_for_key('#'), VIEW_GNSS);
    /* '^' selected the ADS-B view (#186) until the cutover (#216) and
     * nothing after it; the live Bluetooth packet view has it since
     * 2026-12-28. Pinned so a later row cannot quietly take it. */
    ASSERT_EQ(view_for_key('^'), VIEW_BT_PACKETS);
    ASSERT_EQ(view_for_key('!'), VIEW_QUESTIONS);   /* #244 */
    ASSERT_EQ((int)VIEW_COUNT, 39);
    ASSERT_EQ((int)VIEW_BT_PACKETS, (int)VIEW_COUNT - 1);
    /* Not view keys: the handler's own globals, the Tab cycle, the
     * arrow codes views navigate with, and the NUL tui_poll_key()
     * returns for "no key". */
    ASSERT_EQ(view_for_key('q'), -1);
    ASSERT_EQ(view_for_key('Q'), -1);
    ASSERT_EQ(view_for_key('n'), -1);
    ASSERT_EQ(view_for_key('N'), -1);
    ASSERT_EQ(view_for_key('/'), -1);
    ASSERT_EQ(view_for_key('\\'), -1);
    ASSERT_EQ(view_for_key('\t'), -1);
    ASSERT_EQ(view_for_key(0), -1);
    ASSERT_EQ(view_for_key(SLOTH_KEY_UP), -1);
    ASSERT_EQ(view_for_key(SLOTH_KEY_DOWN), -1);
}

/* Properties of the whole list rather than of one row, so a row added
 * later is held to them without anyone editing this test:
 *   - each key round-trips: the key a label shows selects that view, so
 *     two rows sharing a key fail here, on the row that loses;
 *   - no key is upper case — view_for_key() folds input to lower case
 *     before matching, so an upper-case row could never be selected;
 *   - no key is one the handler takes before view_for_key() runs (q
 *     quits) or after it (n toggles DNS), either of which would leave a
 *     view advertised under a key that does something else. */
void test_view_keys_are_distinct_and_reachable(void) {
    for (int v = 0; v < (int)VIEW_COUNT; v++) {
        const char *l = view_label((view_t)v);
        ASSERT(l[0] == '[' && l[2] == ']' && l[3] == ' ');
        int k = (unsigned char)l[1];
        ASSERT(!(k >= 'A' && k <= 'Z'));
        ASSERT(k != 'q' && k != 'n' && k != '/' && k != '\\');
        if (view_for_key(k) != v)
            fprintf(stderr, "    key '%c' on %s selects view %d\n",
                    k, l, view_for_key(k));
        ASSERT_EQ(view_for_key(k), v);
    }
}

/* ── packet ring buffer ──────────────────────────────────── */

static void push_packet(sloth_state_t *s, uint32_t ts_sec) {
    int slot = s->pkt_head % MAX_PACKETS;
    memset(&s->packets[slot], 0, sizeof(packet_info_t));
    s->packets[slot].ts_sec = ts_sec;
    s->pkt_head = (s->pkt_head + 1) % MAX_PACKETS;
    if (s->pkt_count < MAX_PACKETS)
        s->pkt_count++;
}

void test_ring_buffer_empty(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(s.pkt_count, 0);
    ASSERT_EQ(s.pkt_head, 0);
}

void test_ring_buffer_single_push(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    push_packet(&s, 1001);
    ASSERT_EQ(s.pkt_count, 1);
    ASSERT_EQ(s.pkt_head, 1);
    ASSERT_EQ((int)s.packets[0].ts_sec, 1001);
}

void test_ring_buffer_fills(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    for (int i = 0; i < MAX_PACKETS; i++)
        push_packet(&s, (uint32_t)(2000 + i));
    ASSERT_EQ(s.pkt_count, MAX_PACKETS);
    ASSERT_EQ(s.pkt_head, 0);   /* wrapped back to slot 0 */
}

void test_ring_buffer_overwrites_oldest(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    /* fill completely */
    for (int i = 0; i < MAX_PACKETS; i++)
        push_packet(&s, (uint32_t)(3000 + i));
    /* push one more — overwrites slot 0 (the oldest) */
    push_packet(&s, 9999);
    ASSERT_EQ(s.pkt_count, MAX_PACKETS);   /* count stays capped */
    ASSERT_EQ((int)s.packets[0].ts_sec, 9999);  /* slot 0 now has newest */
    ASSERT_EQ(s.pkt_head, 1);
}

void test_ring_oldest_start_when_full(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    for (int i = 0; i < MAX_PACKETS; i++)
        push_packet(&s, (uint32_t)(4000 + i));
    /* When full, oldest entry is at pkt_head (next write slot) */
    int oldest_slot = s.pkt_head;
    ASSERT_EQ((int)s.packets[oldest_slot].ts_sec, 4000);
}

/* ── state field defaults ────────────────────────────────── */

void test_state_zero_init(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(s.iface_count, 0);
    ASSERT_EQ(s.conn_count,  0);
    ASSERT_EQ(s.ap_count,    0);
    ASSERT_EQ(s.pkt_count,   0);
    ASSERT_EQ((int)s.active_view, 0);
}

/* ── iface history ───────────────────────────────────────── */

void test_history_find_new_slot(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    iface_hist_t *h = history_find(&s, "eth0");
    ASSERT(h != NULL);
    ASSERT_STR(h->name, "eth0");
    ASSERT_EQ(h->count, 0);
}

void test_history_find_same_slot(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    iface_hist_t *a = history_find(&s, "eth0");
    iface_hist_t *b = history_find(&s, "eth0");
    ASSERT(a == b);   /* same pointer */
}

void test_history_update_pushes_rates(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));

    s.iface_count = 1;
    memcpy(s.ifaces[0].name, "eth0", 5);
    s.ifaces[0].rx_rate = 10e6;
    s.ifaces[0].tx_rate =  5e6;

    history_update(&s);

    iface_hist_t *h = history_find(&s, "eth0");
    ASSERT(h != NULL);
    ASSERT_EQ(h->count, 1);
    /* head advanced to 1; last-written slot is head-1 = 0 */
    ASSERT_NEAR(h->rx[0], 10e6, 1.0);
    ASSERT_NEAR(h->tx[0],  5e6, 1.0);
}

void test_history_update_multiple_polls(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    s.iface_count = 1;
    memcpy(s.ifaces[0].name, "eth0", 5);

    for (int i = 0; i < HIST_LEN; i++) {
        s.ifaces[0].rx_rate = (double)(i * 1000);
        history_update(&s);
    }

    iface_hist_t *h = history_find(&s, "eth0");
    ASSERT(h != NULL);
    ASSERT_EQ(h->count, HIST_LEN);
    ASSERT_EQ(h->head, 0);   /* wrapped back to 0 */
}

void test_history_update_wraps_ring(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    s.iface_count = 1;
    memcpy(s.ifaces[0].name, "eth0", 5);

    /* overfill by 5 */
    for (int i = 0; i < HIST_LEN + 5; i++) {
        s.ifaces[0].rx_rate = (double)(i);
        history_update(&s);
    }

    iface_hist_t *h = history_find(&s, "eth0");
    ASSERT_EQ(h->count, HIST_LEN);   /* capped */
    /* newest value is HIST_LEN+4, stored at head-1 */
    int last = (h->head - 1 + HIST_LEN) % HIST_LEN;
    ASSERT_NEAR(h->rx[last], (double)(HIST_LEN + 4), 0.5);
}

void test_history_multiple_interfaces(void) {
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    s.iface_count = 2;
    memcpy(s.ifaces[0].name, "eth0",  5);
    memcpy(s.ifaces[1].name, "wlan0", 6);
    s.ifaces[0].rx_rate = 100e6;
    s.ifaces[1].rx_rate =  50e6;

    history_update(&s);

    iface_hist_t *h0 = history_find(&s, "eth0");
    iface_hist_t *h1 = history_find(&s, "wlan0");
    ASSERT(h0 != h1);
    ASSERT_NEAR(h0->rx[0], 100e6, 1.0);
    ASSERT_NEAR(h1->rx[0],  50e6, 1.0);
}

/* ── iface toggle ────────────────────────────────────────── */

#include "views/iface.h"

/* Fills `*s` rather than returning sloth_state_t by value (#228 review):
 * at -O0 a by-value return is a real stack copy, not just an ABI
 * formality, and this helper is three frames deep under
 * make_healthy_sensor_state() at some call sites — three live copies of
 * a 2.7+ MB struct is most of an 8 MB default stack already, and it is
 * what segfaulted test_health_strip_healthy_is_quiet the first time
 * sloth_state_t grew past that margin. */
static void make_state_with_ifaces(sloth_state_t *s, int n) {
    memset(s, 0, sizeof(*s));
    static const char *names[] = { "eth0", "wlan0", "lo", "tun0" };
    s->iface_count = n < 4 ? n : 4;
    for (int i = 0; i < s->iface_count; i++)
        memcpy(s->ifaces[i].name, names[i], strlen(names[i]) + 1);
}

void test_toggle_hide(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    s.iface_sel = 0;   /* eth0 selected */
    view_iface_key(&s, 't');
    ASSERT_EQ(s.iface_hidden_count, 1);
    ASSERT_STR(s.iface_hidden[0], "eth0");
}

void test_toggle_unhide(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    s.iface_sel = 0;
    view_iface_key(&s, 't');   /* hide eth0 */
    view_iface_key(&s, 't');   /* unhide eth0 */
    ASSERT_EQ(s.iface_hidden_count, 0);
}

void test_toggle_navigation(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 3);
    ASSERT_EQ(s.iface_sel, 0);
    view_iface_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s.iface_sel, 1);
    view_iface_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s.iface_sel, 2);
    view_iface_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s.iface_sel, 2);   /* clamped at max */
    view_iface_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(s.iface_sel, 1);
    view_iface_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(s.iface_sel, 0);
    view_iface_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(s.iface_sel, 0);   /* clamped at 0 */
}

void test_toggle_hides_selected(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 3);
    view_iface_key(&s, SLOTH_KEY_DOWN);   /* sel = 1 (wlan0) */
    view_iface_key(&s, 't');
    ASSERT_EQ(s.iface_hidden_count, 1);
    ASSERT_STR(s.iface_hidden[0], "wlan0");
}

/* ── data-stream (deselect) election — issue #17 ───────── */

void test_deselect_default_is_selected(void) {
    /* Fresh state: no deselected ifaces. iface_is_deselected returns 0
     * for anything asked. */
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    ASSERT_EQ(s.iface_deselected_count, 0);
    ASSERT_EQ(iface_is_deselected(&s, "eth0"),  0);
    ASSERT_EQ(iface_is_deselected(&s, "wlan0"), 0);
}

void test_toggle_deselect(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    s.iface_sel = 0;
    view_iface_key(&s, 'y');
    ASSERT_EQ(s.iface_deselected_count, 1);
    ASSERT_STR(s.iface_deselected[0], "eth0");
    ASSERT_EQ(iface_is_deselected(&s, "eth0"),  1);
    ASSERT_EQ(iface_is_deselected(&s, "wlan0"), 0);
}

void test_toggle_reselect(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    s.iface_sel = 0;
    view_iface_key(&s, 'y');   /* deselect eth0 */
    view_iface_key(&s, 'y');   /* reselect eth0 */
    ASSERT_EQ(s.iface_deselected_count, 0);
    ASSERT_EQ(iface_is_deselected(&s, "eth0"), 0);
}

void test_deselect_independent_of_hide(void) {
    /* Hide and deselect are distinct elections — toggling one must
     * not disturb the other. */
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    s.iface_sel = 0;
    view_iface_key(&s, 't');   /* hide eth0 */
    view_iface_key(&s, 'y');   /* deselect eth0 */
    ASSERT_EQ(s.iface_hidden_count,     1);
    ASSERT_EQ(s.iface_deselected_count, 1);
    ASSERT(iface_is_hidden(&s, "eth0"));
    ASSERT(iface_is_deselected(&s, "eth0"));
    view_iface_key(&s, 't');   /* unhide eth0 */
    ASSERT_EQ(s.iface_hidden_count,     0);
    ASSERT_EQ(s.iface_deselected_count, 1);
    ASSERT_EQ(iface_is_hidden(&s, "eth0"),     0);
    ASSERT_EQ(iface_is_deselected(&s, "eth0"), 1);
}

/* ── launch-time allow-list (--iface / --monitor-only) — issue #35 ── */

void test_allow_empty_list_all_pass(void) {
    /* No --iface flags given: the allow-list is empty and everything
     * passes — a bare launch is unrestricted. */
    sloth_state_t s; make_state_with_ifaces(&s, 3);
    ASSERT_EQ(s.iface_allowed_count, 0);
    ASSERT_EQ(iface_is_allowed(&s, "eth0"),    1);
    ASSERT_EQ(iface_is_allowed(&s, "wlan0"),   1);
    ASSERT_EQ(iface_is_allowed(&s, "docker0"), 1);
}

void test_allow_whitelist(void) {
    /* Non-empty list = whitelist: only listed names pass. */
    sloth_state_t s; make_state_with_ifaces(&s, 3);
    ASSERT_EQ(iface_allow_add(&s, "wlan0"), 1);
    ASSERT_EQ(s.iface_allowed_count, 1);
    ASSERT_STR(s.iface_allowed[0], "wlan0");
    ASSERT_EQ(iface_is_allowed(&s, "wlan0"),   1);
    ASSERT_EQ(iface_is_allowed(&s, "eth0"),    0);
    ASSERT_EQ(iface_is_allowed(&s, "lo"),      0);
    ASSERT_EQ(iface_is_allowed(&s, "docker0"), 0);
}

void test_allow_multiple_ifaces(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 4);
    ASSERT_EQ(iface_allow_add(&s, "wlan0"), 1);
    ASSERT_EQ(iface_allow_add(&s, "eth0"),  1);
    ASSERT_EQ(s.iface_allowed_count, 2);
    ASSERT_EQ(iface_is_allowed(&s, "wlan0"), 1);
    ASSERT_EQ(iface_is_allowed(&s, "eth0"),  1);
    ASSERT_EQ(iface_is_allowed(&s, "tun0"),  0);
}

void test_allow_dedupe(void) {
    /* Re-adding a present name reports success but grows nothing —
     * `--iface wlan0 --monitor-only` resolving to wlan0 is one entry. */
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    ASSERT_EQ(iface_allow_add(&s, "wlan0"), 1);
    ASSERT_EQ(iface_allow_add(&s, "wlan0"), 1);
    ASSERT_EQ(s.iface_allowed_count, 1);
}

void test_allow_null_empty_ignored(void) {
    /* A failed --monitor-only resolve passes "" / NULL; the list must
     * not grow a bogus entry. Startup then refuses the run rather than
     * capture unrestricted (#85, capture_scope_verdict()). */
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    ASSERT_EQ(iface_allow_add(&s, NULL), 0);
    ASSERT_EQ(iface_allow_add(&s, ""),   0);
    ASSERT_EQ(s.iface_allowed_count, 0);
    ASSERT_EQ(iface_is_allowed(&s, "eth0"), 1);
}

void test_allow_bounded_at_max(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 1);
    char name[16];
    for (int i = 0; i < MAX_IFACES; i++) {
        snprintf(name, sizeof(name), "if%d", i);
        ASSERT_EQ(iface_allow_add(&s, name), 1);
    }
    ASSERT_EQ(s.iface_allowed_count, MAX_IFACES);
    ASSERT_EQ(iface_allow_add(&s, "overflow"), 0);
    ASSERT_EQ(s.iface_allowed_count, MAX_IFACES);
    ASSERT_EQ(iface_is_allowed(&s, "overflow"), 0);
    ASSERT_EQ(iface_is_allowed(&s, "if0"), 1);
}

void test_allow_independent_of_deselect(void) {
    /* The two elections are independent lists; the capture callback
     * drops when EITHER rejects. An iface can be allowed and
     * deselected at once — deselect still wins in the callback's
     * composed predicate. */
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    s.iface_sel = 1;
    iface_allow_add(&s, "wlan0");
    view_iface_key(&s, 'y');   /* deselect wlan0 at runtime */
    ASSERT_EQ(iface_is_allowed(&s, "wlan0"),    1);
    ASSERT_EQ(iface_is_deselected(&s, "wlan0"), 1);
    /* composed predicate, exactly as on_packet() evaluates it */
    int dropped = iface_is_deselected(&s, "wlan0")
               || !iface_is_allowed(&s, "wlan0");
    ASSERT_EQ(dropped, 1);
    /* eth0: not deselected, but outside the allow-list → dropped */
    dropped = iface_is_deselected(&s, "eth0")
           || !iface_is_allowed(&s, "eth0");
    ASSERT_EQ(dropped, 1);
    /* reselect wlan0 → passes both elections again */
    view_iface_key(&s, 'y');
    dropped = iface_is_deselected(&s, "wlan0")
           || !iface_is_allowed(&s, "wlan0");
    ASSERT_EQ(dropped, 0);
}

/* ── allow-list exclusion marker (iface view) — issue #37 ── */

void test_excluded_empty_list_marks_nothing(void) {
    /* Bare launch: empty allow-list excludes nothing, render unchanged. */
    sloth_state_t s; make_state_with_ifaces(&s, 3);
    ASSERT_EQ(iface_is_excluded(&s, "eth0"),  0);
    ASSERT_EQ(iface_is_excluded(&s, "wlan0"), 0);
    ASSERT_EQ(iface_is_excluded(&s, "lo"),    0);
    ASSERT_EQ(iface_row_prefix(&s, "eth0", 0), ' ');
    ASSERT_EQ(iface_row_prefix(&s, "eth0", 1), 's');
}

void test_excluded_marks_unlisted_only(void) {
    /* Non-empty list: unlisted ifaces get the 'x' marker, listed ones
     * render exactly as unrestricted. */
    sloth_state_t s; make_state_with_ifaces(&s, 3);
    iface_allow_add(&s, "wlan0");
    ASSERT_EQ(iface_is_excluded(&s, "eth0"),  1);
    ASSERT_EQ(iface_is_excluded(&s, "lo"),    1);
    ASSERT_EQ(iface_is_excluded(&s, "wlan0"), 0);
    ASSERT_EQ(iface_row_prefix(&s, "eth0",  0), 'x');
    ASSERT_EQ(iface_row_prefix(&s, "wlan0", 0), ' ');
    /* excluded outranks the scanning marker: dropped data trumps
     * radio state */
    ASSERT_EQ(iface_row_prefix(&s, "eth0", 1), 'x');
}

void test_excluded_prefix_precedence(void) {
    /* hidden > deselected > excluded: an iface rejected by both
     * elections reads as the one the operator can still toggle. */
    sloth_state_t s; make_state_with_ifaces(&s, 2);
    iface_allow_add(&s, "wlan0");
    ASSERT_EQ(iface_row_prefix(&s, "eth0", 0), 'x');
    s.iface_sel = 0;
    view_iface_key(&s, 'y');   /* deselect eth0 */
    ASSERT_EQ(iface_row_prefix(&s, "eth0", 0), 'd');
    view_iface_key(&s, 't');   /* hide eth0 */
    ASSERT_EQ(iface_row_prefix(&s, "eth0", 0), 'h');
    view_iface_key(&s, 't');   /* unhide */
    view_iface_key(&s, 'y');   /* reselect → back to excluded */
    ASSERT_EQ(iface_row_prefix(&s, "eth0", 0), 'x');
}

/* ── scan bar retune-confirmation marker — issue #91 slice 1 ──
 * chanhop_drive() now records requested vs confirmed channel instead of
 * discarding set_channel()'s return code; iface_fmt_scan_bar() is where
 * that state actually becomes visible to the operator. */

void test_scan_bar_no_hop_list_shows_scanning(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 1);
    char buf[128];
    iface_fmt_scan_bar(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  [scanning]");
}

void test_scan_bar_confirmed_channel_has_no_marker(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 1);
    s.scan_chans[0] = 1; s.scan_chans[1] = 6; s.scan_chans[2] = 11;
    s.scan_chan_count = 3;
    s.scan_cur_idx = 2;
    s.chan_requested = 11;
    s.chan_confirmed = 11;         /* platform acked the retune */
    char buf[128];
    iface_fmt_scan_bar(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  ch: 1  6 [11]");
}

void test_scan_bar_unconfirmed_retune_marks_current_channel(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 1);
    s.scan_chans[0] = 1; s.scan_chans[1] = 6; s.scan_chans[2] = 11;
    s.scan_chan_count = 3;
    s.scan_cur_idx = 2;
    s.chan_requested = 11;
    s.chan_confirmed = 6;          /* set_channel() failed; radio still on 6 */
    char buf[128];
    iface_fmt_scan_bar(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  ch: 1  6 [11?]");
}

void test_scan_bar_before_first_confirmation_is_unmarked(void) {
    /* chan_requested == 0 means chanhop hasn't ticked yet at all — not
     * the same as "requested and failed", so no marker. */
    sloth_state_t s; make_state_with_ifaces(&s, 1);
    s.scan_chans[0] = 1;
    s.scan_chan_count = 1;
    s.scan_cur_idx = 0;
    ASSERT_EQ(s.chan_requested, 0);
    ASSERT_EQ(s.chan_confirmed, 0);
    char buf[128];
    iface_fmt_scan_bar(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  ch:[1]");
}

/* ── sensor health strip — issue #91 slice 3 ──────────────────
 * Slices 1 and 2 collect requested-vs-confirmed channel, retune
 * failures, capture-worker liveness, pcap drops and table evictions.
 * This is where the operator actually sees them. Faults are additive:
 * a healthy sensor shows only the two liveness words, so anything past
 * them is news. */

static void make_healthy_sensor_state(sloth_state_t *s) {
    make_state_with_ifaces(s, 1);
    s->cap_health.open = 1; s->cap_health.running = 1;
    s->cap_health.exit_reason = CAPTURE_EXIT_NONE;
    s->mon_health.open = 1; s->mon_health.running = 1;
    s->mon_health.exit_reason = CAPTURE_EXIT_NONE;
}

void test_health_strip_healthy_is_quiet(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
}

void test_health_strip_no_handle_reads_off_not_down(void) {
    /* "capture was never opened" and "capture died" are different
     * operator problems; the original bug was that they looked alike. */
    sloth_state_t s; make_state_with_ifaces(&s, 1);
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap off  mon off");
}

void test_health_strip_dead_worker_names_the_reason(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.mon_health.running     = 0;
    s.mon_health.exit_reason = CAPTURE_EXIT_IFACE_GONE;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon down (iface_gone)");
}

void test_health_strip_open_handle_with_dead_worker_is_down(void) {
    /* The exact regression #91 opens with: the handle is still open and
     * the tables simply stop growing. */
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.cap_health.running     = 0;
    s.cap_health.exit_reason = CAPTURE_EXIT_PERM_LOST;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap down (perm_lost)  mon up");
}

void test_health_strip_reports_drops_per_stream(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.cap_health.stats_valid = 1;
    s.cap_health.ps_drop     = 12;
    s.mon_health.stats_valid = 1;
    s.mon_health.ps_ifdrop   = 5;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  cap drop 12  mon ifdrop 5");
}

void test_health_strip_zero_drops_are_not_shown(void) {
    /* Everything past the liveness words is a fault. Printing "drop 0"
     * every second trains the operator to stop reading the line. */
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.cap_health.stats_valid = 1;
    s.cap_health.ps_recv     = 1000000;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
}

void test_health_strip_reports_radiotap_rejects(void) {
    /* #123: the monitor radio's radiotap refusals, after the drop
     * counters and only when non-zero. */
    sloth_state_t s; make_healthy_sensor_state(&s);
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
    s.mon_health.stats_valid   = 1;
    s.mon_health.ps_drop       = 2;
    s.mon_health.parse_rejects = 7;
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  mon drop 2  mon rt-reject 7");
}

void test_health_strip_reports_retune_failures(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.chan_retune_failures = 3;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  retune-fail 3");
}

void test_health_strip_reports_silent_hop_channels(void) {
    /* #91: a retune that reports success but does not take leaves the
       scan bar looking normal — the bracket moves either way — and only
       shows up as a channel that is visited and never hears anything. */
    sloth_state_t s; make_healthy_sensor_state(&s);
    sh_evict_reset();
    s.hop_activity.channels        = 4;
    s.hop_activity.silent_channels = 2;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  hop silent 2/4");
}

void test_health_strip_quiet_when_every_hop_channel_hears(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    sh_evict_reset();
    s.hop_activity.channels        = 4;
    s.hop_activity.silent_channels = 0;
    s.hop_activity.visits          = 40;
    s.hop_activity.frames          = 9001;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
}

void test_health_strip_reports_dwell_divergence(void) {
    /* #91: the poll loop is servicing a 250ms plan every second, so the
       radio holds each channel 4x as long as the scheduler believes. */
    sloth_state_t s; make_healthy_sensor_state(&s);
    sh_evict_reset();
    s.hop_dwell.completed        = 40;
    s.hop_dwell.mean_planned_ms  = 250;
    s.hop_dwell.mean_measured_ms = 1000;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  hop dwell 1000ms vs 250ms planned");
}

void test_health_strip_quiet_when_dwell_is_served(void) {
    /* Serviced close enough to plan: not a fault, so the line stays
       short. Also covers completed == 0, where the means are 0 and the
       ratio must not read as divergence. */
    sloth_state_t s; make_healthy_sensor_state(&s);
    sh_evict_reset();
    s.hop_dwell.completed        = 40;
    s.hop_dwell.mean_planned_ms  = 250;
    s.hop_dwell.mean_measured_ms = 260;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
    s.hop_dwell.completed = 0;
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
}

void test_health_strip_reports_evictions(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    sh_evict_reset();
    sh_evict_note(SH_EVICT_PNL_SSID);
    sh_evict_note(SH_EVICT_ALERT);
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  evict 2");
    sh_evict_reset();
}

/* #91: the flow rings joined the eviction tally, and they roll over
 * continuously on a busy segment by design. The strip is faults-only, so
 * ring turnover must not appear on it — otherwise every busy sensor
 * carries a large permanently-rising `evict`, which is exactly the "a
 * number every second" habit that trains an operator to stop reading the
 * line. Synthesis-table loss is still news and still shows. */
void test_health_strip_ignores_flow_ring_turnover(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    char buf[160];

    sh_evict_reset();
    for (int i = 0; i < 4096; i++) sh_evict_note(SH_EVICT_DNS_LOG);
    sh_evict_note(SH_EVICT_HTTP_LOG);
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");

    /* One real table loss alongside the ring churn still reports, and
     * reports the table figure — not the total. */
    sh_evict_note(SH_EVICT_DEVICE);
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  evict 1");
    sh_evict_reset();
}

/* #85 slice 2: a requested scope that is enforced adds nothing; one
 * that is not is a fault and says so, so a fail-closed replug is never
 * just a quiet interface. */
void test_health_strip_enforced_scope_is_quiet(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.scope_health.state     = CAPTURE_SCOPE_STATE_ENFORCED;
    s.scope_health.requested = 1;
    s.scope_health.enforced  = 1;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
}

void test_health_strip_reports_degraded_scope(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.scope_health.state      = CAPTURE_SCOPE_STATE_DEGRADED;
    s.scope_health.requested  = 2;
    s.scope_health.enforced   = 1;
    s.scope_health.generation = 1;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  scope degraded 1/2");
}

void test_health_strip_reports_scope_without_capture(void) {
    sloth_state_t s; make_state_with_ifaces(&s, 1);
    s.scope_health.state     = CAPTURE_SCOPE_STATE_NO_CAPTURE;
    s.scope_health.requested = 1;
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap off  mon off  scope no-capture");
}

void test_health_strip_truncates_without_overrunning(void) {
    /* Every fault at once into a buffer far too small — the formatter
     * must truncate, not walk off the end. */
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.cap_health.running = 0; s.cap_health.exit_reason = CAPTURE_EXIT_ERROR;
    s.mon_health.running = 0; s.mon_health.exit_reason = CAPTURE_EXIT_IFACE_GONE;
    s.cap_health.stats_valid = 1; s.cap_health.ps_drop = 999999;
    s.mon_health.stats_valid = 1; s.mon_health.ps_ifdrop = 888888;
    s.chan_retune_failures = 77;
    sh_evict_reset();
    sh_evict_note(SH_EVICT_DEVICE);
    snprintf(s.probe_err, sizeof(s.probe_err), "wlan1mon9 not in --iface allow-list");
    char buf[24];
    memset(buf, 'X', sizeof(buf));
    iface_fmt_health_strip(&s, buf, (int)sizeof(buf));
    ASSERT(strlen(buf) < sizeof(buf));
    ASSERT(strncmp(buf, "  health:", 9) == 0);
    sh_evict_reset();
}

/* #85: probe_err was already surfaced in views/probe.c, views/eapol.c and
 * dashboard_bands.c, but never in the Interfaces view — the one place an
 * operator's [m] retarget keystroke actually lands. */
void test_health_strip_reports_probe_err(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    snprintf(s.probe_err, sizeof(s.probe_err),
             "wlan1mon9 not in --iface allow-list");
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up  probe: wlan1mon9 not in --iface allow-list");
}

void test_health_strip_quiet_when_probe_err_empty(void) {
    sloth_state_t s; make_healthy_sensor_state(&s);
    s.probe_err[0] = '\0';
    char buf[160];
    iface_fmt_health_strip(&s, buf, sizeof(buf));
    ASSERT_STR(buf, "  health: cap up  mon up");
}

void test_excluded_render_smoke(void) {
    /* Exercise the draw path with an exclusion present — must not
     * crash and must leave state untouched (draw is const). */
    sloth_state_t s; make_state_with_ifaces(&s, 3);
    iface_allow_add(&s, "wlan0");
    s.iface_sel = 0;           /* selected row IS an excluded row */
    view_iface_draw(&s);
    ASSERT_EQ(s.iface_allowed_count, 1);
    ASSERT_EQ(iface_is_excluded(&s, "eth0"), 1);
}

/* ── view_claims_key: which views own which shadow keys ──────
 *
 * The bug was that the global view-switch handler in main.c consumed
 * letters like 't', 'm', 's', 'p', 'r', 'w', 'x' before the active
 * view's handler ever ran. view_claims_key() is the first-refusal
 * table; these tests pin down the intended shape so a future edit
 * that drops a key from the table trips a red suite. */

void test_view_claims_iface_local_keys(void) {
    ASSERT(view_claims_key(VIEW_IFACE, 't'));
    ASSERT(view_claims_key(VIEW_IFACE, 'T'));
    ASSERT(view_claims_key(VIEW_IFACE, 'm'));
    ASSERT(view_claims_key(VIEW_IFACE, 'M'));
    /* 'y' toggles data-stream selection (#17). Claimed defensively so
     * a future global key assignment doesn't silently shadow it. */
    ASSERT(view_claims_key(VIEW_IFACE, 'y'));
    ASSERT(view_claims_key(VIEW_IFACE, 'Y'));
}

void test_view_claims_conns_sort_key(void) {
    ASSERT(view_claims_key(VIEW_CONNS, 's'));
    ASSERT(view_claims_key(VIEW_CONNS, 'S'));
}

void test_view_claims_packets_local_keys(void) {
    ASSERT(view_claims_key(VIEW_PACKETS, 'p'));
    ASSERT(view_claims_key(VIEW_PACKETS, 'x'));
    ASSERT(view_claims_key(VIEW_PACKETS, 'w'));
}

void test_view_claims_stats_reset_key(void) {
    ASSERT(view_claims_key(VIEW_STATS, 'r'));
    ASSERT(view_claims_key(VIEW_STATS, 'R'));
}

void test_view_claims_dashboard_tab(void) {
    ASSERT(view_claims_key(VIEW_DASH, '\t'));
    /* Dashboard doesn't claim ordinary letter keys — those still
     * cycle to the labelled view. */
    ASSERT_EQ(view_claims_key(VIEW_DASH, 't'), 0);
    ASSERT_EQ(view_claims_key(VIEW_DASH, 's'), 0);
}

/* The EAPOL view's [g] groups one harvest cluster (#172); without the
 * claim the global Devices switch would take the key. Seen red with
 * the VIEW_EAPOL case removed from view_claims_key(), then restored. */
void test_view_claims_eapol_group_key(void) {
    ASSERT(view_claims_key(VIEW_EAPOL, 'g'));
    ASSERT(view_claims_key(VIEW_EAPOL, 'G'));
    ASSERT_EQ(view_claims_key(VIEW_EAPOL, 'd'), 0);
    ASSERT_EQ(view_claims_key(VIEW_DEVICES, 'g'), 0);
}

void test_view_claims_no_claim_defaults(void) {
    /* A view without an entry in the table doesn't claim anything —
     * the global switch still owns every letter for it. */
    ASSERT_EQ(view_claims_key(VIEW_TLS, 't'), 0);
    ASSERT_EQ(view_claims_key(VIEW_DNS, 'r'), 0);
    ASSERT_EQ(view_claims_key(VIEW_NTP, 'p'), 0);
    ASSERT_EQ(view_claims_key(VIEW_HTTP, 'h'), 0);
}

void test_view_claims_non_shadow_keys_unclaimed(void) {
    /* Keys the report calls out as safe ('c', 'f', 'y', 'z', space,
     * arrows) shouldn't be claimed by any view — they fall through
     * to the view handler via the normal (non-first-refusal) path. */
    ASSERT_EQ(view_claims_key(VIEW_IFACE, 'f'), 0);
    ASSERT_EQ(view_claims_key(VIEW_CONNS, 'f'), 0);
    ASSERT_EQ(view_claims_key(VIEW_PACKETS, 'f'), 0);
    ASSERT_EQ(view_claims_key(VIEW_STATS, 'c'), 0);
    ASSERT_EQ(view_claims_key(VIEW_IFACE, SLOTH_KEY_DOWN), 0);
    ASSERT_EQ(view_claims_key(VIEW_PACKETS, ' '), 0);
}

void run_state_tests(void) {
    TEST_SUITE("view switching");
    RUN_TEST(test_view_tab_cycles_forward);
    RUN_TEST(test_view_for_key_selects);
    RUN_TEST(test_view_keys_are_distinct_and_reachable);

    TEST_SUITE("view key first refusal");
    RUN_TEST(test_view_claims_iface_local_keys);
    RUN_TEST(test_view_claims_conns_sort_key);
    RUN_TEST(test_view_claims_packets_local_keys);
    RUN_TEST(test_view_claims_stats_reset_key);
    RUN_TEST(test_view_claims_dashboard_tab);
    RUN_TEST(test_view_claims_eapol_group_key);
    RUN_TEST(test_view_claims_no_claim_defaults);
    RUN_TEST(test_view_claims_non_shadow_keys_unclaimed);

    TEST_SUITE("packet ring buffer");
    RUN_TEST(test_ring_buffer_empty);
    RUN_TEST(test_ring_buffer_single_push);
    RUN_TEST(test_ring_buffer_fills);
    RUN_TEST(test_ring_buffer_overwrites_oldest);
    RUN_TEST(test_ring_oldest_start_when_full);

    TEST_SUITE("state defaults");
    RUN_TEST(test_state_zero_init);

    TEST_SUITE("iface history");
    RUN_TEST(test_history_find_new_slot);
    RUN_TEST(test_history_find_same_slot);
    RUN_TEST(test_history_update_pushes_rates);
    RUN_TEST(test_history_update_multiple_polls);
    RUN_TEST(test_history_update_wraps_ring);
    RUN_TEST(test_history_multiple_interfaces);

    TEST_SUITE("iface toggle + navigation");
    RUN_TEST(test_toggle_hide);
    RUN_TEST(test_toggle_unhide);
    RUN_TEST(test_toggle_navigation);
    RUN_TEST(test_toggle_hides_selected);

    TEST_SUITE("iface deselect (data-stream) — #17");
    RUN_TEST(test_deselect_default_is_selected);
    RUN_TEST(test_toggle_deselect);
    RUN_TEST(test_toggle_reselect);
    RUN_TEST(test_deselect_independent_of_hide);

    TEST_SUITE("iface allow-list (launch-time) — #35");
    RUN_TEST(test_allow_empty_list_all_pass);
    RUN_TEST(test_allow_whitelist);
    RUN_TEST(test_allow_multiple_ifaces);
    RUN_TEST(test_allow_dedupe);
    RUN_TEST(test_allow_null_empty_ignored);
    RUN_TEST(test_allow_bounded_at_max);
    RUN_TEST(test_allow_independent_of_deselect);

    TEST_SUITE("iface allow-list exclusion marker — #37");
    RUN_TEST(test_excluded_empty_list_marks_nothing);
    RUN_TEST(test_excluded_marks_unlisted_only);
    RUN_TEST(test_excluded_prefix_precedence);
    RUN_TEST(test_excluded_render_smoke);

    TEST_SUITE("iface scan bar retune marker — #91 slice 1");
    RUN_TEST(test_scan_bar_no_hop_list_shows_scanning);
    RUN_TEST(test_scan_bar_confirmed_channel_has_no_marker);
    RUN_TEST(test_scan_bar_unconfirmed_retune_marks_current_channel);
    RUN_TEST(test_scan_bar_before_first_confirmation_is_unmarked);

    TEST_SUITE("iface sensor-health strip — #91 slice 3");
    RUN_TEST(test_health_strip_healthy_is_quiet);
    RUN_TEST(test_health_strip_no_handle_reads_off_not_down);
    RUN_TEST(test_health_strip_dead_worker_names_the_reason);
    RUN_TEST(test_health_strip_open_handle_with_dead_worker_is_down);
    RUN_TEST(test_health_strip_reports_drops_per_stream);
    RUN_TEST(test_health_strip_zero_drops_are_not_shown);
    RUN_TEST(test_health_strip_reports_radiotap_rejects);
    RUN_TEST(test_health_strip_reports_retune_failures);
    RUN_TEST(test_health_strip_reports_silent_hop_channels);
    RUN_TEST(test_health_strip_quiet_when_every_hop_channel_hears);
    RUN_TEST(test_health_strip_reports_dwell_divergence);
    RUN_TEST(test_health_strip_quiet_when_dwell_is_served);
    RUN_TEST(test_health_strip_reports_evictions);
    RUN_TEST(test_health_strip_ignores_flow_ring_turnover);
    RUN_TEST(test_health_strip_enforced_scope_is_quiet);
    RUN_TEST(test_health_strip_reports_degraded_scope);
    RUN_TEST(test_health_strip_reports_scope_without_capture);
    RUN_TEST(test_health_strip_truncates_without_overrunning);
    RUN_TEST(test_health_strip_reports_probe_err);
    RUN_TEST(test_health_strip_quiet_when_probe_err_empty);
}
