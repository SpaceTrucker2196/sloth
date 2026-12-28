#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dirent.h>
#include "runner.h"
#include "sloth.h"
#include "tui.h"
#include "views/iface.h"
#include "views/conns.h"
#include "views/wifi.h"
#include "views/packets.h"
#include "views/procs.h"
#include "views/stats.h"
#include "views/probe.h"
#include "views/arp.h"
#include "views/mdns.h"
#include "views/nbns.h"
#include "views/dhcp_snoop.h"
#include "views/ssdp.h"
#include "views/beacon.h"
#include "views/deauth.h"
#include "views/http.h"
#include "views/tls.h"
#include "views/quic.h"
#include "views/dns_log.h"
#include "views/ntp.h"
#include "views/icmp.h"
#include "views/bt_packets.h"
#include "views/alerts.h"
#include "views/devices.h"
#include "views/help.h"
#include "views/dashboard.h"
#include "views/pnl.h"
#include "views/eapol.h"
#include "harvest_track.h"
#include "views/seqnum.h"
#include "views/assoc.h"
#include "views/channel.h"
#include "views/osi.h"
#include "views/twins.h"
#include "views/karma.h"
#include "views/rogue_radius.h"
#include "views/research.h"
#include "views/fragattack.h"
#include "views/ble.h"
#include "views/gnss.h"
#include "views/questions.h"

/* Every view through the shipped renderer (#116).
 *
 * Driven from include/sloth_views.def, the list tui.c's dispatch is
 * generated from (#117), so a view added there is covered here without
 * an edit. tui_draw() is the entry point, not view_<x>_draw(): what is
 * under test is the tab bar, the dispatch switch and the view together,
 * none of which had a test while the suite linked a no-op renderer —
 * tui_draw() was an empty function in that binary. */

typedef void (*draw_fn)(const sloth_state_t *);

static const struct {
    view_t      id;
    const char *slug;
    draw_fn     draw;
} VIEWS[] = {
#define X(id, label, key, slug) { VIEW_##id, #slug, view_##slug##_draw },
#include "sloth_views.def"
#undef X
};
#define N_VIEWS ((int)(sizeof(VIEWS) / sizeof(VIEWS[0])))

TEST_STATE(g_vs);

static sloth_state_t *fresh(view_t v) {
    memset(&g_vs, 0, sizeof(g_vs));
    g_vs.active_view = v;
    return &g_vs;
}

/* The tab bar ends at the first row that starts with the U+2500 rule
 * tui_draw() puts under it; -1 when there is none (the dashboard). */
static int rule_row(void) {
    char line[4096];
    for (int y = 0; y < tui_test_rows(); y++) {
        if (tui_test_line(y, line, sizeof(line)) < 0) return -1;
        if (strncmp(line, "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80", 9) == 0)
            return y;
    }
    return -1;
}

/* Row and column of `needle` within rows [0, below). */
static int find_above(int below, const char *needle, int *col) {
    for (int y = 0; y < below; y++) {
        int c = runner_find_col(y, needle);
        if (c >= 0) { *col = c; return y; }
    }
    return -1;
}

static void test_the_list_covers_every_view(void) {
    ASSERT_EQ(N_VIEWS, (int)VIEW_COUNT);
    for (int i = 0; i < N_VIEWS; i++)
        ASSERT_EQ((int)VIEWS[i].id, i);
}

/* For every view but the dashboard: the tab bar is drawn, every label is
 * in it, and exactly the active one is in reverse video. That is the
 * selection logic in draw_tabbar() and the dispatch's view_t, checked
 * for all 35 rather than for whichever one a smoke test happened to set.
 * Seen to fail with draw_tabbar()'s `i == (int)s->active_view` test
 * changed to `i == 0`: every view but [1] reads the wrong tab. */
static void test_every_view_selects_its_own_tab(void) {
    for (int v = 0; v < N_VIEWS; v++) {
        if (VIEWS[v].id == VIEW_DASH) continue;
        tui_test_erase();
        tui_draw(fresh(VIEWS[v].id));
        int rule = rule_row();
        ASSERT(rule > 0);
        if (rule <= 0) { if (v == 0) tui_test_dump(stderr); continue; }
        ASSERT_LINE_HAS(0, " sloth v" SLOTH_VERSION);
        int reversed = 0, selected_ok = 0, missing = 0;
        for (int t = 0; t < N_VIEWS; t++) {
            int col = -1;
            int y = find_above(rule, view_label(VIEWS[t].id), &col);
            if (y < 0) { missing++; continue; }
            int rev = tui_test_is_reverse(y, col);
            if (rev == 1) reversed++;
            if (t == v && rev == 1) selected_ok = 1;
        }
        if (missing || reversed != 1 || !selected_ok) {
            fprintf(stderr, "    view %s: missing=%d reversed=%d selected=%d\n",
                    VIEWS[v].slug, missing, reversed, selected_ok);
            tui_test_dump(stderr);
        }
        ASSERT_EQ(missing, 0);
        ASSERT_EQ(reversed, 1);
        ASSERT(selected_ok);
    }
}

/* The dispatch sends each view_t to its own draw: what tui_draw() puts
 * under the rule is what view_<slug>_draw() renders on its own, line for
 * line. A swapped or missing case in the generated switch shows up as a
 * body that belongs to another view, or none. Seen to fail with the
 * dispatch's VIEW_ARP case pointed at view_mdns_draw. */
static void test_every_view_body_comes_from_its_own_draw(void) {
    enum { K = 4 };
    char want[K][1024], got[1024];
    for (int v = 0; v < N_VIEWS; v++) {
        if (VIEWS[v].id == VIEW_DASH) continue;
        tui_test_erase();
        VIEWS[v].draw(fresh(VIEWS[v].id));
        int nonempty = 0;
        for (int j = 0; j < K; j++) {
            tui_test_line(j, want[j], sizeof(want[j]));
            if (want[j][0]) nonempty++;
        }
        /* An empty view would make the comparison below vacuous. */
        if (nonempty == 0)
            fprintf(stderr, "    view %s draws nothing on an empty state\n",
                    VIEWS[v].slug);
        ASSERT(nonempty > 0);

        tui_test_erase();
        tui_draw(fresh(VIEWS[v].id));
        int rule = rule_row();
        ASSERT(rule > 0);
        if (rule <= 0) continue;
        int same = 1;
        for (int j = 0; j < K; j++) {
            tui_test_line(rule + 1 + j, got, sizeof(got));
            if (strcmp(got, want[j]) != 0) {
                fprintf(stderr, "    view %s line %d:\n      want |%s|\n      got  |%s|\n",
                        VIEWS[v].slug, j, want[j], got);
                same = 0;
            }
        }
        ASSERT(same);
    }
}

/* The dashboard owns the whole screen: no banner, no tab bar, no rule.
 * Seen to fail with tui_draw()'s VIEW_DASH early return removed. */
static void test_the_dashboard_draws_no_tab_bar(void) {
    tui_draw(fresh(VIEW_DASH));
    ASSERT_SCREEN_LACKS(" sloth v" SLOTH_VERSION);
    ASSERT_EQ(rule_row(), -1);
    ASSERT_SCREEN_HAS("\xe2\x94\x80\xe2\x94\x80 Interfaces \xe2\x94\x80");
}

/* #96: the cannot-persist badge on the dashboard. tui_draw() gives
 * VIEW_DASH — the startup view — the whole screen and no tab bar, so the
 * badge the bar carries was invisible there until the dashboard drew it
 * itself, on the Interfaces title rule (row 1, below the top margin).
 *
 * Present when a sink has failed: seen to fail with the
 * draw_persist_badge() call removed from draw_iface_band(), and with it
 * moved to the row below the title (the row assertion). */
static void test_the_dashboard_shows_the_persist_badge(void) {
    sloth_state_t *s = fresh(VIEW_DASH);
    s->persist_health.jsonl = 3;
    s->persist_health.eapol = 2;
    tui_draw(s);
    int y = runner_screen_find("!persist jsonl:3 eapol:2");
    ASSERT_EQ(y, 1);
    if (y < 0) { tui_test_dump(stderr); return; }
    ASSERT_LINE_HAS(y, "\xe2\x94\x80\xe2\x94\x80 Interfaces \xe2\x94\x80");
    /* The alert grade, as on the tab bar. */
    ASSERT_EQ(tui_test_pair(y, runner_find_col(y, "!persist")), CP_HEAT_PEAK);
    /* Still no tab bar: the badge came from the dashboard, not from a
     * bar drawn over it. */
    ASSERT_SCREEN_LACKS(" sloth v" SLOTH_VERSION);
}

/* Absent on a healthy run, so its presence means something is wrong.
 * Seen to fail with draw_persist_badge() falling back to the bare
 * "!persist" prefix when persist_badge() returns 0. */
static void test_the_dashboard_shows_no_badge_when_healthy(void) {
    tui_draw(fresh(VIEW_DASH));
    ASSERT_SCREEN_HAS("\xe2\x94\x80\xe2\x94\x80 Interfaces \xe2\x94\x80");
    ASSERT_SCREEN_LACKS("!persist");
}

/* The badge overprints the title rule and takes no row: every row but
 * the title row is identical with and without it, so the band layout
 * does not move. The row diff was seen to fail (rows 2..8 "moved")
 * with view_dashboard_draw() starting the Interfaces band one row lower
 * whenever persist_health has a failure. Drawing the badge itself one
 * row lower does NOT exercise it: the iface rows drawn afterwards cover
 * it, and only the row-1 find assertion catches that. */
static void test_the_persist_badge_does_not_move_the_bands(void) {
    static char base[TEST_SCREEN_ROWS][1024];
    char got[1024];
    tui_draw(fresh(VIEW_DASH));
    int rows = tui_test_rows();
    if (rows > TEST_SCREEN_ROWS) rows = TEST_SCREEN_ROWS;
    for (int y = 0; y < rows; y++)
        if (tui_test_line(y, base[y], sizeof(base[y])) < 0) base[y][0] = '\0';

    sloth_state_t *s = fresh(VIEW_DASH);
    s->persist_health.alert_pcap = 1;
    tui_draw(s);
    ASSERT_EQ(runner_screen_find("!persist pcap:1"), 1);
    int differ = 0;
    for (int y = 0; y < rows; y++) {
        if (y == 1) continue;
        if (tui_test_line(y, got, sizeof(got)) < 0) got[0] = '\0';
        if (strcmp(got, base[y]) != 0) {
            fprintf(stderr, "    row %d moved:\n      was |%s|\n      now |%s|\n",
                    y, base[y], got);
            differ++;
        }
    }
    ASSERT_EQ(differ, 0);
}

/* At the smallest terminal that tiles (102x41, the min_cols / min_lines
 * view_dashboard_draw() computes) the badge fits on the 70% Interfaces
 * title; below it — 100x33, the figure the docs used to call the
 * minimum — the dashboard draws only its "too small" notice, and the
 * badge goes under that rather than vanishing with the tile. Seen to
 * fail with the too-small branch's draw_persist_badge() call removed. */
static void test_the_persist_badge_survives_small_terminals(void) {
    sloth_state_t *s = fresh(VIEW_DASH);
    s->persist_health.jsonl = 12345;
    s->persist_health.alert_pcap = 678;
    s->persist_health.eapol = 9;

    ASSERT_EQ(tui_init_offscreen(41, 102), 0);
    tui_draw(s);
    ASSERT_SCREEN_LACKS("terminal too small");
    ASSERT_EQ(runner_screen_find("!persist jsonl:12345 pcap:678 eapol:9"), 1);
    ASSERT_LINE_HAS(1, "\xe2\x94\x80\xe2\x94\x80 Interfaces \xe2\x94\x80");
    ASSERT_SCREEN_HAS("Packets (live)");

    ASSERT_EQ(tui_init_offscreen(33, 100), 0);
    tui_draw(s);
    ASSERT_SCREEN_HAS("Dashboard: terminal too small");
    ASSERT_SCREEN_HAS("!persist jsonl:12345 pcap:678 eapol:9");

    tui_init_offscreen(TEST_SCREEN_ROWS, TEST_SCREEN_COLS);
}

/* A badge too long for its space is cut between whole "sink:N"
 * tokens and marked '+', never mid-number: a count cut to its leading
 * digits would be a wrong number on a safety signal. At 102x41 the
 * Interfaces title has room for two INT_MAX-sized tokens, not three.
 * Seen to fail with the cut made at the raw character count (the
 * line then held a partial "eapol:" token). */
static void test_a_truncated_persist_badge_keeps_whole_tokens(void) {
    sloth_state_t *s = fresh(VIEW_DASH);
    s->persist_health.jsonl      = 2147483647;
    s->persist_health.alert_pcap = 2147483647;
    s->persist_health.eapol      = 2147483647;
    ASSERT_EQ(tui_init_offscreen(41, 102), 0);
    tui_draw(s);
    int y = runner_screen_find("!persist jsonl:2147483647 pcap:2147483647+ ");
    ASSERT_EQ(y, 1);
    if (y < 0) tui_test_dump(stderr);
    ASSERT_SCREEN_LACKS("eapol");
    tui_init_offscreen(TEST_SCREEN_ROWS, TEST_SCREEN_COLS);
}

/* Below ~76 columns the "too small" notice wraps onto row 1; the badge
 * goes on the row after it instead of overprinting the wrapped tail.
 * At 40 columns the tail fills most of row 1, under where a
 * right-aligned badge there would sit. Seen to fail with the badge
 * pinned back to row 1: both the row assertion and the intact-tail
 * assertion went red (row 1 read "02 cols, >=41 rows; th !persist
 * jsonl:4"). */
static void test_the_persist_badge_clears_a_wrapped_notice(void) {
    sloth_state_t *s = fresh(VIEW_DASH);
    s->persist_health.jsonl = 4;
    ASSERT_EQ(tui_init_offscreen(33, 40), 0);
    tui_test_erase();
    tui_draw(s);
    ASSERT_SCREEN_HAS("Dashboard: terminal too small");
    ASSERT_SCREEN_HAS("this is 40x33)");
    int y = runner_screen_find("!persist jsonl:4");
    ASSERT_EQ(y, 2);
    if (y != 2) tui_test_dump(stderr);
    tui_init_offscreen(TEST_SCREEN_ROWS, TEST_SCREEN_COLS);
}

/* At 100 columns the 35 labels cannot share a row: draw_tabbar() wraps
 * and every label still lands above the rule, none split across a wrap
 * (a split label is found by neither half). */
static void test_the_tab_bar_wraps_without_splitting_a_label(void) {
    ASSERT_EQ(tui_init_offscreen(40, 100), 0);
    tui_test_erase();
    tui_draw(fresh(VIEW_HELP));
    int rule = rule_row();
    ASSERT(rule > 1);
    int missing = 0;
    for (int t = 0; t < N_VIEWS; t++) {
        int col;
        if (find_above(rule, view_label(VIEWS[t].id), &col) < 0) missing++;
    }
    if (missing) tui_test_dump(stderr);
    ASSERT_EQ(missing, 0);
    tui_init_offscreen(TEST_SCREEN_ROWS, TEST_SCREEN_COLS);
}

/* view_channel_draw() and view_eapol_draw() were the two draws nothing
 * called (#116's audit). One seeded row each, asserted cell by cell. */
static void test_channel_view_renders_a_seeded_row(void) {
    sloth_state_t *s = fresh(VIEW_CHANNEL);
    channel_summary_t *c = &s->channels[0];
    c->channel     = 11;
    c->ap_count    = 3;
    c->assoc_count = 2;
    c->best_signal = -48;
    c->retry_pct   = -1;
    c->last_seen   = time(NULL);
    snprintf(c->top_ssid, sizeof(c->top_ssid), "Chan-Seed");
    s->channel_count = 1;
    s->channel_sel   = -1;
    tui_draw(s);
    ASSERT_SCREEN_HAS("Channel activity: 1 channels (3 APs / 2 clients)");
    int y = runner_screen_find("Chan-Seed");
    ASSERT(y >= 0);
    ASSERT_LINE_HAS(y, " 11 ");
    ASSERT_LINE_HAS(y, "     3     2   -48");
    ASSERT_SCREEN_LACKS("(no channel activity observed yet)");
}

static void test_eapol_view_renders_a_seeded_row(void) {
    sloth_state_t *s = fresh(VIEW_EAPOL);
    eapol_event_t *e = &s->eapol_events[0];
    const uint8_t bssid[6] = {0x02, 0x00, 0x5e, 0x10, 0x20, 0x30};
    const uint8_t sta[6]   = {0x02, 0x00, 0x5e, 0x40, 0x50, 0x60};
    memcpy(e->bssid, bssid, 6);
    memcpy(e->sta_mac, sta, 6);
    snprintf(e->ssid, sizeof(e->ssid), "Eapol-Seed");
    e->msg_num    = 1;
    e->has_pmkid  = 1;
    e->channel    = 6;
    e->signal_dbm = -50;
    e->ts         = time(NULL);
    s->eapol_count = 1;
    tui_draw(s);
    ASSERT_SCREEN_HAS("EAPOL events: 1 (1 PMKID / 0 full handshake)");
    int y = runner_screen_find("Eapol-Seed");
    ASSERT(y >= 0);
    ASSERT_LINE_HAS(y, "02:00:5e:10:20:30");
    ASSERT_LINE_HAS(y, "02:00:5e:40:50:60");
    ASSERT_LINE_HAS(y, "PMKID (offline-crackable M1)");
    /* eapol_sel is 0, so the one row is the selected one. */
    ASSERT_EQ(tui_test_is_reverse(y, 1), 1);
}

/* The EAPOL view's cluster column and [g] drill-down (#172). Three
 * rows: two M1s of cluster 7 (a station row with unanswered M1s, a
 * finding) to two BSSIDs, one row of cluster 8 to another station. [g]
 * on a cluster-7 row shows its rows alone under the summary line; the
 * cluster-8 row is gone from the screen (seen red with row_shown()
 * returning 1, then restored, which also turns the cursor assertions
 * red); [g] again shows every row. [g] on a row with no cluster groups
 * nothing: 0 is the every-row value, so that case holds by construction
 * and its assertions pin it rather than guard a branch. */
static void test_eapol_view_groups_a_cluster(void) {
    static harvest_sta_t hs[1];
    memset(hs, 0, sizeof(hs));
    sloth_state_t *s = fresh(VIEW_EAPOL);
    view_eapol_group_reset();
    const uint8_t hcx[6]   = {0x02, 0xcc, 0x00, 0x00, 0x00, 0x01};
    const uint8_t phone[6] = {0x02, 0xdd, 0x00, 0x00, 0x00, 0x01};
    time_t now = time(NULL);
    for (int i = 0; i < 4; i++) {
        eapol_event_t *e = &s->eapol_events[i];
        const uint8_t b[6] = {0x02, 0x00, 0x5e, 0x00, 0x01, (uint8_t)(i + 1)};
        memcpy(e->bssid, b, 6);
        memcpy(e->sta_mac, i == 2 ? phone : hcx, 6);
        snprintf(e->ssid, sizeof(e->ssid), "Grp-%d", i);
        e->msg_num   = 1;
        e->has_pmkid = i != 2;
        e->channel   = 6;
        e->ts        = now - (i == 1 ? 75 : 0);
        e->harvest_cluster_id = i == 2 ? 8 : (i == 3 ? 0 : 7);
    }
    s->eapol_count = 4;
    memcpy(hs[0].sta, hcx, 6);
    hs[0].cluster_id = 7;
    hs[0].m1_bssids  = 2;
    hs[0].unanswered = 2;
    s->harvest_sta = hs;
    s->harvest_sta_count = 1;

    tui_draw(s);
    ASSERT_SCREEN_HAS("clust");
    int y0 = runner_screen_find("Grp-0");
    ASSERT(y0 >= 0);
    ASSERT_LINE_HAS(y0, "#7");
    int y2 = runner_screen_find("Grp-2");
    ASSERT(y2 >= 0);
    ASSERT_LINE_HAS(y2, "#8");
    ASSERT_SCREEN_LACKS("cluster #7");

    /* A row with no cluster: nothing to group. */
    s->eapol_sel = 3;
    view_eapol_key(s, 'g');
    ASSERT_EQ((int)view_eapol_group(), 0);
    tui_draw(s);
    ASSERT(runner_screen_find("Grp-2") >= 0);
    ASSERT(runner_screen_find("Grp-3") >= 0);

    s->eapol_sel = 0;
    view_eapol_key(s, 'g');
    ASSERT_EQ((int)view_eapol_group(), 7);
    tui_draw(s);
    ASSERT_SCREEN_HAS("cluster #7: STA 02:cc:00:00:00:01, 2 BSSIDs, 2 PMKID, "
                      "1m15s, 2 rows - 2 of 2 M1s unanswered");
    ASSERT(runner_screen_find("Grp-0") >= 0);
    ASSERT(runner_screen_find("Grp-1") >= 0);
    ASSERT_SCREEN_LACKS("Grp-2");
    ASSERT_SCREEN_LACKS("Grp-3");

    /* The cursor moves between the cluster's rows only. */
    view_eapol_key(s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s->eapol_sel, 1);
    view_eapol_key(s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s->eapol_sel, 1);
    view_eapol_key(s, SLOTH_KEY_UP);
    ASSERT_EQ(s->eapol_sel, 0);

    view_eapol_key(s, 'g');
    ASSERT_EQ((int)view_eapol_group(), 0);
    tui_draw(s);
    ASSERT(runner_screen_find("Grp-2") >= 0);
    ASSERT_SCREEN_LACKS("cluster #7");
    view_eapol_group_reset();
}

/* The selected row's AP posture: an AP heard handing out the PMKID KDE
 * in M1, named harvest-friendly when its beacon offers a PSK-family
 * AKM, and nothing for an AP never heard doing it. */
static void test_eapol_view_names_the_ap_posture(void) {
    harvest_clear();
    sloth_state_t *s = fresh(VIEW_EAPOL);
    view_eapol_group_reset();
    const uint8_t ap[6]  = {0x02, 0x00, 0x5e, 0x00, 0x07, 0x01};
    const uint8_t sta[6] = {0x02, 0xdd, 0x00, 0x00, 0x00, 0x07};
    eapol_event_t *e = &s->eapol_events[0];
    memcpy(e->bssid, ap, 6);
    memcpy(e->sta_mac, sta, 6);
    e->msg_num = 1;
    e->ts = time(NULL);
    s->eapol_count = 1;
    memcpy(s->beacon_aps[0].bssid, ap, 6);
    s->beacon_aps[0].akm_bits = 1u << 2;          /* 00-0F-AC:2 PSK */
    s->beacon_count = 1;
    tui_draw(s);
    ASSERT_SCREEN_LACKS("harvest-friendly");
    (void)harvest_note_eapol(ap, sta, 1, 1, 0, 0);
    tui_draw(s);
    ASSERT_SCREEN_HAS("AP 02:00:5e:00:07:01: harvest-friendly");
    s->beacon_aps[0].akm_bits = 1u << 8;          /* 00-0F-AC:8 SAE */
    tui_draw(s);
    ASSERT_SCREEN_LACKS("harvest-friendly");
    ASSERT_SCREEN_HAS("no PSK AKM on its beacon");
    harvest_clear();
}

/* ── ASSERT(1) ratchet ───────────────────────────────────────
 *
 * A view test that ends in ASSERT(1) proves the draw returned, nothing
 * about what it drew. #116 converts them file by file to rendered-output
 * assertions; this keeps a converted file converted and the total from
 * growing back. The needle is split so this file does not count itself. */
#define SMOKE_NEEDLE "ASSERT(" "1);"

static int smoke_count_in(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int n = 0;
    char line[1024];
    while (fgets(line, sizeof(line), f))
        if (strstr(line, SMOKE_NEEDLE)) n++;
    fclose(f);
    return n;
}

/* Converted files: none may reintroduce a smoke assert. */
static const char *const CONVERTED[] = {
    "tests/test_dashboard.c",
    "tests/test_probe.c",
    "tests/test_iface_graph.c",
    "tests/test_tree.c",
    "tests/test_packets.c",
    "tests/test_wifi.c",
    "tests/test_dhcp.c",
    "tests/test_procs.c",
    "tests/test_rtt.c",
    "tests/test_stats.c",
    "tests/test_deauth_snoop.c",
    "tests/test_beacon_snoop.c",
    "tests/test_arp.c",
    "tests/test_dns_log.c",
    "tests/test_http_log.c",
    "tests/test_tls_log.c",
    "tests/test_quic_log.c",
    "tests/test_osi.c",
    "tests/test_research_view.c",
    "tests/test_icmp_log.c",
    "tests/test_ntp_log.c",
    "tests/test_ssdp_snoop.c",
    "tests/test_devices.c",
    "tests/test_twins.c",
    "tests/test_alerts.c",
    "tests/test_conns.c",
    "tests/test_views_render.c",
};

static void test_no_smoke_asserts_in_converted_files(void) {
    for (size_t i = 0; i < sizeof(CONVERTED) / sizeof(CONVERTED[0]); i++) {
        int n = smoke_count_in(CONVERTED[i]);
        if (n != 0)
            fprintf(stderr, "    %s: %d smoke assert(s)\n", CONVERTED[i], n);
        ASSERT_EQ(n, 0);
    }
}

/* What remains across tests/, as a ceiling that only moves down. Lower
 * it in the commit that converts a file; never raise it. */
#define SMOKE_CEILING 10

static void test_smoke_asserts_do_not_grow(void) {
    DIR *d = opendir("tests");
    ASSERT(d != NULL);
    if (!d) return;
    int total = 0, files = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t len = strlen(de->d_name);
        if (len < 3 || strcmp(de->d_name + len - 2, ".c") != 0) continue;
        char path[512];
        snprintf(path, sizeof(path), "tests/%s", de->d_name);
        int n = smoke_count_in(path);
        if (n > 0) total += n;
        files++;
    }
    closedir(d);
    ASSERT(files > 100);
    if (total > SMOKE_CEILING)
        fprintf(stderr, "    %d smoke asserts under tests/, ceiling %d\n",
                total, SMOKE_CEILING);
    ASSERT(total <= SMOKE_CEILING);
}

void run_views_render_tests(void) {
    TEST_SUITE("views through tui_draw (#116)");
    RUN_TEST(test_the_list_covers_every_view);
    RUN_TEST(test_every_view_selects_its_own_tab);
    RUN_TEST(test_every_view_body_comes_from_its_own_draw);
    RUN_TEST(test_the_dashboard_draws_no_tab_bar);
    RUN_TEST(test_the_dashboard_shows_the_persist_badge);
    RUN_TEST(test_the_dashboard_shows_no_badge_when_healthy);
    RUN_TEST(test_the_persist_badge_does_not_move_the_bands);
    RUN_TEST(test_the_persist_badge_survives_small_terminals);
    RUN_TEST(test_a_truncated_persist_badge_keeps_whole_tokens);
    RUN_TEST(test_the_persist_badge_clears_a_wrapped_notice);
    RUN_TEST(test_the_tab_bar_wraps_without_splitting_a_label);
    RUN_TEST(test_channel_view_renders_a_seeded_row);
    RUN_TEST(test_eapol_view_renders_a_seeded_row);
    RUN_TEST(test_eapol_view_groups_a_cluster);
    RUN_TEST(test_eapol_view_names_the_ap_posture);
    RUN_TEST(test_no_smoke_asserts_in_converted_files);
    RUN_TEST(test_smoke_asserts_do_not_grow);
}
