#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "runner.h"
#include "sloth.h"
#include "sloth_clock.h"
#include "tui.h"
#include "tune.h"
#include "views/beacon.h"
#include "bcn_prot.h"

/* [b] detail screen: the "Beacon prot" line (#300 slice 2). Slice 1
 * (src/beacon_snoop.c) already learns bp_capable / bp_state / bp_consec_mme
 * / mme_mic_len per BSSID from the beacon's own Extended Capabilities bit
 * 84 and Management MIC Element; the rules over them are bcn_prot.c's, so this is
 * pure surface over state slice 1 already computed — seeded by hand here,
 * same as the STACK MEASUREMENTS block's own tests (test_beacon_stack_detail.c)
 * seed beacon_ap_t directly rather than going through the parser. */

static time_t fixed_wall(void) { return (time_t)1700000000; }

static void seed(sloth_state_t *s) {
    memset(s, 0, sizeof(*s));
    s->beacon_count = 1;
    beacon_ap_t *ap = &s->beacon_aps[0];
    static const uint8_t b[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    memcpy(ap->bssid, b, 6);
    snprintf(ap->ssid, sizeof(ap->ssid), "bp-test");
    ap->last_seen    = fixed_wall();
    s->beacon_detail = 1;
    s->beacon_sel    = 0;
}

static void draw(const sloth_state_t *s, char *out, int sz) {
    sloth_clock_test_set(NULL, fixed_wall);
    tui_test_erase();
    view_beacon_draw(s);
    tui_test_screen(out, (size_t)sz);
    sloth_clock_test_set(NULL, NULL);
}

static sloth_state_t g_s;
static char g_out[16384];

static void test_bp_off_by_default(void) {
    /* A fresh AP, never seen the Ext Cap bit: no capability, no count. */
    seed(&g_s);
    draw(&g_s, g_out, sizeof(g_out));
    ASSERT(strstr(g_out, "Beacon prot: off") != NULL);
    ASSERT(strstr(g_out, "PROTECTED") == NULL);
    ASSERT(strstr(g_out, "capable") == NULL);
}

static void test_bp_capable_but_not_yet_promoted(void) {
    /* bit 84 set on the latest beacon, but bp_state_merge() has not yet
     * reached tune's bp.consec_mme threshold -- still learning. */
    seed(&g_s);
    g_s.beacon_aps[0].bp_capable    = 1;
    g_s.beacon_aps[0].bp_state      = BP_STATE_UNKNOWN;
    g_s.beacon_aps[0].bp_consec_mme = 3;
    draw(&g_s, g_out, sizeof(g_out));
    char want[64];
    snprintf(want, sizeof(want), "capable  (3/%u consecutive beacons)",
             (unsigned)tune_val(TUNE_BP_CONSEC_MME));
    ASSERT(strstr(g_out, want) != NULL);
    ASSERT(strstr(g_out, "PROTECTED") == NULL);
}

static void test_bp_protected_shows_mic_length(void) {
    seed(&g_s);
    g_s.beacon_aps[0].bp_capable    = 1;
    g_s.beacon_aps[0].bp_state      = BP_STATE_PROTECTED;
    g_s.beacon_aps[0].bp_consec_mme = 5;
    g_s.beacon_aps[0].mme_mic_len   = 16;
    draw(&g_s, g_out, sizeof(g_out));
    ASSERT(strstr(g_out, "Beacon prot: PROTECTED") != NULL);
    ASSERT(strstr(g_out, "MIC-16") != NULL);
    ASSERT(strstr(g_out, "capable") == NULL);
}

static void test_bp_protected_is_sticky_even_if_capable_bit_now_clear(void) {
    /* bp_state_merge() never demotes once PROTECTED; a stale bp_capable=0
     * from a later non-qualifying beacon must not hide PROTECTED -- that
     * is exactly the frozen-baseline invariant slice 1 shipped. */
    seed(&g_s);
    g_s.beacon_aps[0].bp_capable    = 0;
    g_s.beacon_aps[0].bp_state      = BP_STATE_PROTECTED;
    g_s.beacon_aps[0].mme_mic_len   = 8;
    draw(&g_s, g_out, sizeof(g_out));
    ASSERT(strstr(g_out, "Beacon prot: PROTECTED") != NULL);
    ASSERT(strstr(g_out, "MIC-8") != NULL);
    ASSERT(strstr(g_out, "Beacon prot: off") == NULL);
}

/* A loss is said beside the sticky state, not in place of it (#300). */
static void test_bp_loss_is_said_beside_the_state(void) {
    for (int lost = 0; lost < 2; lost++) {
        seed(&g_s);
        g_s.beacon_aps[0].bp_state    = BP_STATE_PROTECTED;
        g_s.beacon_aps[0].mme_mic_len = 8;
        g_s.beacon_aps[0].bp.lost_ts  = lost ? fixed_wall() - 20 : 0;
        draw(&g_s, g_out, sizeof(g_out));
        ASSERT(strstr(g_out, "Beacon prot: PROTECTED") != NULL);
        ASSERT_EQ(strstr(g_out, "MIC-8) - not in its beacons now") != NULL, lost);
    }
}

/* The five readings, each from the learned fields alone. */
static const struct {
    uint8_t     capable, state;
    uint16_t    mme;
    int         lost;
    bp_view_t   view;
    const char *name, *cell;
} k_views[] = {
    { 0, BP_STATE_UNKNOWN,   0, 0, BP_V_OFF,       "off",       "off " },
    { 1, BP_STATE_UNKNOWN,   0, 0, BP_V_CAPABLE,   "capable",   "cap " },
    { 1, BP_STATE_UNKNOWN,   4, 0, BP_V_LEARNING,  "learning",  "mme " },
    { 0, BP_STATE_PROTECTED, 5, 1, BP_V_LOST,      "lost",      "lost" },
    { 1, BP_STATE_PROTECTED, 5, 0, BP_V_PROTECTED, "protected", "on  " },
};
#define N_VIEWS ((int)(sizeof(k_views) / sizeof(*k_views)))

static void set_view(beacon_ap_t *ap, int i) {
    ap->bp_capable    = k_views[i].capable;
    ap->bp_state      = k_views[i].state;
    ap->bp_consec_mme = k_views[i].mme;
    ap->bp.lost_ts    = k_views[i].lost ? fixed_wall() - 20 : 0;
}

static void test_bp_view_names(void) {
    for (int i = 0; i < N_VIEWS; i++) {
        beacon_ap_t ap;
        memset(&ap, 0, sizeof(ap));
        set_view(&ap, i);
        ASSERT_EQ((int)bcn_prot_view(&ap), (int)k_views[i].view);
        ASSERT_STR(bcn_prot_view_name(k_views[i].view), k_views[i].name);
    }
}

/* The list's BP cell, under its heading, in the selected row and in the
 * others: two code paths that print the same columns. */
static void test_bp_list_column(void) {
    for (int i = 0; i < N_VIEWS; i++)
        for (int sel = 0; sel < 2; sel++) {
            seed(&g_s);
            g_s.beacon_detail = 0;
            g_s.beacon_aps[1] = g_s.beacon_aps[0];
            g_s.beacon_count  = 2;
            g_s.beacon_sel    = sel;
            beacon_ap_t *ap = &g_s.beacon_aps[0];
            snprintf(ap->akm, sizeof(ap->akm), "SAE");
            ap->has_wps = 1;
            set_view(ap, i);
            draw(&g_s, g_out, sizeof(g_out));
            const char *head = strstr(g_out, "AKM         BP    WPS  Vendor");
            ASSERT(head != NULL);
            char want[40];
            snprintf(want, sizeof(want), "SAE         %s  ON ", k_views[i].cell);
            const char *cell = strstr(g_out, want);
            ASSERT(cell != NULL);
            if (!head || !cell) return;
            /* Same column: both measured from their line's start. */
            const char *h0 = head, *c0 = cell;
            while (h0 > g_out && h0[-1] != '\n') h0--;
            while (c0 > g_out && c0[-1] != '\n') c0--;
            ASSERT_EQ((int)(head - h0), (int)(cell - c0));
        }
}

void run_beacon_bp_detail_tests(void) {
    TEST_SUITE("[b] detail beacon protection state (#300 slice 2)");
    RUN_TEST(test_bp_off_by_default);
    RUN_TEST(test_bp_capable_but_not_yet_promoted);
    RUN_TEST(test_bp_protected_shows_mic_length);
    RUN_TEST(test_bp_protected_is_sticky_even_if_capable_bit_now_clear);
    RUN_TEST(test_bp_loss_is_said_beside_the_state);
    RUN_TEST(test_bp_view_names);
    RUN_TEST(test_bp_list_column);
}
