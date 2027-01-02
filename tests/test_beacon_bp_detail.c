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

void run_beacon_bp_detail_tests(void) {
    TEST_SUITE("[b] detail beacon protection state (#300 slice 2)");
    RUN_TEST(test_bp_off_by_default);
    RUN_TEST(test_bp_capable_but_not_yet_promoted);
    RUN_TEST(test_bp_protected_shows_mic_length);
    RUN_TEST(test_bp_protected_is_sticky_even_if_capable_bit_now_clear);
    RUN_TEST(test_bp_loss_is_said_beside_the_state);
}
