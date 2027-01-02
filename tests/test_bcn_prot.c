#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "runner.h"
#include "sloth.h"
#include "sloth_clock.h"
#include "alerts.h"
#include "beacon_snoop.h"
#include "bcn_prot.h"
#include "ownership.h"
#include "tune.h"

/* BCN_PROT_FORGED / REPLAY / DOWNGRADE (#300). Beacons are built octet by
 * octet per IEEE 802.11-2020 §9.3.3.3 and go through the real parser and
 * the real beacon table; only the capture stamp and the clocks are set
 * here. One lab AP, Key ID 6, a beacon each 102.4 ms. */

static const uint8_t AP[6] = { 0x02, 0x00, 0x5e, 0x00, 0x53, 0x01 };
#define T0       1700000000
#define TBTT_US  102400

static int64_t g_us;      /* capture clock */
static time_t   bt_wall(void) { return (time_t)(g_us / 1000000); }
static uint64_t bt_mono(void) { return (uint64_t)(g_us / 1000); }
static sloth_state_t g_s;

enum { NO_MME = 1, NO_BIT = 2, TAIL = 4, MIC16 = 8, TAIL4 = 16,
       ODD1 = 32 };

typedef struct {
    int      flags;
    uint16_t key;
    uint64_t bipn;
    const uint8_t *extra; int extra_n;   /* whole elements, after the SSID */
    uint8_t  body;                       /* one octet that tells bodies apart */
    int      snapped;
    uint8_t  tu;                         /* beacon interval, 0 = 100 TU */
    uint64_t ev;
} bcn_t;

static int build(uint8_t *f, const bcn_t *b) {
    memset(f, 0, 36);
    f[0] = 0x80;
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, AP, 6);
    memcpy(f + 16, AP, 6);
    f[32] = b->tu ? b->tu : 100;
    f[34] = 0x11;                         /* ESS, Privacy */
    int n = 36;
    f[n++] = 0; f[n++] = 3; f[n++] = 'L'; f[n++] = 'a'; f[n++] = 'b';
    f[n++] = 5; f[n++] = 4;               /* TIM: changes beacon to beacon */
    f[n++] = b->body; f[n++] = 1; f[n++] = 0; f[n++] = 0;
    if (b->extra_n) { memcpy(f + n, b->extra, (size_t)b->extra_n); n += b->extra_n; }
    f[n++] = 127; f[n++] = 11;            /* Extended Capabilities */
    memset(f + n, 0, 11);
    if (!(b->flags & NO_BIT)) f[n + 10] = 0x10;   /* bit 84 */
    n += 11;
    if (!(b->flags & NO_MME)) {
        int mic = b->flags & MIC16 ? 16 : 8;
        f[n++] = 76; f[n++] = (uint8_t)(8 + mic);
        f[n++] = (uint8_t)b->key; f[n++] = (uint8_t)(b->key >> 8);
        for (int i = 0; i < 6; i++) f[n++] = (uint8_t)(b->bipn >> (8 * i));
        memset(f + n, 0xaa, (size_t)mic); n += mic;
    }
    if (b->flags & TAIL)  { f[n++] = 221; f[n++] = 3; f[n++] = 0; f[n++] = 1; f[n++] = 2; }
    if (b->flags & TAIL4) { f[n++] = 200; f[n++] = 2; f[n++] = 0; f[n++] = 0; }
    if (b->flags & ODD1)  f[n++] = 221;
    return n;
}

static void hear_at(const bcn_t *b, int64_t cap_us) {
    uint8_t f[36 + 128];
    int n = build(f, b);
    char ssid[33], enc[10]; uint8_t bssid[6]; int ch = 0; uint16_t ms;
    beacon_rsn_t r;
    ASSERT_EQ(beacon_parse(f, n, -50, ssid, bssid, &ch, enc, &ms, &r), 1);
    r.cap_us  = cap_us;
    r.snapped = b->snapped;
    beacon_record_ev(bssid, ssid, -50, 6, enc, ms, &r, b->ev);
}
static void hear(const bcn_t *b) { hear_at(b, g_us); }

/* The AP's own beacons: `n` of them, one each TBTT, numbers from `bipn`. */
static uint64_t ap_sends(int n, uint16_t key, uint64_t bipn) {
    for (int i = 0; i < n; i++, bipn++) {
        g_us += TBTT_US;
        bcn_t b = { .key = key, .bipn = bipn, .body = (uint8_t)bipn,
                    .ev = 9000 + bipn };
        hear(&b);
    }
    return bipn;
}

static void start(void) {
    g_us = (int64_t)T0 * 1000000;
    sloth_clock_test_set(bt_mono, bt_wall);
    beacon_clear(); alerts_clear(); tune_reset(); ownership_clear();
    memset(&g_s, 0, sizeof(g_s));
}
static void done(void) {
    beacon_clear(); alerts_clear(); tune_reset(); ownership_clear();
    sloth_clock_test_set(NULL, NULL);
}

static const alert_t *alert_of(alert_type_t t) {
    beacon_snapshot(&g_s);
    alerts_update(&g_s);
    for (int i = 0; i < g_s.alert_count; i++)
        if (g_s.alerts[i].type == t) return &g_s.alerts[i];
    return NULL;
}
static int silent(void) {
    return !alert_of(ALERT_TYPE_BCN_PROT_FORGED) &&
           !alert_of(ALERT_TYPE_BCN_PROT_REPLAY) &&
           !alert_of(ALERT_TYPE_BCN_PROT_DOWNGRADE);
}

static const uint8_t CSA13[5] = { 37, 3, 1, 13, 1 };

/* A half interval after an AP beacon, something else is on the air. */
static void between(bcn_t b) { g_us += TBTT_US / 2; hear(&b); g_us -= TBTT_US / 2; }

static void test_no_mme_between_the_aps_own(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    between((bcn_t){ .flags = NO_MME, .extra = CSA13, .extra_n = 5, .ev = 77 });
    /* Alone it proves nothing: the AP may have restarted. */
    ASSERT(silent());
    ap_sends(1, 6, pn);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT_EQ(a->sev, ALERT_SEV_CRIT);
        ASSERT(strstr(a->detail, "02:00:5e:00:53:01 \"Lab\"") != NULL);
        ASSERT(strstr(a->detail, ", 1 forged beside") != NULL);
        ASSERT(strstr(a->detail, "no MIC element") != NULL);
        ASSERT(strstr(a->detail, "carries channel switch to 13") != NULL);
        /* The odd frame, then the AP's own that settled it. */
        ASSERT_EQ((long long)a->evidence_ids[0], 77);
        ASSERT_EQ((long long)a->evidence_ids[1], 9110);
    }
    ASSERT(alert_of(ALERT_TYPE_BCN_PROT_REPLAY) == NULL);
    done();
}

/* The plain spoof (bit still set, nothing changed) is a WARN; the same
 * on a designated BSSID is a CRIT. */
static void test_severity_without_a_payload(void) {
    for (int mine = 0; mine < 2; mine++) {
        start();
        if (mine) ASSERT_EQ(ownership_add_bssid("02:00:5e:00:53:01"), 1);
        uint64_t pn = ap_sends(10, 6, 100);
        between((bcn_t){ .flags = NO_MME });
        ap_sends(1, 6, pn);
        const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
        ASSERT(a != NULL);
        if (a) {
            ASSERT_EQ(a->sev, mine ? ALERT_SEV_CRIT : ALERT_SEV_WARN);
            ASSERT(strstr(a->detail, "carries") == NULL);
            ASSERT_EQ(strstr(a->detail, "YOUR network") != NULL, mine);
        }
        done();
    }
}

static void test_each_wrong_mme(void) {
    static const struct { bcn_t b; const char *why; } c[] = {
        { { .flags = TAIL,  .key = 6, .bipn = 110 }, "not last" },
        { { .flags = MIC16, .key = 6, .bipn = 110 }, "another MIC length" },
        { { .key = 7, .bipn = 1 },                   "another Key ID" },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        start();
        uint64_t pn = ap_sends(10, 6, 100);
        between(c[i].b);
        ASSERT(silent());
        ap_sends(1, 6, pn);
        const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
        ASSERT(a != NULL);
        if (a) ASSERT(strstr(a->detail, c[i].why) != NULL);
        done();
    }
}

/* One packet number on two bodies. The second case is a copy of the
 * frame, captured beside it, with only the Beacon Interval changed. */
static void test_newest_number_twice_with_another_body(void) {
    for (int k = 0; k < 2; k++) {
        start();
        uint64_t pn = ap_sends(10, 6, 100);
        bcn_t b = { .key = 6, .bipn = 109, .body = k ? 109 : 0xee,
                    .tu = k ? 200 : 100 };
        hear_at(&b, g_us + 900);
        ASSERT(silent());
        ap_sends(1, 6, pn);
        const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
        ASSERT(a != NULL);
        if (a) ASSERT(strstr(a->detail, "packet number used twice") != NULL);
        done();
    }
}

/* An AP that restarts right after it was learned comes back to its
 * newest number with a new key, so with another body. */
static void test_restart_back_to_the_newest_number(void) {
    start();
    ap_sends(5, 6, 1);
    g_us += 2000000;
    for (int i = 1; i <= 9; i++) {
        g_us += TBTT_US;
        bcn_t b = { .key = 6, .bipn = (uint64_t)i, .body = (uint8_t)(100 + i) };
        hear(&b);
        ASSERT(silent());
    }
    done();
}

static void test_old_number_with_a_new_body_is_a_replay(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    between((bcn_t){ .key = 6, .bipn = 105, .body = 0xee, .ev = 78 });
    ASSERT(silent());
    ap_sends(1, 6, pn);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_REPLAY);
    ASSERT(a != NULL);
    if (a) {
        ASSERT_EQ(a->sev, ALERT_SEV_WARN);
        ASSERT(strstr(a->detail, ", 1 with a packet number it had passed") != NULL);
        ASSERT(strstr(a->detail, "Key ID 6") != NULL);
        ASSERT_EQ((long long)a->evidence_ids[0], 78);
    }
    ASSERT(alert_of(ALERT_TYPE_BCN_PROT_FORGED) == NULL);
    done();
}

/* The same frame, every octet: another radio's copy when it was captured
 * at the same time, a replay when it was captured 400 ms later. */
static void test_exact_copy_is_judged_by_its_capture_time(void) {
    for (int late = 0; late < 2; late++) {
        start();
        uint64_t pn = ap_sends(10, 6, 100);
        bcn_t copy = { .key = 6, .bipn = 105, .body = 105 };
        int64_t first = g_us - 4 * TBTT_US;
        g_us += TBTT_US / 2;
        hear_at(&copy, late ? g_us : first + 900);
        g_us -= TBTT_US / 2;
        ap_sends(1, 6, pn);
        ASSERT_EQ(alert_of(ALERT_TYPE_BCN_PROT_REPLAY) != NULL, late);
        done();
    }
}

/* Radio 0 missed number 110 and delivered 111; radio 1 hands over 110
 * after it. Out of order here, in order on the air. */
static void test_late_frame_of_a_second_radio(void) {
    start();
    ap_sends(10, 6, 100);
    int64_t at110 = g_us + TBTT_US;
    g_us = at110;
    ap_sends(1, 6, 111);
    bcn_t b = { .key = 6, .bipn = 110, .body = 110 };
    hear_at(&b, at110);
    ap_sends(1, 6, 112);
    ASSERT(silent());
    done();
}

/* The AP restarts: numbers from 1, and a few beacons before its key is
 * in place. Then a rotation to Key ID 7. Neither is an attack. */
static void test_restart_and_rotation_are_silent(void) {
    start();
    ap_sends(20, 6, 5000);
    for (int i = 0; i < 3; i++) {
        g_us += TBTT_US;
        bcn_t b = { .flags = NO_MME };
        hear(&b);
    }
    uint64_t pn = ap_sends(30, 6, 1);
    ASSERT(silent());
    ap_sends(30, 7, 1);
    ASSERT(silent());
    ASSERT_EQ((int)g_s.beacon_aps[0].mme_key_id, 7);
    ASSERT_EQ((long long)g_s.beacon_aps[0].mme_bipn_max, 30);
    (void)pn;
    done();
}

/* A second radio hands over the old key's last beacons after the
 * rotation was followed. */
static void test_late_frame_from_before_a_rotation(void) {
    start();
    uint64_t old = ap_sends(10, 6, 100);
    int64_t at = g_us + 1000;
    uint64_t pn = ap_sends(6, 7, 1);
    for (int i = 0; i < 2; i++) {
        bcn_t b = { .key = 6, .bipn = old, .flags = i ? NO_MME : 0 };
        hear_at(&b, at);
    }
    ap_sends(2, 7, pn);
    ASSERT(silent());
    done();
}

/* The same across a restart that kept the Key ID: the old number is the
 * higher one and must not become the stream's. */
static void test_late_frame_from_before_a_restart(void) {
    start();
    uint64_t old = ap_sends(10, 6, 5000);
    int64_t at = g_us + 1000;
    uint64_t pn = ap_sends(6, 6, 1);
    bcn_t b = { .key = 6, .bipn = old };
    hear_at(&b, at);
    ap_sends(1, 6, pn);
    ASSERT(silent());
    ASSERT_EQ((long long)g_s.beacon_aps[0].mme_bipn_max, (long long)pn);
    done();
}

/* The host's clock goes back an hour: judging goes on. */
static void test_clock_set_back(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    g_us -= 3600 * 1000000LL;
    pn = ap_sends(5, 6, pn);
    between((bcn_t){ .flags = NO_MME });
    ap_sends(1, 6, pn);
    beacon_snapshot(&g_s);
    ASSERT_EQ((int)g_s.beacon_aps[0].bp.forged.n, 1);
    done();
}

/* Delivered late, the AP's beacon settles the frame before it on the
 * air, not the one after it. */
static void test_late_beacon_settles_only_what_came_before(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    int64_t t = g_us;
    bcn_t a1 = { .flags = NO_MME };
    bcn_t a2 = { .flags = NO_MME, .extra = CSA13, .extra_n = 5 };
    hear_at(&a1, t + 20000);
    hear_at(&a2, t + 2 * TBTT_US);
    pn = ap_sends(1, 6, pn);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT(strstr(a->detail, ", 1 forged") != NULL);
        ASSERT(strstr(a->detail, "carries") == NULL);
    }
    ap_sends(2, 6, pn);
    a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT(strstr(a->detail, ", 2 forged") != NULL);
        ASSERT(strstr(a->detail, "carries channel switch to 13") != NULL);
    }
    done();
}

/* More separate frames than there are slots: none is lost. */
static void test_many_frames_while_the_ap_is_not_heard(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    for (int i = 0; i < 6; i++) {
        g_us += TBTT_US;
        bcn_t b = { .flags = NO_MME, .extra = i ? NULL : CSA13,
                    .extra_n = i ? 0 : 5 };
        hear(&b);
    }
    ap_sends(2, 6, pn + 6);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT(strstr(a->detail, ", 6 forged") != NULL);
        ASSERT(strstr(a->detail, "carries channel switch to 13") != NULL);
    }
    done();
}

/* Two frames close together wait for the later one's 50 ms, and both are
 * cited, with what each carried, when they settle. */
static void test_what_a_settled_group_says(void) {
    static const uint8_t own[5] = { 37, 3, 1, 36, 9 };
    start();
    ap_sends(10, 6, 100);
    bcn_t o = { .key = 6, .bipn = 110, .extra = own, .extra_n = 5 };
    g_us += TBTT_US;
    hear(&o);
    bcn_t a1 = { .flags = NO_MME, .extra = CSA13, .extra_n = 5, .ev = 71 };
    bcn_t a2 = { .flags = NO_MME, .extra = own, .extra_n = 5, .ev = 72 };
    hear_at(&a1, g_us + 30000);
    hear_at(&a2, g_us + 70000);
    o.bipn = 111; g_us += TBTT_US; hear(&o);
    ASSERT(silent());
    /* A third, in a group of its own, settles with them. */
    bcn_t a3 = { .flags = NO_MME, .ev = 73 };
    hear_at(&a3, g_us + 45000);
    o.bipn = 112; o.ev = 99; g_us += TBTT_US; hear(&o);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT(strstr(a->detail, ", 3 forged") != NULL);
        ASSERT(strstr(a->detail, "carries channel switch to 13") != NULL);
        int seen = 0;
        for (int i = 0; i < 4; i++) {
            if (a->evidence_ids[i] == 71) seen |= 1;
            if (a->evidence_ids[i] == 72) seen |= 2;
            if (a->evidence_ids[i] == 73) seen |= 4;
            if (a->evidence_ids[i] == 99) seen |= 8;
        }
        ASSERT_EQ(seen, 15);
    }
    /* One more within the minute does not take the switch away. */
    between((bcn_t){ .flags = NO_MME });
    o.bipn = 113; g_us += TBTT_US; hear(&o);
    a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT(strstr(a->detail, ", 4 forged") != NULL);
        ASSERT(strstr(a->detail, "carries channel switch to 13") != NULL);
    }
    done();
}

/* Every beacon arrives twice, as with two radios on one channel. */
static void test_second_radios_copies_are_silent(void) {
    start();
    for (uint64_t pn = 100; pn < 120; pn++) {
        bcn_t b = { .key = 6, .bipn = pn, .body = (uint8_t)pn };
        g_us += TBTT_US;
        hear(&b);
        hear_at(&b, g_us + 700);
    }
    ASSERT(silent());
    done();
}

/* After a restart the new stream is the one that is judged. */
static void test_forgery_after_a_restart(void) {
    start();
    ap_sends(20, 6, 5000);
    uint64_t pn = ap_sends(10, 6, 1);
    between((bcn_t){ .flags = NO_MME });
    ap_sends(1, 6, pn);
    ASSERT(alert_of(ALERT_TYPE_BCN_PROT_FORGED) != NULL);
    done();
}

/* Not enough to call the BSSID protected: nothing is judged. */
static void test_unlearned_bssid_is_not_judged(void) {
    start();
    uint64_t pn = ap_sends(4, 6, 100);
    between((bcn_t){ .flags = NO_MME, .extra = CSA13, .extra_n = 5 });
    ap_sends(4, 6, pn);
    ASSERT(silent());
    done();
}

/* 30 ms before the AP's beacon is inside the error of two radios'
 * clocks: the AP's next one settles it, not that one. */
static void test_confirmation_waits_out_the_clock_error(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    bcn_t odd = { .flags = NO_MME };
    hear_at(&odd, g_us + TBTT_US - 30000);
    pn = ap_sends(1, 6, pn);
    ASSERT(silent());
    ap_sends(1, 6, pn);
    ASSERT(alert_of(ALERT_TYPE_BCN_PROT_FORGED) != NULL);
    done();
}

/* One recorded beacon sent again and again is not a new stream. */
static void test_repeated_replay_is_not_followed(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    g_us += 500000;
    for (int i = 0; i < 7; i++) {
        g_us += 50000;
        bcn_t b = { .key = 6, .bipn = 105, .body = 105 };
        hear(&b);
    }
    ap_sends(1, 6, pn + 10);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_REPLAY);
    ASSERT(a != NULL);
    if (a) ASSERT(strstr(a->detail, ", 7 with a packet number") != NULL);
    done();
}

/* A recorded stream played back beside the live one: its numbers rise
 * too, but the AP's are always between them. The AP's stays followed. */
static void test_stream_played_back_beside_the_ap(void) {
    for (int mine = 0; mine < 2; mine++) {
        start();
        if (mine) ASSERT_EQ(ownership_add_bssid("02:00:5e:00:53:01"), 1);
        uint64_t pn = ap_sends(10, 6, 5000);
        for (int i = 0; i < 8; i++) {
            between((bcn_t){ .key = 6, .bipn = 100 + (uint64_t)i });
            pn = ap_sends(1, 6, pn);
        }
        const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_REPLAY);
        ASSERT(a != NULL);
        if (a) {
            ASSERT(strstr(a->detail, ", 8 with a packet number") != NULL);
            ASSERT_EQ(a->sev, mine ? ALERT_SEV_CRIT : ALERT_SEV_WARN);
        }
        ASSERT_EQ((long long)g_s.beacon_aps[0].mme_bipn_max, 5017);
        done();
    }
}

/* What the capture did, not the sender: a beacon cut by the snaplen has
 * lost its tail, and four octets after the MME are an unreported FCS. */
static void test_capture_faults_are_not_judged(void) {
    static const bcn_t c[] = {
        { .flags = NO_MME, .snapped = 1 },
        { .flags = TAIL4, .key = 6, .bipn = 110 },
        /* one octet where an element should be: the list was cut */
        { .flags = NO_MME | ODD1 },
    };
    for (size_t i = 0; i < 3; i++) {
        start();
        uint64_t pn = ap_sends(10, 6, 100);
        between(c[i]);
        ap_sends(2, 6, pn);
        ASSERT(silent());
        done();
    }
}

/* A malformed tail: the last element's length runs off the frame. */
static void test_overrun_beacon_is_not_judged(void) {
    static const uint8_t cut[2] = { 221, 200 };
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    between((bcn_t){ .flags = NO_MME | NO_BIT, .extra = cut, .extra_n = 2 });
    ap_sends(2, 6, pn);
    ASSERT(silent());
    done();
}

/* An AP that announces its own switch sends the element itself, and its
 * countdown moves in every beacon: a forged copy adds no payload. */
static void test_payload_is_against_the_aps_own(void) {
    static const uint8_t own[5]    = { 37, 3, 1, 36, 4 };
    static const uint8_t forged[5] = { 37, 3, 1, 36, 3 };
    static const uint8_t wmm[11]   = { 221, 9, 0, 0x50, 0xf2, 2, 1, 1, 0, 0, 0 };
    start();
    ap_sends(10, 6, 100);
    g_us += TBTT_US;
    bcn_t o = { .key = 6, .bipn = 110, .extra = own, .extra_n = 5 };
    hear(&o);
    between((bcn_t){ .flags = NO_MME, .extra = forged, .extra_n = 5 });
    ap_sends(1, 6, 111);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) ASSERT(strstr(a->detail, "carries") == NULL);
    /* A switch to another channel than the AP's is the forger's. */
    o.bipn = 112;
    g_us += TBTT_US;
    hear(&o);
    between((bcn_t){ .flags = NO_MME, .extra = CSA13, .extra_n = 5 });
    ap_sends(1, 6, 113);
    a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT_EQ(a->sev, ALERT_SEV_CRIT);
        ASSERT(strstr(a->detail, "carries channel switch to 13") != NULL);
    }
    done();
    start();
    ap_sends(10, 6, 100);
    between((bcn_t){ .flags = NO_MME, .extra = wmm, .extra_n = 11 });
    ap_sends(1, 6, 110);
    a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) {
        ASSERT(strstr(a->detail, "carries EDCA") != NULL);
        ASSERT(strstr(a->detail, ", 1 forged") != NULL);
    }
    done();
}

/* The countdown of each element that has one is not a change. */
static void test_countdown_is_not_a_payload(void) {
    static const struct { int n, at; uint8_t ie[9]; } c[] = {
        { 5, 4, { 37, 3, 1, 36, 9 } },
        { 6, 5, { 60, 4, 1, 115, 36, 9 } },
        { 8, 2, { 40, 6, 9, 1, 50, 0, 0, 0 } },
        { 9, 3, { 198, 7, 0, 9, 1, 50, 0, 0, 0 } },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++)
        for (int at = 2; at < c[i].n; at++) {
            uint8_t ie[9];
            beacon_rsn_t a, b;
            memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
            memcpy(ie, c[i].ie, sizeof(ie));
            bcn_prot_note_element(&a, ie, c[i].n - 2);
            ie[at]++;
            bcn_prot_note_element(&b, ie, c[i].n - 2);
            ASSERT_EQ(memcmp(a.bp_pl, b.bp_pl, sizeof(a.bp_pl)) == 0,
                      at == c[i].at);
        }
}

static void unprotected(int n) {
    for (int i = 0; i < n; i++) {
        g_us += TBTT_US;
        bcn_t b = { .flags = NO_MME | NO_BIT };
        hear(&b);
    }
}

/* Held for an hour: the two ends of it are enough, as for a hopping
 * radio that was elsewhere in between. */
static uint64_t held(int secs) {
    uint64_t pn = ap_sends(10, 6, 100);
    g_us += (int64_t)secs * 1000000;
    return ap_sends(5, 6, pn + 30000);
}

static void test_downgrade(void) {
    start();
    held(3600);
    unprotected(50);                     /* 5 s: a clone could do this */
    ASSERT(silent());
    unprotected(60);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_DOWNGRADE);
    ASSERT(a != NULL);
    if (a) {
        ASSERT_EQ(a->sev, ALERT_SEV_WARN);
        ASSERT(strstr(a->detail, "no longer does") != NULL);
    }
    /* No beacon of the AP followed: none of them was a forgery. */
    ASSERT(alert_of(ALERT_TYPE_BCN_PROT_FORGED) == NULL);
    done();
}

static void test_downgrade_needs_the_hold_time(void) {
    start();
    held(3000);
    unprotected(200);
    ASSERT(silent());
    ASSERT(g_s.beacon_aps[0].bp.lost_ts != 0);
    done();
}

/* The bit still set with no MME is not "turned off". */
static void test_downgrade_needs_the_bit_clear(void) {
    start();
    held(3600);
    for (int i = 0; i < 200; i++) {
        g_us += TBTT_US;
        bcn_t b = { .flags = NO_MME };
        hear(&b);
    }
    ASSERT(silent());
    done();
}

/* A forger that sends twenty for each of the AP's: forged, not lost. */
static void test_fast_forger_is_not_a_downgrade(void) {
    start();
    uint64_t pn = held(3600);
    for (int k = 0; k < 150; k++) {
        for (int i = 0; i < 20; i++) {
            g_us += 2000;
            bcn_t b = { .flags = NO_MME | NO_BIT };
            hear(&b);
        }
        pn = ap_sends(1, 6, pn);
    }
    ASSERT(alert_of(ALERT_TYPE_BCN_PROT_DOWNGRADE) == NULL);
    const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_FORGED);
    ASSERT(a != NULL);
    if (a) ASSERT(strstr(a->detail, ", 1000+ forged") != NULL);
    done();
}

static void test_downgrade_is_critical_after_an_attack(void) {
    for (int k = 0; k < 3; k++) {        /* 2: a flood on another BSSID */
        start();
        uint64_t pn = held(3600);
        if (k == 0) {
            between((bcn_t){ .flags = NO_MME | NO_BIT });
            ap_sends(1, 6, pn);
        }
        unprotected(120);
        if (k) {
            deauth_victim_t *v = &g_s.deauth_victims[0];
            g_s.deauth_victim_count = 1;
            memcpy(v->bssid, AP, 6);
            if (k == 2) v->bssid[5] ^= 1;
            v->flood_last = bt_wall() - 60;
        }
        const alert_t *a = alert_of(ALERT_TYPE_BCN_PROT_DOWNGRADE);
        ASSERT(a != NULL);
        if (a) {
            ASSERT_EQ(a->sev, k == 2 ? ALERT_SEV_WARN : ALERT_SEV_CRIT);
            ASSERT_EQ(strstr(a->detail, "deauth flood") != NULL, k == 1);
            ASSERT_EQ(strstr(a->detail, "after forged beacons") != NULL, k == 0);
        }
        done();
    }
}

/* Forged beacons count within five minutes of the loss, before or
 * after it. */
static void test_downgrade_escalates_only_near_the_loss(void) {
    static const struct { int off, crit; } c[] = {
        { -301, 0 }, { -300, 1 }, { 300, 1 }, { 301, 0 } };
    for (size_t i = 0; i < 4; i++) {
        start();
        held(3600);
        unprotected(120);
        beacon_snapshot(&g_s);
        bcn_prot_t *b = &g_s.beacon_aps[0].bp;
        b->forged.n  = 1;
        b->forged.ts = b->lost_ts + c[i].off;
        alerts_update(&g_s);
        const alert_t *a = NULL;
        for (int k = 0; k < g_s.alert_count; k++)
            if (g_s.alerts[k].type == ALERT_TYPE_BCN_PROT_DOWNGRADE)
                a = &g_s.alerts[k];
        ASSERT(a != NULL);
        if (a) ASSERT_EQ(a->sev == ALERT_SEV_CRIT, c[i].crit);
        done();
    }
}

static void test_protection_that_returns_ends_the_loss(void) {
    start();
    held(3600);
    unprotected(120);
    ap_sends(10, 6, 1);                  /* on again, restarted */
    ASSERT(silent());
    ASSERT_EQ((long long)g_s.beacon_aps[0].bp.lost_ts, 0);
    done();
}

/* The finding stops being reported a minute after its newest frame. */
static void test_finding_ages_out(void) {
    start();
    uint64_t pn = ap_sends(10, 6, 100);
    between((bcn_t){ .flags = NO_MME });
    pn = ap_sends(1, 6, pn);
    g_us += 62 * 1000000LL;
    ap_sends(1, 6, pn + 600);
    ASSERT(silent());
    done();
}

void run_bcn_prot_tests(void) {
    TEST_SUITE("beacon protection rules (#300)");
    RUN_TEST(test_no_mme_between_the_aps_own);
    RUN_TEST(test_severity_without_a_payload);
    RUN_TEST(test_each_wrong_mme);
    RUN_TEST(test_newest_number_twice_with_another_body);
    RUN_TEST(test_restart_back_to_the_newest_number);
    RUN_TEST(test_late_frame_from_before_a_rotation);
    RUN_TEST(test_late_frame_from_before_a_restart);
    RUN_TEST(test_clock_set_back);
    RUN_TEST(test_what_a_settled_group_says);
    RUN_TEST(test_second_radios_copies_are_silent);
    RUN_TEST(test_late_beacon_settles_only_what_came_before);
    RUN_TEST(test_many_frames_while_the_ap_is_not_heard);
    RUN_TEST(test_countdown_is_not_a_payload);
    RUN_TEST(test_downgrade_escalates_only_near_the_loss);
    RUN_TEST(test_old_number_with_a_new_body_is_a_replay);
    RUN_TEST(test_exact_copy_is_judged_by_its_capture_time);
    RUN_TEST(test_late_frame_of_a_second_radio);
    RUN_TEST(test_restart_and_rotation_are_silent);
    RUN_TEST(test_forgery_after_a_restart);
    RUN_TEST(test_unlearned_bssid_is_not_judged);
    RUN_TEST(test_confirmation_waits_out_the_clock_error);
    RUN_TEST(test_repeated_replay_is_not_followed);
    RUN_TEST(test_stream_played_back_beside_the_ap);
    RUN_TEST(test_capture_faults_are_not_judged);
    RUN_TEST(test_overrun_beacon_is_not_judged);
    RUN_TEST(test_payload_is_against_the_aps_own);
    RUN_TEST(test_downgrade);
    RUN_TEST(test_downgrade_needs_the_hold_time);
    RUN_TEST(test_downgrade_needs_the_bit_clear);
    RUN_TEST(test_fast_forger_is_not_a_downgrade);
    RUN_TEST(test_downgrade_is_critical_after_an_attack);
    RUN_TEST(test_protection_that_returns_ends_the_loss);
    RUN_TEST(test_finding_ages_out);
}
