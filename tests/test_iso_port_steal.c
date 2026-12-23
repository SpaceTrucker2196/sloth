#include <string.h>
#include "runner.h"
#include "iso_port_steal.h"
#include "sensor_health.h"

/*
 * Client-isolation port stealing — AirSnitch NDSS 2026 section V-B,
 * MacStealer CVE-2022-47522 (#277).
 *
 * Hand-built 802.11 data-frame headers per IEEE 802.11-2020 §9.3.2.1
 * (address fields, STA -> AP) and §9.2.4.1 (Frame Control: ToDS). No
 * payload: iso_observe() reads only the header, so a frame is just
 * FC + Duration + three addresses + Sequence Control.
 */

#define SUB_DATA 0x0

static const uint8_t BSSID_A[6]       = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x50 };
/* One octet different from BSSID_A — "related" under
 * ISO_BSSID_RELATED_MAX_DIFF_BYTES (2): a vendor's second radio or VAP
 * on the same box. */
static const uint8_t BSSID_B_SIB[6]   = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x51 };
/* Three octets different from BSSID_A — NOT related: a different
 * physical AP entirely. */
static const uint8_t BSSID_C_UNREL[6] = { 0x00, 0x11, 0x22, 0xAA, 0xBB, 0xCC };
static const uint8_t STA_A[6]         = { 0x02, 0xAA, 0x00, 0x00, 0x00, 0x01 };
static const uint8_t STA_B[6]         = { 0x02, 0xBB, 0x00, 0x00, 0x00, 0x02 };

/* STA -> AP frame: ToDS=1, FromDS=0. addr1=BSSID addr2=STA addr3=BSSID
 * (the DA is irrelevant to this module). */
static int build_sta_frame(uint8_t *f, const uint8_t bssid[6],
                           const uint8_t sta[6], uint16_t seq) {
    memset(f, 0, 24);
    f[0] = (uint8_t)(SUB_DATA << 4) | (2 << 2);  /* type 2 (data) */
    f[1] = 0x01;                                  /* ToDS=1, FromDS=0 */
    memcpy(f + 4,  bssid, 6);
    memcpy(f + 10, sta,   6);
    memcpy(f + 16, bssid, 6);
    uint16_t sc = (uint16_t)(seq << 4);
    f[22] = (uint8_t)(sc & 0xff);
    f[23] = (uint8_t)(sc >> 8);
    return 24;
}

static void setup(void) {
    iso_sta_clear();
    sh_evict_reset();
}

static void test_no_entries_initially(void) {
    setup();
    ASSERT_EQ(iso_sta_count(), 0);
    iso_sta_t out;
    ASSERT_EQ(iso_sta_lookup(STA_A, &out), 0);
}

static void test_first_frame_never_fires(void) {
    setup();
    uint8_t f[24];
    int len = build_sta_frame(f, BSSID_A, STA_A, 1);
    iso_observe(f, len, 6, 1000, 0, -50);

    iso_sta_t e;
    ASSERT_EQ(iso_sta_lookup(STA_A, &e), 1);
    ASSERT_EQ((int)e.overlap_count, 0);
}

static void test_overlap_related_bssid_within_window_fires(void) {
    setup();
    uint8_t f[24];
    int len;

    /* t=1000.000: ToDS data to BSSID_A. */
    len = build_sta_frame(f, BSSID_A, STA_A, 10);
    iso_observe(f, len, 6, 1000, 0, -50);

    /* t=1000.500: the SAME station's address, now to BSSID_B_SIB — a
     * sibling radio of the same box, half a second later: well inside
     * the 2 s overlap window. One honest half-duplex station cannot be
     * on both at once. */
    len = build_sta_frame(f, BSSID_B_SIB, STA_A, 40);
    iso_observe(f, len, 11, 1000, 500000, -52);

    iso_sta_t e;
    ASSERT_EQ(iso_sta_lookup(STA_A, &e), 1);
    ASSERT_EQ((int)e.overlap_count, 1);
    ASSERT_EQ(memcmp(e.overlap_bssid_a, BSSID_A, 6), 0);
    ASSERT_EQ(memcmp(e.overlap_bssid_b, BSSID_B_SIB, 6), 0);
    ASSERT_EQ(e.overlap_channel_a, 6);
    ASSERT_EQ(e.overlap_channel_b, 11);
    ASSERT_EQ(e.overlap_gap_ms, 500);
}

static void test_no_overlap_outside_window_ordinary_roam(void) {
    /* An ordinary roam, or a BTM-steered one: the client leaves A and
     * some seconds later shows up at a related BSSID B. Sequential, not
     * overlapping — the shape every normal handoff has. Must not fire. */
    setup();
    uint8_t f[24];
    int len;

    len = build_sta_frame(f, BSSID_A, STA_A, 10);
    iso_observe(f, len, 6, 1000, 0, -50);

    /* 2.5 s later — past ISO_OVERLAP_MS (2000). */
    len = build_sta_frame(f, BSSID_B_SIB, STA_A, 11);
    iso_observe(f, len, 11, 1002, 500000, -52);

    iso_sta_t e;
    ASSERT_EQ(iso_sta_lookup(STA_A, &e), 1);
    ASSERT_EQ((int)e.overlap_count, 0);
}

static void test_no_overlap_unrelated_bssids(void) {
    /* Inside the window, but the two BSSIDs are not one AP or one ESS
     * — a coincidence of timing between two completely different
     * networks is not this primitive. Must not fire. */
    setup();
    uint8_t f[24];
    int len;

    len = build_sta_frame(f, BSSID_A, STA_A, 10);
    iso_observe(f, len, 6, 1000, 0, -50);

    len = build_sta_frame(f, BSSID_C_UNREL, STA_A, 11);
    iso_observe(f, len, 11, 1000, 200000, -52);

    iso_sta_t e;
    ASSERT_EQ(iso_sta_lookup(STA_A, &e), 1);
    ASSERT_EQ((int)e.overlap_count, 0);
}

static void test_repeated_frames_to_same_bssid_no_overlap(void) {
    setup();
    uint8_t f[24];
    int len;

    for (int i = 0; i < 5; i++) {
        len = build_sta_frame(f, BSSID_A, STA_A, (uint16_t)(10 + i));
        iso_observe(f, len, 6, 1000 + i, 0, -50);
    }

    iso_sta_t e;
    ASSERT_EQ(iso_sta_lookup(STA_A, &e), 1);
    ASSERT_EQ((int)e.overlap_count, 0);
}

static void test_bouncing_fires_on_every_transition(void) {
    /* A, B, A, B inside the window: three transitions, each an
     * overlap (the "last" slot only ever holds the single most recent
     * frame, so every BSSID switch inside the window is checked
     * against whatever was there a moment before). */
    setup();
    uint8_t f[24];
    int len;

    len = build_sta_frame(f, BSSID_A, STA_A, 1);
    iso_observe(f, len, 6, 1000, 0, -50);
    len = build_sta_frame(f, BSSID_B_SIB, STA_A, 2);
    iso_observe(f, len, 11, 1000, 100000, -50);
    len = build_sta_frame(f, BSSID_A, STA_A, 3);
    iso_observe(f, len, 6, 1000, 200000, -50);
    len = build_sta_frame(f, BSSID_B_SIB, STA_A, 4);
    iso_observe(f, len, 11, 1000, 300000, -50);

    iso_sta_t e;
    ASSERT_EQ(iso_sta_lookup(STA_A, &e), 1);
    ASSERT_EQ((int)e.overlap_count, 3);
}

static void test_ap_to_sta_frames_ignored(void) {
    /* FromDS=1 (AP -> STA) carries no ToDS claim to track. */
    setup();
    uint8_t f[24];
    int len = build_sta_frame(f, BSSID_A, STA_A, 1);
    f[1] = 0x02;   /* ToDS=0, FromDS=1 */
    iso_observe(f, len, 6, 1000, 0, -50);

    ASSERT_EQ(iso_sta_count(), 0);
}

static void test_non_data_type_ignored(void) {
    setup();
    uint8_t f[24];
    int len = build_sta_frame(f, BSSID_A, STA_A, 1);
    f[0] = 0x00;   /* type 0: management, not data */
    iso_observe(f, len, 6, 1000, 0, -50);

    ASSERT_EQ(iso_sta_count(), 0);
}

static void test_distinct_stations_isolated(void) {
    setup();
    uint8_t f[24];
    int len;

    len = build_sta_frame(f, BSSID_A, STA_A, 1);
    iso_observe(f, len, 6, 1000, 0, -50);
    len = build_sta_frame(f, BSSID_B_SIB, STA_A, 2);
    iso_observe(f, len, 11, 1000, 100000, -50);

    /* STA_B's own first-ever frame, to the other BSSID — no prior
     * frame of its own to overlap against. */
    len = build_sta_frame(f, BSSID_B_SIB, STA_B, 1);
    iso_observe(f, len, 11, 1000, 150000, -50);

    iso_sta_t ea, eb;
    ASSERT_EQ(iso_sta_lookup(STA_A, &ea), 1);
    ASSERT_EQ(iso_sta_lookup(STA_B, &eb), 1);
    ASSERT_EQ((int)ea.overlap_count, 1);
    ASSERT_EQ((int)eb.overlap_count, 0);
}

static void test_eviction_counted_and_floor_safe(void) {
    setup();
    uint8_t f[24];
    uint8_t sta[6] = { 0x02, 0, 0, 0, 0, 0 };

    for (int i = 0; i < MAX_ISO_STA; i++) {
        sta[5] = (uint8_t)i;
        int len = build_sta_frame(f, BSSID_A, sta, 1);
        iso_observe(f, len, 6, 1000 + i, 0, -50);
    }
    ASSERT_EQ(iso_sta_count(), MAX_ISO_STA);

    /* One more distinct station overflows the table; the
     * least-recently-seen entry (sta[5]==0, stamped at t=1000) is the
     * one that must go. */
    sta[5] = (uint8_t)MAX_ISO_STA;
    int len = build_sta_frame(f, BSSID_A, sta, 1);
    iso_observe(f, len, 6, 1000 + MAX_ISO_STA, 0, -50);

    ASSERT_EQ(iso_sta_count(), MAX_ISO_STA);
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_ISO_STA), 1);

    uint8_t gone[6] = { 0x02, 0, 0, 0, 0, 0 };
    iso_sta_t out;
    ASSERT_EQ(iso_sta_lookup(gone, &out), 0);
}

void run_iso_port_steal_tests(void) {
    TEST_SUITE("iso_port_steal — client-isolation port stealing (#277)");
    RUN_TEST(test_no_entries_initially);
    RUN_TEST(test_first_frame_never_fires);
    RUN_TEST(test_overlap_related_bssid_within_window_fires);
    RUN_TEST(test_no_overlap_outside_window_ordinary_roam);
    RUN_TEST(test_no_overlap_unrelated_bssids);
    RUN_TEST(test_repeated_frames_to_same_bssid_no_overlap);
    RUN_TEST(test_bouncing_fires_on_every_transition);
    RUN_TEST(test_ap_to_sta_frames_ignored);
    RUN_TEST(test_non_data_type_ignored);
    RUN_TEST(test_distinct_stations_isolated);
    RUN_TEST(test_eviction_counted_and_floor_safe);
}
