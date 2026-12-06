#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include "evidence_manifest.h"
#include "manifest_check.h"
#include "runner.h"
#include "sensor_health.h"
#include "sloth.h"
#include "eapol_log.h"
#include "jsonl.h"
#include "alerts.h"
#include "assoc_track.h"
#include "frame_build.h"
#include "rf_distance.h"
#include "tmp_dir.h"

/* Build a synthetic 802.11 data frame (FromDS=1) carrying an EAPOL-Key
 * frame. We construct the lot from byte arrays — no parser feeding its
 * own output back. */

#define BSSID  {0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}
#define STA    {0x10, 0x20, 0x30, 0x40, 0x50, 0x60}

/* Build a complete dot11 + LLC + EAPOL frame with tests/frame_build.h
 * (#122): every header field appended in clause order, and HT Control
 * present only when the test says `htc_present` — never inferred from
 * the Order bit, because that inference is the very bug fix A pins.
 *   out      : destination buffer of `cap` bytes
 *   eapol    : raw EAPOL bytes (starts with version byte)
 *   eapol_n  : length of eapol[]
 *   from_ds  : 1 = AP->STA (M1/M3), 0 = STA->AP (M2/M4)
 *   qos      : QoS Data subtype, with a QoS Control field
 *   order    : Frame Control Order bit set
 *   htc_present : an HT Control field follows (QoS + Order only)
 * Returns total length written. */
static int build_frame_opt(uint8_t *out, int cap,
                           const uint8_t *eapol, int eapol_n,
                           int from_ds, int qos, int order, int htc_present) {
    static const uint8_t bssid[6] = BSSID;
    static const uint8_t sta[6]   = STA;
    fb_t b; fb_init(&b, out, cap);
    fb_hdr_t h; memset(&h, 0, sizeof(h));
    h.type    = 2;
    h.subtype = qos ? 8 : 0;
    h.flags   = (uint8_t)((from_ds ? FB_FROMDS : FB_TODS) | (order ? FB_ORDER : 0));
    /* Table 9-26: FromDS -> A1=DA(STA) A2=BSSID A3=SA(BSSID);
     *             ToDS   -> A1=BSSID   A2=SA(STA) A3=DA(BSSID). */
    if (from_ds) { h.a1 = sta;   h.a2 = bssid; }
    else         { h.a1 = bssid; h.a2 = sta;   }
    h.a3 = bssid;
    h.qos_present = qos;
    h.htc_present = htc_present;
    fb_dot11_hdr(&b, &h);
    fb_llc_snap(&b, 0x888E);
    fb_bytes(&b, eapol, eapol_n);
    return fb_ok(&b) ? b.len : -1;
}

/* The plain three-address data frame every existing case uses. */
static int build_frame(uint8_t *out, const uint8_t *eapol, int eapol_n,
                       int from_ds) {
    /* Exactly the bytes written: feed_exact() mallocs 32 + n so an
       over-read lands in the allocator redzone, and a builder that
       zeroed a round number past that would be the overrun itself. */
    return build_frame_opt(out, 24 + 8 + eapol_n, eapol, eapol_n,
                           from_ds, 0, 0, 0);
}

/* Build an EAPOL-Key body. ki = Key Information (big-endian 16-bit).
 * nonce32 may be NULL (zeroed). pmkid16 may be NULL (no PMKID KDE).
 * mic16   may be NULL (zeroed MIC). */
static int build_eapol_key(uint8_t *out, uint16_t ki,
                            const uint8_t *nonce32,
                            const uint8_t *mic16,
                            const uint8_t *pmkid16) {
    int p = 0;
    out[p++] = 0x02;            /* version */
    out[p++] = 0x03;            /* type = EAPOL-Key */
    out[p++] = 0; out[p++] = 0; /* length — patched at end */
    out[p++] = 0x02;            /* Descriptor: RSN */
    out[p++] = (uint8_t)(ki >> 8);
    out[p++] = (uint8_t)(ki & 0xff);
    out[p++] = 0x00; out[p++] = 0x10; /* Key Length = 16 (just a value) */
    for (int i = 0; i < 8; i++) out[p++] = 0;   /* Replay counter */
    if (nonce32) memcpy(out + p, nonce32, 32); else memset(out + p, 0, 32);
    p += 32;
    memset(out + p, 0, 16); p += 16;   /* Key IV */
    memset(out + p, 0, 8);  p += 8;    /* Key RSC */
    memset(out + p, 0, 8);  p += 8;    /* Reserved */
    if (mic16) memcpy(out + p, mic16, 16); else memset(out + p, 0, 16);
    p += 16;
    /* Key Data Length + Key Data */
    int kdl = pmkid16 ? 22 : 0;
    out[p++] = (uint8_t)(kdl >> 8);
    out[p++] = (uint8_t)(kdl & 0xff);
    if (pmkid16) {
        out[p++] = 0xDD;
        out[p++] = 0x14;
        out[p++] = 0x00; out[p++] = 0x0F; out[p++] = 0xAC; out[p++] = 0x04;
        memcpy(out + p, pmkid16, 16);
        p += 16;
    }
    /* Length field: total length minus 4 (version+type+length itself) */
    int body = p - 4;
    out[2] = (uint8_t)(body >> 8);
    out[3] = (uint8_t)(body & 0xff);
    return p;
}

static const uint8_t ANONCE[32] = {
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
    0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,
    0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
};
static const uint8_t SNONCE[32] = {
    0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,
    0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,0xcf,
    0xd0,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,
    0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,0xdf,
};
static const uint8_t M2_MIC[16] = {
    0xe0,0xe1,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,
    0xe8,0xe9,0xea,0xeb,0xec,0xed,0xee,0xef,
};
static const uint8_t PMKID[16] = {
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
    0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,
};

/* ── Tests ───────────────────────────────────────────────── */

static void test_non_eapol_data_frame_ignored(void) {
    eapol_clear();
    /* Build a data frame whose ethertype isn't 0x888E. */
    uint8_t frame[64];
    int p = 0;
    frame[p++] = 0x08; frame[p++] = 0x01;
    frame[p++] = 0; frame[p++] = 0;
    for (int i = 0; i < 6; i++) frame[p++] = 0;
    for (int i = 0; i < 6; i++) frame[p++] = 0;
    for (int i = 0; i < 6; i++) frame[p++] = 0;
    frame[p++] = 0; frame[p++] = 0;
    /* LLC: ethertype 0x0800 (IPv4), not EAPOL */
    frame[p++] = 0xAA; frame[p++] = 0xAA; frame[p++] = 0x03;
    frame[p++] = 0x00; frame[p++] = 0x00; frame[p++] = 0x00;
    frame[p++] = 0x08; frame[p++] = 0x00;
    int r = eapol_observe_dot11(frame, p, -60, 6, time(NULL), 0);
    ASSERT_EQ(r, 0);
    ASSERT_EQ(eapol_event_count(), 0);
}

static void test_m1_with_pmkid_extracted(void) {
    eapol_clear();
    uint8_t eapol[128];
    /* M1: KeyACK=1 (bit 7 of MSB byte = bit 15 of Key Info), MIC=0,
     *     Install=0, Secure=0. Bits 0..2 = key descriptor version (2). */
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;   /* KeyType=pairwise, version=2 */
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, PMKID);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    int r = eapol_observe_dot11(frame, fn, -50, 6, time(NULL), 0);
    ASSERT_EQ(r, 1);
    ASSERT_EQ(eapol_event_count(), 1);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 1);
    ASSERT_EQ(s.eapol_events[0].has_pmkid, 1);
    ASSERT_EQ(memcmp(s.eapol_events[0].pmkid, PMKID, 16), 0);
    ASSERT_EQ(memcmp(s.eapol_events[0].anonce, ANONCE, 32), 0);
}

/* #126: the KDE walk runs on the shared iterator. The PMKID KDE's
 * Length octet raised from 20 to 21 makes it claim one octet more than
 * Key Data holds: the M1 is still recorded, no PMKID is taken from the
 * element that did not fit (as before), and the stop is counted once.
 * The well-formed M1 counts nothing. */
static void test_m1_overrunning_kde_is_tallied(void) {
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, PMKID);
    /* Key Data begins 99 octets into the EAPOL PDU (header 4, then the
     * descriptor through Key Data Length): the KDE's Type and Length. */
    ASSERT_EQ(eapol[99], 0xDD);
    ASSERT_EQ(eapol[99 + 1], 0x14);
    eapol[99 + 1] = 0x15;
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    sh_parse_fault_reset();
    ASSERT_EQ(eapol_observe_dot11(frame, fn, -50, 6, 1700000000, 0), 1);
    ASSERT_EQ((int)sh_parse_fault_count(SH_PF_IE_OVERRUN), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 1);
    ASSERT_EQ(s.eapol_events[0].has_pmkid, 0);

    eapol_clear();
    en = build_eapol_key(eapol, ki, ANONCE, NULL, PMKID);
    fn = build_frame(frame, eapol, en, 1);
    sh_parse_fault_reset();
    ASSERT_EQ(eapol_observe_dot11(frame, fn, -50, 6, 1700000001, 0), 1);
    ASSERT_EQ((int)sh_parse_fault_total(), 0);
    eapol_clear();
}

/* ── Fix A (#122): the header length is the view's, not a 7th copy ──
 *
 * eapol_observe_dot11() carried its own header formula and added HT
 * Control for every data frame with the Order bit set. IEEE
 * 802.11-2020 s9.2.4.1.10 gives that bit two meanings: +HTC in a QoS
 * data or management frame, StrictlyOrdered — no field — in a non-QoS
 * data frame. The first case below was always recorded; the second
 * was silently missed, because the LLC header was read four bytes late
 * and the frame failed the AA AA 03 check. One attacker-chosen bit
 * hid a handshake from the collector.
 *
 * Mutation-proved: with the has_htc rule in src/dot11_frame.c changed
 * from `order && (type == 0 || has_qos)` to `order`, the second case
 * goes red and the first stays green. */
static void test_m1_qos_with_htc_is_recorded(void) {
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, NULL);
    uint8_t frame[256];
    int fn = build_frame_opt(frame, sizeof frame, eapol, en,
                             /*from_ds=*/1, /*qos=*/1, /*order=*/1,
                             /*htc_present=*/1);
    ASSERT(fn > 0);
    /* QoS Control at 24, HT Control DE AD BE EF at 26, LLC at 30. */
    ASSERT_EQ(frame[26], 0xDE);
    ASSERT_EQ(frame[30], 0xAA);
    ASSERT_EQ(eapol_observe_dot11(frame, fn, -50, 6, 1700000000, 0), 1);
    ASSERT_EQ(eapol_event_count(), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 1);
}

static void test_m1_non_qos_strictly_ordered_is_recorded(void) {
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, NULL);
    uint8_t frame[256];
    int fn = build_frame_opt(frame, sizeof frame, eapol, en,
                             /*from_ds=*/1, /*qos=*/0, /*order=*/1,
                             /*htc_present=*/0);
    ASSERT(fn > 0);
    /* Non-QoS: nothing between Sequence Control and the LLC header. */
    ASSERT_EQ(frame[1] & 0x80, 0x80);
    ASSERT_EQ(frame[24], 0xAA);
    ASSERT_EQ(eapol_observe_dot11(frame, fn, -50, 6, 1700000000, 0), 1);
    ASSERT_EQ(eapol_event_count(), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 1);
    static const uint8_t bssid[6] = BSSID;
    static const uint8_t sta[6]   = STA;
    ASSERT_EQ(memcmp(s.eapol_events[0].bssid, bssid, 6), 0);
    ASSERT_EQ(memcmp(s.eapol_events[0].sta_mac, sta, 6), 0);
}

static void test_m2_uplink_roles_come_from_the_view(void) {
    /* STA->AP: the station is the SA (A2) and the BSSID is A1. The
       roles now come from dot11_data_addrs(); a swap here would file
       the handshake under the station's address as the BSS. */
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 8) | (1 << 3) | 0x02;      /* M2 */
    int en = build_eapol_key(eapol, ki, SNONCE, M2_MIC, NULL);
    uint8_t frame[256];
    int fn = build_frame_opt(frame, sizeof frame, eapol, en,
                             /*from_ds=*/0, /*qos=*/1, /*order=*/0, 0);
    ASSERT_EQ(eapol_observe_dot11(frame, fn, -50, 6, 1700000000, 0), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 2);
    static const uint8_t bssid[6] = BSSID;
    static const uint8_t sta[6]   = STA;
    ASSERT_EQ(memcmp(s.eapol_events[0].bssid, bssid, 6), 0);
    ASSERT_EQ(memcmp(s.eapol_events[0].sta_mac, sta, 6), 0);
    /* A WDS frame has no single BSSID and is skipped, as before. */
    frame[1] |= 0x03;
    ASSERT_EQ(eapol_observe_dot11(frame, fn, -50, 6, 1700000000, 0), 0);
}

static void test_m1_without_pmkid(void) {
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, NULL);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    eapol_observe_dot11(frame, fn, -55, 11, time(NULL), 0);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 1);
    ASSERT_EQ(s.eapol_events[0].has_pmkid, 0);
}

static void test_full_handshake_m1_then_m2(void) {
    eapol_clear();
    /* M1 */
    {
        uint8_t eapol[128];
        uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
        int en = build_eapol_key(eapol, ki, ANONCE, NULL, NULL);
        uint8_t frame[256];
        int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
        eapol_observe_dot11(frame, fn, -45, 6, time(NULL), 0);
    }
    /* M2: KeyACK=0, MIC=1 (bit 8), Install=0, Secure=0. */
    {
        uint8_t eapol[128];
        uint16_t ki = (1 << 8) | (1 << 3) | 0x02;
        int en = build_eapol_key(eapol, ki, SNONCE, M2_MIC, NULL);
        uint8_t frame[256];
        int fn = build_frame(frame, eapol, en, /*from_ds=*/0);
        eapol_observe_dot11(frame, fn, -45, 6, time(NULL), 0);
    }

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 2);
    /* Snapshot is newest-first — index 0 = M2. */
    ASSERT_EQ(s.eapol_events[0].msg_num, 2);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(memcmp(s.eapol_events[0].anonce, ANONCE, 32), 0);
    ASSERT_EQ(memcmp(s.eapol_events[0].snonce, SNONCE, 32), 0);
    ASSERT_EQ(memcmp(s.eapol_events[0].mic,    M2_MIC, 16), 0);
}

static void test_m2_without_m1_is_not_complete(void) {
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 8) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, SNONCE, M2_MIC, NULL);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/0);
    eapol_observe_dot11(frame, fn, -55, 6, time(NULL), 0);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 2);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 0);
}

static void test_clear_resets_state(void) {
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, PMKID);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    eapol_observe_dot11(frame, fn, -50, 6, time(NULL), 0);
    ASSERT_EQ(eapol_event_count(), 1);
    eapol_clear();
    ASSERT_EQ(eapol_event_count(), 0);
}

/* Captured PMKID with --eapol-dir set should produce both the
 * eapol.22000 line AND a per-handshake pcap file under the dir. */
static void test_pmkid_emits_pcap_when_eapol_dir_set(void) {
    eapol_clear();
    /* Pick a deterministic temp dir, recreate it. */
    char dir[TEST_TMP_MAX];
    snprintf(dir, sizeof(dir), "%s/sloth_test_eapol_%d", test_tmpdir(), (int)getpid());
    char pcap_path[160];
    snprintf(pcap_path, sizeof(pcap_path),
             "%s/00aabbccddee_102030405060.pcap", dir);
    test_rm_tree(dir);
    mkdir(dir, 0700);   /* private: a permissive dir is refused (#87) */
    /* Export is crackable material and gated on the opt-in (#87); a test
     * of the export path has to ask for it like an operator does. */
    eapol_set_collect_enabled(1);
    eapol_set_output_dir(dir);

    /* Feed M1 with PMKID (same as test_m1_with_pmkid_extracted). */
    uint8_t eapol[128];
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, PMKID);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    eapol_observe_dot11(frame, fn, -50, 6, time(NULL), 0);

    /* pcap file exists and has the magic header. */
    FILE *f = fopen(pcap_path, "rb");
    ASSERT(f != NULL);
    if (f) {
        uint8_t hdr[4];
        size_t r = fread(hdr, 1, 4, f);
        ASSERT_EQ(r, (size_t)4);
        /* Little-endian magic 0xa1b2c3d4 = bytes d4 c3 b2 a1. */
        ASSERT_EQ((int)hdr[0], 0xd4);
        ASSERT_EQ((int)hdr[1], 0xc3);
        ASSERT_EQ((int)hdr[2], 0xb2);
        ASSERT_EQ((int)hdr[3], 0xa1);
        fclose(f);
    }

    /* Cleanup: the whole directory, because the export also writes a
     * sloth-manifest-*.jsonl (#92 slice 3) beside the named files. */
    eapol_set_output_dir(NULL);
    test_rm_tree(dir);
}

/* Helper for the provenance tests: drive a PMKID-bearing M1 against
 * the test fixture's BSSID into a fresh temp dir, then return the
 * full contents of eapol.22000. Caller frees nothing — the buffer is
 * a static fixed-size slurp. The temp dir is rebuilt every call. */
static const uint8_t TAINT_BSSID[6] = BSSID;   /* 00:AA:BB:CC:DD:EE */

static int slurp_file(const char *path, char *buf, int sz) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int n = (int)fread(buf, 1, (size_t)(sz - 1), f);
    if (n < 0) n = 0;
    buf[n] = '\0';
    fclose(f);
    return n;
}

/* Drive a PMKID-carrying M1 against the fixture BSSID with eapol.22000
 * output enabled in a fresh per-test temp dir. Returns the eapol.22000
 * body via *out_buf. dir_out is filled with the temp dir path so the
 * caller can clean up. */
static void drive_pmkid_m1(char *out_buf, int out_sz,
                           char *dir_out, int dir_sz) {
    snprintf(dir_out, dir_sz, "%s/sloth_test_taint_%d", test_tmpdir(), (int)getpid());
    /* rebuild the dir so prior runs don't bleed in */
    char pcap_path[160], txt_path[160];
    snprintf(pcap_path, sizeof(pcap_path),
             "%s/00aabbccddee_102030405060.pcap", dir_out);
    snprintf(txt_path, sizeof(txt_path), "%s/eapol.22000", dir_out);
    test_rm_tree(dir_out);
    mkdir(dir_out, 0700);
    eapol_set_collect_enabled(1);
    eapol_set_output_dir(dir_out);

    uint8_t eapol[128];
    uint16_t ki = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, NULL, PMKID);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    eapol_observe_dot11(frame, fn, -50, 6, time(NULL), 0);

    slurp_file(txt_path, out_buf, out_sz);
    eapol_set_output_dir(NULL);
    /* leave files in place — caller asserts then cleans */
}

/* The whole tree: the export's manifest (#92 slice 3) sits beside the
 * pcap and eapol.22000 under a name only the writer knows. */
static void cleanup_taint_dir(const char *dir) {
    test_rm_tree(dir);
}

/* When the EAPOL handshake's BSSID is currently tainted, the .22000
 * line gets a "# provenance=tainted-evil-twin bssid=…" comment line
 * prepended — Phase 4 provenance marker. */
static void test_eapol_tainted_bssid_emits_provenance_comment(void) {
    eapol_clear();
    evil_twin_taint_clear();
    evil_twin_taint_mark_for_test(TAINT_BSSID);
    ASSERT_EQ(evil_twin_bssid_is_tainted(TAINT_BSSID), 1);

    char body[4096], dir[TEST_TMP_MAX];
    drive_pmkid_m1(body, sizeof(body), dir, sizeof(dir));

    ASSERT(strstr(body, "# provenance=tainted-evil-twin") != NULL);
    /* The comment carries the BSSID in lowercase hex, colon-separated. */
    ASSERT(strstr(body, "bssid=00:aa:bb:cc:dd:ee")        != NULL);
    /* The hash line still lands — the comment is additive, not a substitute. */
    ASSERT(strstr(body, "WPA*01*")                        != NULL);

    cleanup_taint_dir(dir);
    evil_twin_taint_clear();
}

/* Symmetric: a clean BSSID writes the WPA*01* line WITHOUT a comment
 * line. Defends against accidentally tagging every handshake. */
static void test_eapol_clean_bssid_no_provenance_comment(void) {
    eapol_clear();
    evil_twin_taint_clear();
    ASSERT_EQ(evil_twin_bssid_is_tainted(TAINT_BSSID), 0);

    char body[4096], dir[TEST_TMP_MAX];
    drive_pmkid_m1(body, sizeof(body), dir, sizeof(dir));

    ASSERT(strstr(body, "WPA*01*")                  != NULL);
    ASSERT(strstr(body, "provenance=tainted-evil-twin") == NULL);

    cleanup_taint_dir(dir);
}

/* ── PTK generation, #75 slice 4 (CVE-2020-24587) ──────────────────── */

static const uint8_t ANONCE2[32] = {
    0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
    0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
    0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
};

static const uint8_t GEN_BSSID[6] = BSSID;
static const uint8_t GEN_STA[6]   = STA;

/* M3: KeyACK=1, MIC=1, Install=1 (802.11-2016 §12.7.6, Table 12-8). */
static int drive_m3(const uint8_t *anonce) {
    uint8_t eapol[128];
    uint16_t ki = (1 << 8) | (1 << 7) | (1 << 6) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, anonce, M2_MIC, NULL);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    return eapol_observe_dot11(frame, fn, -50, 6, time(NULL), 0);
}

/* The M3's association row takes its band from the frame view, which
 * on_probe_frame() stamps from radiotap (#149): 6 GHz channel 5 is
 * 5975 MHz, so the AP's assumed 20 dBm at -50 dBm is
 * 10 ^ ((70 - 47.527) / 30) = 5.60 m on the 6 GHz radio. Seen red with
 * assoc_observe() handed WIFI_BAND_UNKNOWN here: radio 2.4 GHz. */
static void test_m3_association_takes_the_frame_band(void) {
    eapol_clear();
    assoc_clear();
    uint8_t eapol[128];
    uint16_t ki = (1 << 8) | (1 << 7) | (1 << 6) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, M2_MIC, NULL);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    dot11_frame_t f;
    dot11_frame_decode(frame, fn, NULL, &f);
    ASSERT_EQ(f.band, WIFI_BAND_UNKNOWN);       /* the decoder leaves it */
    f.band = WIFI_BAND_6GHZ;
    ASSERT_EQ(eapol_observe_frame(&f, -50, 5, time(NULL), 0), 1);
    static sloth_state_t s;
    memset(&s, 0, sizeof(s));
    assoc_snapshot(&s);
    ASSERT_EQ(s.assoc_count, 1);
    ASSERT_EQ(s.assocs[0].dist.radio, RF_RADIO_WIFI_6G);
    ASSERT_EQ(s.assocs[0].dist.est_dm, 56);
    eapol_clear();
    assoc_clear();
}

static void test_generation_zero_for_unknown_pair(void) {
    eapol_clear();
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 0);
}

static void test_generation_bumps_on_first_m3(void) {
    eapol_clear();
    ASSERT_EQ(drive_m3(ANONCE), 1);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 1);
}

static void test_generation_ignores_a_retransmitted_m3(void) {
    /* An AP resends M3 verbatim — same ANonce — when M4 is lost. Every
     * retry counting as a new generation would make ordinary handshake
     * loss look like a rekey storm. */
    eapol_clear();
    drive_m3(ANONCE);
    drive_m3(ANONCE);
    drive_m3(ANONCE);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 1);
}

static void test_generation_bumps_on_a_new_anonce(void) {
    /* A genuine rekey — periodic PTK refresh or a fresh association —
     * draws a new ANonce, which is exactly what distinguishes it from a
     * retry above. */
    eapol_clear();
    drive_m3(ANONCE);
    drive_m3(ANONCE2);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 2);
    drive_m3(ANONCE);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 3);
}

static void test_generation_bumps_on_first_m3_even_with_a_zero_anonce(void) {
    /* installed_anonce starts zeroed. Without has_installed to say
     * whether anything has actually been recorded yet, a first M3 whose
     * ANonce happens to be all-zero would read as "no change" against
     * that zeroed buffer and never bump — has_installed is what tells
     * the two states apart. */
    eapol_clear();
    ASSERT_EQ(drive_m3(NULL), 1);      /* NULL -> build_eapol_key zeroes it */
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 1);
}

static void test_generation_is_per_pair(void) {
    eapol_clear();
    uint8_t other_sta[6] = { 0x11, 0x21, 0x31, 0x41, 0x51, 0x61 };
    drive_m3(ANONCE);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA),  1);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, other_sta), 0);
}

static void test_generation_cleared(void) {
    eapol_clear();
    drive_m3(ANONCE);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 1);
    eapol_clear();
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 0);
}

static void test_generation_not_bumped_by_m1_or_m2(void) {
    /* Only Install=1 (M3) says a key is being installed. M1/M2 exchange
     * nonces but install nothing yet. */
    eapol_clear();
    uint8_t eapol[128];
    uint16_t ki1 = (1 << 7) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki1, ANONCE, NULL, NULL);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    eapol_observe_dot11(frame, fn, -45, 6, time(NULL), 0);

    uint16_t ki2 = (1 << 8) | (1 << 3) | 0x02;
    en = build_eapol_key(eapol, ki2, SNONCE, M2_MIC, NULL);
    fn = build_frame(frame, eapol, en, /*from_ds=*/0);
    eapol_observe_dot11(frame, fn, -45, 6, time(NULL), 0);

    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 0);
}

/* ── EAPOL-Key bounds, #83 ─────────────────────────────────────────── */

/* Every frame in this section is fed from an EXACT-sized heap block:
 * malloc(dot11 hdr + LLC + n), nothing more. An oversized backing
 * array with a shorter logical length would hide an over-read from
 * ASan — the bytes past the span would be ours, not the allocator's
 * redzone. */
#define DOT11_LLC_LEN 32   /* 24-byte data header + 8-byte LLC/SNAP */

static int feed_exact(const uint8_t *eapol, int n, int from_ds) {
    uint8_t *frame = malloc((size_t)(DOT11_LLC_LEN + n));
    if (!frame) return -1;
    int fn = build_frame(frame, eapol, n, from_ds);
    int r = eapol_observe_dot11(frame, fn, -50, 6, time(NULL), 0);
    free(frame);
    return r;
}

static void set_body_len(uint8_t *eapol, int body) {
    eapol[2] = (uint8_t)(body >> 8);
    eapol[3] = (uint8_t)(body & 0xff);
}

static void set_kdl(uint8_t *eapol, int kdl) {
    eapol[97] = (uint8_t)(kdl >> 8);
    eapol[98] = (uint8_t)(kdl & 0xff);
}

#define KI_M1 ((1 << 7) | (1 << 3) | 0x02)
#define KI_M2 ((1 << 8) | (1 << 3) | 0x02)

static char g_bounds_dir[TEST_TMP_MAX];

static void bounds_path(char *out, size_t sz, const char *leaf) {
    snprintf(out, sz, "%s/%s", g_bounds_dir, leaf);
}

static void bounds_reset(void) {
    char p[160];
    bounds_path(p, sizeof(p), "eapol.22000");
    unlink(p);
    bounds_path(p, sizeof(p), "00aabbccddee_102030405060.pcap");
    unlink(p);
    eapol_clear();
    assoc_clear();
}

static int bounds_file_exists(const char *leaf) {
    char p[160];
    bounds_path(p, sizeof(p), leaf);
    struct stat st;
    return stat(p, &st) == 0;
}

static void bounds_setup(void) {
    snprintf(g_bounds_dir, sizeof(g_bounds_dir),
             "%s/sloth_test_eapol83_%d", test_tmpdir(), (int)getpid());
    mkdir(g_bounds_dir, 0700);
    eapol_set_collect_enabled(1);
    eapol_set_output_dir(g_bounds_dir);
}

static void bounds_teardown(void) {
    bounds_reset();
    eapol_set_output_dir(NULL);
    test_rm_tree(g_bounds_dir);   /* and the manifests (#92 slice 3) */
}

/* Seed a valid M1 (no PMKID, so no export on its own), then feed the
 * candidate M2 from an exact allocation. Returns 1 iff the M2 had any
 * observable effect: a second event, an association, or a hashcat /
 * pcap export. */
static int m2_side_effects(const uint8_t *m2, int n) {
    bounds_reset();
    uint8_t m1[128];
    int m1n = build_eapol_key(m1, KI_M1, ANONCE, NULL, NULL);
    feed_exact(m1, m1n, /*from_ds=*/1);
    if (eapol_event_count() != 1 || assoc_count() != 0) return -1;

    feed_exact(m2, n, /*from_ds=*/0);
    return eapol_event_count() != 1
        || assoc_count() != 0
        || bounds_file_exists("eapol.22000")
        || bounds_file_exists("00aabbccddee_102030405060.pcap");
}

/* The issue's table: 95..98 passed the old `len < 95` guard and read
 * the MIC tail / Key Data Length past the span. Sweep 0..100 with the
 * declared body left at the full-frame value (a capture cut short). */
static void test_key_lengths_0_to_100_truncated_capture(void) {
    bounds_setup();
    uint8_t full[100];
    int fulln = build_eapol_key(full, KI_M2, SNONCE, M2_MIC, NULL);
    ASSERT_EQ(fulln, 99);
    full[99] = 0x00;   /* one trailing byte for n == 100 */

    int bad = 0;
    for (int n = 0; n <= 100; n++) {
        uint8_t *m2 = malloc((size_t)(n ? n : 1));
        memcpy(m2, full, (size_t)n);
        int fx = m2_side_effects(m2, n);
        int want = n >= 99;
        /* Every short capture is an EAPOL-Key the dispatcher hands
         * over (n >= 4) whose body claims 95 bytes it doesn't have. */
        int want_trunc = n >= 4 && n < 99;
        if (fx != want
            || eapol_reject_count(EAPOL_REJECT_TRUNCATED) != want_trunc
            || eapol_reject_count(EAPOL_REJECT_MALFORMED) != 0) {
            fprintf(stderr, "    len %d: side effects %d, want %d\n",
                    n, fx, want);
            bad++;
        }
        free(m2);
    }
    ASSERT_EQ(bad, 0);
    bounds_teardown();
}

/* Same sweep, but the declared body length agrees with the capture —
 * a self-consistent frame too short to hold the fixed key header. */
static void test_key_lengths_0_to_100_consistent_short_body(void) {
    bounds_setup();
    uint8_t full[100];
    build_eapol_key(full, KI_M2, SNONCE, M2_MIC, NULL);
    full[99] = 0x00;

    int bad = 0;
    for (int n = 0; n <= 100; n++) {
        uint8_t *m2 = malloc((size_t)(n ? n : 1));
        memcpy(m2, full, (size_t)n);
        if (n >= 4) set_body_len(m2, n - 4);
        int fx = m2_side_effects(m2, n);
        int want = n >= 99;
        int want_bad = n >= 4 && n < 99;
        if (fx != want
            || eapol_reject_count(EAPOL_REJECT_MALFORMED) != want_bad
            || eapol_reject_count(EAPOL_REJECT_TRUNCATED) != 0) {
            fprintf(stderr, "    len %d: side effects %d, want %d\n",
                    n, fx, want);
            bad++;
        }
        free(m2);
    }
    ASSERT_EQ(bad, 0);
    bounds_teardown();
}

/* A valid 99-byte fixed header parses: M2 completes the candidate
 * message pair and exports.
 *
 * The association assertion here used to read `1` — this test asserted
 * the T12 defect, that an M1+M2 pair is association evidence. #97 says
 * it is not (an M1 goes to whoever asks, an M2 can be replayed), so the
 * promotion moved to M3 and the expectation moved with it. Not a
 * weakened assertion: it is the same assertion against the corrected
 * behaviour, and test_m3_is_association_evidence covers the other side. */
static void test_key_exact_99_byte_header_parses(void) {
    bounds_setup();
    uint8_t m2[99];
    int n = build_eapol_key(m2, KI_M2, SNONCE, M2_MIC, NULL);
    ASSERT_EQ(n, 99);
    ASSERT_EQ(m2_side_effects(m2, n), 1);
    ASSERT_EQ(eapol_event_count(), 2);
    ASSERT_EQ(assoc_count(), 0);
    ASSERT(bounds_file_exists("eapol.22000"));
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_TRUNCATED), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 0);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(memcmp(s.eapol_events[0].mic, M2_MIC, 16), 0);
    bounds_teardown();
}

/* Declared body says the frame is longer than what was captured. */
static void test_key_declared_body_exceeds_capture_rejected(void) {
    bounds_setup();
    uint8_t m2[99];
    build_eapol_key(m2, KI_M2, SNONCE, M2_MIC, NULL);
    set_body_len(m2, 96);
    ASSERT_EQ(m2_side_effects(m2, 99), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_TRUNCATED), 1);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 0);
    set_body_len(m2, 0xffff);
    ASSERT_EQ(m2_side_effects(m2, 99), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_TRUNCATED), 1);
    bounds_teardown();
}

/* Declared body too short to hold the 95-byte key descriptor, even
 * though enough bytes were captured. The extra captured bytes are
 * padding, not EAPOL. */
static void test_key_declared_body_short_of_header_rejected(void) {
    bounds_setup();
    uint8_t m2[104];
    build_eapol_key(m2, KI_M2, SNONCE, M2_MIC, NULL);
    memset(m2 + 99, 0, 5);
    set_body_len(m2, 94);
    ASSERT_EQ(m2_side_effects(m2, 99), 0);
    ASSERT_EQ(m2_side_effects(m2, 104), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 1);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_TRUNCATED), 0);
    set_body_len(m2, 0);
    ASSERT_EQ(m2_side_effects(m2, 104), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 1);
    bounds_teardown();
}

/* Key Data Length larger than the declared body leaves room for.
 * The old parser treated this as "no key data" and kept the frame. */
static void test_key_data_len_exceeds_declared_body_rejected(void) {
    bounds_setup();
    uint8_t m1[128];
    int n = build_eapol_key(m1, KI_M1, ANONCE, NULL, PMKID);
    ASSERT_EQ(n, 121);
    set_kdl(m1, 23);
    bounds_reset();
    ASSERT_EQ(feed_exact(m1, n, 1), 0);
    ASSERT_EQ(eapol_event_count(), 0);
    set_kdl(m1, 0xffff);
    ASSERT_EQ(feed_exact(m1, n, 1), 0);
    ASSERT_EQ(eapol_event_count(), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 2);
    ASSERT(!bounds_file_exists("eapol.22000"));
    bounds_teardown();
}

/* Key Data fits the capture but not the declared body: the PMKID sits
 * in bytes the frame itself says are not EAPOL. Must not be extracted
 * — the whole frame is inconsistent and is dropped. */
static void test_key_data_beyond_declared_body_not_parsed(void) {
    bounds_setup();
    uint8_t m1[128];
    int n = build_eapol_key(m1, KI_M1, ANONCE, NULL, PMKID);
    set_body_len(m1, 95 + 10);   /* declares 10 bytes of key data, kdl says 22 */
    bounds_reset();
    ASSERT_EQ(feed_exact(m1, n, 1), 0);
    ASSERT_EQ(eapol_event_count(), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 1);
    ASSERT(!bounds_file_exists("eapol.22000"));
    bounds_teardown();
}

/* Key Data Length smaller than the declared body: the tail of the body
 * is unparsed but inside the frame's own span. Tolerated — the fixed
 * fields are sound — but nothing past kdl is read as a KDE. */
static void test_key_data_len_short_of_body_tolerated(void) {
    eapol_clear();
    uint8_t m1[128];
    int n = build_eapol_key(m1, KI_M1, ANONCE, NULL, PMKID);
    set_kdl(m1, 0);
    ASSERT_EQ(feed_exact(m1, n, 1), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].has_pmkid, 0);
}

/* A KDE whose own length overruns Key Data stops the walk: the frame
 * is kept (ANonce is sound) but no PMKID is invented from it. */
static void test_kde_len_overrun_extracts_nothing(void) {
    eapol_clear();
    uint8_t m1[128];
    int n = build_eapol_key(m1, KI_M1, ANONCE, NULL, PMKID);
    m1[100] = 0x30;   /* KDE length 48 inside 22 bytes of key data */
    ASSERT_EQ(feed_exact(m1, n, 1), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_snapshot(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].has_pmkid, 0);
}

/* Trailing capture bytes (FCS, padding) after the declared EAPOL span
 * are not EAPOL content: the hashcat MP=02 EAPOL field is exactly the
 * declared frame, 99 bytes = 198 hex chars. */
static void test_key_trailing_bytes_not_exported(void) {
    bounds_setup();
    bounds_reset();
    uint8_t m1[128];
    int m1n = build_eapol_key(m1, KI_M1, ANONCE, NULL, NULL);
    feed_exact(m1, m1n, 1);
    uint8_t m2[103];
    build_eapol_key(m2, KI_M2, SNONCE, M2_MIC, NULL);
    m2[99] = 0xde; m2[100] = 0xad; m2[101] = 0xbe; m2[102] = 0xef;
    ASSERT_EQ(feed_exact(m2, 103, 0), 1);
    ASSERT_EQ(eapol_event_count(), 2);

    char body[4096], p[160];
    bounds_path(p, sizeof(p), "eapol.22000");
    ASSERT(slurp_file(p, body, sizeof(body)) > 0);
    ASSERT(strstr(body, "WPA*02*") != NULL);
    ASSERT(strstr(body, "deadbeef") == NULL);
    /* Fields: WPA*02*mic*bssid*sta*essid*anonce*eapol*02 — take the
     * 8th '*'-separated field and measure it. */
    char *f = body;
    for (int i = 0; i < 7 && f; i++) {
        f = strchr(f, '*');
        if (f) f++;
    }
    ASSERT(f != NULL);
    if (f) {
        char *end = strchr(f, '*');
        ASSERT(end != NULL);
        if (end) ASSERT_EQ((int)(end - f), 198);
    }
    bounds_teardown();
}

/* The health counts cover only EAPOL-Key frames we would otherwise
 * parse: a short frame with a descriptor we don't handle (legacy RC4,
 * type 1) is not "malformed", just not ours. eapol_clear() zeroes. */
static void test_key_reject_counts_scoped_and_cleared(void) {
    eapol_clear();
    uint8_t k[99];
    build_eapol_key(k, KI_M2, SNONCE, M2_MIC, NULL);
    k[4] = 0x01;              /* RC4 descriptor */
    set_body_len(k, 44);
    ASSERT_EQ(feed_exact(k, 48, 0), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_TRUNCATED), 0);

    k[4] = 0x02;
    ASSERT_EQ(feed_exact(k, 48, 0), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 1);
    set_body_len(k, 95);
    ASSERT_EQ(feed_exact(k, 98, 0), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_TRUNCATED), 1);
    ASSERT_EQ(eapol_event_count(), 0);

    eapol_clear();
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_MALFORMED), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_TRUNCATED), 0);
    ASSERT_EQ(eapol_reject_count(EAPOL_REJECT_COUNT), 0);
}


/* ── Handshake attempt pairing + 22000 message pair, #97 ───────────── *
 *
 * T12: the old state machine kept one (BSSID, STA) record with m1_seen /
 * m2_seen, no replay counter and no age bound, so a cached M1 paired
 * with any later M2 — and the resulting half-exchange was promoted to
 * association evidence.
 *
 * T13: the export then labelled that pair with a literal 02, which in
 * hashcat's message-pair table is M2+M3 (authorized), not the M1+M2
 * challenge sloth actually built.
 *
 * Every frame here is a hand-built EAPOL-Key body per IEEE 802.11-2020
 * §12.7.2 / §12.7.6 — no captures, no parser output fed back in. Clocks
 * are supplied, not read, so the pairing window is exercised exactly.  */

/* M3: KeyACK=1, MIC=1, Install=1. M4: MIC=1, Secure=1 (Table 12-8). */
#define KI_M3 ((1 << 8) | (1 << 7) | (1 << 6) | (1 << 3) | 0x02)
#define KI_M4 ((1 << 9) | (1 << 8) | (1 << 3) | 0x02)

/* An arbitrary fixed wall clock. Only differences matter. */
#define T0 ((time_t)1700000000)

/* Per-handshake pcap name for the fixture BSSID/STA. */
#define HS_PCAP_97 "00aabbccddee_102030405060.pcap"

static const uint8_t ANONCE_B[32] = {
    0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,
    0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,
    0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,
    0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,
};
static const uint8_t SNONCE_B[32] = {
    0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,
    0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,
    0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
    0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
};

/* Key Replay Counter: 8 bytes big-endian at EAPOL offset 9 (§12.7.2). */
static void set_rc(uint8_t *eapol, uint64_t rc) {
    for (int i = 0; i < 8; i++)
        eapol[9 + i] = (uint8_t)(rc >> (56 - 8 * i));
}

static int feed_msg_us(uint16_t ki, uint64_t rc, const uint8_t *nonce,
                       const uint8_t *mic, const uint8_t *pmkid,
                       int from_ds, time_t now, long usec) {
    uint8_t eapol[128];
    int en = build_eapol_key(eapol, ki, nonce, mic, pmkid);
    set_rc(eapol, rc);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, from_ds);
    return eapol_observe_dot11(frame, fn, -50, 6, now, usec);
}

static int feed_msg(uint16_t ki, uint64_t rc, const uint8_t *nonce,
                    const uint8_t *mic, const uint8_t *pmkid,
                    int from_ds, time_t now) {
    return feed_msg_us(ki, rc, nonce, mic, pmkid, from_ds, now, 0);
}

static int feed_m1(uint64_t rc, const uint8_t *anonce,
                   const uint8_t *pmkid, time_t now) {
    return feed_msg(KI_M1, rc, anonce, NULL, pmkid, /*from_ds=*/1, now);
}
static int feed_m2(uint64_t rc, const uint8_t *snonce, time_t now) {
    return feed_msg(KI_M2, rc, snonce, M2_MIC, NULL, /*from_ds=*/0, now);
}
static int feed_m3(uint64_t rc, const uint8_t *anonce, time_t now) {
    return feed_msg(KI_M3, rc, anonce, M2_MIC, NULL, /*from_ds=*/1, now);
}
static int feed_m4(uint64_t rc, time_t now) {
    return feed_msg(KI_M4, rc, NULL, M2_MIC, NULL, /*from_ds=*/0, now);
}

static char g_pair_dir[TEST_TMP_MAX];

static void pair_path(char *out, size_t sz, const char *leaf) {
    snprintf(out, sz, "%s/%s", g_pair_dir, leaf);
}

static void pair_setup(void) {
    snprintf(g_pair_dir, sizeof(g_pair_dir),
             "%s/sloth_test_eapol97_%d", test_tmpdir(), (int)getpid());
    mkdir(g_pair_dir, 0700);
    char p[160];
    pair_path(p, sizeof(p), "eapol.22000");           unlink(p);
    pair_path(p, sizeof(p), HS_PCAP_97);              unlink(p);
    eapol_set_collect_enabled(1);
    eapol_set_output_dir(g_pair_dir);
    eapol_clear();
    assoc_clear();
}

static void pair_teardown(void) {
    char p[160];
    eapol_set_output_dir(NULL);
    pair_path(p, sizeof(p), "eapol.22000");           unlink(p);
    pair_path(p, sizeof(p), HS_PCAP_97);              unlink(p);
    test_rm_tree(g_pair_dir);     /* and the manifests (#92 slice 3) */
    eapol_clear();
    assoc_clear();
}

/* Message-pair field (the text after the final '*') of every WPA*02
 * line in the export, in write order. Returns how many were found. */
static int export_mp_fields(char mps[][8], int max) {
    char body[8192], p[160];
    pair_path(p, sizeof(p), "eapol.22000");
    if (slurp_file(p, body, sizeof(body)) <= 0) return 0;
    int n = 0;
    char *save = NULL;
    for (char *ln = strtok_r(body, "\n", &save); ln && n < max;
         ln = strtok_r(NULL, "\n", &save)) {
        if (strncmp(ln, "WPA*02*", 7) != 0) continue;
        char *last = strrchr(ln, '*');
        if (!last) continue;
        snprintf(mps[n++], 8, "%s", last + 1);
    }
    return n;
}

static int export_wpa02_count(void) {
    char mps[8][8];
    return export_mp_fields(mps, 8);
}

/* Newest-first snapshot; index 0 is the most recent event. */
static void snap(sloth_state_t *s) {
    memset(s, 0, sizeof(*s));
    eapol_snapshot(s);
}

/* ── #92: handshake pcap carries capture time ───────────── */

static uint32_t rd_u32le(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8)
         | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

/* Per-record (ts_sec, ts_usec) of the fixture's handshake pcap, walked
 * per the libpcap file format: 24-byte global header, then 16-byte
 * record headers (ts_sec, ts_usec, incl_len, orig_len) each followed by
 * incl_len bytes. Returns the record count, or -1 if the file is short
 * or malformed. */
static int hs_pcap_times(uint32_t sec[], uint32_t usec[], int max) {
    char p[160];
    pair_path(p, sizeof(p), HS_PCAP_97);
    FILE *f = fopen(p, "rb");
    if (!f) return -1;
    uint8_t b[2048];
    size_t n = fread(b, 1, sizeof(b), f);
    fclose(f);
    if (n < 24 || rd_u32le(b) != 0xa1b2c3d4u) return -1;
    size_t off = 24;
    int k = 0;
    while (off < n && k < max) {
        if (off + 16 > n) return -1;
        uint32_t incl = rd_u32le(b + off + 8);
        sec[k]  = rd_u32le(b + off);
        usec[k] = rd_u32le(b + off + 4);
        k++;
        off += 16 + incl;
        if (off > n) return -1;
    }
    return k;
}

/* The record headers carry each frame's own capture timestamp, to the
 * microsecond. M1 and M2 here share a second, as a real exchange does;
 * the old writer stamped both with time(NULL) at processing and a zero
 * usec, so they were indistinguishable and neither was the capture
 * time. T0 is years from the wall clock, so a clock read cannot pass. */
static void test_handshake_pcap_records_carry_capture_timestamps(void) {
    pair_setup();
    ASSERT_EQ(feed_msg_us(KI_M1, 7, ANONCE, NULL, NULL, 1, T0, 123456), 1);
    ASSERT_EQ(feed_msg_us(KI_M2, 7, SNONCE, M2_MIC, NULL, 0, T0, 987654), 1);
    uint32_t sec[4], usec[4];
    ASSERT_EQ(hs_pcap_times(sec, usec, 4), 2);
    ASSERT_EQ(sec[0], (uint32_t)T0);
    ASSERT_EQ(usec[0], 123456u);
    ASSERT_EQ(sec[1], (uint32_t)T0);
    ASSERT_EQ(usec[1], 987654u);
    /* The event is stamped with the same capture second. */
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].ts, T0);
    ASSERT_EQ(s.eapol_events[1].ts, T0);
    pair_teardown();
}

/* A microsecond field outside 0..999999 is not a timestamp a pcap
 * reader accepts; it is stored as 0 rather than written through. */
static void test_handshake_pcap_out_of_range_usec_stored_as_zero(void) {
    pair_setup();
    feed_msg_us(KI_M1, 7, ANONCE, NULL, NULL, 1, T0, 1000000);
    feed_msg_us(KI_M2, 7, SNONCE, M2_MIC, NULL, 0, T0 + 1, -1);
    uint32_t sec[4], usec[4];
    ASSERT_EQ(hs_pcap_times(sec, usec, 4), 2);
    ASSERT_EQ(sec[0], (uint32_t)T0);
    ASSERT_EQ(usec[0], 0u);
    ASSERT_EQ(sec[1], (uint32_t)(T0 + 1));
    ASSERT_EQ(usec[1], 0u);
    pair_teardown();
}

/* A second attempt's pcap carries that attempt's own capture times,
 * not the first attempt's. */
static void test_handshake_pcap_new_attempt_carries_its_own_times(void) {
    pair_setup();
    feed_msg_us(KI_M1, 7, ANONCE, NULL, NULL, 1, T0, 111111);
    feed_msg_us(KI_M2, 7, SNONCE, M2_MIC, NULL, 0, T0, 222222);
    feed_msg_us(KI_M1, 9, ANONCE_B, NULL, NULL, 1, T0 + 30, 333333);
    feed_msg_us(KI_M2, 9, SNONCE_B, M2_MIC, NULL, 0, T0 + 30, 444444);
    uint32_t sec[4], usec[4];
    ASSERT_EQ(hs_pcap_times(sec, usec, 4), 2);
    ASSERT_EQ(sec[0], (uint32_t)(T0 + 30));
    ASSERT_EQ(usec[0], 333333u);
    ASSERT_EQ(sec[1], (uint32_t)(T0 + 30));
    ASSERT_EQ(usec[1], 444444u);
    pair_teardown();
}

/* ── #92: pcap record lengths tell truncation from brevity ── */

/* sloth keeps at most EAPOL_FRAME_MAX bytes of each handshake frame.
 * That constant is private to src/eapol_log.c; mirrored here because
 * the whole point of these tests is the boundary around it. */
#define FRAME_CAP 512

/* 24-byte 802.11 data header (no QoS, no HT, 3 addresses) + 8-byte LLC
 * SNAP header, as build_frame() lays them out. */
#define DOT11_EAPOL_OVERHEAD 32

/* The shortest frame build_eapol_key() can produce: the 99-byte fixed
 * key descriptor (§12.7.2) with no Key Data. */
#define MIN_SIZED_FRAME (DOT11_EAPOL_OVERHEAD + 99)

static uint8_t g_sized_eapol[2048];
static uint8_t g_sized_frame[2048];

/* Feed one EAPOL-Key message whose total 802.11 frame length is exactly
 * `want` bytes, grown by padding Key Data with vendor-specific KDEs
 * (IEEE 802.11-2020 §12.7.2, Figure 12-45: type 0xDD, length, OUI
 * 00:0F:AC, data type, data). Data type 0xFF is one sloth does not
 * read, so the padding stays inert — in particular it is never a PMKID
 * KDE, whose length field is 20.
 *
 * A KDE occupies 6..257 bytes (the 1-byte length field caps its data at
 * 251), so some lengths just above MIN_SIZED_FRAME are unreachable;
 * those return -1 rather than silently feeding a different size.
 * Returns the frame length observed. */
static int feed_msg_sized(uint16_t ki, uint64_t rc, const uint8_t *nonce,
                          const uint8_t *mic, int from_ds, time_t now,
                          int want) {
    int p = build_eapol_key(g_sized_eapol, ki, nonce, mic, NULL);
    set_rc(g_sized_eapol, rc);
    int pad = want - DOT11_EAPOL_OVERHEAD - p;
    if (pad < 0 || (pad > 0 && pad < 6)) return -1;
    if (want > (int)sizeof(g_sized_frame)) return -1;
    while (pad > 0) {
        int chunk = pad > 257 ? 257 : pad;
        /* Never leave a remainder too small to be a KDE of its own. */
        if (pad - chunk > 0 && pad - chunk < 6) chunk -= 6;
        g_sized_eapol[p++] = 0xDD;
        g_sized_eapol[p++] = (uint8_t)(chunk - 2);
        g_sized_eapol[p++] = 0x00;
        g_sized_eapol[p++] = 0x0F;
        g_sized_eapol[p++] = 0xAC;
        g_sized_eapol[p++] = 0xFF;
        memset(g_sized_eapol + p, 0, (size_t)chunk - 6);
        p   += chunk - 6;
        pad -= chunk;
    }
    /* Key Data Length (bytes 97..98) and the EAPOL body length (2..3)
     * both have to account for the padding, or the parser rejects the
     * frame as malformed. */
    int kdl = p - 99;
    g_sized_eapol[97] = (uint8_t)(kdl >> 8);
    g_sized_eapol[98] = (uint8_t)(kdl & 0xff);
    int body = p - 4;
    g_sized_eapol[2] = (uint8_t)(body >> 8);
    g_sized_eapol[3] = (uint8_t)(body & 0xff);

    int fn = build_frame(g_sized_frame, g_sized_eapol, p, from_ds);
    if (fn != want) return -1;
    if (eapol_observe_dot11(g_sized_frame, fn, -50, 6, now, 0) != 1) return -1;
    return fn;
}

/* Per-record (caplen, origlen) of the fixture's handshake pcap, walked
 * per the libpcap file format exactly as hs_pcap_times() does: 24-byte
 * global header, then 16-byte record headers (ts_sec, ts_usec,
 * incl_len, orig_len) each followed by incl_len bytes. Stepping by the
 * record's own incl_len is what makes a caplen that does not match the
 * bytes present fail here rather than pass quietly. */
static int hs_pcap_lens(uint32_t cap[], uint32_t orig[], int max) {
    char p[160];
    pair_path(p, sizeof(p), HS_PCAP_97);
    FILE *f = fopen(p, "rb");
    if (!f) return -1;
    uint8_t b[4096];
    size_t n = fread(b, 1, sizeof(b), f);
    fclose(f);
    if (n < 24 || rd_u32le(b) != 0xa1b2c3d4u) return -1;
    size_t off = 24;
    int k = 0;
    while (off < n && k < max) {
        if (off + 16 > n) return -1;
        cap[k]  = rd_u32le(b + off + 8);
        orig[k] = rd_u32le(b + off + 12);
        off += 16 + cap[k];
        k++;
        if (off > n) return -1;
    }
    return off == n ? k : -1;
}

/* A frame longer than what sloth keeps: caplen is the bytes stored,
 * origlen the bytes that were on the air. Writing the truncated length
 * as both — which is what the writer used to do — told an analyst the
 * radio heard a 512-byte M1, so a truncated frame was indistinguishable
 * from a genuinely short one. */
static void test_handshake_pcap_long_frame_carries_the_wire_length(void) {
    pair_setup();
    ASSERT_EQ(feed_msg_sized(KI_M1, 7, ANONCE, NULL, 1, T0, 700), 700);
    ASSERT_EQ(feed_msg_sized(KI_M2, 7, SNONCE, M2_MIC, 0, T0,
                             MIN_SIZED_FRAME), MIN_SIZED_FRAME);
    uint32_t cap[4], orig[4];
    ASSERT_EQ(hs_pcap_lens(cap, orig, 4), 2);
    ASSERT_EQ(cap[0], (uint32_t)FRAME_CAP);
    ASSERT_EQ(orig[0], 700u);
    /* The short M2 in the same file is untouched by the capping. */
    ASSERT_EQ(cap[1], (uint32_t)MIN_SIZED_FRAME);
    ASSERT_EQ(orig[1], (uint32_t)MIN_SIZED_FRAME);
    ASSERT(cap[0] <= orig[0]);
    ASSERT(cap[1] <= orig[1]);
    pair_teardown();
}

/* The pre-existing case, pinned so the fix cannot change it: a frame
 * that fits reports one length twice. */
static void test_handshake_pcap_short_frames_report_equal_lengths(void) {
    pair_setup();
    ASSERT_EQ(feed_msg_sized(KI_M1, 7, ANONCE, NULL, 1, T0,
                             MIN_SIZED_FRAME), MIN_SIZED_FRAME);
    ASSERT_EQ(feed_msg_sized(KI_M2, 7, SNONCE, M2_MIC, 0, T0, 300), 300);
    uint32_t cap[4], orig[4];
    ASSERT_EQ(hs_pcap_lens(cap, orig, 4), 2);
    ASSERT_EQ(cap[0], (uint32_t)MIN_SIZED_FRAME);
    ASSERT_EQ(orig[0], (uint32_t)MIN_SIZED_FRAME);
    ASSERT_EQ(cap[1], 300u);
    ASSERT_EQ(orig[1], 300u);
    pair_teardown();
}

/* Boundary, both sides. At exactly EAPOL_FRAME_MAX nothing is dropped,
 * so the lengths still match; one byte more and they must not. */
static void test_handshake_pcap_at_the_cap_is_not_marked_truncated(void) {
    pair_setup();
    ASSERT_EQ(feed_msg_sized(KI_M1, 7, ANONCE, NULL, 1, T0, FRAME_CAP),
              FRAME_CAP);
    ASSERT_EQ(feed_msg_sized(KI_M2, 7, SNONCE, M2_MIC, 0, T0, FRAME_CAP),
              FRAME_CAP);
    uint32_t cap[4], orig[4];
    ASSERT_EQ(hs_pcap_lens(cap, orig, 4), 2);
    ASSERT_EQ(cap[0], (uint32_t)FRAME_CAP);
    ASSERT_EQ(orig[0], (uint32_t)FRAME_CAP);
    ASSERT_EQ(cap[1], (uint32_t)FRAME_CAP);
    ASSERT_EQ(orig[1], (uint32_t)FRAME_CAP);
    pair_teardown();
}

static void test_handshake_pcap_one_byte_over_the_cap_is_truncated(void) {
    pair_setup();
    ASSERT_EQ(feed_msg_sized(KI_M1, 7, ANONCE, NULL, 1, T0, FRAME_CAP + 1),
              FRAME_CAP + 1);
    ASSERT_EQ(feed_msg_sized(KI_M2, 7, SNONCE, M2_MIC, 0, T0,
                             FRAME_CAP + 1), FRAME_CAP + 1);
    uint32_t cap[4], orig[4];
    ASSERT_EQ(hs_pcap_lens(cap, orig, 4), 2);
    ASSERT_EQ(cap[0], (uint32_t)FRAME_CAP);
    ASSERT_EQ(orig[0], (uint32_t)FRAME_CAP + 1);
    ASSERT_EQ(cap[1], (uint32_t)FRAME_CAP);
    ASSERT_EQ(orig[1], (uint32_t)FRAME_CAP + 1);
    pair_teardown();
}

/* A second attempt rebuilds the file from its own frames, lengths
 * included: the truncated M1 of the first attempt must not leave a
 * 700-byte origlen behind for a short one. */
/* A second attempt on the same pair must report its own lengths, not
 * inherit the first attempt's 700-byte origlen. Note what carries this:
 * the observe path rewrites m_frame_lens and m_frame_origlens together
 * on every frame, so attempt_reset()'s memset of the origlen array is
 * consistency with its sibling arrays rather than the thing this test
 * proves — deleting that memset leaves this green. */
static void test_handshake_pcap_second_attempt_reports_its_own_lengths(void) {
    pair_setup();
    ASSERT_EQ(feed_msg_sized(KI_M1, 7, ANONCE, NULL, 1, T0, 700), 700);
    ASSERT_EQ(feed_msg_sized(KI_M2, 7, SNONCE, M2_MIC, 0, T0,
                             MIN_SIZED_FRAME), MIN_SIZED_FRAME);
    ASSERT_EQ(feed_msg_sized(KI_M1, 9, ANONCE_B, NULL, 1, T0 + 30,
                             MIN_SIZED_FRAME), MIN_SIZED_FRAME);
    ASSERT_EQ(feed_msg_sized(KI_M2, 9, SNONCE_B, M2_MIC, 0, T0 + 30,
                             MIN_SIZED_FRAME), MIN_SIZED_FRAME);
    uint32_t cap[4], orig[4];
    ASSERT_EQ(hs_pcap_lens(cap, orig, 4), 2);
    ASSERT_EQ(cap[0], (uint32_t)MIN_SIZED_FRAME);
    ASSERT_EQ(orig[0], (uint32_t)MIN_SIZED_FRAME);
    ASSERT_EQ(cap[1], (uint32_t)MIN_SIZED_FRAME);
    ASSERT_EQ(orig[1], (uint32_t)MIN_SIZED_FRAME);
    pair_teardown();
}

/* T13. The byte is the hashcat wiki's table, not sloth's opinion:
 * bits 2..0 name the pair, bit 7 says the replay counter went
 * unchecked. Source: "Explanation of the MESSAGEPAIR fields",
 * https://hashcat.net/wiki/doku.php?id=cracking_wpawpa2 */
static void test_message_pair_byte_follows_hashcat_table(void) {
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M1M2_E2, 1), 0x00);
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M1M4_E4, 1), 0x01);
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M2M3_E2, 1), 0x02);
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M2M3_E3, 1), 0x03);
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M3M4_E3, 1), 0x04);
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M3M4_E4, 1), 0x05);
    /* Bit 7 is additive, not a replacement for the pair bits. */
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M1M2_E2, 0), 0x80);
    ASSERT_EQ(eapol_message_pair(EAPOL_MP_M2M3_E2, 0), 0x82);
    /* The record sloth builds is the challenge pair. The literal the
     * old exporter wrote is a different category in the same table. */
    ASSERT(eapol_message_pair(EAPOL_MP_M1M2_E2, 1) !=
           eapol_message_pair(EAPOL_MP_M2M3_E2, 1));
}

/* T13 end to end: an M1+M2 record is labelled 00, and because the two
 * replay counters were actually compared, bit 7 stays clear. */
static void test_m1_m2_export_is_labelled_challenge_pair(void) {
    pair_setup();
    ASSERT_EQ(feed_m1(7, ANONCE, NULL, T0), 1);
    ASSERT_EQ(feed_m2(7, SNONCE, T0 + 1), 1);
    char mps[8][8];
    ASSERT_EQ(export_mp_fields(mps, 8), 1);
    ASSERT_EQ(strcmp(mps[0], "00"), 0);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(s.eapol_events[0].replay_counter_ok, 1);
    pair_teardown();
}

/* T12, old M1 / new M2: past the pairing window the M1 is spent. The
 * M2 is still logged — it was observed — but it pairs with nothing,
 * exports nothing and promotes nothing. */
static void test_stale_m1_does_not_pair_with_a_later_m2(void) {
    pair_setup();
    feed_m1(7, ANONCE, NULL, T0);
    ASSERT_EQ(feed_m2(7, SNONCE, T0 + EAPOL_PAIR_WINDOW_S + 1), 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_count, 2);
    ASSERT_EQ(s.eapol_events[0].msg_num, 2);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 0);
    ASSERT_EQ(s.eapol_events[0].handshake_progress, 0);
    ASSERT_EQ(export_wpa02_count(), 0);
    ASSERT_EQ(assoc_count(), 0);
    pair_teardown();
}

/* The boundary belongs to the live side: an M2 landing exactly at the
 * window edge still answers its M1. */
static void test_m2_at_the_window_edge_still_pairs(void) {
    pair_setup();
    feed_m1(7, ANONCE, NULL, T0);
    feed_m2(7, SNONCE, T0 + EAPOL_PAIR_WINDOW_S);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(export_wpa02_count(), 1);
    pair_teardown();
}

/* T12, mismatched replay counters: two frames from two different
 * attempts, close enough in time to slip through an age check alone. */
static void test_mismatched_replay_counters_do_not_pair(void) {
    pair_setup();
    feed_m1(7, ANONCE, NULL, T0);
    ASSERT_EQ(feed_m2(8, SNONCE, T0 + 1), 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 0);
    ASSERT_EQ(s.eapol_events[0].replay_counter_ok, 0);
    ASSERT_EQ(export_wpa02_count(), 0);
    ASSERT_EQ(assoc_count(), 0);
    pair_teardown();
}

/* T12, retransmitted M1: an AP resends M1 verbatim when M2 is lost.
 * That continues the attempt in flight — it must not restart it, and
 * the M2 that finally arrives must still pair, exactly once. */
static void test_retransmitted_m1_continues_the_attempt(void) {
    pair_setup();
    feed_m1(7, ANONCE, NULL, T0);
    feed_m1(7, ANONCE, NULL, T0 + 1);
    feed_m1(7, ANONCE, NULL, T0 + 2);
    feed_m2(7, SNONCE, T0 + 3);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_count, 4);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(s.eapol_events[0].handshake_progress, 2);
    ASSERT_EQ(export_wpa02_count(), 1);
    pair_teardown();
}

/* The window runs from the most recent M1, not the first. A retry is
 * the AP re-offering the same ANonce under the same replay counter, so
 * an M2 answering the retry answers a live offer — and refusing it
 * would drop a genuine handshake. Keeping an attempt alive this way
 * cannot mix material: nothing about it changed. */
static void test_retransmitted_m1_keeps_the_attempt_alive(void) {
    pair_setup();
    feed_m1(7, ANONCE, NULL, T0);
    feed_m1(7, ANONCE, NULL, T0 + EAPOL_PAIR_WINDOW_S);
    feed_m2(7, SNONCE, T0 + EAPOL_PAIR_WINDOW_S + 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(export_wpa02_count(), 1);
    pair_teardown();
}

/* The bound is still a bound: a retry ages out on its own clock. */
static void test_a_retransmitted_m1_still_expires(void) {
    pair_setup();
    feed_m1(7, ANONCE, NULL, T0);
    feed_m1(7, ANONCE, NULL, T0 + 5);
    feed_m2(7, SNONCE, T0 + 5 + EAPOL_PAIR_WINDOW_S + 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 0);
    ASSERT_EQ(s.eapol_events[0].handshake_progress, 0);
    ASSERT_EQ(export_wpa02_count(), 0);
    pair_teardown();
}

/* T12, out of order: an M2 seen before any M1 must not be waiting in
 * the record for the next M1 to claim it. */
static void test_a_new_m1_discards_an_earlier_orphan_m2(void) {
    pair_setup();
    ASSERT_EQ(feed_m2(9, SNONCE, T0), 1);
    feed_m1(9, ANONCE, NULL, T0 + 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_count, 2);
    ASSERT_EQ(s.eapol_events[0].msg_num, 1);
    ASSERT_EQ(s.eapol_events[0].handshake_progress, 1);
    ASSERT_EQ(export_wpa02_count(), 0);
    ASSERT_EQ(assoc_count(), 0);
    /* The M1 needs its own M2; the orphan does not count as one. */
    feed_m2(9, SNONCE_B, T0 + 2);
    snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(export_wpa02_count(), 1);
    pair_teardown();
}

/* T12, new M1 after an older PMKID: the PMKID belonged to the ANonce
 * that has just been superseded. Carrying it into the next attempt's
 * event would attribute one attempt's crackable material to another. */
static void test_a_new_m1_discards_the_previous_pmkid(void) {
    pair_setup();
    feed_m1(1, ANONCE, PMKID, T0);
    feed_m1(2, ANONCE_B, NULL, T0 + 1);
    feed_m2(2, SNONCE, T0 + 2);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].msg_num, 2);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(s.eapol_events[0].has_pmkid, 0);
    /* And the pair it did export is built on the second ANonce. */
    ASSERT_EQ(memcmp(s.eapol_events[0].anonce, ANONCE_B, 32), 0);
    pair_teardown();
}

/* T12, two consecutive attempts by the same pair: each is a genuinely
 * different handshake, so each exports once — and never crosswise. */
static void test_two_consecutive_attempts_export_once_each(void) {
    pair_setup();
    feed_m1(1, ANONCE, NULL, T0);
    feed_m2(1, SNONCE, T0 + 1);
    feed_m1(2, ANONCE_B, NULL, T0 + 30);
    feed_m2(2, SNONCE_B, T0 + 31);
    char mps[8][8];
    ASSERT_EQ(export_mp_fields(mps, 8), 2);
    ASSERT_EQ(strcmp(mps[0], "00"), 0);
    ASSERT_EQ(strcmp(mps[1], "00"), 0);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(memcmp(s.eapol_events[0].anonce, ANONCE_B, 32), 0);
    ASSERT_EQ(memcmp(s.eapol_events[0].snonce, SNONCE_B, 32), 0);
    /* The second attempt's M2 must not pair against the first M1 —
     * and must not inherit the earlier pair's verdict either: a
     * per-attempt replay_counter_ok would report 1 for a comparison
     * this event failed. */
    feed_m2(1, SNONCE, T0 + 32);
    snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 0);
    ASSERT_EQ(s.eapol_events[0].replay_counter_ok, 0);
    ASSERT_EQ(export_wpa02_count(), 2);
    pair_teardown();
}

/* A retransmitted M2 is the same material over the same ANonce: one
 * target, one line. */
static void test_retransmitted_m2_exports_once(void) {
    pair_setup();
    feed_m1(4, ANONCE, NULL, T0);
    feed_m2(4, SNONCE, T0 + 1);
    feed_m2(4, SNONCE, T0 + 2);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(export_wpa02_count(), 1);
    pair_teardown();
}

/* T12, the association split. An M1 is sent to whoever asks and an M2
 * can be replayed by anyone who heard one, so the pair is a candidate
 * message pair and nothing more. */
static void test_m1_m2_is_not_association_evidence(void) {
    pair_setup();
    feed_m1(3, ANONCE, NULL, T0);
    feed_m2(3, SNONCE, T0 + 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(s.eapol_events[0].assoc_evidence, 0);
    ASSERT_EQ(assoc_count(), 0);
    pair_teardown();
}

/* M3 is the authenticator installing a pairwise key for this STA —
 * the first point at which the AP commits to the client. That is the
 * promotion, and it is protocol progression, not a MIC check. */
static void test_m3_is_association_evidence(void) {
    pair_setup();
    feed_m1(3, ANONCE, NULL, T0);
    feed_m2(3, SNONCE, T0 + 1);
    ASSERT_EQ(assoc_count(), 0);
    ASSERT_EQ(feed_m3(4, ANONCE, T0 + 2), 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].msg_num, 3);
    ASSERT_EQ(s.eapol_events[0].assoc_evidence, 1);
    ASSERT_EQ(assoc_count(), 1);
    pair_teardown();
}

/* M4 is supplicant-sent and exactly as replayable as the M2 that no
 * longer promotes; the M3 it answers is what did the promoting. */
static void test_m4_alone_is_not_association_evidence(void) {
    pair_setup();
    ASSERT_EQ(feed_m4(4, T0), 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].msg_num, 4);
    ASSERT_EQ(s.eapol_events[0].assoc_evidence, 0);
    ASSERT_EQ(assoc_count(), 0);
    pair_teardown();
}

/* observed_handshake_progress walks M1..M4 while the replay counters
 * line up: M2 echoes M1's, M3 uses M1's + 1, M4 echoes M3's. */
static void test_progress_advances_with_the_replay_counters(void) {
    pair_setup();
    sloth_state_t s;
    feed_m1(10, ANONCE, NULL, T0);
    snap(&s); ASSERT_EQ(s.eapol_events[0].handshake_progress, 1);
    feed_m2(10, SNONCE, T0 + 1);
    snap(&s); ASSERT_EQ(s.eapol_events[0].handshake_progress, 2);
    feed_m3(11, ANONCE, T0 + 2);
    snap(&s); ASSERT_EQ(s.eapol_events[0].handshake_progress, 3);
    feed_m4(11, T0 + 3);
    snap(&s); ASSERT_EQ(s.eapol_events[0].handshake_progress, 4);
    pair_teardown();
}

/* An M3 that is not M1's successor belongs to some other exchange: it
 * still promotes association (the AP did install a key for this STA)
 * but it does not advance the attempt sloth is tracking. */
static void test_m3_with_a_foreign_replay_counter_does_not_advance(void) {
    pair_setup();
    feed_m1(10, ANONCE, NULL, T0);
    feed_m2(10, SNONCE, T0 + 1);
    feed_m3(99, ANONCE, T0 + 2);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_progress, 2);
    ASSERT_EQ(assoc_count(), 1);
    pair_teardown();
}

/* Direction is part of the message's identity: M1/M3 are the AP's,
 * M2/M4 the station's. A frame carrying an AP role but travelling
 * station→AP is recorded as seen and does nothing else — no attempt
 * update, no pairing, no key-install accounting, no association. */
static void test_direction_mismatched_frames_are_inert(void) {
    pair_setup();
    /* "M3" from the station. */
    ASSERT_EQ(feed_msg(KI_M3, 4, ANONCE, M2_MIC, NULL, /*from_ds=*/0, T0), 1);
    sloth_state_t s; snap(&s);
    ASSERT_EQ(s.eapol_count, 1);
    ASSERT_EQ(s.eapol_events[0].msg_num, 3);
    ASSERT_EQ(s.eapol_events[0].assoc_evidence, 0);
    ASSERT_EQ(assoc_count(), 0);
    ASSERT_EQ(eapol_key_generation(GEN_BSSID, GEN_STA), 0);

    /* "M2" from the AP must not answer a genuine M1 either. */
    feed_m1(4, ANONCE, NULL, T0 + 1);
    ASSERT_EQ(feed_msg(KI_M2, 4, SNONCE, M2_MIC, NULL, /*from_ds=*/1,
                       T0 + 2), 1);
    snap(&s);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 0);
    ASSERT_EQ(export_wpa02_count(), 0);
    pair_teardown();
}

/* ── Export file permissions, #87 ──────────────────────────────────── */

/* A PMKID or a 4-way handshake is offline-crackable material. Its
 * export must be private whatever the umask, and anything odd already
 * at the path — permissive, symlinked, foreign — is refused and
 * reported, never silently used or chmod'ed. Tests that depend on the
 * umask set it and restore the runner's afterwards. */

#define HS_PCAP "00aabbccddee_102030405060.pcap"

static char g_perm_dir[TEST_TMP_MAX];

static void perm_path(char *out, size_t sz, const char *leaf) {
    snprintf(out, sz, "%s/%s", g_perm_dir, leaf);
}

/* Remove everything the tests below may leave, then the dir itself. */
static void perm_cleanup(void) {
    eapol_set_output_dir(NULL);
    DIR *d = opendir(g_perm_dir);
    if (d) {
        struct dirent *e;
        char p[400];
        while ((e = readdir(d)) != NULL) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(p, sizeof(p), "%s/%s", g_perm_dir, e->d_name);
            unlink(p);
        }
        closedir(d);
    }
    unlink(g_perm_dir);          /* in case the test left a symlink here */
    rmdir(g_perm_dir);
    eapol_clear();
}

static void perm_setup(void) {
    snprintf(g_perm_dir, sizeof(g_perm_dir),
             "%s/sloth_test_eapol87_%d", test_tmpdir(), (int)getpid());
    perm_cleanup();
    /* These tests are about how the export file is created, so they run
     * with the collect gate open; the gate itself is tested below. */
    eapol_set_collect_enabled(1);
    eapol_set_retention_days(EAPOL_DEFAULT_RETENTION_DAYS);
}

static void drive_pmkid(void) {
    uint8_t eapol[128];
    int en = build_eapol_key(eapol, KI_M1, ANONCE, NULL, PMKID);
    uint8_t frame[256];
    int fn = build_frame(frame, eapol, en, /*from_ds=*/1);
    eapol_observe_dot11(frame, fn, -50, 6, time(NULL), 0);
}

static int mode_of(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    return (int)(st.st_mode & 07777);
}

static long size_of(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    return (long)st.st_size;
}

/* Evidence files only. The session manifest (#92 slice 3) sits in the
 * same directory and has its own assertions in test_evidence_manifest.c;
 * counting it here would make every "nothing partial was left" check
 * depend on whether an earlier export in the test created one. */
static int dir_entries(const char *path) {
    DIR *d = opendir(path);
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..") &&
            !evidence_manifest_is_name(e->d_name)) n++;
    closedir(d);
    return n;
}

/* Under a 022 umask the old code produced a 0755 dir and 0644 files. */
static void test_export_private_under_permissive_umask(void) {
    perm_setup();
    mode_t old = umask(022);
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    ASSERT_EQ(mode_of(g_perm_dir), 0700);
    drive_pmkid();
    char p[160];
    perm_path(p, sizeof(p), "eapol.22000");
    ASSERT_EQ(mode_of(p), 0600);
    ASSERT_GT(size_of(p), 0);
    perm_path(p, sizeof(p), HS_PCAP);
    ASSERT_EQ(mode_of(p), 0600);
    ASSERT_GT(size_of(p), 0);
    ASSERT_EQ(eapol_export_failures(), 0);
    umask(old);
    perm_cleanup();
}

/* An existing group/world-readable dir is refused, not tightened. */
static void test_export_refuses_permissive_existing_dir(void) {
    perm_setup();
    mkdir(g_perm_dir, 0700);
    chmod(g_perm_dir, 0755);
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), -1);
    ASSERT(strstr(eapol_export_error(), "0755") != NULL);
    ASSERT_EQ(mode_of(g_perm_dir), 0755);          /* not chmod'ed */
    drive_pmkid();
    ASSERT_EQ(dir_entries(g_perm_dir), 0);         /* nothing written */
    perm_cleanup();
}

/* A symlink at the export path is refused even when it points at a
 * perfectly private directory — the link itself is the problem. */
static void test_export_refuses_symlinked_dir(void) {
    perm_setup();
    char target[120];
    snprintf(target, sizeof(target), "%s_target", g_perm_dir);
    rmdir(target);
    mkdir(target, 0700);
    ASSERT_EQ(symlink(target, g_perm_dir), 0);
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), -1);
    ASSERT(strstr(eapol_export_error(), "symbolic link") != NULL);
    drive_pmkid();
    ASSERT_EQ(dir_entries(target), 0);
    rmdir(target);
    perm_cleanup();
}

/* A dir that cannot be created is reported, not ignored. */
static void test_export_dir_creation_failure_reported(void) {
    char bad[TEST_TMP_MAX];
    snprintf(bad, sizeof(bad), "%s/sloth_no_parent_%d/eapol", test_tmpdir(), (int)getpid());
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(bad), -1);
    ASSERT(strstr(eapol_export_error(), "could not create") != NULL);
    eapol_set_output_dir(NULL);
}

/* A pre-existing permissive eapol.22000 is not appended to (nor
 * chmod'ed); the refusal is counted and its reason kept. */
static void test_export_refuses_permissive_existing_22000(void) {
    perm_setup();
    mkdir(g_perm_dir, 0700);
    char p[160];
    perm_path(p, sizeof(p), "eapol.22000");
    FILE *f = fopen(p, "w");
    if (f) fclose(f);
    chmod(p, 0644);
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    drive_pmkid();
    ASSERT_EQ(size_of(p), 0);
    ASSERT_EQ(mode_of(p), 0644);
    ASSERT_GE(eapol_export_failures(), 1);
    ASSERT(strstr(eapol_export_error(), "eapol.22000") != NULL);
    perm_cleanup();
}

/* A symlink planted as eapol.22000 is not written through. */
static void test_export_refuses_symlinked_22000(void) {
    perm_setup();
    mkdir(g_perm_dir, 0700);
    char victim[120], p[160];
    snprintf(victim, sizeof(victim), "%s_victim", g_perm_dir);
    FILE *f = fopen(victim, "w");
    if (f) fclose(f);
    perm_path(p, sizeof(p), "eapol.22000");
    ASSERT_EQ(symlink(victim, p), 0);
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    drive_pmkid();
    ASSERT_EQ(size_of(victim), 0);
    ASSERT_GE(eapol_export_failures(), 1);
    unlink(victim);
    perm_cleanup();
}

/* The per-handshake pcap is replaced atomically: a symlink at its name
 * is replaced by a private regular file, and the link's target is
 * never written. */
static void test_export_pcap_replace_does_not_follow_symlink(void) {
    perm_setup();
    mkdir(g_perm_dir, 0700);
    char victim[120], p[160];
    snprintf(victim, sizeof(victim), "%s_victim", g_perm_dir);
    FILE *f = fopen(victim, "w");
    if (f) fclose(f);
    perm_path(p, sizeof(p), HS_PCAP);
    ASSERT_EQ(symlink(victim, p), 0);
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    drive_pmkid();
    ASSERT_EQ(size_of(victim), 0);
    struct stat st;
    ASSERT_EQ(lstat(p, &st), 0);
    ASSERT(S_ISREG(st.st_mode));
    ASSERT_EQ((int)(st.st_mode & 07777), 0600);
    unlink(victim);
    perm_cleanup();
}

/* A write that fails (RLIMIT_FSIZE here, standing in for a full disk
 * without needing one) is counted and reported, and the previous
 * per-handshake pcap survives intact — no truncated replacement, no
 * leftover temp file. */
static void test_export_write_failure_visible(void) {
    perm_setup();
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    drive_pmkid();
    char pcap[160], log22[160];
    perm_path(pcap, sizeof(pcap), HS_PCAP);
    perm_path(log22, sizeof(log22), "eapol.22000");
    long pcap_before = size_of(pcap), log_before = size_of(log22);
    ASSERT_GT(pcap_before, 0);
    ASSERT_EQ(eapol_export_failures(), 0);
    static mf_line_t ml[8];
    ASSERT_EQ(mf_read_dir(g_perm_dir, ml, 8, NULL), 2);

    struct rlimit old, lim;
    getrlimit(RLIMIT_FSIZE, &old);
    lim = old;
    lim.rlim_cur = 8;
    void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);
    eapol_clear();
    setrlimit(RLIMIT_FSIZE, &lim);
    drive_pmkid();
    setrlimit(RLIMIT_FSIZE, &old);
    signal(SIGXFSZ, prev);

    ASSERT_GE(eapol_export_failures(), 2);   /* 22000 append + pcap */
    ASSERT(strstr(eapol_export_error(), "write failed") != NULL);
    /* ... and reaches the view's state, not only stderr. */
    static sloth_state_t st;
    memset(&st, 0, sizeof(st));
    eapol_snapshot(&st);
    ASSERT_GE(st.eapol_export_failures, 2);
    ASSERT(strstr(st.eapol_export_err, "write failed") != NULL);
    ASSERT_EQ(size_of(pcap), pcap_before);
    /* The append is rolled back with ftruncate(2). Under this test's
     * RLIMIT_FSIZE macOS lets an O_APPEND write add the limit's worth of
     * bytes and then refuses the ftruncate back as EFBIG, so the
     * rollback the product makes on a real full disk cannot be shown
     * with this lever there. */
#ifndef __APPLE__
    ASSERT_EQ(size_of(log22), log_before);
#else
    (void)log_before;
#endif
    ASSERT_EQ(dir_entries(g_perm_dir), 2);
    /* #92 slice 3: the manifest still holds the first round's two
     * lines and the newest line for the pcap still hashes the file that
     * is there. That neither failed write is listed is NOT isolated
     * here — the 8-byte limit refuses the manifest append as well — so
     * test_export_failed_22000_append_is_not_listed carries that claim. */
    int bad = -1;
    ASSERT_EQ(mf_read_dir(g_perm_dir, ml, 8, &bad), 2);
    ASSERT_EQ(bad, 0);
    char hex[65];
    const mf_line_t *hl = mf_find(ml, 2, HS_PCAP);
    ASSERT(hl != NULL);
    ASSERT_EQ(mf_hash_path(pcap, hex, NULL), 0);
    if (hl) ASSERT_STR(hl->sha256, hex);
    perm_cleanup();
}

/* #92 slice 3: a failed eapol.22000 append is not listed. Isolated from
 * the manifest's own write by sizing RLIMIT_FSIZE between the two: the
 * hashcat file is grown past 1 KiB first and the manifest session is
 * restarted, so the limit refuses the 22000 append (it lands past the
 * limit) and admits the new manifest's first line (it starts at 0).
 * test_export_write_failure_visible cannot show this — its 8-byte limit
 * refuses the manifest append too, so the gate on `bad` was green there
 * with or without it. Seen red with that gate removed. */
static void test_export_failed_22000_append_is_not_listed(void) {
    perm_setup();
    evidence_manifest_reset();
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    char p22[160];
    perm_path(p22, sizeof(p22), "eapol.22000");
    for (int i = 0; i < 64 && size_of(p22) < 1024; i++) {
        eapol_clear();
        drive_pmkid();
    }
    long before = size_of(p22);
    ASSERT_GE(before, 1024L);
    /* A fresh, empty manifest, and the growing session's set aside so
     * the one read below is the new session's. */
    evidence_manifest_reset();
    char old_m[200], old_p[400];
    ASSERT_EQ(mf_count(g_perm_dir, old_m, sizeof(old_m)), 1);
    snprintf(old_p, sizeof(old_p), "%s/%s", g_perm_dir, old_m);
    ASSERT_EQ(unlink(old_p), 0);
    int fails = eapol_export_failures();

    struct rlimit old, lim;
    getrlimit(RLIMIT_FSIZE, &old);
    lim = old;
    lim.rlim_cur = (rlim_t)before;
    void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);
    eapol_clear();
    setrlimit(RLIMIT_FSIZE, &lim);
    drive_pmkid();
    setrlimit(RLIMIT_FSIZE, &old);
    signal(SIGXFSZ, prev);

    ASSERT_EQ(size_of(p22), before);          /* rolled back */
    ASSERT_GT(eapol_export_failures(), fails);
    /* The handshake pcap is small enough to commit under the limit and
     * is listed; the refused append is not. */
    static mf_line_t l[8];
    int bad = -1;
    int n = mf_read_dir(g_perm_dir, l, 8, &bad);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(bad, 0);
    ASSERT(mf_find(l, n < 0 ? 0 : n, "eapol.22000") == NULL);
    ASSERT(mf_find(l, n < 0 ? 0 : n, HS_PCAP) != NULL);
    perm_cleanup();
}

/* #92 slice 3: a manifest failure on a handshake sink is this sink's
 * failure — eapol_export_failures(), behind storage_eapol_failures and
 * !persist — and leaves the file it would have described in place. The
 * first record of a PMKID frame is the 22000 append, so the armed fault
 * lands on it; the handshake pcap after it is still listed. Seen red
 * with the sfile_fail() in manifest_settle() removed. */
static void test_export_manifest_failure_counted_on_eapol(void) {
    perm_setup();
    evidence_manifest_reset();
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    int fails = eapol_export_failures();
    evidence_manifest_test_fail_next();
    drive_pmkid();
    ASSERT_EQ(eapol_export_failures(), fails + 1);
    ASSERT(strstr(eapol_export_error(), "manifest") != NULL);
    char p22[160];
    perm_path(p22, sizeof(p22), "eapol.22000");
    ASSERT_GT(size_of(p22), 0L);                /* the append stands */
    static mf_line_t l[8];
    int bad = -1, tail = -1;
    char mname[200], mpath[400];
    ASSERT_EQ(mf_count(g_perm_dir, mname, sizeof(mname)), 1);
    snprintf(mpath, sizeof(mpath), "%s/%s", g_perm_dir, mname);
    ASSERT_EQ(mf_read_path(mpath, l, 8, &bad, &tail), 1);
    ASSERT_EQ(bad, 0);
    ASSERT_EQ(tail, 0);                          /* no half line */
    ASSERT_STR(l[0].file, HS_PCAP);
    ASSERT_EQ(l[0].seq, 1LL);
    perm_cleanup();
}

/* #92 slice 3: a handshake pcap that failed to rename into place is not
 * listed. The previous capture is still at the name, so without the
 * early return a line would hash it as if this capture had committed.
 * Seen red with that return removed (a third handshake_pcap line). */
static void test_export_failed_handshake_rename_is_not_listed(void) {
    perm_setup();
    evidence_manifest_reset();
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    drive_pmkid();
    static mf_line_t l[8];
    ASSERT_EQ(mf_read_dir(g_perm_dir, l, 8, NULL), 2);
    int fails = eapol_export_failures();

    eapol_clear();
    eapol_test_fail_handshake_rename(1);
    drive_pmkid();
    ASSERT_EQ(eapol_export_failures(), fails + 1);
    ASSERT(strstr(eapol_export_error(), "rename failed") != NULL);
    int bad = -1;
    int n = mf_read_dir(g_perm_dir, l, 8, &bad);
    ASSERT_EQ(n, 3);                             /* + the 22000 append */
    ASSERT_EQ(bad, 0);
    int hs = 0;
    for (int i = 0; i < (n < 0 ? 0 : n); i++)
        hs += strcmp(l[i].file, HS_PCAP) == 0;
    ASSERT_EQ(hs, 1);
    ASSERT_STR(l[2].file, "eapol.22000");
    eapol_test_fail_handshake_rename(0);
    perm_cleanup();
}

/* #92 slice 3: both handshake sinks list every committed file in the
 * directory's session manifest, marked reconstructed — the pcap is
 * M1..M4 in message order, the 22000 lines are derived — with a hash
 * that matches the file as it is on disk. eapol.22000 appends, so its
 * newest line hashes the whole file after the newest append; the
 * per-handshake pcap is replaced, so its newest line is the one that
 * describes what is there. */
static void test_export_manifest_lists_both_handshake_sinks(void) {
    perm_setup();
    evidence_manifest_reset();
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    drive_pmkid();
    static mf_line_t l[8];
    int bad = -1;
    ASSERT_EQ(mf_read_dir(g_perm_dir, l, 8, &bad), 2);
    ASSERT_EQ(bad, 0);
    char p22[160], ppc[160], hex[65], sys[65];
    long long sz = -1;
    perm_path(p22, sizeof(p22), "eapol.22000");
    perm_path(ppc, sizeof(ppc), HS_PCAP);

    const mf_line_t *a = mf_find(l, 2, "eapol.22000");
    const mf_line_t *b = mf_find(l, 2, HS_PCAP);
    ASSERT(a != NULL);
    ASSERT(b != NULL);
    if (!a || !b) { perm_cleanup(); return; }
    ASSERT_STR(a->sink, "hashcat_22000");
    ASSERT_EQ(a->reconstructed, 1);
    ASSERT_EQ(a->has_incident, 0);
    ASSERT_EQ(mf_hash_path(p22, hex, &sz), 0);
    ASSERT_STR(a->sha256, hex);
    ASSERT_EQ(a->size, sz);
    if (mf_sha256sum(p22, sys)) ASSERT_STR(a->sha256, sys);
    ASSERT_STR(b->sink, "handshake_pcap");
    ASSERT_EQ(b->reconstructed, 1);
    ASSERT_EQ(mf_hash_path(ppc, hex, &sz), 0);
    ASSERT_STR(b->sha256, hex);
    ASSERT_EQ(b->size, sz);
    if (mf_sha256sum(ppc, sys)) ASSERT_STR(b->sha256, sys);
    long long first22 = a->size;

    eapol_clear();
    drive_pmkid();                       /* append + replace */
    ASSERT_EQ(mf_read_dir(g_perm_dir, l, 8, &bad), 4);
    ASSERT_EQ(bad, 0);
    a = mf_find(l, 4, "eapol.22000");
    b = mf_find(l, 4, HS_PCAP);
    ASSERT(a != NULL && b != NULL);
    if (!a || !b) { perm_cleanup(); return; }
    ASSERT_GT(a->size, first22);
    ASSERT_EQ(mf_hash_path(p22, hex, NULL), 0);
    ASSERT_STR(a->sha256, hex);
    ASSERT_EQ(mf_hash_path(ppc, hex, NULL), 0);
    ASSERT_STR(b->sha256, hex);
    ASSERT_EQ(l[3].seq, 4LL);
    perm_cleanup();
}

/* #92: the same failure counted above must reach a machine-readable
 * consumer too, not just stderr and the view header — via the
 * sensor_health record's storage_eapol_failures field. */
static void test_export_failure_reaches_sensor_health(void) {
    perm_setup();
    ASSERT_EQ(eapol_set_output_dir(g_perm_dir), 0);
    drive_pmkid();
    ASSERT_EQ(eapol_export_failures(), 0);

    struct rlimit old, lim;
    getrlimit(RLIMIT_FSIZE, &old);
    lim = old;
    lim.rlim_cur = 8;
    void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);
    eapol_clear();
    setrlimit(RLIMIT_FSIZE, &lim);
    drive_pmkid();
    setrlimit(RLIMIT_FSIZE, &old);
    signal(SIGXFSZ, prev);
    ASSERT_GE(eapol_export_failures(), 1);

    char jpath[TEST_TMP_MAX];
    test_tmp_path(jpath, sizeof(jpath), "sloth_eapol_sh_XXXXXX");
    int jfd = mkstemp(jpath);
    ASSERT(jfd >= 0);
    if (jfd >= 0) close(jfd);
    unlink(jpath);
    ASSERT(jsonl_open(jpath));
    sloth_state_t st; memset(&st, 0, sizeof(st));
    jsonl_emit_sensor_health(&st);
    jsonl_close();

    FILE *fp = fopen(jpath, "r");
    ASSERT(fp != NULL);
    char body[4096]; size_t n = fp ? fread(body, 1, sizeof(body) - 1, fp) : 0;
    body[n] = '\0';
    if (fp) fclose(fp);
    unlink(jpath);

    ASSERT(strstr(body, "\"storage_eapol_failures\":") != NULL);
    ASSERT(strstr(body, "\"storage_eapol_failures\":0") == NULL);
    perm_cleanup();
}

/* ── The crackable-material gate + its retention sweep, #87 ────────── *
 *
 * Owner decision 2026-09-30: writing PMKIDs / 4-way handshakes to disk
 * is behind --collect-handshakes, off by default, with a 7-day default
 * retention sweep at startup and daily.
 *
 * Two separate claims are under test and they pull in opposite
 * directions. The gate must stop every byte of crackable material from
 * reaching the filesystem, AND it must not blind the detector: the
 * events, the pairing verdict and the association evidence are what the
 * [e] view and the alert rules run on, and none of that leaves the
 * process. A gate that cost detections would be protecting nothing.
 *
 * Clocks are supplied, never read, and artifact ages are set with
 * utimensat, so the sweep's window is exercised exactly rather than by
 * waiting. */

static char g_gate_dir[TEST_TMP_MAX];

static void gate_path(char *out, size_t sz, const char *leaf) {
    snprintf(out, sz, "%s/%s", g_gate_dir, leaf);
}

static int gate_exists(const char *leaf) {
    char p[200];
    struct stat st;
    gate_path(p, sizeof(p), leaf);
    return lstat(p, &st) == 0;
}

static void gate_cleanup(void) {
    eapol_set_output_dir(NULL);
    eapol_set_collect_enabled(0);
    eapol_set_retention_days(EAPOL_DEFAULT_RETENTION_DAYS);
    chmod(g_gate_dir, 0700);        /* a test may have locked it */
    DIR *d = opendir(g_gate_dir);
    if (d) {
        struct dirent *e;
        char p[400];
        while ((e = readdir(d)) != NULL) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(p, sizeof(p), "%s/%s", g_gate_dir, e->d_name);
            unlink(p);
        }
        closedir(d);
    }
    unlink(g_gate_dir);             /* in case a test left a symlink here */
    rmdir(g_gate_dir);
    eapol_clear();
    assoc_clear();
}

/* Leaves the gate CLOSED — the shipped default. A test that wants the
 * export open says so. */
static void gate_setup(void) {
    snprintf(g_gate_dir, sizeof(g_gate_dir),
             "%s/sloth_test_eapol87g_%d", test_tmpdir(), (int)getpid());
    gate_cleanup();
}

/* A fixture artifact of the given name, created private, with its mtime
 * placed `age_days` in the past relative to `now`. */
static void gate_plant(const char *leaf, time_t now, int age_days) {
    char p[200];
    gate_path(p, sizeof(p), leaf);
    FILE *f = fopen(p, "w");
    if (f) { fputs("x", f); fclose(f); }
    chmod(p, 0600);
    struct timespec ts[2];
    ts[0].tv_sec = ts[1].tv_sec = now - (time_t)age_days * 86400;
    ts[0].tv_nsec = ts[1].tv_nsec = 0;
    utimensat(AT_FDCWD, p, ts, 0);
}

/* ── The gate ──────────────────────────────────────────────────────── */

/* Off unless asked for. The whole point of the flag is that an operator
 * who said nothing about handshakes gets no crackable material. */
static void test_collect_is_off_until_opted_in(void) {
    gate_setup();
    ASSERT_EQ(eapol_collect_enabled(), 0);
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_collect_enabled(), 1);
    gate_cleanup();
    ASSERT_EQ(eapol_collect_enabled(), 0);
}

/* An export directory is refused while the gate is closed, and not even
 * created: a 0700 directory named for handshake exports reads as "they
 * are being collected here", which would be a lie. */
static void test_gate_closed_refuses_the_export_dir(void) {
    gate_setup();
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), -1);
    ASSERT(strstr(eapol_export_error(), "--collect-handshakes") != NULL);
    struct stat st;
    ASSERT_EQ(lstat(g_gate_dir, &st), -1);        /* never created */
    gate_cleanup();
}

/* Gate closed: a complete, correctly-paired handshake writes nothing —
 * no .22000 line, no per-handshake pcap, no directory at all. */
static void test_gate_closed_writes_no_crackable_material(void) {
    gate_setup();
    mkdir(g_gate_dir, 0700);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), -1);
    ASSERT_EQ(feed_m1(7, ANONCE, PMKID, T0), 1);
    ASSERT_EQ(feed_m2(7, SNONCE, T0 + 1), 1);
    ASSERT_EQ(dir_entries(g_gate_dir), 0);
    ASSERT(!gate_exists("eapol.22000"));
    ASSERT(!gate_exists(HS_PCAP));
    gate_cleanup();
}

/* ...and the detector is untouched by that. The pairing verdict, the
 * PMKID, the PTK generation counter the FragAttacks rule reads and the
 * M3 association evidence all behave exactly as with the gate open,
 * because none of them leaves the process. */
static void test_gate_closed_still_detects_the_handshake(void) {
    gate_setup();
    ASSERT_EQ(feed_m1(7, ANONCE, PMKID, T0), 1);
    ASSERT_EQ(feed_m2(7, SNONCE, T0 + 1), 1);
    static sloth_state_t s;
    snap(&s);
    ASSERT_EQ(s.eapol_count, 2);
    ASSERT_EQ(s.eapol_events[0].handshake_complete, 1);
    ASSERT_EQ(s.eapol_events[0].replay_counter_ok, 1);
    ASSERT_EQ(s.eapol_events[0].handshake_progress, 2);
    ASSERT_EQ(s.eapol_events[1].has_pmkid, 1);
    const uint8_t bssid[6] = BSSID, sta[6] = STA;
    ASSERT_EQ(eapol_key_generation(bssid, sta), 0);
    ASSERT_EQ(feed_m3(8, ANONCE_B, T0 + 2), 1);
    snap(&s);
    ASSERT_EQ(s.eapol_events[0].assoc_evidence, 1);
    ASSERT_EQ(eapol_key_generation(bssid, sta), 1);
    ASSERT_EQ(eapol_export_failures(), 0);   /* refusals, not failures */
    gate_cleanup();
}

/* Gate open: the same handshake exports exactly as it did before the
 * gate existed. The guard is the opt-in, not a new code path. */
static void test_gate_open_exports_as_before(void) {
    gate_setup();
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);
    ASSERT_EQ(feed_m1(7, ANONCE, PMKID, T0), 1);
    ASSERT_EQ(feed_m2(7, SNONCE, T0 + 1), 1);
    ASSERT(gate_exists("eapol.22000"));
    ASSERT(gate_exists(HS_PCAP));
    char p[200], body[4096];
    gate_path(p, sizeof(p), "eapol.22000");
    ASSERT_GT(slurp_file(p, body, sizeof(body)), 0);
    ASSERT(strstr(body, "WPA*01*") != NULL);   /* the PMKID line */
    ASSERT(strstr(body, "WPA*02*") != NULL);   /* the M1+M2 line  */
    ASSERT_EQ(eapol_export_failures(), 0);
    gate_cleanup();
}

/* Closing the gate mid-run drops the pinned directory with it, so the
 * validated descriptor cannot outlive permission to write through it. */
static void test_closing_the_gate_stops_further_writes(void) {
    gate_setup();
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);
    ASSERT_EQ(feed_m1(7, ANONCE, PMKID, T0), 1);
    char p[200];
    gate_path(p, sizeof(p), "eapol.22000");
    long before = size_of(p);
    ASSERT_GT(before, 0);

    eapol_set_collect_enabled(0);
    eapol_clear();
    ASSERT_EQ(feed_m1(9, ANONCE_B, PMKID, T0 + 100), 1);
    ASSERT_EQ(size_of(p), before);
    ASSERT_EQ(eapol_export_failures(), 0);
    gate_cleanup();
}

/* ── Retention ─────────────────────────────────────────────────────── */

static void test_retention_defaults_to_seven_days(void) {
    gate_setup();
    ASSERT_EQ(eapol_retention_days(), EAPOL_DEFAULT_RETENTION_DAYS);
    ASSERT_EQ(eapol_retention_days(), 7);
    gate_cleanup();
}

/* A bad value is rejected and changes nothing — not coerced to the
 * default, which would turn a typo into a window the operator believes
 * is something else. */
static void test_retention_rejects_a_bad_value(void) {
    gate_setup();
    ASSERT_EQ(eapol_set_retention_days(14), 0);
    ASSERT_EQ(eapol_set_retention_days(-1), -1);
    ASSERT_EQ(eapol_retention_days(), 14);
    ASSERT_EQ(eapol_set_retention_days(-100000), -1);
    ASSERT_EQ(eapol_retention_days(), 14);
    ASSERT_EQ(eapol_set_retention_days(EAPOL_MAX_RETENTION_DAYS + 1), -1);
    ASSERT_EQ(eapol_retention_days(), 14);
    ASSERT_EQ(eapol_set_retention_days(0), 0);          /* keep forever */
    ASSERT_EQ(eapol_retention_days(), 0);
    ASSERT_EQ(eapol_set_retention_days(EAPOL_MAX_RETENTION_DAYS), 0);
    gate_cleanup();
}

/* The sweep deletes past the window and keeps inside it, per artifact.
 * The boundary is "last written before now - window", so an artifact
 * exactly at the edge is still inside. */
static void test_sweep_deletes_past_the_window_and_keeps_inside(void) {
    gate_setup();
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);
    ASSERT_EQ(eapol_set_retention_days(7), 0);
    time_t now = T0 + 400 * 86400;        /* far enough from the epoch */

    gate_plant("eapol.22000",                        now, 8);
    gate_plant("aabbccddeeff_112233445566.pcap",     now, 30);
    gate_plant(".aabbccddeeff_112233445566.pcap.tmp", now, 9);
    gate_plant("001122334455_665544332211.pcap",     now, 6);
    gate_plant("0a0b0c0d0e0f_f0e0d0c0b0a0.pcap",     now, 7);   /* edge */

    ASSERT_EQ(eapol_sweep(now), 3);
    ASSERT(!gate_exists("eapol.22000"));
    ASSERT(!gate_exists("aabbccddeeff_112233445566.pcap"));
    ASSERT(!gate_exists(".aabbccddeeff_112233445566.pcap.tmp"));
    ASSERT(gate_exists("001122334455_665544332211.pcap"));
    ASSERT(gate_exists("0a0b0c0d0e0f_f0e0d0c0b0a0.pcap"));
    ASSERT_EQ(eapol_export_failures(), 0);
    gate_cleanup();
}

/* 0 = keep forever: the sweep becomes a no-op, however old the
 * artifacts are. */
static void test_sweep_disabled_at_zero_days(void) {
    gate_setup();
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);
    ASSERT_EQ(eapol_set_retention_days(0), 0);
    time_t now = T0 + 400 * 86400;
    gate_plant("eapol.22000", now, 4000);
    gate_plant("aabbccddeeff_112233445566.pcap", now, 4000);

    ASSERT_EQ(eapol_sweep(now), 0);
    ASSERT(gate_exists("eapol.22000"));
    ASSERT(gate_exists("aabbccddeeff_112233445566.pcap"));
    ASSERT_EQ(eapol_export_failures(), 0);
    gate_cleanup();
}

/* The sweep deletes sloth's artifacts, not the directory's contents. An
 * operator file that happens to share the directory is older than the
 * window and stays. */
static void test_sweep_leaves_files_it_did_not_write(void) {
    gate_setup();
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);
    ASSERT_EQ(eapol_set_retention_days(7), 0);
    time_t now = T0 + 400 * 86400;
    gate_plant("notes.txt",                      now, 90);
    gate_plant("eapol.22000.keep",               now, 90);
    gate_plant("aabbccddeeff_112233445566.pcap", now, 90);

    ASSERT_EQ(eapol_sweep(now), 1);
    ASSERT(gate_exists("notes.txt"));
    ASSERT(gate_exists("eapol.22000.keep"));
    ASSERT(!gate_exists("aabbccddeeff_112233445566.pcap"));
    gate_cleanup();
}

/* A symlink planted at an artifact name is never followed — its target
 * survives, the link survives — and it is reported, not skipped
 * silently: in a directory only sloth writes, it is either operator
 * error or an attempt to steer a deletion, and both deserve a line. */
static void test_sweep_reports_a_symlink_and_follows_nothing(void) {
    gate_setup();
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);
    ASSERT_EQ(eapol_set_retention_days(7), 0);
    time_t now = T0 + 400 * 86400;

    char victim[140], link[200];
    snprintf(victim, sizeof(victim), "%s_victim", g_gate_dir);
    unlink(victim);
    FILE *f = fopen(victim, "w");
    if (f) { fputs("secret", f); fclose(f); }
    gate_path(link, sizeof(link), "aabbccddeeff_112233445566.pcap");
    ASSERT_EQ(symlink(victim, link), 0);
    /* Backdate the LINK itself, not its target. */
    struct timespec ts[2];
    ts[0].tv_sec = ts[1].tv_sec = now - 90 * 86400;
    ts[0].tv_nsec = ts[1].tv_nsec = 0;
    ASSERT_EQ(utimensat(AT_FDCWD, link, ts, AT_SYMLINK_NOFOLLOW), 0);

    ASSERT_EQ(eapol_sweep(now), 0);
    ASSERT(gate_exists("aabbccddeeff_112233445566.pcap"));   /* left alone */
    struct stat st;
    ASSERT_EQ(lstat(victim, &st), 0);                        /* not followed */
    ASSERT_EQ((long)st.st_size, 6L);
    ASSERT_GE(eapol_export_failures(), 1);
    ASSERT(strstr(eapol_export_error(), "not a regular file") != NULL);
    ASSERT(strstr(eapol_export_error(), "nothing was followed") != NULL);
    unlink(victim);
    gate_cleanup();
}

/* A delete that fails is counted and its reason kept — the operator is
 * told the window is not being honoured rather than left believing it
 * is. Provoked by dropping write permission on the export directory
 * after the descriptor was pinned. */
static void test_sweep_reports_a_failed_delete(void) {
    gate_setup();
    if (geteuid() == 0) {
        /* root ignores the directory's write bit, so this cannot be
         * provoked that way here — the symlink case above already
         * covers "reported, not swallowed" for any uid. This still has
         * to execute an assertion rather than return silently (#114):
         * a zero-assertion skip and a real pass are indistinguishable
         * from the runner's summary line alone, and this sandbox (like
         * CI's default runner) builds and tests as root, so this path
         * is not a corner case here — it is every run. */
        ASSERT_EQ(geteuid(), 0);
        gate_cleanup();
        return;
    }
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);
    ASSERT_EQ(eapol_set_retention_days(7), 0);
    time_t now = T0 + 400 * 86400;
    gate_plant("aabbccddeeff_112233445566.pcap", now, 90);
    ASSERT_EQ(chmod(g_gate_dir, 0500), 0);

    ASSERT_EQ(eapol_sweep(now), 0);
    ASSERT(gate_exists("aabbccddeeff_112233445566.pcap"));
    ASSERT_GE(eapol_export_failures(), 1);
    ASSERT(strstr(eapol_export_error(), "retention window") != NULL);
    /* ...and it reaches the view header, not only stderr. */
    static sloth_state_t s;
    snap(&s);
    ASSERT_GE(s.eapol_export_failures, 1);
    ASSERT(strstr(s.eapol_export_err, "retention window") != NULL);
    ASSERT_EQ(chmod(g_gate_dir, 0700), 0);
    gate_cleanup();
}

/* Scheduling: the first eapol_maintain() is the startup sweep, a second
 * one the same day does nothing, and the next day sweeps again. */
static void test_maintain_sweeps_at_startup_then_daily(void) {
    gate_setup();
    eapol_set_collect_enabled(1);
    ASSERT_EQ(eapol_set_output_dir(g_gate_dir), 0);   /* resets the clock */
    ASSERT_EQ(eapol_set_retention_days(7), 0);
    time_t now = T0 + 400 * 86400;

    gate_plant("aabbccddeeff_112233445566.pcap", now, 90);
    eapol_maintain(now);                               /* startup sweep */
    ASSERT(!gate_exists("aabbccddeeff_112233445566.pcap"));

    /* Same day: not due, so a newly-aged artifact survives. */
    gate_plant("001122334455_665544332211.pcap", now, 90);
    eapol_maintain(now + EAPOL_SWEEP_INTERVAL_S - 1);
    ASSERT(gate_exists("001122334455_665544332211.pcap"));

    /* A day on: due again. */
    eapol_maintain(now + EAPOL_SWEEP_INTERVAL_S);
    ASSERT(!gate_exists("001122334455_665544332211.pcap"));
    ASSERT_EQ(eapol_export_failures(), 0);
    gate_cleanup();
}

/* With no export directory there is nothing to sweep, and asking is not
 * an error — the poll loop calls eapol_maintain() unconditionally. */
static void test_maintain_is_inert_without_an_export_dir(void) {
    gate_setup();
    ASSERT_EQ(eapol_sweep(T0 + 400 * 86400), 0);
    eapol_maintain(T0 + 400 * 86400);
    ASSERT_EQ(eapol_export_failures(), 0);
    gate_cleanup();
}

/* #110: the in-flight handshake table is STAB_OLDEST with a tally
 * (evict_eapol_pending). One M3 per (BSSID, STA) pair creates its row;
 * the PTK generation that M3 records is the observable a pair loses
 * when it is evicted. 64 is MAX_PENDING, private to eapol_log.c. */
static int m3_for_pair(const uint8_t *bssid, const uint8_t *sta, time_t now) {
    uint8_t eapol[128];
    uint16_t ki = (1 << 8) | (1 << 7) | (1 << 6) | (1 << 3) | 0x02;
    int en = build_eapol_key(eapol, ki, ANONCE, M2_MIC, NULL);
    uint8_t frame[256];
    fb_t b; fb_init(&b, frame, (int)sizeof(frame));
    fb_hdr_t h; memset(&h, 0, sizeof(h));
    h.type = 2; h.subtype = 0; h.flags = FB_FROMDS;
    h.a1 = sta; h.a2 = bssid; h.a3 = bssid;     /* Table 9-26, FromDS */
    fb_dot11_hdr(&b, &h);
    fb_llc_snap(&b, 0x888E);
    fb_bytes(&b, eapol, en);
    if (!fb_ok(&b)) return -1;
    return eapol_observe_dot11(frame, b.len, -50, 6, now, 0);
}

static void test_pending_table_full_evicts_oldest_and_tallies(void) {
    eapol_clear();
    sh_evict_reset();
    uint8_t bssid[6] = {0x02, 0x55, 0x00, 0x00, 0x00, 0x01};
    uint8_t sta[6]   = {0x02, 0x66, 0x00, 0x00, 0x00, 0x00};
    for (int i = 0; i < 64; i++) {
        sta[5] = (uint8_t)i;
        ASSERT_EQ(m3_for_pair(bssid, sta, 1000 + i), 1);
    }
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_EAPOL_PENDING), 0);
    uint8_t fresh[6] = {0x02, 0x66, 0x00, 0x00, 0x00, 0xfe};
    ASSERT_EQ(m3_for_pair(bssid, fresh, 5000), 1);
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_EAPOL_PENDING), 1);
    ASSERT_EQ(eapol_key_generation(bssid, fresh), 1);
    sta[5] = 0x00;                               /* the least recently heard */
    ASSERT_EQ(eapol_key_generation(bssid, sta), 0);
    sta[5] = 0x01;
    ASSERT_EQ(eapol_key_generation(bssid, sta), 1);
    eapol_clear();
}

void run_eapol_log_tests(void) {
    TEST_SUITE("eapol_log");
    RUN_TEST(test_non_eapol_data_frame_ignored);
    RUN_TEST(test_m1_with_pmkid_extracted);
    RUN_TEST(test_m1_overrunning_kde_is_tallied);
    RUN_TEST(test_m1_qos_with_htc_is_recorded);
    RUN_TEST(test_m1_non_qos_strictly_ordered_is_recorded);
    RUN_TEST(test_m2_uplink_roles_come_from_the_view);
    RUN_TEST(test_m1_without_pmkid);
    RUN_TEST(test_full_handshake_m1_then_m2);
    RUN_TEST(test_m2_without_m1_is_not_complete);
    RUN_TEST(test_clear_resets_state);
    RUN_TEST(test_pmkid_emits_pcap_when_eapol_dir_set);
    RUN_TEST(test_eapol_tainted_bssid_emits_provenance_comment);
    RUN_TEST(test_eapol_clean_bssid_no_provenance_comment);

    TEST_SUITE("eapol_log: PTK generation, CVE-2020-24587 (#75 slice 4)");
    RUN_TEST(test_generation_zero_for_unknown_pair);
    RUN_TEST(test_generation_bumps_on_first_m3);
    RUN_TEST(test_m3_association_takes_the_frame_band);
    RUN_TEST(test_generation_bumps_on_first_m3_even_with_a_zero_anonce);
    RUN_TEST(test_generation_ignores_a_retransmitted_m3);
    RUN_TEST(test_generation_bumps_on_a_new_anonce);
    RUN_TEST(test_generation_is_per_pair);
    RUN_TEST(test_generation_cleared);
    RUN_TEST(test_generation_not_bumped_by_m1_or_m2);

    TEST_SUITE("eapol_log: EAPOL-Key bounds (#83)");
    RUN_TEST(test_key_lengths_0_to_100_truncated_capture);
    RUN_TEST(test_key_lengths_0_to_100_consistent_short_body);
    RUN_TEST(test_key_exact_99_byte_header_parses);
    RUN_TEST(test_key_declared_body_exceeds_capture_rejected);
    RUN_TEST(test_key_declared_body_short_of_header_rejected);
    RUN_TEST(test_key_data_len_exceeds_declared_body_rejected);
    RUN_TEST(test_key_data_beyond_declared_body_not_parsed);
    RUN_TEST(test_key_data_len_short_of_body_tolerated);
    RUN_TEST(test_kde_len_overrun_extracts_nothing);
    RUN_TEST(test_key_trailing_bytes_not_exported);
    RUN_TEST(test_key_reject_counts_scoped_and_cleared);

    TEST_SUITE("eapol_log: attempt pairing + 22000 message pair (#97)");
    RUN_TEST(test_message_pair_byte_follows_hashcat_table);
    RUN_TEST(test_m1_m2_export_is_labelled_challenge_pair);
    RUN_TEST(test_stale_m1_does_not_pair_with_a_later_m2);
    RUN_TEST(test_m2_at_the_window_edge_still_pairs);
    RUN_TEST(test_mismatched_replay_counters_do_not_pair);
    RUN_TEST(test_retransmitted_m1_continues_the_attempt);
    RUN_TEST(test_retransmitted_m1_keeps_the_attempt_alive);
    RUN_TEST(test_a_retransmitted_m1_still_expires);
    RUN_TEST(test_a_new_m1_discards_an_earlier_orphan_m2);
    RUN_TEST(test_a_new_m1_discards_the_previous_pmkid);
    RUN_TEST(test_two_consecutive_attempts_export_once_each);
    RUN_TEST(test_retransmitted_m2_exports_once);
    RUN_TEST(test_m1_m2_is_not_association_evidence);
    RUN_TEST(test_m3_is_association_evidence);
    RUN_TEST(test_m4_alone_is_not_association_evidence);
    RUN_TEST(test_progress_advances_with_the_replay_counters);
    RUN_TEST(test_m3_with_a_foreign_replay_counter_does_not_advance);
    RUN_TEST(test_direction_mismatched_frames_are_inert);

    TEST_SUITE("eapol_log: handshake pcap capture timestamps (#92)");
    RUN_TEST(test_handshake_pcap_records_carry_capture_timestamps);
    RUN_TEST(test_handshake_pcap_out_of_range_usec_stored_as_zero);
    RUN_TEST(test_handshake_pcap_new_attempt_carries_its_own_times);

    TEST_SUITE("eapol_log: handshake pcap record lengths (#92)");
    RUN_TEST(test_handshake_pcap_long_frame_carries_the_wire_length);
    RUN_TEST(test_handshake_pcap_short_frames_report_equal_lengths);
    RUN_TEST(test_handshake_pcap_at_the_cap_is_not_marked_truncated);
    RUN_TEST(test_handshake_pcap_one_byte_over_the_cap_is_truncated);
    RUN_TEST(test_handshake_pcap_second_attempt_reports_its_own_lengths);

    /* #87 export permissions + failure reporting */
    RUN_TEST(test_export_private_under_permissive_umask);
    RUN_TEST(test_export_refuses_permissive_existing_dir);
    RUN_TEST(test_export_refuses_symlinked_dir);
    RUN_TEST(test_export_dir_creation_failure_reported);
    RUN_TEST(test_export_refuses_permissive_existing_22000);
    RUN_TEST(test_export_refuses_symlinked_22000);
    RUN_TEST(test_export_pcap_replace_does_not_follow_symlink);
    RUN_TEST(test_export_manifest_lists_both_handshake_sinks);
    RUN_TEST(test_export_failed_22000_append_is_not_listed);
    RUN_TEST(test_export_manifest_failure_counted_on_eapol);
    RUN_TEST(test_export_failed_handshake_rename_is_not_listed);
    RUN_TEST(test_export_write_failure_visible);
    RUN_TEST(test_export_failure_reaches_sensor_health);

    TEST_SUITE("eapol_log: crackable-material gate + retention (#87)");
    RUN_TEST(test_collect_is_off_until_opted_in);
    RUN_TEST(test_gate_closed_refuses_the_export_dir);
    RUN_TEST(test_gate_closed_writes_no_crackable_material);
    RUN_TEST(test_gate_closed_still_detects_the_handshake);
    RUN_TEST(test_gate_open_exports_as_before);
    RUN_TEST(test_closing_the_gate_stops_further_writes);
    RUN_TEST(test_retention_defaults_to_seven_days);
    RUN_TEST(test_retention_rejects_a_bad_value);
    RUN_TEST(test_sweep_deletes_past_the_window_and_keeps_inside);
    RUN_TEST(test_sweep_disabled_at_zero_days);
    RUN_TEST(test_sweep_leaves_files_it_did_not_write);
    RUN_TEST(test_sweep_reports_a_symlink_and_follows_nothing);
    RUN_TEST(test_sweep_reports_a_failed_delete);
    RUN_TEST(test_maintain_sweeps_at_startup_then_daily);
    RUN_TEST(test_maintain_is_inert_without_an_export_dir);
    RUN_TEST(test_pending_table_full_evicts_oldest_and_tallies);
}
