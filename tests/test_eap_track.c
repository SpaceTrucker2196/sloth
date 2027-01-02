#include "runner.h"
#include "sloth.h"
#include "eap_track.h"
#include "eap_parse.h"
#include "sensor_health.h"
#include "jsonl.h"
#include "tmp_dir.h"
#include <string.h>
#include <unistd.h>

static const uint8_t BSSID[6] = {0xde,0xad,0xbe,0xef,0x00,0x01};
static const uint8_t STA[6]   = {0x12,0x22,0x33,0x44,0x55,0x66};

/* Build an EAP Request offering method `type`. */
static int req(uint8_t *f, int type) {
    f[0] = 0x01; f[1] = 0x01; f[2] = 0x00; f[3] = 0x05; f[4] = (uint8_t)type;
    return 5;
}

/* Build an EAP Response/Identity carrying `user`. */
static int resp_id(uint8_t *f, const char *user) {
    int ul = (int)strlen(user);
    f[0] = 0x02; f[1] = 0x02; f[2] = 0x00; f[3] = (uint8_t)(5 + ul);
    f[4] = EAP_TYPE_IDENTITY;
    memcpy(f + 5, user, (size_t)ul);
    return 5 + ul;
}

static void test_weak_method_recorded(void) {
    eap_track_clear();
    uint8_t f[16];
    int n = req(f, EAP_TYPE_MD5);
    eap_track_observe(BSSID, STA, 1, f, n, 1000);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius_count, 1);
    ASSERT_EQ(s.rogue_radius[0].weak_method, 1);
    ASSERT(s.rogue_radius[0].eap_types_seen & (1u << EAP_TYPE_MD5));
}

static void test_strong_method_not_weak(void) {
    eap_track_clear();
    uint8_t f[16];
    eap_track_observe(BSSID, STA, 1, f, req(f, EAP_TYPE_PEAP), 1000);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius_count, 1);
    ASSERT_EQ(s.rogue_radius[0].weak_method, 0);
}

static void test_real_identity_leak_counted(void) {
    eap_track_clear();
    uint8_t f[80];
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "alice@corp.example"), 1000);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].identity_leaks, 1);
    ASSERT_STR(s.rogue_radius[0].last_identity, "alice@corp.example");
}

static void test_anonymous_identity_not_leak(void) {
    eap_track_clear();
    uint8_t f[80];
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "anonymous@corp.example"), 1000);
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "@corp.example"), 1001);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].identity_leaks, 0);
}

static void test_per_bssid_separation(void) {
    eap_track_clear();
    uint8_t other[6] = {0xde,0xad,0xbe,0xef,0x00,0x02};
    uint8_t f[16];
    eap_track_observe(BSSID, STA, 1, f, req(f, EAP_TYPE_MD5),  1000);
    eap_track_observe(other, STA, 1, f, req(f, EAP_TYPE_PEAP), 1000);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius_count, 2);
}


/* ── CVE-2023-52160: TLS-in-EAP with no server cert (#65) ─── */

/* Build an EAP-Request of a TLS-based method carrying `tls_len` bytes
 * of TLS record data. Flags octet is 0 (no length, no fragment). */
static int tls_req(uint8_t *f, int type, const uint8_t *tls, int tls_len) {
    f[0] = 0x01; f[1] = 0x03;
    f[2] = 0x00; f[3] = (uint8_t)(6 + tls_len);
    f[4] = (uint8_t)type;
    f[5] = 0x00;                      /* flags */
    if (tls_len > 0) memcpy(f + 6, tls, (size_t)tls_len);
    return 6 + tls_len;
}

static int eap_success(uint8_t *f) {
    f[0] = 0x03; f[1] = 0x04; f[2] = 0x00; f[3] = 0x04;
    return 4;
}

/* One TLS handshake record holding the given handshake message types,
 * each with a 4-byte body so the length walk has something to skip. */
static int tls_record(uint8_t *b, const uint8_t *hs_types, int n) {
    int body = n * (4 + 4);
    b[0] = 22;                              /* ContentType: Handshake */
    b[1] = 0x03; b[2] = 0x03;               /* TLS 1.2 */
    b[3] = (uint8_t)(body >> 8); b[4] = (uint8_t)(body & 0xff);
    int o = 5;
    for (int i = 0; i < n; i++) {
        b[o++] = hs_types[i];
        b[o++] = 0x00; b[o++] = 0x00; b[o++] = 0x04;   /* body length 4 */
        b[o++] = 0xaa; b[o++] = 0xbb; b[o++] = 0xcc; b[o++] = 0xdd;
    }
    return o;
}

/* One TLS Handshake record whose body is a ServerHello (4-byte dummy
 * body, same shape as tls_record()'s) followed by one Certificate
 * message (handshake type 11) carrying `n_certs` chained entries. */
static int tls_cert_record(uint8_t *b, int with_server_hello,
                           const uint8_t *const *certs,
                           const int *cert_lens, int n_certs) {
    int list_len = 0;
    for (int i = 0; i < n_certs; i++) list_len += 3 + cert_lens[i];
    int cert_hs_body = 3 + list_len;
    int sh_block      = with_server_hello ? 4 + 4 : 0;   /* hs hdr + body */
    int body          = sh_block + 4 + cert_hs_body;

    int o = 0;
    b[o++] = 22; b[o++] = 0x03; b[o++] = 0x03;
    b[o++] = (uint8_t)(body >> 8); b[o++] = (uint8_t)(body & 0xff);
    if (with_server_hello) {
        b[o++] = 2; b[o++] = 0x00; b[o++] = 0x00; b[o++] = 0x04;
        b[o++] = 0xaa; b[o++] = 0xbb; b[o++] = 0xcc; b[o++] = 0xdd;
    }
    b[o++] = 11;   /* Certificate */
    b[o++] = (uint8_t)(cert_hs_body >> 16);
    b[o++] = (uint8_t)(cert_hs_body >> 8);
    b[o++] = (uint8_t)(cert_hs_body & 0xff);
    b[o++] = (uint8_t)(list_len >> 16);
    b[o++] = (uint8_t)(list_len >> 8);
    b[o++] = (uint8_t)(list_len & 0xff);
    for (int i = 0; i < n_certs; i++) {
        int cl = cert_lens[i];
        b[o++] = (uint8_t)(cl >> 16);
        b[o++] = (uint8_t)(cl >> 8);
        b[o++] = (uint8_t)(cl & 0xff);
        memcpy(b + o, certs[i], (size_t)cl);
        o += cl;
    }
    return o;
}

/* Same record shape, but the handshake-length, certificate_list-length
 * and leaf-entry-length fields are each given explicitly rather than
 * derived from what is actually written -- for exercising the three
 * bounds checks with a field that lies about the bytes present. */
static int tls_cert_record_raw(uint8_t *b, int hlen_field,
                               int list_len_field, int cert_len_field,
                               const uint8_t *cert, int cert_bytes_n) {
    int written      = 3 + 3 + cert_bytes_n;   /* list_len + entry hdr + cert */
    int body         = 4 + written;
    int o = 0;
    b[o++] = 22; b[o++] = 0x03; b[o++] = 0x03;
    b[o++] = (uint8_t)(body >> 8); b[o++] = (uint8_t)(body & 0xff);
    b[o++] = 11;
    b[o++] = (uint8_t)(hlen_field >> 16);
    b[o++] = (uint8_t)(hlen_field >> 8);
    b[o++] = (uint8_t)(hlen_field & 0xff);
    b[o++] = (uint8_t)(list_len_field >> 16);
    b[o++] = (uint8_t)(list_len_field >> 8);
    b[o++] = (uint8_t)(list_len_field & 0xff);
    b[o++] = (uint8_t)(cert_len_field >> 16);
    b[o++] = (uint8_t)(cert_len_field >> 8);
    b[o++] = (uint8_t)(cert_len_field & 0xff);
    memcpy(b + o, cert, (size_t)cert_bytes_n);
    o += cert_bytes_n;
    return o;
}

static void test_leaf_cert_extracted_from_single_entry_list(void) {
    static const uint8_t CERT[] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
    const uint8_t *certs[1] = { CERT };
    int lens[1] = { (int)sizeof CERT };
    uint8_t rec[64];
    int n = tls_cert_record(rec, 0, certs, lens, 1);

    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 1);
    ASSERT_EQ(der_len, (int)sizeof CERT);
    ASSERT_EQ(memcmp(der, CERT, sizeof CERT), 0);
}

static void test_leaf_cert_is_first_of_a_chain(void) {
    static const uint8_t LEAF[] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
    static const uint8_t INTERMEDIATE[] = { 0x11, 0x22, 0x33, 0x44 };
    const uint8_t *certs[2] = { LEAF, INTERMEDIATE };
    int lens[2] = { (int)sizeof LEAF, (int)sizeof INTERMEDIATE };
    uint8_t rec[64];
    int n = tls_cert_record(rec, 0, certs, lens, 2);

    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 1);
    ASSERT_EQ(der_len, (int)sizeof LEAF);
    ASSERT_EQ(memcmp(der, LEAF, sizeof LEAF), 0);
}

static void test_leaf_cert_found_after_a_server_hello(void) {
    static const uint8_t CERT[] = { 0x01, 0x02, 0x03 };
    const uint8_t *certs[1] = { CERT };
    int lens[1] = { (int)sizeof CERT };
    uint8_t rec[64];
    int n = tls_cert_record(rec, 1, certs, lens, 1);

    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 1);
    ASSERT_EQ(der_len, (int)sizeof CERT);
    ASSERT_EQ(memcmp(der, CERT, sizeof CERT), 0);
}

static void test_leaf_cert_absent_server_hello_only_returns_0(void) {
    uint8_t rec[32];
    uint8_t hs[1] = { 2 };   /* ServerHello only, per tls_record() */
    int n = tls_record(rec, hs, 1);

    const uint8_t *der = (const uint8_t *)1; int der_len = 99;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 0);
    ASSERT(der == NULL);
    ASSERT_EQ(der_len, 0);
}

static void test_leaf_cert_empty_list_returns_0(void) {
    uint8_t rec[32];
    int n = tls_cert_record(rec, 0, NULL, NULL, 0);

    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 0);
    ASSERT(der == NULL);
    ASSERT_EQ(der_len, 0);
}

/* The handshake header claims more bytes than the record actually
 * carries -- the chain spans past this record, which this function
 * does not reassemble. Must not read the short bytes as a (wrong)
 * complete cert. */
static void test_leaf_cert_split_across_records_returns_0(void) {
    static const uint8_t CERT[] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
    uint8_t rec[64];
    int n = tls_cert_record_raw(rec, /*hlen*/ 3 + 3 + (int)sizeof CERT + 100,
                                /*list_len*/ 3 + (int)sizeof CERT,
                                /*cert_len*/ (int)sizeof CERT,
                                CERT, (int)sizeof CERT);
    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 0);
    ASSERT(der == NULL);
}

/* certificate_list claims more bytes than the handshake message
 * actually holds. */
static void test_leaf_cert_list_longer_than_message_returns_0(void) {
    static const uint8_t CERT[] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
    uint8_t rec[64];
    int n = tls_cert_record_raw(rec, /*hlen*/ 3 + 3 + (int)sizeof CERT,
                                /*list_len*/ 3 + 50,
                                /*cert_len*/ 50,
                                CERT, (int)sizeof CERT);
    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 0);
    ASSERT(der == NULL);
}

/* The leaf entry's own cert length claims more bytes than the
 * certificate_list it sits inside. */
static void test_leaf_cert_entry_longer_than_list_returns_0(void) {
    static const uint8_t CERT[] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
    uint8_t rec[64];
    int n = tls_cert_record_raw(rec, /*hlen*/ 3 + 3 + (int)sizeof CERT,
                                /*list_len*/ 3 + (int)sizeof CERT,
                                /*cert_len*/ 50,
                                CERT, (int)sizeof CERT);
    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(rec, n, &der, &der_len), 0);
    ASSERT(der == NULL);
}

static void test_leaf_cert_non_tls_data_returns_0(void) {
    uint8_t junk[32];
    memset(junk, 0x30, sizeof junk);
    const uint8_t *der = NULL; int der_len = -1;
    ASSERT_EQ(tls_extract_leaf_cert(junk, (int)sizeof junk, &der, &der_len), 0);
}

static void test_tls_scan_finds_both_messages(void) {
    uint8_t rec[64];
    uint8_t hs[2] = { 2, 11 };            /* ServerHello, Certificate */
    int n = tls_record(rec, hs, 2);
    int sh = 0, cert = 0;
    ASSERT_EQ(tls_scan_handshake(rec, n, &sh, &cert), 1);
    ASSERT_EQ(sh, 1);
    ASSERT_EQ(cert, 1);
}

static void test_tls_scan_rejects_a_continuation_fragment(void) {
    /* Mid-certificate bytes carry no record header. Reading them as one
     * invents handshake types out of certificate data — which for this
     * detector produces a false *negative* dressed as evidence. */
    uint8_t junk[32];
    memset(junk, 0x30, sizeof(junk));     /* DER SEQUENCE bytes */
    int sh = 1, cert = 1;
    ASSERT_EQ(tls_scan_handshake(junk, (int)sizeof(junk), &sh, &cert), 0);
    ASSERT_EQ(sh, 0);
    ASSERT_EQ(cert, 0);
}

static void test_tls_scan_ignores_non_handshake_records(void) {
    uint8_t rec[16];
    rec[0] = 23;                          /* ApplicationData */
    rec[1] = 0x03; rec[2] = 0x03;
    rec[3] = 0x00; rec[4] = 0x04;
    rec[5] = 2; rec[6] = 0; rec[7] = 0; rec[8] = 0;
    int sh = 0, cert = 0;
    tls_scan_handshake(rec, 9, &sh, &cert);
    ASSERT_EQ(sh, 0);
}

static void test_peap_clean_handshake_does_not_flag(void) {
    eap_track_clear();
    uint8_t rec[64], f[128];
    uint8_t hs[2] = { 2, 11 };
    int rn = tls_record(rec, hs, 2);
    eap_track_observe(BSSID, STA, 1, f, tls_req(f, EAP_TYPE_PEAP, rec, rn), 1000);
    eap_track_observe(BSSID, STA, 1, f, eap_success(f), 1001);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius_count, 1);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 0);
}

static void test_peap_no_server_hello_flags(void) {
    /* The rogue-AP shape: PEAP started, no TLS handshake ever presented,
     * client accepted anyway. */
    eap_track_clear();
    uint8_t f[128];
    eap_track_observe(BSSID, STA, 1, f, tls_req(f, EAP_TYPE_PEAP, NULL, 0), 1000);
    eap_track_observe(BSSID, STA, 1, f, eap_success(f), 1001);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 1);
    ASSERT_EQ(s.rogue_radius[0].nocert_no_hello, 1);
    ASSERT_EQ(memcmp(s.rogue_radius[0].last_nocert_sta, STA, 6), 0);
}

static void test_peap_hello_without_certificate_flags(void) {
    eap_track_clear();
    uint8_t rec[64], f[128];
    uint8_t hs[1] = { 2 };                /* ServerHello only */
    int rn = tls_record(rec, hs, 1);
    eap_track_observe(BSSID, STA, 1, f, tls_req(f, EAP_TYPE_PEAP, rec, rn), 1000);
    eap_track_observe(BSSID, STA, 1, f, eap_success(f), 1001);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 1);
    /* A ServerHello *was* seen, so the weaker wording applies. */
    ASSERT_EQ(s.rogue_radius[0].nocert_no_hello, 0);
}

static void test_peap_certificate_from_the_client_does_not_count(void) {
    /* A Certificate travelling STA->AP is the *client* authenticating.
     * Counting it would let a client with a cert mask an AP with none. */
    eap_track_clear();
    uint8_t rec[64], f[128];
    uint8_t hs[2] = { 2, 11 };
    int rn = tls_record(rec, hs, 2);
    eap_track_observe(BSSID, STA, 0 /* STA->AP */, f,
                      tls_req(f, EAP_TYPE_PEAP, rec, rn), 1000);
    eap_track_observe(BSSID, STA, 1, f, eap_success(f), 1001);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 1);
    ASSERT_EQ(s.rogue_radius[0].nocert_no_hello, 1);
}

static void test_eap_failure_is_not_a_finding(void) {
    /* The client refused. That is the supplicant behaving correctly,
     * and alerting on the safe outcome would be exactly backwards. */
    eap_track_clear();
    uint8_t f[128];
    eap_track_observe(BSSID, STA, 1, f, tls_req(f, EAP_TYPE_PEAP, NULL, 0), 1000);
    f[0] = 0x04; f[1] = 0x04; f[2] = 0x00; f[3] = 0x04;   /* EAP-Failure */
    eap_track_observe(BSSID, STA, 1, f, 4, 1001);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 0);
}

static void test_non_tls_method_is_not_tracked(void) {
    /* EAP-MD5 has no TLS layer to be missing. The weak-method rule
     * covers it; counting it here would double-report. */
    eap_track_clear();
    uint8_t f[64];
    eap_track_observe(BSSID, STA, 1, f, req(f, EAP_TYPE_MD5), 1000);
    eap_track_observe(BSSID, STA, 1, f, eap_success(f), 1001);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 0);
}

static void test_sessions_are_per_client(void) {
    /* One client's clean handshake must not exonerate another's. */
    eap_track_clear();
    static const uint8_t STA2[6] = {0x12,0x22,0x33,0x44,0x55,0x77};
    uint8_t rec[64], f[128];
    uint8_t hs[2] = { 2, 11 };
    int rn = tls_record(rec, hs, 2);
    eap_track_observe(BSSID, STA,  1, f, tls_req(f, EAP_TYPE_PEAP, rec, rn), 1000);
    eap_track_observe(BSSID, STA2, 1, f, tls_req(f, EAP_TYPE_PEAP, NULL, 0), 1000);
    eap_track_observe(BSSID, STA,  1, f, eap_success(f), 1001);
    eap_track_observe(BSSID, STA2, 1, f, eap_success(f), 1001);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 1);
    ASSERT_EQ(memcmp(s.rogue_radius[0].last_nocert_sta, STA2, 6), 0);
}

/* #110: the per-BSSID posture table is STAB_OLDEST with a tally
 * (evict_rogue_radius) — a BSSID is the transmitter's to choose. */
static void test_bssid_table_full_evicts_oldest_and_tallies(void) {
    eap_track_clear();
    sh_evict_reset();
    uint8_t f[16];
    uint8_t b[6] = {0x02,0xee,0x00,0x00,0x00,0x00};
    for (int i = 0; i < MAX_ROGUE_RADIUS; i++) {
        b[5] = (uint8_t)i;
        eap_track_observe(b, STA, 1, f, req(f, EAP_TYPE_PEAP), 1000 + i);
    }
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_ROGUE_RADIUS), 0);
    uint8_t fresh[6] = {0x02,0xee,0x00,0x00,0x00,0xfe};
    eap_track_observe(fresh, STA, 1, f, req(f, EAP_TYPE_MD5), 5000);
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_ROGUE_RADIUS), 1);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius_count, MAX_ROGUE_RADIUS);
    int have_new = 0, have_first = 0;
    for (int i = 0; i < s.rogue_radius_count; i++) {
        if (memcmp(s.rogue_radius[i].bssid, fresh, 6) == 0) {
            have_new = 1;
            ASSERT_EQ(s.rogue_radius[i].weak_method, 1);
            ASSERT_EQ((long)s.rogue_radius[i].first_seen, 5000L);
        }
        if (s.rogue_radius[i].bssid[5] == 0x00) have_first = 1;
    }
    ASSERT(have_new);
    ASSERT(!have_first);
    eap_track_clear();
}

/* ── #273 week 3: capture-path wiring into eap_session_t ──────────
 *
 * Minimal DER certificate builder, duplicated from
 * tests/test_eap_session.c / tests/test_x509_leaf.c rather than
 * shared — same call as the WSC device-password constants in
 * eap_parse.h. tls_cert_record() above already chains an arbitrary
 * byte string as the leaf entry, so a real cert built here drops
 * straight into it. */

static const uint8_t OID_CN_ET[3] = { 0x55, 0x04, 0x03 };

static size_t et_enc_len(size_t n, uint8_t *out) {
    if (n < 0x80) { out[0] = (uint8_t)n; return 1; }
    uint8_t tmp[8]; int k = 0;
    size_t v = n;
    while (v) { tmp[k++] = (uint8_t)(v & 0xFF); v >>= 8; }
    out[0] = (uint8_t)(0x80 | k);
    for (int i = 0; i < k; i++) out[1 + i] = tmp[k - 1 - i];
    return (size_t)(1 + k);
}

static size_t et_put_tlv(uint8_t *buf, size_t pos, uint8_t tag,
                         const uint8_t *content, size_t content_len) {
    uint8_t lb[9];
    size_t ll = et_enc_len(content_len, lb);
    buf[pos++] = tag;
    memcpy(buf + pos, lb, ll); pos += ll;
    if (content_len) memcpy(buf + pos, content, content_len);
    return pos + content_len;
}

static size_t et_build_name(uint8_t *out, const char *cn) {
    uint8_t atv_inner[256];
    size_t ap = et_put_tlv(atv_inner, 0, 0x06, OID_CN_ET, 3);
    ap = et_put_tlv(atv_inner, ap, 0x13, (const uint8_t *)cn, strlen(cn));
    uint8_t atv[256]; size_t at = et_put_tlv(atv, 0, 0x30, atv_inner, ap);
    uint8_t rdn[256]; size_t rt = et_put_tlv(rdn, 0, 0x31, atv, at);
    return et_put_tlv(out, 0, 0x30, rdn, rt);
}

/* Certificate { TBSCertificate { serial, sigalg, issuer, validity,
 * subject, spki } } — the minimum x509_leaf_parse() accepts. */
static size_t et_build_cert(const char *issuer_cn, const char *subject_cn,
                            uint8_t *out) {
    uint8_t tbs[2048]; size_t p = 0;
    static const uint8_t serial[] = { 0x2a };
    p = et_put_tlv(tbs, p, 0x02, serial, sizeof serial);
    p = et_put_tlv(tbs, p, 0x30, NULL, 0);   /* signature AlgId, empty */

    uint8_t issuer[256];
    size_t issuer_len = et_build_name(issuer, issuer_cn);
    memcpy(tbs + p, issuer, issuer_len); p += issuer_len;

    static const uint8_t nb[] = "261213000000Z";
    static const uint8_t na[] = "271213000000Z";
    uint8_t vinner[64];
    size_t vp = et_put_tlv(vinner, 0, 0x17, nb, sizeof(nb) - 1);
    vp = et_put_tlv(vinner, vp, 0x17, na, sizeof(na) - 1);
    uint8_t validity[80]; size_t vlen = et_put_tlv(validity, 0, 0x30, vinner, vp);
    memcpy(tbs + p, validity, vlen); p += vlen;

    uint8_t subject[256];
    size_t subject_len = et_build_name(subject, subject_cn);
    memcpy(tbs + p, subject, subject_len); p += subject_len;

    p = et_put_tlv(tbs, p, 0x30, NULL, 0);   /* SPKI placeholder */

    uint8_t tbs_wrapped[2200];
    size_t twlen = et_put_tlv(tbs_wrapped, 0, 0x30, tbs, p);
    return et_put_tlv(out, 0, 0x30, tbs_wrapped, twlen);
}

/* tls_req() above hardcodes the Flags octet to 0; this variant takes
 * one, to drive EAP_TLS_FLAG_MORE across two calls. */
static int tls_req_frag(uint8_t *f, int type, uint8_t flags,
                        const uint8_t *tls, int tls_len) {
    f[0] = 0x01; f[1] = 0x03;
    f[2] = 0x00; f[3] = (uint8_t)(6 + tls_len);
    f[4] = (uint8_t)type;
    f[5] = flags;
    if (tls_len > 0) memcpy(f + 6, tls, (size_t)tls_len);
    return 6 + tls_len;
}

static void test_real_identity_reaches_eap_session(void) {
    eap_track_clear();
    uint8_t f[80];
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "alice@corp.example"), 1000);

    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 1);
    ASSERT_EQ(es.outer_set, 1);
    ASSERT_EQ(es.outer_leak, 1);
    ASSERT_STR(es.outer_identity, "alice@corp.example");
}

static void test_anonymous_identity_reaches_eap_session_as_not_leaked(void) {
    eap_track_clear();
    uint8_t f[80];
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "anonymous@corp.example"), 1000);

    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 1);
    ASSERT_EQ(es.outer_set, 1);
    ASSERT_EQ(es.outer_leak, 0);
}

static void test_no_sta_skips_eap_session_identity(void) {
    eap_track_clear();
    uint8_t f[80];
    eap_track_observe(BSSID, NULL, 1, f, resp_id(f, "alice@corp.example"), 1000);

    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 0);
}

static void test_no_row_for_a_never_seen_pair(void) {
    eap_track_clear();
    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 0);
}

static void test_ap_certificate_reaches_eap_session(void) {
    eap_track_clear();
    uint8_t cert[512];
    size_t clen = et_build_cert("Test Root CA", "radius.example", cert);
    const uint8_t *certs[1] = { cert };
    int lens[1] = { (int)clen };
    uint8_t rec[600];
    int rn = tls_cert_record(rec, 0, certs, lens, 1);
    uint8_t f[700];
    int n = tls_req(f, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(BSSID, STA, 1, f, n, 1000);

    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 1);
    ASSERT_EQ(es.have_cert, 1);
    ASSERT_EQ(es.has_subject_cn, 1);
    ASSERT_STR(es.subject_cn, "radius.example");
    ASSERT_EQ(es.has_issuer_cn, 1);
    ASSERT_STR(es.issuer_cn, "Test Root CA");
}

/* The whole point of #273 week 1's reassembler: a cert chain split
 * across two EAP-TLS fragments was invisible to tls_scan_handshake()
 * alone (it refuses a continuation fragment by design), but the
 * session assembler holds the bytes across both calls. */
static void test_fragmented_ap_certificate_reaches_eap_session(void) {
    eap_track_clear();
    uint8_t cert[512];
    size_t clen = et_build_cert("Test Root CA", "radius.example", cert);
    const uint8_t *certs[1] = { cert };
    int lens[1] = { (int)clen };
    uint8_t rec[600];
    int rn = tls_cert_record(rec, 0, certs, lens, 1);
    int split = rn / 2;

    uint8_t f1[700];
    int n1 = tls_req_frag(f1, EAP_TYPE_PEAP, EAP_TLS_FLAG_MORE, rec, split);
    eap_track_observe(BSSID, STA, 1, f1, n1, 1000);

    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 1);
    ASSERT_EQ(es.have_cert, 0);   /* flight still in progress */

    uint8_t f2[700];
    int n2 = tls_req_frag(f2, EAP_TYPE_PEAP, 0, rec + split, rn - split);
    eap_track_observe(BSSID, STA, 1, f2, n2, 1001);

    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 1);
    ASSERT_EQ(es.have_cert, 1);
    ASSERT_STR(es.subject_cn, "radius.example");
}

/* #273: PEAP_NO_SERVER_CERT withdrawn when the session assembler
 * confirms a certificate tls_scan_handshake() missed. A split of 6
 * (just past the TLS record header, one byte into the Certificate
 * handshake header) leaves fragment 1 too short for
 * tls_scan_handshake()'s "h + 4 <= use" header check to find the
 * Certificate type byte's length field, and fragment 2 starts
 * mid-header with no record ContentType byte at all — so the scan
 * that feeds eap_session_t.certificate sees cert=0 on both calls,
 * while the reassembler (keyed the same way, fed the same bytes)
 * still decodes the whole flight. This is exactly the gap
 * test_fragmented_ap_certificate_reaches_eap_session names. */
static void test_fragmented_certificate_withdraws_nocert(void) {
    eap_track_clear();
    uint8_t cert[512];
    size_t clen = et_build_cert("Test Root CA", "radius.example", cert);
    const uint8_t *certs[1] = { cert };
    int lens[1] = { (int)clen };
    uint8_t rec[600];
    int rn = tls_cert_record(rec, 0, certs, lens, 1);
    int split = 6;

    uint8_t f1[700];
    int n1 = tls_req_frag(f1, EAP_TYPE_PEAP, EAP_TLS_FLAG_MORE, rec, split);
    eap_track_observe(BSSID, STA, 1, f1, n1, 1000);

    uint8_t f2[700];
    int n2 = tls_req_frag(f2, EAP_TYPE_PEAP, 0, rec + split, rn - split);
    eap_track_observe(BSSID, STA, 1, f2, n2, 1001);

    /* The reassembler did decode the certificate (same claim the
     * fragmented test above makes) -- confirms the fragment split
     * actually exercises reassembly, not a no-op. */
    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 1);
    ASSERT_EQ(es.have_cert, 1);

    uint8_t f3[16];
    eap_track_observe(BSSID, STA, 1, f3, eap_success(f3), 1002);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    eap_track_snapshot(&s);
    ASSERT_EQ(s.rogue_radius_count, 1);
    ASSERT_EQ(s.rogue_radius[0].nocert_sessions, 0);
    ASSERT_EQ(s.rogue_radius[0].nocert_no_hello, 0);
}

/* A Certificate travelling STA->AP is the client authenticating, same
 * reason the CVE-2023-52160 tracking above excludes it — it must not
 * reach the session's cert fields either. */
static void test_client_certificate_bytes_do_not_reach_eap_session(void) {
    eap_track_clear();
    uint8_t f[80];
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "alice@corp.example"), 1000);

    uint8_t cert[512];
    size_t clen = et_build_cert("Test Root CA", "radius.example", cert);
    const uint8_t *certs[1] = { cert };
    int lens[1] = { (int)clen };
    uint8_t rec[600];
    int rn = tls_cert_record(rec, 0, certs, lens, 1);
    uint8_t f2[700];
    int n = tls_req(f2, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(BSSID, STA, /* from_ap */ 0, f2, n, 1001);

    sloth_eap_session_t es;
    ASSERT_EQ(eap_track_eap_session(BSSID, STA, &es), 1);
    ASSERT_EQ(es.have_cert, 0);
}

/* ── JSONL eap_session record (#273 week 5, JSONL 2.27.0) ────────────
 *
 * jsonl_emit_eap_sessions() reads eap_track_sessions_snapshot(), the
 * same table eap_track_eap_session() reads above -- so these drive it
 * through eap_track_observe() exactly like the session tests do,
 * never a hand-filled sloth_eap_session_t. The record carries facts,
 * never a verdict: no baseline comparison, no EAP_CERT_* name. */

static char g_eap_jl[TEST_TMP_MAX];

static char *eap_jl_slurp(void) {
    static char buf[16384];
    FILE *fp = fopen(g_eap_jl, "r");
    size_t n = 0;
    if (fp) { n = fread(buf, 1, sizeof(buf) - 1, fp); fclose(fp); }
    buf[n] = '\0';
    return buf;
}

static int eap_jl_count(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p++) n++;
    return n;
}

static void eap_jl_open(void) {
    int fd = mkstemp(test_tmp_tpl(g_eap_jl, sizeof(g_eap_jl),
                                  "sloth_eapjl_XXXXXX"));
    if (fd >= 0) close(fd);
    jsonl_close();
    unlink(g_eap_jl);
    ASSERT(jsonl_open(g_eap_jl));
}

static void eap_jl_teardown(void) {
    jsonl_close();
    unlink(g_eap_jl);
    eap_track_clear();
}

static void test_eap_session_record_empty_table_writes_nothing(void) {
    eap_track_clear();
    eap_jl_open();
    jsonl_emit_eap_sessions();
    ASSERT_EQ(eap_jl_count(eap_jl_slurp(), "\"type\":\"eap_session\""), 0);
    eap_jl_teardown();
}

static void test_eap_session_record_outer_identity(void) {
    eap_track_clear();
    eap_jl_open();
    uint8_t f[80];
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "alice@corp.example"), 1000);

    jsonl_emit_eap_sessions();
    char *out = eap_jl_slurp();
    ASSERT_EQ(eap_jl_count(out, "\"type\":\"eap_session\""), 1);
    ASSERT(strstr(out, "\"bssid\":\"de:ad:be:ef:00:01\"") != NULL);
    ASSERT(strstr(out, "\"sta\":\"12:22:33:44:55:66\"") != NULL);
    ASSERT(strstr(out, "\"outer_identity\":\"alice@corp.example\"") != NULL);
    ASSERT(strstr(out, "\"outer_leak\":1") != NULL);
    /* No cert ever decoded for this pair: the whole cert block, and the
     * key itself, is absent rather than zeroed. */
    ASSERT(strstr(out, "\"have_cert\"") == NULL);
    eap_jl_teardown();
}

static void test_eap_session_record_certificate(void) {
    eap_track_clear();
    eap_jl_open();
    uint8_t cert[512];
    size_t clen = et_build_cert("Test Root CA", "radius.example", cert);
    const uint8_t *certs[1] = { cert };
    int lens[1] = { (int)clen };
    uint8_t rec[600];
    int rn = tls_cert_record(rec, 0, certs, lens, 1);
    uint8_t f[700];
    int n = tls_req(f, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(BSSID, STA, 1, f, n, 1000);

    jsonl_emit_eap_sessions();
    char *out = eap_jl_slurp();
    ASSERT_EQ(eap_jl_count(out, "\"type\":\"eap_session\""), 1);
    ASSERT(strstr(out, "\"have_cert\":1") != NULL);
    ASSERT(strstr(out, "\"subject_cn\":\"radius.example\"") != NULL);
    ASSERT(strstr(out, "\"issuer_cn\":\"Test Root CA\"") != NULL);
    ASSERT(strstr(out, "\"self_signed\":0") != NULL);
    ASSERT(strstr(out, "\"cert_sha256\":\"") != NULL);
    /* No outer identity was ever observed for this pair. */
    ASSERT(strstr(out, "\"outer_identity\"") == NULL);
    eap_jl_teardown();
}

static void test_eap_session_record_self_signed(void) {
    eap_track_clear();
    eap_jl_open();
    uint8_t cert[512];
    size_t clen = et_build_cert("radius.example", "radius.example", cert);
    const uint8_t *certs[1] = { cert };
    int lens[1] = { (int)clen };
    uint8_t rec[600];
    int rn = tls_cert_record(rec, 0, certs, lens, 1);
    uint8_t f[700];
    int n = tls_req(f, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(BSSID, STA, 1, f, n, 1000);

    jsonl_emit_eap_sessions();
    ASSERT(strstr(eap_jl_slurp(), "\"self_signed\":1") != NULL);
    eap_jl_teardown();
}

/* Change-only with the heartbeat: the same session re-emitted with
 * nothing new writes no second line; a session that actually changed
 * -- here, a certificate arriving where there was none -- does. */
static void test_eap_session_record_change_only(void) {
    eap_track_clear();
    eap_jl_open();
    uint8_t f[80];
    eap_track_observe(BSSID, STA, 1, f, resp_id(f, "alice@corp.example"), 1000);
    jsonl_emit_eap_sessions();
    ASSERT_EQ(eap_jl_count(eap_jl_slurp(), "\"type\":\"eap_session\""), 1);

    jsonl_emit_eap_sessions();
    ASSERT_EQ(eap_jl_count(eap_jl_slurp(), "\"type\":\"eap_session\""), 1);

    uint8_t cert[512];
    size_t clen = et_build_cert("Test Root CA", "radius.example", cert);
    const uint8_t *certs[1] = { cert };
    int lens[1] = { (int)clen };
    uint8_t rec[600];
    int rn = tls_cert_record(rec, 0, certs, lens, 1);
    uint8_t f2[700];
    int n2 = tls_req(f2, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(BSSID, STA, 1, f2, n2, 1001);
    jsonl_emit_eap_sessions();
    ASSERT_EQ(eap_jl_count(eap_jl_slurp(), "\"type\":\"eap_session\""), 2);
    eap_jl_teardown();
}

void run_eap_track_tests(void) {
    TEST_SUITE("EAP method tracking (#31)");
    RUN_TEST(test_weak_method_recorded);
    RUN_TEST(test_strong_method_not_weak);
    RUN_TEST(test_real_identity_leak_counted);
    RUN_TEST(test_anonymous_identity_not_leak);
    RUN_TEST(test_per_bssid_separation);
    TEST_SUITE("TLS-in-EAP no-server-cert (#65, CVE-2023-52160)");
    RUN_TEST(test_tls_scan_finds_both_messages);
    RUN_TEST(test_tls_scan_rejects_a_continuation_fragment);
    RUN_TEST(test_tls_scan_ignores_non_handshake_records);
    RUN_TEST(test_peap_clean_handshake_does_not_flag);
    RUN_TEST(test_peap_no_server_hello_flags);
    RUN_TEST(test_peap_hello_without_certificate_flags);
    RUN_TEST(test_peap_certificate_from_the_client_does_not_count);
    RUN_TEST(test_eap_failure_is_not_a_finding);
    RUN_TEST(test_non_tls_method_is_not_tracked);
    RUN_TEST(test_sessions_are_per_client);
    RUN_TEST(test_bssid_table_full_evicts_oldest_and_tallies);
    TEST_SUITE("Leaf-certificate extraction (#273 week 2, tls_extract_leaf_cert)");
    RUN_TEST(test_leaf_cert_extracted_from_single_entry_list);
    RUN_TEST(test_leaf_cert_is_first_of_a_chain);
    RUN_TEST(test_leaf_cert_found_after_a_server_hello);
    RUN_TEST(test_leaf_cert_absent_server_hello_only_returns_0);
    RUN_TEST(test_leaf_cert_empty_list_returns_0);
    RUN_TEST(test_leaf_cert_split_across_records_returns_0);
    RUN_TEST(test_leaf_cert_list_longer_than_message_returns_0);
    RUN_TEST(test_leaf_cert_entry_longer_than_list_returns_0);
    RUN_TEST(test_leaf_cert_non_tls_data_returns_0);
    TEST_SUITE("Capture-path wiring into eap_session_t (#273 week 3)");
    RUN_TEST(test_real_identity_reaches_eap_session);
    RUN_TEST(test_anonymous_identity_reaches_eap_session_as_not_leaked);
    RUN_TEST(test_no_sta_skips_eap_session_identity);
    RUN_TEST(test_no_row_for_a_never_seen_pair);
    RUN_TEST(test_ap_certificate_reaches_eap_session);
    RUN_TEST(test_fragmented_ap_certificate_reaches_eap_session);
    RUN_TEST(test_fragmented_certificate_withdraws_nocert);
    RUN_TEST(test_client_certificate_bytes_do_not_reach_eap_session);
    TEST_SUITE("JSONL eap_session record (#273 week 5, JSONL 2.27.0)");
    RUN_TEST(test_eap_session_record_empty_table_writes_nothing);
    RUN_TEST(test_eap_session_record_outer_identity);
    RUN_TEST(test_eap_session_record_certificate);
    RUN_TEST(test_eap_session_record_self_signed);
    RUN_TEST(test_eap_session_record_change_only);
}
