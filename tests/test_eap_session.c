#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include "runner.h"
#include "eap_session.h"
#include "eap_parse.h"
#include "sha256.h"

/* tests/test_eap_session.c - per-(station, bssid) EAP session record
 * (#273 week 2, src/eap_session.h). Every TLS record and certificate
 * below is hand-built per RFC 5216 §3.1 / RFC 5246 §7.4.2 / X.690
 * (DER) / RFC 5280, never a capture — same discipline as the two
 * sibling test files this one borrows its record/cert builders from
 * (test_eap_track.c's tls_cert_record(), test_x509_leaf.c's
 * build_cert()); duplicated rather than shared, same call as the WSC
 * device-password constants in eap_parse.h. */

static const uint8_t STA[6]  = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t AP[6]   = { 0x02, 0, 0, 0, 0, 0x02 };
static const uint8_t STA2[6] = { 0x02, 0, 0, 0, 0, 0x03 };
static const uint8_t AP2[6]  = { 0x02, 0, 0, 0, 0, 0x04 };

/* ── Minimal DER certificate builder (subset of test_x509_leaf.c's) ── */

static const uint8_t OID_CN[3] = { 0x55, 0x04, 0x03 };

static size_t enc_len(size_t n, uint8_t *out) {
    if (n < 0x80) { out[0] = (uint8_t)n; return 1; }
    uint8_t tmp[8]; int k = 0;
    size_t v = n;
    while (v) { tmp[k++] = (uint8_t)(v & 0xFF); v >>= 8; }
    out[0] = (uint8_t)(0x80 | k);
    for (int i = 0; i < k; i++) out[1 + i] = tmp[k - 1 - i];
    return (size_t)(1 + k);
}

static size_t put_tlv(uint8_t *buf, size_t pos, uint8_t tag,
                      const uint8_t *content, size_t content_len) {
    uint8_t lb[9];
    size_t ll = enc_len(content_len, lb);
    buf[pos++] = tag;
    memcpy(buf + pos, lb, ll); pos += ll;
    if (content_len) memcpy(buf + pos, content, content_len);
    return pos + content_len;
}

/* Name ::= SEQUENCE { RDN ::= SET { ATV ::= SEQUENCE { oid, value } } }
 * with exactly one commonName attribute. */
static size_t build_name(uint8_t *out, const char *cn) {
    uint8_t atv_inner[256];
    size_t ap = put_tlv(atv_inner, 0, 0x06, OID_CN, 3);
    ap = put_tlv(atv_inner, ap, 0x13, (const uint8_t *)cn, strlen(cn));
    uint8_t atv[256]; size_t at = put_tlv(atv, 0, 0x30, atv_inner, ap);
    uint8_t rdn[256]; size_t rt = put_tlv(rdn, 0, 0x31, atv, at);
    return put_tlv(out, 0, 0x30, rdn, rt);
}

/* Certificate { TBSCertificate { serial, sigalg, issuer, validity,
 * subject, spki } }, the minimum x509_leaf_parse() calls a success —
 * no version, no extensions, same boundary test_x509_leaf.c draws. */
static size_t build_cert(const char *issuer_cn, const char *subject_cn,
                         int self_signed, uint8_t *out) {
    uint8_t tbs[2048]; size_t p = 0;
    static const uint8_t serial[] = { 0x2a };
    p = put_tlv(tbs, p, 0x02, serial, sizeof serial);
    p = put_tlv(tbs, p, 0x30, NULL, 0);   /* signature AlgId, empty */

    uint8_t issuer[256];
    size_t issuer_len = build_name(issuer, issuer_cn);
    memcpy(tbs + p, issuer, issuer_len); p += issuer_len;

    static const uint8_t nb[] = "261213000000Z";
    static const uint8_t na[] = "271213000000Z";
    uint8_t vinner[64];
    size_t vp = put_tlv(vinner, 0, 0x17, nb, sizeof(nb) - 1);
    vp = put_tlv(vinner, vp, 0x17, na, sizeof(na) - 1);
    uint8_t validity[80]; size_t vlen = put_tlv(validity, 0, 0x30, vinner, vp);
    memcpy(tbs + p, validity, vlen); p += vlen;

    uint8_t subject[256]; size_t subject_len;
    if (self_signed) {
        subject_len = issuer_len;
        memcpy(subject, issuer, issuer_len);
    } else {
        subject_len = build_name(subject, subject_cn);
    }
    memcpy(tbs + p, subject, subject_len); p += subject_len;

    p = put_tlv(tbs, p, 0x30, NULL, 0);   /* SPKI placeholder */

    uint8_t tbs_wrapped[2200];
    size_t twlen = put_tlv(tbs_wrapped, 0, 0x30, tbs, p);
    return put_tlv(out, 0, 0x30, tbs_wrapped, twlen);
}

/* ── TLS record builder (subset of test_eap_track.c's tls_cert_record) ── */

/* One TLS Handshake record whose body is a Certificate message (type
 * 11) carrying exactly one chain entry: `cert[0..cert_len)`. */
static int tls_cert_record(uint8_t *b, const uint8_t *cert, int cert_len) {
    int list_len     = 3 + cert_len;
    int cert_hs_body = 3 + list_len;
    int body         = 4 + cert_hs_body;

    int o = 0;
    b[o++] = 22; b[o++] = 0x03; b[o++] = 0x03;
    b[o++] = (uint8_t)(body >> 8); b[o++] = (uint8_t)(body & 0xff);
    b[o++] = 11;
    b[o++] = (uint8_t)(cert_hs_body >> 16);
    b[o++] = (uint8_t)(cert_hs_body >> 8);
    b[o++] = (uint8_t)(cert_hs_body & 0xff);
    b[o++] = (uint8_t)(list_len >> 16);
    b[o++] = (uint8_t)(list_len >> 8);
    b[o++] = (uint8_t)(list_len & 0xff);
    b[o++] = (uint8_t)(cert_len >> 16);
    b[o++] = (uint8_t)(cert_len >> 8);
    b[o++] = (uint8_t)(cert_len & 0xff);
    memcpy(b + o, cert, (size_t)cert_len);
    o += cert_len;
    return o;
}

/* A ServerHello-only record (handshake type 2, 4-byte dummy body) —
 * a flight that completes with no Certificate message at all. */
static int tls_hello_only_record(uint8_t *b) {
    int o = 0;
    b[o++] = 22; b[o++] = 0x03; b[o++] = 0x03;
    b[o++] = 0x00; b[o++] = 0x08;
    b[o++] = 2; b[o++] = 0x00; b[o++] = 0x00; b[o++] = 0x04;
    b[o++] = 0xaa; b[o++] = 0xbb; b[o++] = 0xcc; b[o++] = 0xdd;
    return o;
}

/* ── Outer identity ──────────────────────────────────────────────── */

static void test_real_identity_is_a_leak(void) {
    eap_session_tab_t t;
    eap_session_init(&t);
    eap_session_identity(&t, STA, AP, "alice@corp.example", 1000);
    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT(s != NULL);
    ASSERT_EQ(s->outer_set, 1);
    ASSERT_EQ(s->outer_leak, 1);
    ASSERT_STR(s->outer_identity, "alice@corp.example");
}

static void test_anonymous_identity_is_not_a_leak(void) {
    eap_session_tab_t t;
    eap_session_init(&t);
    eap_session_identity(&t, STA, AP, "anonymous@corp.example", 1000);
    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT_EQ(s->outer_leak, 0);
}

static void test_bare_realm_identity_is_not_a_leak(void) {
    eap_session_tab_t t;
    eap_session_init(&t);
    eap_session_identity(&t, STA, AP, "@corp.example", 1000);
    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT_EQ(s->outer_leak, 0);
}

/* ── TLS fragment -> decoded certificate ─────────────────────────── */

static void test_single_fragment_decodes_cert(void) {
    uint8_t cert[512];
    size_t clen = build_cert("Test Root CA", "radius.example", 0, cert);
    uint8_t rec[600];
    int n = tls_cert_record(rec, cert, (int)clen);

    eap_session_tab_t t;
    eap_session_init(&t);
    int rc = eap_session_tls_fragment(&t, STA, AP, 0, rec, n, 1000, 1000);
    ASSERT_EQ(rc, 1);

    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT(s != NULL);
    ASSERT_EQ(s->have_cert, 1);
    ASSERT_EQ(s->has_issuer_cn, 1);
    ASSERT_STR(s->issuer_cn, "Test Root CA");
    ASSERT_EQ(s->has_subject_cn, 1);
    ASSERT_STR(s->subject_cn, "radius.example");
    ASSERT_EQ(s->self_signed, 0);
    ASSERT_EQ(s->has_validity, 1);
}

static void test_self_signed_flag_propagates(void) {
    uint8_t cert[512];
    size_t clen = build_cert("Test Root CA", NULL, 1, cert);
    uint8_t rec[600];
    int n = tls_cert_record(rec, cert, (int)clen);

    eap_session_tab_t t;
    eap_session_init(&t);
    ASSERT_EQ(eap_session_tls_fragment(&t, STA, AP, 0, rec, n, 1000, 1000), 1);
    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT_EQ(s->self_signed, 1);
}

static void test_cert_sha256_is_the_der_digest(void) {
    uint8_t cert[512];
    size_t clen = build_cert("Test Root CA", "radius.example", 0, cert);
    uint8_t rec[600];
    int n = tls_cert_record(rec, cert, (int)clen);

    eap_session_tab_t t;
    eap_session_init(&t);
    ASSERT_EQ(eap_session_tls_fragment(&t, STA, AP, 0, rec, n, 1000, 1000), 1);
    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);

    uint8_t want[32];
    sha256_ctx_t sha; sha256_init(&sha);
    sha256_update(&sha, cert, clen);
    sha256_final(&sha, want);
    ASSERT_EQ(memcmp(s->cert_sha256, want, 32), 0);
}

static void test_fragmented_flight_decodes_same_cert(void) {
    uint8_t cert[512];
    size_t clen = build_cert("Test Root CA", "radius.example", 0, cert);
    uint8_t rec[600];
    int n = tls_cert_record(rec, cert, (int)clen);
    int split = n / 2;

    eap_session_tab_t t;
    eap_session_init(&t);
    int rc1 = eap_session_tls_fragment(&t, STA, AP, EAP_TLS_FLAG_MORE,
                                       rec, split, 1000, 1000);
    ASSERT_EQ(rc1, 0);
    int rc2 = eap_session_tls_fragment(&t, STA, AP, 0,
                                       rec + split, n - split, 1001, 1001);
    ASSERT_EQ(rc2, 1);

    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT_EQ(s->have_cert, 1);
    ASSERT_STR(s->subject_cn, "radius.example");
}

static void test_incomplete_flight_returns_0_and_no_cert(void) {
    uint8_t cert[512];
    size_t clen = build_cert("Test Root CA", "radius.example", 0, cert);
    uint8_t rec[600];
    int n = tls_cert_record(rec, cert, (int)clen);

    eap_session_tab_t t;
    eap_session_init(&t);
    int rc = eap_session_tls_fragment(&t, STA, AP, EAP_TLS_FLAG_MORE,
                                      rec, n, 1000, 1000);
    ASSERT_EQ(rc, 0);
    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT(s != NULL);           /* the pair is tracked... */
    ASSERT_EQ(s->have_cert, 0);  /* ...but nothing decoded yet */
}

static void test_no_certificate_message_returns_0(void) {
    uint8_t rec[32];
    int n = tls_hello_only_record(rec);

    eap_session_tab_t t;
    eap_session_init(&t);
    int rc = eap_session_tls_fragment(&t, STA, AP, 0, rec, n, 1000, 1000);
    ASSERT_EQ(rc, 0);
    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT(s != NULL);
    ASSERT_EQ(s->have_cert, 0);
}

/* A Certificate message whose chain entry is present but is not valid
 * DER (x509_leaf_parse() fails): the session's prior cert, if any,
 * must survive untouched rather than being half-overwritten. */
static void test_malformed_der_leaves_prior_cert_unchanged(void) {
    uint8_t good[512];
    size_t glen = build_cert("Test Root CA", "radius.example", 0, good);
    uint8_t good_rec[600];
    int gn = tls_cert_record(good_rec, good, (int)glen);

    eap_session_tab_t t;
    eap_session_init(&t);
    ASSERT_EQ(eap_session_tls_fragment(&t, STA, AP, 0, good_rec, gn,
                                       1000, 1000), 1);

    static const uint8_t junk[] = { 0xff, 0xff, 0xff, 0xff };
    uint8_t bad_rec[64];
    int bn = tls_cert_record(bad_rec, junk, (int)sizeof junk);
    int rc = eap_session_tls_fragment(&t, STA, AP, 0, bad_rec, bn,
                                      1001, 1001);
    ASSERT_EQ(rc, 0);

    const sloth_eap_session_t *s = eap_session_find(&t, STA, AP);
    ASSERT_EQ(s->have_cert, 1);
    ASSERT_STR(s->subject_cn, "radius.example");
}

/* ── Table bookkeeping ───────────────────────────────────────────── */

static void test_init_zeroes_state(void) {
    eap_session_tab_t t;
    memset(&t, 0xAA, sizeof t);
    eap_session_init(&t);
    ASSERT_EQ(t.n, 0);
    ASSERT_EQ(t.evictions, 0);
    ASSERT(eap_session_find(&t, STA, AP) == NULL);
}

static void test_independent_pairs_do_not_cross_contaminate(void) {
    eap_session_tab_t t;
    eap_session_init(&t);
    eap_session_identity(&t, STA,  AP,  "alice@corp.example", 1000);
    eap_session_identity(&t, STA2, AP2, "anonymous", 1000);

    const sloth_eap_session_t *a = eap_session_find(&t, STA, AP);
    const sloth_eap_session_t *b = eap_session_find(&t, STA2, AP2);
    ASSERT_EQ(a->outer_leak, 1);
    ASSERT_EQ(b->outer_leak, 0);
}

/* Least-recently-seen eviction, same rule as eap_tls_reasm_t's own
 * table (and the same white-box style test_eap_tls_reassemble.c uses
 * to confirm *which* slot survives, not just that capacity holds). */
static void test_table_evicts_least_recently_seen(void) {
    eap_session_tab_t t;
    eap_session_init(&t);

    uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 0 };
    for (int i = 0; i < EAP_SESSION_MAX; i++) {
        mac[5] = (uint8_t)i;
        eap_session_identity(&t, mac, AP, "anonymous", (time_t)(1000 + i));
    }
    ASSERT_EQ(t.n, EAP_SESSION_MAX);
    ASSERT_EQ(t.evictions, 0);

    /* One more pair, past capacity: the oldest (mac[5]==0) must go. */
    uint8_t newmac[6] = { 0x02, 0, 0, 0, 0, 0xFF };
    eap_session_identity(&t, newmac, AP, "anonymous", 2000);
    ASSERT_EQ(t.evictions, 1);

    uint8_t evicted_mac[6] = { 0x02, 0, 0, 0, 0, 0 };
    ASSERT(eap_session_find(&t, evicted_mac, AP) == NULL);
    uint8_t survivor_mac[6] = { 0x02, 0, 0, 0, 0, 1 };
    ASSERT(eap_session_find(&t, survivor_mac, AP) != NULL);
    ASSERT(eap_session_find(&t, newmac, AP) != NULL);
}

/* ── Wired-to-nothing check for this module itself ──────────────── */

static int file_names(const char *path, const char *needle) {
    char line[1024];
    FILE *f = fopen(path, "r");
    int found = 0;
    if (!f) return 0;
    while (!found && fgets(line, sizeof(line), f))
        found = strstr(line, needle) != NULL;
    fclose(f);
    return found;
}

static void test_module_performs_no_output(void) {
    static const char *const no[] = { "stdio.h", "printf", "fputs", "syslog",
                                      "unistd.h", "open(", "jsonl", "db.h" };
    const char *src = "src/eap_session.c";
    ASSERT_EQ(file_names(src, "eap_session_tls_fragment"), 1);
    for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
        ASSERT_EQ(file_names(src, no[i]), 0);
}

static int dir_hits(const char *d, int *own) {
    DIR *dir = opendir(d);
    struct dirent *de;
    int hits = 0;
    if (!dir) { hits = 1; return hits; }
    while ((de = readdir(dir)) != NULL) {
        char path[512];
        size_t n = strlen(de->d_name);
        if (n < 3 || (strcmp(de->d_name + n - 2, ".c") &&
                      strcmp(de->d_name + n - 2, ".h"))) continue;
        snprintf(path, sizeof(path), "%s/%s", d, de->d_name);
        if (strncmp(de->d_name, "eap_session.", 12) == 0) {
            ++*own; continue;
        }
        /* The bare prefix "eap_session_" also matches src/eap_track.c's
         * pre-existing, unrelated eap_session_t (a CVE-2023-52160
         * tracking struct that predates this module by years), so the
         * four actual call sites are matched by name instead. */
        hits += file_names(path, "eap_session_init(")        ||
                file_names(path, "eap_session_identity(")    ||
                file_names(path, "eap_session_tls_fragment(") ||
                file_names(path, "eap_session_find(");
    }
    closedir(dir);
    return hits;
}

/* The slice that wires this module in (week 3: eap_track.c calling
 * eap_session_tls_fragment()/eap_session_identity() from the capture
 * path) removes this. */
static void test_nothing_calls_the_module(void) {
    static const char *const dirs[] = { "include", "src", "src/capture", "src/rf",
                                        "src/platform", "src/alerts", "src/views" };
    int own = 0;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        ASSERT_EQ(dir_hits(dirs[i], &own), 0);
    ASSERT_EQ(own, 2);
}

void run_eap_session_tests(void) {
    TEST_SUITE("eap_session: per-(station, bssid) EAP session record (#273)");
    RUN_TEST(test_real_identity_is_a_leak);
    RUN_TEST(test_anonymous_identity_is_not_a_leak);
    RUN_TEST(test_bare_realm_identity_is_not_a_leak);
    RUN_TEST(test_single_fragment_decodes_cert);
    RUN_TEST(test_self_signed_flag_propagates);
    RUN_TEST(test_cert_sha256_is_the_der_digest);
    RUN_TEST(test_fragmented_flight_decodes_same_cert);
    RUN_TEST(test_incomplete_flight_returns_0_and_no_cert);
    RUN_TEST(test_no_certificate_message_returns_0);
    RUN_TEST(test_malformed_der_leaves_prior_cert_unchanged);
    RUN_TEST(test_init_zeroes_state);
    RUN_TEST(test_independent_pairs_do_not_cross_contaminate);
    RUN_TEST(test_table_evicts_least_recently_seen);
    RUN_TEST(test_module_performs_no_output);
    RUN_TEST(test_nothing_calls_the_module);
}
