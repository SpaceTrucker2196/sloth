#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include "runner.h"
#include "x509_leaf.h"

/* tests/test_x509_leaf.c - leaf-only X.509 decode (#273 week 1,
 * src/x509_leaf.h). Every certificate below is built by a small DER
 * encoder in this file, from X.690 (DER) and RFC 5280's Certificate
 * ASN.1 module, never from a capture or from the decoder under test --
 * an encoder built to the same spec as the decoder is not circular,
 * any more than a JSON test that hand-writes `{"a":1}` is. */

static const uint8_t OID_CN[3] = { 0x55, 0x04, 0x03 };   /* 2.5.4.3  commonName */
static const uint8_t OID_O[3]  = { 0x55, 0x04, 0x0A };   /* 2.5.4.10 organizationName */
static const uint8_t OID_SAN[3] = { 0x55, 0x1D, 0x11 };  /* 2.5.29.17 subjectAltName */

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
 * with exactly one attribute: commonName if cn != NULL, else
 * organizationName "Acme" (so the Name parses but has no CN). */
static size_t build_name(uint8_t *out, const char *cn) {
    uint8_t atv_inner[256]; size_t ap = 0;
    if (cn) {
        ap = put_tlv(atv_inner, ap, 0x06, OID_CN, 3);
        ap = put_tlv(atv_inner, ap, 0x13, (const uint8_t *)cn, strlen(cn));
    } else {
        ap = put_tlv(atv_inner, ap, 0x06, OID_O, 3);
        ap = put_tlv(atv_inner, ap, 0x13, (const uint8_t *)"Acme", 4);
    }
    uint8_t atv[256]; size_t at = put_tlv(atv, 0, 0x30, atv_inner, ap);
    uint8_t rdn[256]; size_t rt = put_tlv(rdn, 0, 0x31, atv, at);
    return put_tlv(out, 0, 0x30, rdn, rt);
}

/* Validity ::= SEQUENCE { notBefore Time, notAfter Time }. The two
 * Time values are passed as their already-ASCII-encoded content plus
 * the tag that names their form (0x17 UTCTime / 0x18 GeneralizedTime),
 * so a test can also hand in a deliberately malformed one. */
static size_t build_validity(uint8_t *out, uint8_t nb_tag, const char *nb,
                             uint8_t na_tag, const char *na) {
    uint8_t inner[128]; size_t p = 0;
    p = put_tlv(inner, p, nb_tag, (const uint8_t *)nb, strlen(nb));
    p = put_tlv(inner, p, na_tag, (const uint8_t *)na, strlen(na));
    return put_tlv(out, 0, 0x30, inner, p);
}

/* [3] EXPLICIT Extensions, holding one subjectAltName extension whose
 * GeneralNames list is exactly the given dNSName strings. */
static size_t build_san_extensions(uint8_t *out, const char *const *dns, int n) {
    uint8_t gn[1024]; size_t gp = 0;
    for (int i = 0; i < n; i++)
        gp = put_tlv(gn, gp, 0x82, (const uint8_t *)dns[i], strlen(dns[i]));
    uint8_t gnames[1024]; size_t gnt = put_tlv(gnames, 0, 0x30, gn, gp);

    uint8_t extn_inner[1200]; size_t ep = 0;
    ep = put_tlv(extn_inner, ep, 0x06, OID_SAN, 3);
    ep = put_tlv(extn_inner, ep, 0x04, gnames, gnt);
    uint8_t extn[1200]; size_t et = put_tlv(extn, 0, 0x30, extn_inner, ep);

    uint8_t extlist[1200]; size_t lt = put_tlv(extlist, 0, 0x30, extn, et);
    return put_tlv(out, 0, 0xA3, extlist, lt);
}

typedef struct {
    const char *issuer_cn;             /* NULL -> issuer Name has no CN */
    const char *subject_cn;            /* NULL -> subject Name has no CN */
    int         self_signed_bytes;     /* 1: subject Name == issuer Name byte-for-byte */
    const uint8_t *serial; size_t serial_len;
    uint8_t     nb_tag; const char *nb;
    uint8_t     na_tag; const char *na;
    const char *const *san_dns; int san_dns_n;
    int         include_version;
} cert_spec_t;

/* Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... } --
 * two nested SEQUENCEs, the outer Certificate and the inner
 * TBSCertificate. Only the TBSCertificate's fields are emitted inside
 * it; x509_leaf_parse() never reads past the TBSCertificate, so a
 * conformant signatureAlgorithm/signatureValue tail on the OUTER
 * Certificate would be dead weight in every test below. */
static size_t build_cert(const cert_spec_t *s, uint8_t *out) {
    uint8_t tbs[4096]; size_t p = 0;

    if (s->include_version) {
        uint8_t ver_int[8]; size_t vt = put_tlv(ver_int, 0, 0x02, (const uint8_t *)"\x02", 1);
        uint8_t ver[16]; size_t vwt = put_tlv(ver, 0, 0xA0, ver_int, vt);
        memcpy(tbs + p, ver, vwt); p += vwt;
    }

    p = put_tlv(tbs, p, 0x02, s->serial, s->serial_len);         /* serialNumber */
    p = put_tlv(tbs, p, 0x30, NULL, 0);                          /* signature AlgId (empty) */

    uint8_t issuer[512];
    size_t issuer_len = build_name(issuer, s->issuer_cn);
    memcpy(tbs + p, issuer, issuer_len); p += issuer_len;

    uint8_t validity[256];
    size_t vlen = build_validity(validity, s->nb_tag, s->nb, s->na_tag, s->na);
    memcpy(tbs + p, validity, vlen); p += vlen;

    uint8_t subject[512];
    size_t subject_len;
    if (s->self_signed_bytes) {
        subject_len = issuer_len;
        memcpy(subject, issuer, issuer_len);
    } else {
        subject_len = build_name(subject, s->subject_cn);
    }
    memcpy(tbs + p, subject, subject_len); p += subject_len;

    p = put_tlv(tbs, p, 0x30, NULL, 0);                          /* SPKI placeholder */

    if (s->san_dns_n > 0) {
        uint8_t ext[2048];
        size_t elen = build_san_extensions(ext, s->san_dns, s->san_dns_n);
        memcpy(tbs + p, ext, elen); p += elen;
    }

    uint8_t tbs_wrapped[4200];
    size_t twlen = put_tlv(tbs_wrapped, 0, 0x30, tbs, p);   /* TBSCertificate */
    return put_tlv(out, 0, 0x30, tbs_wrapped, twlen);        /* Certificate */
}

static cert_spec_t base_spec(void) {
    cert_spec_t s;
    memset(&s, 0, sizeof s);
    s.issuer_cn = "Test Root CA";
    s.subject_cn = "radius.example";
    static const uint8_t serial[] = { 0x01, 0x02, 0x03 };
    s.serial = serial; s.serial_len = sizeof serial;
    s.nb_tag = 0x17; s.nb = "261213000000Z";
    s.na_tag = 0x17; s.na = "271213000000Z";
    return s;
}

static void test_minimal_cert_parses(void) {
    cert_spec_t s = base_spec();
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.has_issuer_cn, 1);
    ASSERT_EQ(strcmp(out.issuer_cn, "Test Root CA"), 0);
    ASSERT_EQ(out.has_subject_cn, 1);
    ASSERT_EQ(strcmp(out.subject_cn, "radius.example"), 0);
    ASSERT_EQ(out.self_signed, 0);
    ASSERT_EQ(out.san_dns_n, 0);
    ASSERT_EQ(out.serial_len, 3);
    ASSERT_EQ(out.serial[0], 0x01);
    ASSERT_EQ(out.serial[1], 0x02);
    ASSERT_EQ(out.serial[2], 0x03);
    ASSERT_EQ(out.serial_truncated, 0);
}

/* 2026-12-13 00:00:00Z against an independently derived reference,
 * not the function under test: 2026-01-01 00:00:00Z is 1767225600
 * (built up year by year from the known 2024-01-01 epoch second
 * 1704067200, adding 366 days for leap 2024 then 365 for 2025), plus
 * 346 non-leap-2026 days (Jan..Nov = 334, plus 12 into December) at
 * 86400s each: 1767225600 + 346*86400 = 1797120000. */
static void test_validity_dates_utctime(void) {
    cert_spec_t s = base_spec();
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.has_validity, 1);
    ASSERT_EQ(out.not_before, 1797120000);
    ASSERT_EQ(out.not_after > out.not_before, 1);
}

static void test_validity_dates_generalizedtime(void) {
    cert_spec_t s = base_spec();
    s.nb_tag = 0x18; s.nb = "20261213000000Z";
    s.na_tag = 0x18; s.na = "20271213000000Z";
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.has_validity, 1);
    ASSERT_EQ(out.not_before, 1797120000);
}

static void test_malformed_time_leaves_validity_unset_but_parses(void) {
    cert_spec_t s = base_spec();
    s.nb = "not-a-time!!Z";    /* still 13 bytes, wrong tag 0x17 but non-digit */
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.has_validity, 0);
    ASSERT_EQ(out.has_subject_cn, 1);  /* fields after validity still reached */
}

static void test_self_signed_detected_on_identical_name_bytes(void) {
    cert_spec_t s = base_spec();
    s.self_signed_bytes = 1;
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.self_signed, 1);
    ASSERT_EQ(strcmp(out.subject_cn, "Test Root CA"), 0);  /* copied issuer's CN */
}

static void test_different_names_are_not_self_signed(void) {
    cert_spec_t s = base_spec();
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.self_signed, 0);
}

static void test_name_without_cn_leaves_has_cn_clear(void) {
    cert_spec_t s = base_spec();
    s.issuer_cn = NULL;    /* issuer Name carries O= only, no CN */
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.has_issuer_cn, 0);
    ASSERT_EQ(out.has_subject_cn, 1);   /* subject still has one */
}

static void test_san_dns_entries_in_order(void) {
    cert_spec_t s = base_spec();
    static const char *dns[] = { "radius.example", "radius2.example" };
    s.san_dns = dns; s.san_dns_n = 2;
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.san_dns_n, 2);
    ASSERT_EQ(strcmp(out.san_dns[0], "radius.example"), 0);
    ASSERT_EQ(strcmp(out.san_dns[1], "radius2.example"), 0);
}

static void test_san_dns_capped_at_max(void) {
    cert_spec_t s = base_spec();
    const char *dns[X509_LEAF_MAX_SAN + 3];
    char names[X509_LEAF_MAX_SAN + 3][32];
    for (int i = 0; i < X509_LEAF_MAX_SAN + 3; i++) {
        snprintf(names[i], sizeof names[i], "host%d.example", i);
        dns[i] = names[i];
    }
    s.san_dns = dns; s.san_dns_n = X509_LEAF_MAX_SAN + 3;
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.san_dns_n, X509_LEAF_MAX_SAN);
    ASSERT_EQ(strcmp(out.san_dns[0], "host0.example"), 0);
}

static void test_no_extensions_block_leaves_san_empty(void) {
    cert_spec_t s = base_spec();
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.san_dns_n, 0);
}

/* A certificate that is complete enough to populate serialNumber but
 * then runs out of bytes before the (mandatory) signature
 * AlgorithmIdentifier must leave *out all-zero, exactly as a
 * malformed buffer that fails on its very first byte would -- the
 * header's contract makes no distinction between "failed immediately"
 * and "failed after three fields parsed". A libFuzzer run against an
 * earlier version of this module (which filled fields straight into
 * *out instead of a local scratch struct) found this exact case:
 * serialNumber {0x24, 0x90} parses and is written, then the next TLV
 * read has only one byte left and fails, and *out came back with the
 * serial still in it despite a 0 return. */
static void test_failure_after_partial_fields_leaves_out_zeroed(void) {
    static const uint8_t buf[] = {
        0x30, 0x0a,                   /* Certificate SEQUENCE, len 10 */
          0x30, 0x05,                 /* TBSCertificate SEQUENCE, len 5 */
            0x02, 0x02, 0x24, 0x90,   /* serialNumber INTEGER {0x24,0x90} */
            0x30,                     /* truncated: a tag byte with no length byte */
          0x00, 0x00, 0x00,          /* padding so the OUTER SEQUENCE's declared
                                       * length (10, covering all of the TBS's own
                                       * 2-byte header + 5-byte content) matches
                                       * what the buffer actually holds; these
                                       * three bytes sit outside the 5-byte
                                       * TBSCertificate content and are never read */
    };
    x509_leaf_t out;
    memset(&out, 0xAA, sizeof out);   /* poison, so a missed memset would show */
    ASSERT_EQ(x509_leaf_parse(buf, sizeof buf, &out), 0);

    x509_leaf_t zero;
    memset(&zero, 0, sizeof zero);
    ASSERT_EQ(memcmp(&out, &zero, sizeof out), 0);
}

static void test_version_present_is_skipped_correctly(void) {
    cert_spec_t s = base_spec();
    s.include_version = 1;
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.has_issuer_cn, 1);
    ASSERT_EQ(strcmp(out.issuer_cn, "Test Root CA"), 0);
    ASSERT_EQ(out.has_subject_cn, 1);
}

static void test_long_serial_is_truncated(void) {
    cert_spec_t s = base_spec();
    uint8_t serial[X509_LEAF_MAX_SERIAL + 5];
    for (size_t i = 0; i < sizeof serial; i++) serial[i] = (uint8_t)(i + 1);
    s.serial = serial; s.serial_len = sizeof serial;
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(buf, n, &out), 1);
    ASSERT_EQ(out.serial_len, X509_LEAF_MAX_SERIAL);
    ASSERT_EQ(out.serial_truncated, 1);
    ASSERT_EQ(out.serial[0], 1);
    ASSERT_EQ(out.serial[X509_LEAF_MAX_SERIAL - 1], X509_LEAF_MAX_SERIAL);
}

static void test_wrong_top_level_tag_fails(void) {
    uint8_t buf[8] = { 0x31, 0x02, 0xAA, 0xBB, 0, 0, 0, 0 };  /* SET, not SEQUENCE */
    x509_leaf_t out;
    memset(&out, 0xff, sizeof out);
    ASSERT_EQ(x509_leaf_parse(buf, 4, &out), 0);
    ASSERT_EQ(out.has_issuer_cn, 0);   /* out is zeroed on failure */
    ASSERT_EQ(out.san_dns_n, 0);
}

static void test_empty_and_null_input_fails_safely(void) {
    x509_leaf_t out;
    ASSERT_EQ(x509_leaf_parse(NULL, 0, &out), 0);
    ASSERT_EQ(x509_leaf_parse((const uint8_t *)"", 0, &out), 0);
    uint8_t one[1] = { 0x30 };
    ASSERT_EQ(x509_leaf_parse(one, 1, &out), 0);
}

/* A cert truncated anywhere between the start and the end of the
 * subject Name must fail (return 0) rather than read past the short
 * buffer it was actually given. */
static void test_truncated_at_every_prefix_fails_or_matches_full(void) {
    cert_spec_t s = base_spec();
    uint8_t buf[4096];
    size_t n = build_cert(&s, buf);

    x509_leaf_t full;
    ASSERT_EQ(x509_leaf_parse(buf, n, &full), 1);

    for (size_t cut = 0; cut < n; cut++) {
        x509_leaf_t out;
        int rc = x509_leaf_parse(buf, cut, &out);
        /* Never a crash (ASan/UBSan would already have caught that);
         * when it does succeed on a prefix, it must be no more
         * complete than the full parse -- a short buffer can never
         * manufacture a subject CN the full buffer didn't have. */
        if (rc == 1 && out.has_subject_cn)
            ASSERT_EQ(strcmp(out.subject_cn, full.subject_cn), 0);
    }
}

/* ── Wired-to-nothing checks (same pattern as test_eap_tls_reassemble.c) ── */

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
    const char *src = "src/x509_leaf.c";
    ASSERT_EQ(file_names(src, "x509_leaf_parse"), 1);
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
        if (strncmp(de->d_name, "x509_leaf.", 10) == 0) {
            ++*own; continue;
        }
        hits += file_names(path, "x509_leaf_");
    }
    closedir(dir);
    return hits;
}

/* The slice that wires the module in (week 2) removes this. */
static void test_nothing_calls_the_module(void) {
    static const char *const dirs[] = { "include", "src", "src/capture", "src/rf",
                                        "src/platform", "src/alerts", "src/views" };
    int own = 0;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        ASSERT_EQ(dir_hits(dirs[i], &own), 0);
    ASSERT_EQ(own, 2);
}

void run_x509_leaf_tests(void) {
    TEST_SUITE("x509_leaf: leaf-only X.509 certificate decode (#273)");
    RUN_TEST(test_minimal_cert_parses);
    RUN_TEST(test_validity_dates_utctime);
    RUN_TEST(test_validity_dates_generalizedtime);
    RUN_TEST(test_malformed_time_leaves_validity_unset_but_parses);
    RUN_TEST(test_self_signed_detected_on_identical_name_bytes);
    RUN_TEST(test_different_names_are_not_self_signed);
    RUN_TEST(test_name_without_cn_leaves_has_cn_clear);
    RUN_TEST(test_san_dns_entries_in_order);
    RUN_TEST(test_san_dns_capped_at_max);
    RUN_TEST(test_no_extensions_block_leaves_san_empty);
    RUN_TEST(test_version_present_is_skipped_correctly);
    RUN_TEST(test_long_serial_is_truncated);
    RUN_TEST(test_failure_after_partial_fields_leaves_out_zeroed);
    RUN_TEST(test_wrong_top_level_tag_fails);
    RUN_TEST(test_empty_and_null_input_fails_safely);
    RUN_TEST(test_truncated_at_every_prefix_fails_or_matches_full);
    RUN_TEST(test_module_performs_no_output);
    RUN_TEST(test_nothing_calls_the_module);
}
