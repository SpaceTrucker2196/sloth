#include "runner.h"
#include "eap_cert_verdict.h"
#include <dirent.h>
#include <stdio.h>
#include <string.h>

/* tests/test_eap_cert_verdict.c -- #273 week 2/3, src/eap_cert_verdict.h.
 * Every session and baseline below is hand-built from the two headers'
 * own field contracts, never a capture. */

static const uint8_t STA[6]   = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t BSSID[6] = { 0x02, 0, 0, 0, 0, 0x02 };
static const uint8_t OTHER_BSSID[6] = { 0x02, 0, 0, 0, 0, 0x03 };

static sloth_eap_session_t base_session(void) {
    sloth_eap_session_t s;
    memset(&s, 0, sizeof(s));
    memcpy(s.station_mac, STA, 6);
    memcpy(s.bssid, BSSID, 6);
    s.in_use    = 1;
    s.have_cert = 1;
    strcpy(s.subject_cn, "radius.corp.example");
    s.has_subject_cn = 1;
    return s;
}

static eap_baseline_t base_baseline(void) {
    eap_baseline_t b;
    memset(&b, 0, sizeof(b));
    strcpy(b.ssid, "corp");
    strcpy(b.subject_cn, "radius.corp.example");
    return b;
}

/* ── cn_mismatch ──────────────────────────────────────────────── */

static void test_matching_cn_is_no_mismatch(void) {
    sloth_eap_session_t s = base_session();
    eap_baseline_t b = base_baseline();
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 0);
}

static void test_different_cn_is_a_mismatch(void) {
    sloth_eap_session_t s = base_session();
    strcpy(s.subject_cn, "rogue.example");
    eap_baseline_t b = base_baseline();
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 1);
}

static void test_matching_san_alone_is_no_mismatch(void) {
    /* CN differs, but one SAN entry overlaps the baseline's -- a
     * legitimate rotation naming an alternate hostname the baseline
     * already expects. */
    sloth_eap_session_t s = base_session();
    strcpy(s.subject_cn, "radius2.corp.example");
    strcpy(s.san_dns[0], "radius.corp.example");
    strcpy(s.san_dns[1], "backup.corp.example");
    s.san_dns_n = 2;
    eap_baseline_t b = base_baseline();
    strcpy(b.san_dns[0], "radius.corp.example");
    b.san_n = 1;
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 0);
}

static void test_allow_listed_bssid_suppresses_mismatch(void) {
    sloth_eap_session_t s = base_session();
    strcpy(s.subject_cn, "rogue.example");   /* would mismatch alone */
    eap_baseline_t b = base_baseline();
    memcpy(b.bssid_allow[0], BSSID, 6);
    b.allow_n = 1;
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 0);
}

static void test_allow_list_for_a_different_bssid_does_not_suppress(void) {
    sloth_eap_session_t s = base_session();
    strcpy(s.subject_cn, "rogue.example");
    eap_baseline_t b = base_baseline();
    memcpy(b.bssid_allow[0], OTHER_BSSID, 6);
    b.allow_n = 1;
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 1);
}

static void test_baseline_with_nothing_to_compare_never_mismatches(void) {
    /* An operator who set only an identity_policy or an allow-list,
     * naming no expected CN or SAN at all, leaves cn_mismatch
     * unevaluated -- "nothing recorded" is not "everything differs". */
    sloth_eap_session_t s = base_session();
    strcpy(s.subject_cn, "anything.example");
    eap_baseline_t b;
    memset(&b, 0, sizeof(b));
    strcpy(b.ssid, "corp");
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 0);
}

static void test_no_baseline_means_no_mismatch_verdict(void) {
    /* Fail closed: no row learned for this SSID yet is "no finding
     * possible", not "no finding" -- but it must not read as a
     * mismatch either, since there is nothing to compare against. */
    sloth_eap_session_t s = base_session();
    strcpy(s.subject_cn, "rogue.example");
    eap_cert_check_t out;
    eap_cert_check(&s, NULL, &out);
    ASSERT_EQ(out.cn_mismatch, 0);
}

static void test_no_cert_yet_means_no_mismatch_verdict(void) {
    sloth_eap_session_t s = base_session();
    s.have_cert = 0;
    strcpy(s.subject_cn, "rogue.example");  /* stale/garbage field */
    eap_baseline_t b = base_baseline();
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 0);
}

/* ── self_signed ──────────────────────────────────────────────── */

static void test_self_signed_with_baseline_is_flagged(void) {
    sloth_eap_session_t s = base_session();
    s.self_signed = 1;
    eap_baseline_t b = base_baseline();
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.self_signed, 1);
}

static void test_self_signed_with_no_baseline_is_not_flagged(void) {
    sloth_eap_session_t s = base_session();
    s.self_signed = 1;
    eap_cert_check_t out;
    eap_cert_check(&s, NULL, &out);
    ASSERT_EQ(out.self_signed, 0);
}

static void test_not_self_signed_is_never_flagged(void) {
    sloth_eap_session_t s = base_session();
    s.self_signed = 0;
    eap_baseline_t b = base_baseline();
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.self_signed, 0);
}

static void test_self_signed_with_cn_mismatch_both_flag_independently(void) {
    sloth_eap_session_t s = base_session();
    s.self_signed = 1;
    strcpy(s.subject_cn, "rogue.example");
    eap_baseline_t b = base_baseline();
    eap_cert_check_t out;
    eap_cert_check(&s, &b, &out);
    ASSERT_EQ(out.self_signed, 1);
    ASSERT_EQ(out.cn_mismatch, 1);
}

/* ── NULL / guard safety ──────────────────────────────────────── */

static void test_null_session_does_not_crash(void) {
    eap_baseline_t b = base_baseline();
    eap_cert_check_t out;
    memset(&out, 0xAA, sizeof(out));
    eap_cert_check(NULL, &b, &out);
    ASSERT_EQ(out.cn_mismatch, 0);
    ASSERT_EQ(out.self_signed, 0);
}

/* ── no output, wired to nothing ─────────────────────────────── */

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
                                      "unistd.h", "open(", "jsonl", "fire(" };
    const char *src = "src/eap_cert_verdict.c";
    ASSERT_EQ(file_names(src, "eap_cert_check"), 1);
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
        if (strncmp(de->d_name, "eap_cert_verdict.", 17) == 0) {
            ++*own; continue;
        }
        hits += file_names(path, "eap_cert_check(");
    }
    closedir(dir);
    return hits;
}

static void test_nothing_calls_the_module(void) {
    static const char *const dirs[] = { "include", "src", "src/capture", "src/rf",
                                        "src/platform", "src/alerts", "src/views" };
    int own = 0;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        ASSERT_EQ(dir_hits(dirs[i], &own), 0);
    ASSERT_EQ(own, 2);
}

void run_eap_cert_verdict_tests(void) {
    TEST_SUITE("eap_cert_verdict: session-vs-baseline comparison (#273)");
    RUN_TEST(test_matching_cn_is_no_mismatch);
    RUN_TEST(test_different_cn_is_a_mismatch);
    RUN_TEST(test_matching_san_alone_is_no_mismatch);
    RUN_TEST(test_allow_listed_bssid_suppresses_mismatch);
    RUN_TEST(test_allow_list_for_a_different_bssid_does_not_suppress);
    RUN_TEST(test_baseline_with_nothing_to_compare_never_mismatches);
    RUN_TEST(test_no_baseline_means_no_mismatch_verdict);
    RUN_TEST(test_no_cert_yet_means_no_mismatch_verdict);
    RUN_TEST(test_self_signed_with_baseline_is_flagged);
    RUN_TEST(test_self_signed_with_no_baseline_is_not_flagged);
    RUN_TEST(test_not_self_signed_is_never_flagged);
    RUN_TEST(test_self_signed_with_cn_mismatch_both_flag_independently);
    RUN_TEST(test_null_session_does_not_crash);
    RUN_TEST(test_module_performs_no_output);
    RUN_TEST(test_nothing_calls_the_module);
}
