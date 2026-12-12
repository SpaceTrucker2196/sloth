#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include "runner.h"
#include "eap_tls_reassemble.h"
#include "eap_parse.h"

/* tests/test_eap_tls_reassemble.c - TLS-record reassembly across
 * EAP-TLS/TTLS/PEAP fragments (#273 week 1, src/eap_tls_reassemble.h).
 * Every byte here is hand-built per RFC 5216 §3.1's fragmentation
 * rules (the Flags octet's S/M bits), never a capture. */

static const uint8_t STA[6]  = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t AP[6]   = { 0x02, 0, 0, 0, 0, 0x02 };
static const uint8_t STA2[6] = { 0x02, 0, 0, 0, 0, 0x03 };
static const uint8_t AP2[6]  = { 0x02, 0, 0, 0, 0, 0x04 };

/* White-box: does any in-use slot hold this (station, bssid) pair? */
static int has_pair(const eap_tls_reasm_t *r, const uint8_t *station_mac,
                    const uint8_t *bssid) {
    for (int i = 0; i < r->n; i++) {
        const eap_tls_session_t *s = &r->slot[i];
        if (s->in_use && memcmp(s->station_mac, station_mac, 6) == 0 &&
            memcmp(s->bssid, bssid, 6) == 0)
            return 1;
    }
    return 0;
}

static void test_single_fragment_flight(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static const uint8_t DATA[] = { 0x16, 0x03, 0x01, 0x00, 0x02, 0xaa, 0xbb };
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    int done = eap_tls_reasm_feed(&r, STA, AP, 0, DATA, sizeof DATA, 1000,
                                  &out_buf, &out_len);
    ASSERT_EQ(done, 1);
    ASSERT_EQ(out_len, (int)sizeof DATA);
    ASSERT_EQ(memcmp(out_buf, DATA, sizeof DATA), 0);
}

static void test_two_fragment_flight_concatenates_in_order(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static const uint8_t A[] = { 1, 2, 3, 4 };
    static const uint8_t B[] = { 5, 6, 7 };
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    int done1 = eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_MORE, A,
                                   sizeof A, 1000, &out_buf, &out_len);
    ASSERT_EQ(done1, 0);

    int done2 = eap_tls_reasm_feed(&r, STA, AP, 0, B, sizeof B, 1001,
                                   &out_buf, &out_len);
    ASSERT_EQ(done2, 1);
    ASSERT_EQ(out_len, (int)(sizeof A + sizeof B));
    static const uint8_t WANT[] = { 1, 2, 3, 4, 5, 6, 7 };
    ASSERT_EQ(memcmp(out_buf, WANT, sizeof WANT), 0);
}

static void test_three_fragment_flight(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static const uint8_t A[] = { 0xa1 };
    static const uint8_t B[] = { 0xb1, 0xb2 };
    static const uint8_t C[] = { 0xc1, 0xc2, 0xc3 };
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    ASSERT_EQ(eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_MORE, A, sizeof A,
                                 1000, &out_buf, &out_len), 0);
    ASSERT_EQ(eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_MORE, B, sizeof B,
                                 1001, &out_buf, &out_len), 0);
    int done = eap_tls_reasm_feed(&r, STA, AP, 0, C, sizeof C, 1002,
                                  &out_buf, &out_len);
    ASSERT_EQ(done, 1);
    ASSERT_EQ(out_len, (int)(sizeof A + sizeof B + sizeof C));
    static const uint8_t WANT[] = { 0xa1, 0xb1, 0xb2, 0xc1, 0xc2, 0xc3 };
    ASSERT_EQ(memcmp(out_buf, WANT, sizeof WANT), 0);
}

/* A Start fragment discards whatever the session was holding, so a
 * re-authentication's fresh ClientHello never gets a stale fragment
 * from the previous conversation stitched onto its front. */
static void test_start_flag_resets_a_pending_flight(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static const uint8_t STALE[] = { 0xde, 0xad };
    static const uint8_t FRESH[] = { 0x11, 0x22, 0x33 };
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    /* A partial flight is left in progress -- never completed. */
    ASSERT_EQ(eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_MORE, STALE,
                                 sizeof STALE, 1000, &out_buf, &out_len), 0);

    /* The authenticator restarts with a bare TLS-Start (no data). */
    int start_result = eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_START,
                                          NULL, 0, 1001, &out_buf, &out_len);
    ASSERT_EQ(start_result, 0);

    /* The new flight completes with only FRESH's bytes -- STALE did
     * not survive the Start. */
    int done = eap_tls_reasm_feed(&r, STA, AP, 0, FRESH, sizeof FRESH, 1002,
                                  &out_buf, &out_len);
    ASSERT_EQ(done, 1);
    ASSERT_EQ(out_len, (int)sizeof FRESH);
    ASSERT_EQ(memcmp(out_buf, FRESH, sizeof FRESH), 0);
}

/* A Start naming a pair with no session yet spends no slot: nothing
 * to clear, and the pair is created only once real bytes arrive. */
static void test_start_with_no_session_is_a_noop(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    int start_result = eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_START,
                                          NULL, 0, 1000, &out_buf, &out_len);
    ASSERT_EQ(start_result, 0);
    ASSERT_EQ(r.n, 0);
}

/* A zero-length fragment -- an empty fragment-ACK response -- carries
 * no bytes and must not be read as completing (or disturbing) a flight
 * in progress, even though EAP_TLS_FLAG_MORE happens to be clear on it
 * (an ACK sets no flags at all). */
static void test_empty_fragment_does_not_disturb_a_pending_flight(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static const uint8_t A[] = { 1, 2, 3 };
    static const uint8_t B[] = { 4, 5 };
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    ASSERT_EQ(eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_MORE, A, sizeof A,
                                 1000, &out_buf, &out_len), 0);

    /* The empty ACK: no flags, no bytes. */
    int ack_result = eap_tls_reasm_feed(&r, STA, AP, 0, NULL, 0, 1001,
                                        &out_buf, &out_len);
    ASSERT_EQ(ack_result, 0);

    int done = eap_tls_reasm_feed(&r, STA, AP, 0, B, sizeof B, 1002,
                                  &out_buf, &out_len);
    ASSERT_EQ(done, 1);
    ASSERT_EQ(out_len, (int)(sizeof A + sizeof B));
    static const uint8_t WANT[] = { 1, 2, 3, 4, 5 };
    ASSERT_EQ(memcmp(out_buf, WANT, sizeof WANT), 0);
}

/* A flight run over the cap is kept up to the limit and flagged --
 * never wrapped over the buffer's start. */
static void test_overlong_flight_is_truncated_not_wrapped(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static uint8_t big[EAP_TLS_REASM_MAX_BYTES + 200];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i & 0xff);
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    ASSERT_EQ(eap_tls_reasm_truncated(&r, STA, AP), 0);

    int done = eap_tls_reasm_feed(&r, STA, AP, 0, big, (int)sizeof big, 1000,
                                  &out_buf, &out_len);
    ASSERT_EQ(done, 1);
    ASSERT_EQ(out_len, EAP_TLS_REASM_MAX_BYTES);
    ASSERT_EQ(memcmp(out_buf, big, EAP_TLS_REASM_MAX_BYTES), 0);
    ASSERT_EQ(eap_tls_reasm_truncated(&r, STA, AP), 1);
}

/* A flight entirely inside the cap, fed after a truncated one on the
 * same pair, is not still marked truncated -- the flag belongs to the
 * flight currently held, not to the session forever. */
static void test_truncation_flag_clears_on_the_next_flight(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static uint8_t big[EAP_TLS_REASM_MAX_BYTES + 10];
    memset(big, 0xaa, sizeof big);
    static const uint8_t small[] = { 1, 2, 3 };
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    ASSERT_EQ(eap_tls_reasm_feed(&r, STA, AP, 0, big, (int)sizeof big, 1000,
                                 &out_buf, &out_len), 1);
    ASSERT_EQ(eap_tls_reasm_truncated(&r, STA, AP), 1);

    ASSERT_EQ(eap_tls_reasm_feed(&r, STA, AP, 0, small, sizeof small, 1001,
                                 &out_buf, &out_len), 1);
    ASSERT_EQ(out_len, (int)sizeof small);
    ASSERT_EQ(eap_tls_reasm_truncated(&r, STA, AP), 0);
}

/* A pair never asked about has no session and is reported untruncated,
 * never crashing or reading uninitialised slots. */
static void test_truncated_on_unknown_pair_is_false(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    ASSERT_EQ(eap_tls_reasm_truncated(&r, STA, AP), 0);
    ASSERT_EQ(eap_tls_reasm_truncated(NULL, STA, AP), 0);
}

/* At most EAP_TLS_REASM_MAX_SESSIONS pairs are held; one more evicts
 * the least-recently-fed pair and counts it. Surviving pairs keep
 * their own in-progress bytes untouched. */
static void test_session_table_evicts_least_recently_fed(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    const uint8_t *out_buf = NULL;
    int out_len = -1;
    uint8_t sta[6] = { 0x02, 0, 0, 0, 0, 0 };
    uint8_t bssid[6] = { 0x02, 0, 0, 0, 1, 0 };

    /* Fill the table: each pair gets one MORE fragment (never
     * completed), at a strictly increasing timestamp. */
    for (int i = 0; i < EAP_TLS_REASM_MAX_SESSIONS; i++) {
        sta[5] = (uint8_t)i;
        uint8_t data[2] = { (uint8_t)i, (uint8_t)(i + 1) };
        ASSERT_EQ(eap_tls_reasm_feed(&r, sta, bssid, EAP_TLS_FLAG_MORE, data,
                                     sizeof data, (uint64_t)(1000 + i),
                                     &out_buf, &out_len), 0);
    }
    ASSERT_EQ(r.n, EAP_TLS_REASM_MAX_SESSIONS);
    ASSERT_EQ(r.evictions, 0u);

    /* One more pair: evicts pair 0, the oldest (never fed again). */
    sta[5] = (uint8_t)EAP_TLS_REASM_MAX_SESSIONS;
    uint8_t newdata[] = { 0xff };
    ASSERT_EQ(eap_tls_reasm_feed(&r, sta, bssid, 0, newdata, sizeof newdata,
                                 5000, &out_buf, &out_len), 1);
    ASSERT_EQ(out_len, 1);
    ASSERT_EQ(out_buf[0], 0xff);
    ASSERT_EQ(r.n, EAP_TLS_REASM_MAX_SESSIONS);
    ASSERT_EQ(r.evictions, 1u);

    /* Pair 0 -- the one never fed again, hence the least recently fed
     * -- is the one gone. Pair 127, fed last of the original fill and
     * so the MOST recently fed of the lot, is still here: eviction
     * picked the true age order, not an arbitrary slot. */
    sta[5] = 0;
    ASSERT_EQ(has_pair(&r, sta, bssid), 0);
    sta[5] = EAP_TLS_REASM_MAX_SESSIONS - 1;
    ASSERT_EQ(has_pair(&r, sta, bssid), 1);

    /* Pair 1, the next-oldest, was not the one evicted: it still
     * completes with its ORIGINAL partial bytes prepended -- it
     * survived untouched, and finding it spends no new eviction. */
    sta[5] = 1;
    uint8_t tail[] = { 0x99 };
    int done1 = eap_tls_reasm_feed(&r, sta, bssid, 0, tail, sizeof tail,
                                   6000, &out_buf, &out_len);
    ASSERT_EQ(done1, 1);
    ASSERT_EQ(out_len, 3);
    ASSERT_EQ(out_buf[0], 1);     /* data[0] from pair 1's setup loop */
    ASSERT_EQ(out_buf[1], 2);     /* data[1] from pair 1's setup loop */
    ASSERT_EQ(out_buf[2], 0x99);
    ASSERT_EQ(r.evictions, 1u);   /* finding pair 1 spent no eviction */
}

static void test_init_zeroes_state(void) {
    eap_tls_reasm_t r;
    memset(&r, 0xff, sizeof r);
    eap_tls_reasm_init(&r);
    ASSERT_EQ(r.n, 0);
    ASSERT_EQ(r.evictions, 0u);
}

/* Two different pairs on the same radio session do not share a
 * buffer -- STA/AP and STA2/AP2's flights stay independent. */
static void test_independent_pairs_do_not_cross_contaminate(void) {
    eap_tls_reasm_t r;
    eap_tls_reasm_init(&r);
    static const uint8_t A[] = { 1, 1, 1 };
    static const uint8_t B[] = { 2, 2 };
    const uint8_t *out_buf = NULL;
    int out_len = -1;

    ASSERT_EQ(eap_tls_reasm_feed(&r, STA, AP, EAP_TLS_FLAG_MORE, A, sizeof A,
                                 1000, &out_buf, &out_len), 0);
    ASSERT_EQ(eap_tls_reasm_feed(&r, STA2, AP2, EAP_TLS_FLAG_MORE, B, sizeof B,
                                 1000, &out_buf, &out_len), 0);

    int done2 = eap_tls_reasm_feed(&r, STA2, AP2, 0, B, sizeof B, 1001,
                                   &out_buf, &out_len);
    ASSERT_EQ(done2, 1);
    ASSERT_EQ(out_len, (int)(sizeof B + sizeof B));

    int done1 = eap_tls_reasm_feed(&r, STA, AP, 0, A, sizeof A, 1001,
                                   &out_buf, &out_len);
    ASSERT_EQ(done1, 1);
    ASSERT_EQ(out_len, (int)(sizeof A + sizeof A));
}

/* ── Wired-to-nothing checks (same pattern as test_ssid_pattern.c) ── */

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
    const char *src = "src/eap_tls_reassemble.c";
    ASSERT_EQ(file_names(src, "eap_tls_reasm_feed"), 1);  /* the file was read */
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
        if (strncmp(de->d_name, "eap_tls_reassemble.", 19) == 0) {
            ++*own; continue;
        }
        hits += file_names(path, "eap_tls_reasm_") ||
                file_names(path, "eap_tls_reassemble");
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

void run_eap_tls_reassemble_tests(void) {
    TEST_SUITE("eap_tls_reassemble: TLS reassembly across EAP-TLS fragments (#273)");
    RUN_TEST(test_single_fragment_flight);
    RUN_TEST(test_two_fragment_flight_concatenates_in_order);
    RUN_TEST(test_three_fragment_flight);
    RUN_TEST(test_start_flag_resets_a_pending_flight);
    RUN_TEST(test_start_with_no_session_is_a_noop);
    RUN_TEST(test_empty_fragment_does_not_disturb_a_pending_flight);
    RUN_TEST(test_overlong_flight_is_truncated_not_wrapped);
    RUN_TEST(test_truncation_flag_clears_on_the_next_flight);
    RUN_TEST(test_truncated_on_unknown_pair_is_false);
    RUN_TEST(test_session_table_evicts_least_recently_fed);
    RUN_TEST(test_init_zeroes_state);
    RUN_TEST(test_independent_pairs_do_not_cross_contaminate);
    RUN_TEST(test_module_performs_no_output);
    RUN_TEST(test_nothing_calls_the_module);
}
