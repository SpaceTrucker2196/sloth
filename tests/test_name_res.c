#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "runner.h"
#include "name_res.h"

/* tests/test_name_res.c - rule (a)'s distinct-name counter (#220).
 *
 * Fed invented responder addresses and names, per
 * research/tools/responder.md: no capture, no pcap, no wire bytes —
 * this module does not read the wire, only a caller's already-decoded
 * (responder, name) pairs.
 *
 * Each "does not count" / "no longer tracked" claim below was seen red
 * under the mutation its comment names, then restored.
 */

#define SEC 1

/* ── Folding ────────────────────────────────────────────────────── */

static void test_fold_lowercases_and_takes_first_label(void) {
    char out[NAME_RES_NAME_MAX];
    size_t n = name_res_fold("HOST1.example.com", out, sizeof(out));
    ASSERT_EQ(n, strlen("host1"));
    ASSERT_STR(out, "host1");
}

static void test_fold_with_no_dot_keeps_the_whole_name(void) {
    char out[NAME_RES_NAME_MAX];
    name_res_fold("PRINTER", out, sizeof(out));
    ASSERT_STR(out, "printer");
}

static void test_fold_truncates_to_the_buffer(void) {
    char raw[80];
    memset(raw, 'A', sizeof(raw) - 1);
    raw[sizeof(raw) - 1] = '\0';
    char out[NAME_RES_NAME_MAX];
    size_t n = name_res_fold(raw, out, sizeof(out));
    ASSERT_EQ(n, sizeof(out) - 1);
    ASSERT_EQ(strlen(out), sizeof(out) - 1);
}

static void test_fold_maps_control_octets(void) {
    char out[NAME_RES_NAME_MAX];
    name_res_fold("ab\x01StuFF", out, sizeof(out));
    ASSERT_STR(out, "ab?stuff");
}

static void test_fold_zero_outsz_writes_nothing(void) {
    char out[4] = { 'x', 'x', 'x', 'x' };
    size_t n = name_res_fold("host1", out, 0);
    ASSERT_EQ(n, 0u);
    ASSERT_EQ(out[0], 'x');  /* untouched */
}

/* ── Counting: the two RFC-described honest hosts ─────────────────── */

/* RFC 4795 §2.3's own example host answers for "host1." and
 * "host1.example.com." — one host, two name *forms*. Folding both to
 * "host1" must not let that pair pass as two distinct names, or N = 3
 * fires on the RFC's own example.
 * (Seen red with name_res_fold() returning the raw name unfolded: the
 * second record() call then inserts "host1.example.com" as a second,
 * distinct name and the count below becomes 2.) */
static void test_rfc4795_two_name_forms_fold_to_one(void) {
    name_res_table_t t;
    name_res_init(&t);
    char a[NAME_RES_NAME_MAX], b[NAME_RES_NAME_MAX];
    name_res_fold("host1.", a, sizeof(a));
    name_res_fold("host1.example.com.", b, sizeof(b));
    name_res_record(&t, "10.0.0.5", a, NAME_RES_PROTO_LLMNR, 0, 0);
    name_res_record(&t, "10.0.0.5", b, NAME_RES_PROTO_LLMNR, 1, 0);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.5", 1, 0), 1);
}

/* RFC 1001 §15.1.1: "each NetBIOS node can own more than one name" —
 * a unique name and a group name are genuinely two different labels,
 * not two forms of one name, so folding does not and should not merge
 * them. Two is exactly the floor research/tools/responder.md cites for
 * choosing N = 3 over N = 2. */
static void test_netbios_unique_and_group_name_count_as_two(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.6", "myhost", NAME_RES_PROTO_LLMNR, 0, 0);
    name_res_record(&t, "10.0.0.6", "mygroup", NAME_RES_PROTO_LLMNR, 1, 0);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.6", 1, 0), 2);
}

/* A Responder-shaped source: it answers whatever is asked, so the
 * count of distinct names grows with every stray query (the note's
 * "what it catches"). Three distinct names clears the recommended
 * N = 3 floor. */
static void test_a_responder_answering_three_names_reaches_three(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 900);
    name_res_record(&t, "10.0.0.7", "fileserver", NAME_RES_PROTO_LLMNR, 10, 900);
    name_res_record(&t, "10.0.0.7", "printer01", NAME_RES_PROTO_LLMNR, 20, 900);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.7", 20, 900), 3);
}

static void test_responders_do_not_share_a_count(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.8", "alpha", NAME_RES_PROTO_LLMNR, 0, 0);
    name_res_record(&t, "10.0.0.9", "beta", NAME_RES_PROTO_LLMNR, 0, 0);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.8", 0, 0), 1);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.9", 0, 0), 1);
}

static void test_a_responder_never_recorded_counts_zero(void) {
    name_res_table_t t;
    name_res_init(&t);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.1", 0, 900), 0);
}

static void test_recording_the_same_name_again_does_not_grow_the_count(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 900);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 5, 900);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.7", 5, 900), 1);
}

/* ── The window, T ─────────────────────────────────────────────── */

/* A name answered more than T ago does not count toward N: a tool
 * that answers a few names a long time apart is not what rule (a) is
 * for.
 * (Seen red with the "now - last_seen <= window_s" test in
 * name_res_distinct_count() changed to "< window_s": the boundary case
 * right below this one, at exactly window_s, then also goes red, which
 * is the next test and is why they are split.) */
static void test_a_name_outside_the_window_does_not_count(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 900);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.7", 901, 900), 0);
}

static void test_a_name_exactly_at_the_window_edge_counts(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 900);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.7", 900, 900), 1);
}

/* window_s <= 0 means "no window configured": count everything rather
 * than silently excluding it all, which a caller passing an unset
 * setting through unchecked would otherwise get. */
static void test_zero_window_counts_everything(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 0);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.7", 100000, 0), 1);
}

/* name_res_record() ages a responder's own row out, independent of
 * the window filter distinct_count() applies at read time: proven here
 * by reading back with window_s <= 0, which on its own would count
 * everything still in the table.
 * (Seen red with the age_out() call removed from name_res_record():
 * the stale "wpad" entry is never dropped from the table, so the
 * window_s <= 0 read below counts both names instead of one.) */
static void test_record_purges_a_responders_own_stale_names(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 100);
    name_res_record(&t, "10.0.0.7", "fileserver", NAME_RES_PROTO_LLMNR, 200, 100);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.7", 200, 0), 1);
}

/* ── Bounded growth ────────────────────────────────────────────── */

/* A responder's name table is NAME_RES_MAX_NAMES wide. The (N+1)th
 * distinct name evicts the oldest rather than growing or being
 * refused, and the evicted name is genuinely gone, not merely hidden:
 * re-recording it is a fresh insert, not an update.
 * (Seen red with oldest_name() changed to return the newest index: the
 * loop below then finds "n1" gone and "n0" still present.) */
static void test_a_full_name_table_evicts_the_oldest_name(void) {
    name_res_table_t t;
    name_res_init(&t);
    char name[8];
    for (int i = 0; i < NAME_RES_MAX_NAMES + 1; i++) {
        snprintf(name, sizeof(name), "n%d", i);
        name_res_record(&t, "10.0.0.7", name, NAME_RES_PROTO_LLMNR, (time_t)i, 0);
    }
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.7", NAME_RES_MAX_NAMES, 0),
              NAME_RES_MAX_NAMES);

    int found_n0 = 0, found_n1 = 0;
    for (int i = 0; i < t.rows[0].name_n; i++) {
        if (strcmp(t.rows[0].names[i].name, "n0") == 0) found_n0 = 1;
        if (strcmp(t.rows[0].names[i].name, "n1") == 0) found_n1 = 1;
    }
    ASSERT_EQ(found_n0, 0);  /* oldest: evicted */
    ASSERT_EQ(found_n1, 1);  /* next-oldest: kept */
}

/* The table of responders is itself NAME_RES_MAX_RESPONDERS wide, with
 * the same oldest-evicted rule, keyed by the responder row's own
 * last_seen rather than its array slot. Row 0 is refreshed after the
 * initial fill so the slot that would be "oldest by array index" is
 * made the newest by time instead, which decouples the two: a filled
 * table where slot order and time order agree would pass just as
 * happily with eviction hard-wired to slot 0.
 * (Seen red with oldest_responder() changed to always return index 0:
 * it then evicts the just-refreshed row 0, which the asserts below
 * require to survive, and leaves row 1 — the true oldest — in place.) */
static void test_a_full_responder_table_evicts_the_oldest_responder(void) {
    name_res_table_t t;
    name_res_init(&t);
    char addr[NAME_RES_ADDR_MAX];
    for (int i = 0; i < NAME_RES_MAX_RESPONDERS; i++) {
        snprintf(addr, sizeof(addr), "10.1.0.%d", i);
        name_res_record(&t, addr, "a", NAME_RES_PROTO_LLMNR, (time_t)i, 0);
    }
    ASSERT_EQ(t.n, NAME_RES_MAX_RESPONDERS);

    /* Row 0 ("10.1.0.0") is now the newest; row 1 is the true oldest. */
    name_res_record(&t, "10.1.0.0", "a", NAME_RES_PROTO_LLMNR, (time_t)1000, 0);

    name_res_record(&t, "10.1.0.200", "a", NAME_RES_PROTO_LLMNR, (time_t)1001, 0);
    ASSERT_EQ(t.n, NAME_RES_MAX_RESPONDERS);  /* still capped */

    ASSERT_EQ(name_res_distinct_count(&t, "10.1.0.1", 0, 0), 0);    /* evicted */
    ASSERT_EQ(name_res_distinct_count(&t, "10.1.0.200", 0, 0), 1);  /* admitted */
    ASSERT_EQ(name_res_distinct_count(&t, "10.1.0.0", 0, 0), 1);    /* refreshed, kept */
    ASSERT_EQ(name_res_distinct_count(&t, "10.1.0.2", 0, 0), 1);    /* untouched */
}

/* ── Protocol-split counting (#288) ───────────────────────────────── */

/* An mDNS-only responder's distinct count does not count toward the
 * non-mDNS total at all, however many names it answers. */
static void test_non_mdns_count_excludes_mdns_only_responder(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.68", "a", NAME_RES_PROTO_MDNS, 0, 900);
    name_res_record(&t, "10.0.0.68", "b", NAME_RES_PROTO_MDNS, 0, 900);
    name_res_record(&t, "10.0.0.68", "c", NAME_RES_PROTO_MDNS, 0, 900);
    ASSERT_EQ(name_res_distinct_count(&t, "10.0.0.68", 0, 900), 3);
    ASSERT_EQ(name_res_distinct_count_non_mdns(&t, "10.0.0.68", 0, 900), 0);
}

/* LLMNR and NBT-NS both count toward the non-mDNS total; only mDNS is
 * excluded. */
static void test_non_mdns_count_includes_llmnr_and_nbns(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 900);
    name_res_record(&t, "10.0.0.7", "fileserver", NAME_RES_PROTO_NBNS, 0, 900);
    name_res_record(&t, "10.0.0.7", "avahi", NAME_RES_PROTO_MDNS, 0, 900);
    ASSERT_EQ(name_res_distinct_count_non_mdns(&t, "10.0.0.7", 0, 900), 2);
}

/* A repeat answer for an already-live name does not change its
 * recorded protocol — the first protocol it was seen under sticks, so
 * a later mDNS echo of an LLMNR-tagged name cannot pull it out of the
 * non-mDNS count by re-tagging it. */
static void test_repeat_answer_does_not_change_the_recorded_protocol(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 900);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_MDNS, 5, 900);
    ASSERT_EQ(name_res_distinct_count_non_mdns(&t, "10.0.0.7", 5, 900), 1);
}

/* The window applies to the non-mDNS count exactly as it does to the
 * plain count. */
static void test_non_mdns_count_respects_the_window(void) {
    name_res_table_t t;
    name_res_init(&t);
    name_res_record(&t, "10.0.0.7", "wpad", NAME_RES_PROTO_LLMNR, 0, 900);
    ASSERT_EQ(name_res_distinct_count_non_mdns(&t, "10.0.0.7", 901, 900), 0);
    ASSERT_EQ(name_res_distinct_count_non_mdns(&t, "10.0.0.7", 900, 900), 1);
}

static void test_non_mdns_count_of_an_unknown_responder_is_zero(void) {
    name_res_table_t t;
    name_res_init(&t);
    ASSERT_EQ(name_res_distinct_count_non_mdns(&t, "10.0.0.1", 0, 900), 0);
}

void run_name_res_tests(void) {
    TEST_SUITE("name_res: folding");
    RUN_TEST(test_fold_lowercases_and_takes_first_label);
    RUN_TEST(test_fold_with_no_dot_keeps_the_whole_name);
    RUN_TEST(test_fold_truncates_to_the_buffer);
    RUN_TEST(test_fold_maps_control_octets);
    RUN_TEST(test_fold_zero_outsz_writes_nothing);

    TEST_SUITE("name_res: counting distinct names");
    RUN_TEST(test_rfc4795_two_name_forms_fold_to_one);
    RUN_TEST(test_netbios_unique_and_group_name_count_as_two);
    RUN_TEST(test_a_responder_answering_three_names_reaches_three);
    RUN_TEST(test_responders_do_not_share_a_count);
    RUN_TEST(test_a_responder_never_recorded_counts_zero);
    RUN_TEST(test_recording_the_same_name_again_does_not_grow_the_count);

    TEST_SUITE("name_res: the window, T");
    RUN_TEST(test_a_name_outside_the_window_does_not_count);
    RUN_TEST(test_a_name_exactly_at_the_window_edge_counts);
    RUN_TEST(test_zero_window_counts_everything);
    RUN_TEST(test_record_purges_a_responders_own_stale_names);

    TEST_SUITE("name_res: bounded growth");
    RUN_TEST(test_a_full_name_table_evicts_the_oldest_name);
    RUN_TEST(test_a_full_responder_table_evicts_the_oldest_responder);

    TEST_SUITE("name_res: protocol-split counting (#288)");
    RUN_TEST(test_non_mdns_count_excludes_mdns_only_responder);
    RUN_TEST(test_non_mdns_count_includes_llmnr_and_nbns);
    RUN_TEST(test_repeat_answer_does_not_change_the_recorded_protocol);
    RUN_TEST(test_non_mdns_count_respects_the_window);
    RUN_TEST(test_non_mdns_count_of_an_unknown_responder_is_zero);
}
