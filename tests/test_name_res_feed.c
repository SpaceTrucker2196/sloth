#include <string.h>
#include "runner.h"
#include "name_res_feed.h"

/* tests/test_name_res_feed.c — the shared #220 sink that nbns_snoop,
 * mdns_snoop and llmnr_snoop each call. No wire bytes here (that is
 * each parser's own test file); this covers only name_res_feed()'s own
 * contract: folding, the fixed window, NAME_RES_PROTO_LLMNR, the IPv4-only guard and the
 * NULL/empty no-ops. */

static void test_feed_then_count_is_one(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    ASSERT_EQ(1, name_res_feed_count("10.0.0.5", 1000));
}

static void test_feed_folds_the_name(void) {
    name_res_feed_clear();
    /* RFC 4795 §2.3's own example: two forms of one name must fold to
     * one, exactly as name_res_fold() does it (upper vs lower, and a
     * trailing-domain form vs the bare label). */
    name_res_feed("10.0.0.5", "host1.example.com", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "HOST1.", NAME_RES_PROTO_LLMNR, 1000);
    ASSERT_EQ(1, name_res_feed_count("10.0.0.5", 1000));
}

static void test_three_distinct_names_count_three(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "WPAD", NAME_RES_PROTO_LLMNR, 1000);
    ASSERT_EQ(3, name_res_feed_count("10.0.0.5", 1000));
}

static void test_responders_do_not_share_a_count(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.9", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    ASSERT_EQ(1, name_res_feed_count("10.0.0.5", 1000));
    ASSERT_EQ(1, name_res_feed_count("10.0.0.9", 1000));
}

/* The fixed window (research/tools/responder.md, owner ruling
 * 2026-12-02: T = 900 s) is NAME_RES_FEED_WINDOW_S, not a parameter —
 * this module has no caller-supplied N or T yet. */
static void test_a_name_outside_the_fixed_window_does_not_count(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    ASSERT_EQ(0, name_res_feed_count("10.0.0.5", 1000 + NAME_RES_FEED_WINDOW_S + 1));
    ASSERT_EQ(1, name_res_feed_count("10.0.0.5", 1000 + NAME_RES_FEED_WINDOW_S));
}

/* IPv4 only (owner ruling, name_res.h): an IPv6 responder is dropped,
 * not truncated into the IPv4-sized address field. Seen red by
 * removing the strchr guard, which then recorded a count of 1 under
 * the truncated form of the address. */
static void test_ipv6_responder_is_not_fed(void) {
    name_res_feed_clear();
    name_res_feed("fe80::1", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    ASSERT_EQ(0, name_res_feed_count("fe80::1", 1000));
}

static void test_null_or_empty_inputs_are_a_no_op(void) {
    name_res_feed_clear();
    name_res_feed(NULL, "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", NULL, NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    ASSERT_EQ(0, name_res_feed_count("10.0.0.5", 1000));
}

static void test_count_of_an_unknown_responder_is_zero(void) {
    name_res_feed_clear();
    ASSERT_EQ(0, name_res_feed_count("10.0.0.5", 1000));
}

static void test_clear_drops_every_responder(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed_clear();
    ASSERT_EQ(0, name_res_feed_count("10.0.0.5", 1000));
}

/* name_res_feed_responders() (#220 alert slice): the enumeration
 * rule_nr_poison() reads to learn which addresses to re-check through
 * name_res_feed_count(). */

static int has_addr(char out[][NAME_RES_ADDR_MAX], int n, const char *addr) {
    for (int i = 0; i < n; i++)
        if (!strcmp(out[i], addr)) return 1;
    return 0;
}

static void test_responders_lists_every_fed_address(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.9", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    char out[NAME_RES_MAX_RESPONDERS][NAME_RES_ADDR_MAX];
    int n = name_res_feed_responders(out, NAME_RES_MAX_RESPONDERS);
    ASSERT_EQ(2, n);
    ASSERT(has_addr(out, n, "10.0.0.5"));
    ASSERT(has_addr(out, n, "10.0.0.9"));
}

static void test_responders_with_no_feed_is_empty(void) {
    name_res_feed_clear();
    char out[NAME_RES_MAX_RESPONDERS][NAME_RES_ADDR_MAX];
    ASSERT_EQ(0, name_res_feed_responders(out, NAME_RES_MAX_RESPONDERS));
}

/* An IPv6 responder is never fed (test_ipv6_responder_is_not_fed
 * above), so it cannot appear here either; stated as its own
 * assertion since the enumeration is a separate code path from
 * name_res_feed_count(). */
static void test_responders_excludes_a_dropped_ipv6_address(void) {
    name_res_feed_clear();
    name_res_feed("fe80::1", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    char out[NAME_RES_MAX_RESPONDERS][NAME_RES_ADDR_MAX];
    ASSERT_EQ(0, name_res_feed_responders(out, NAME_RES_MAX_RESPONDERS));
}

static void test_responders_caps_at_max(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.9", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    char out[1][NAME_RES_ADDR_MAX];
    ASSERT_EQ(1, name_res_feed_responders(out, 1));
}

static void test_responders_rejects_bad_args(void) {
    char out[NAME_RES_MAX_RESPONDERS][NAME_RES_ADDR_MAX];
    ASSERT_EQ(0, name_res_feed_responders(NULL, NAME_RES_MAX_RESPONDERS));
    ASSERT_EQ(0, name_res_feed_responders(out, 0));
}

/* name_res_feed_count_non_mdns() (#288): the shared sink tags each fed
 * name with its protocol and the non-mDNS count excludes mDNS-only
 * entries. rule_nr_poison() reads this (src/alerts/rules_wired.c). */

static void test_feed_count_non_mdns_excludes_mdns(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.68", "a.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "b.local", NAME_RES_PROTO_MDNS, 1000);
    ASSERT_EQ(2, name_res_feed_count("10.0.0.68", 1000));
    ASSERT_EQ(0, name_res_feed_count_non_mdns("10.0.0.68", 1000));
}

static void test_feed_count_non_mdns_includes_llmnr_and_nbns(void) {
    name_res_feed_clear();
    name_res_feed("10.0.0.68", "WPAD", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "FILESERVER", NAME_RES_PROTO_NBNS, 1000);
    name_res_feed("10.0.0.68", "a.local", NAME_RES_PROTO_MDNS, 1000);
    ASSERT_EQ(2, name_res_feed_count_non_mdns("10.0.0.68", 1000));
}

void run_name_res_feed_tests(void) {
    TEST_SUITE("name_res_feed: the shared sink");
    RUN_TEST(test_feed_then_count_is_one);
    RUN_TEST(test_feed_folds_the_name);
    RUN_TEST(test_three_distinct_names_count_three);
    RUN_TEST(test_responders_do_not_share_a_count);
    RUN_TEST(test_a_name_outside_the_fixed_window_does_not_count);
    RUN_TEST(test_ipv6_responder_is_not_fed);
    RUN_TEST(test_null_or_empty_inputs_are_a_no_op);
    RUN_TEST(test_count_of_an_unknown_responder_is_zero);
    RUN_TEST(test_clear_drops_every_responder);
    RUN_TEST(test_responders_lists_every_fed_address);
    RUN_TEST(test_responders_with_no_feed_is_empty);
    RUN_TEST(test_responders_excludes_a_dropped_ipv6_address);
    RUN_TEST(test_responders_caps_at_max);
    RUN_TEST(test_responders_rejects_bad_args);

    TEST_SUITE("name_res_feed: protocol split (#288)");
    RUN_TEST(test_feed_count_non_mdns_excludes_mdns);
    RUN_TEST(test_feed_count_non_mdns_includes_llmnr_and_nbns);
}
