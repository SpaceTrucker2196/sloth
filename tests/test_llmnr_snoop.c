#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "runner.h"
#include "llmnr_snoop.h"
#include "name_res_feed.h"

/* ── Packet builder: plain DNS-wire labels (RFC 1035 §3.1), the shape
 * RFC 4795 §2.1 reuses for LLMNR. No compression — never needed by a
 * single-question LLMNR message. */

static int encode_name(const char *name, uint8_t *out) {
    int   off = 0;
    char  buf[256];
    snprintf(buf, sizeof(buf), "%s", name);
    char *label = buf;
    while (label && *label) {
        char *dot = strchr(label, '.');
        if (dot) *dot = '\0';
        int len = (int)strlen(label);
        out[off++] = (uint8_t)len;
        memcpy(out + off, label, (size_t)len);
        off += len;
        label = dot ? dot + 1 : NULL;
    }
    out[off++] = 0x00;
    return off;
}

static int make_query(const char *name, uint8_t *buf, int bufsz) {
    memset(buf, 0, (size_t)bufsz);
    buf[0] = 0x12; buf[1] = 0x34;  /* TID */
    buf[2] = 0x00; buf[3] = 0x00;  /* FLAGS: QR=0 */
    buf[4] = 0x00; buf[5] = 0x01;  /* QDCOUNT=1 */
    int off = 12 + encode_name(name, buf + 12);
    buf[off++] = 0x00; buf[off++] = 0x01;  /* QTYPE A */
    buf[off++] = 0x00; buf[off++] = 0x01;  /* QCLASS IN */
    return off;
}

/* One-answer response, QDCOUNT=0 (the responder need not echo the
 * question for this reader to work). rtype 1 (A, rdlen 4) or 28
 * (AAAA, rdlen 16); rdata is the raw address bytes. */
static int make_response(const char *name, uint16_t rtype,
                         const uint8_t *rdata, int rdlen,
                         uint8_t *buf, int bufsz) {
    memset(buf, 0, (size_t)bufsz);
    buf[0] = 0x12; buf[1] = 0x34;  /* TID */
    buf[2] = 0x80; buf[3] = 0x00;  /* FLAGS: QR=1 */
    buf[4] = 0x00; buf[5] = 0x00;  /* QDCOUNT=0 */
    buf[6] = 0x00; buf[7] = 0x01;  /* ANCOUNT=1 */
    int off = 12 + encode_name(name, buf + 12);
    buf[off++] = (uint8_t)(rtype >> 8); buf[off++] = (uint8_t)rtype;
    buf[off++] = 0x00; buf[off++] = 0x01;              /* CLASS IN */
    buf[off++] = 0x00; buf[off++] = 0x00;
    buf[off++] = 0x00; buf[off++] = 0x1e;              /* TTL 30s */
    buf[off++] = (uint8_t)(rdlen >> 8); buf[off++] = (uint8_t)rdlen;
    memcpy(buf + off, rdata, (size_t)rdlen);
    off += rdlen;
    return off;
}

/* ── Protocol tests ──────────────────────────────────────── */

static void test_query_is_recognised(void) {
    uint8_t buf[64];
    int     len = make_query("wpad", buf, sizeof(buf));
    char    info[64] = "";
    int     r = llmnr_snoop_from(NULL, buf, len, info, sizeof(info));
    ASSERT_EQ(1, r);
    ASSERT(strstr(info, "wpad") != NULL);
}

static void test_a_response_is_recognised(void) {
    const uint8_t ip4[4] = {10, 0, 0, 66};
    uint8_t       buf[64];
    int           len = make_response("wpad", 1, ip4, 4, buf, sizeof(buf));
    char          info[64] = "";
    int           r = llmnr_snoop_from(NULL, buf, len, info, sizeof(info));
    ASSERT_EQ(1, r);
    ASSERT(strstr(info, "wpad") != NULL);
    ASSERT(strstr(info, "10.0.0.66") != NULL);
}

static void test_aaaa_response_is_recognised(void) {
    const uint8_t ip6[16] = {0xfe, 0x80, 0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    uint8_t       buf[64];
    int           len = make_response("wpad", 28, ip6, 16, buf, sizeof(buf));
    char          info[64] = "";
    int           r = llmnr_snoop_from(NULL, buf, len, info, sizeof(info));
    ASSERT_EQ(1, r);
    ASSERT(strstr(info, "wpad") != NULL);
}

static void test_too_short_is_rejected(void) {
    uint8_t buf[11];
    memset(buf, 0, sizeof(buf));
    char info[64] = "";
    ASSERT_EQ(0, llmnr_snoop_from(NULL, buf, 11, info, sizeof(info)));
}

static void test_excessive_qdcount_is_rejected(void) {
    uint8_t buf[32];
    memset(buf, 0, sizeof(buf));
    buf[5] = 9;  /* QDCOUNT=9, over the 8 guard */
    char info[64] = "";
    ASSERT_EQ(0, llmnr_snoop_from(NULL, buf, sizeof(buf), info, sizeof(info)));
}

static void test_a_response_with_no_sender_feeds_nothing(void) {
    name_res_feed_clear();
    const uint8_t ip4[4] = {10, 0, 0, 66};
    uint8_t       buf[64];
    int           len = make_response("wpad", 1, ip4, 4, buf, sizeof(buf));
    char          info[64] = "";
    llmnr_snoop_from_at(NULL, buf, len, info, sizeof(info), 1000);
    ASSERT_EQ(0, name_res_feed_count("10.0.0.66", 1000));
}

/* The feed is keyed on the packet's *sender*, not the record's own
 * claimed address — a poisoner can claim any address with `-e`
 * (research/tools/responder.md), so only the sender identifies it. */
static void test_a_response_feeds_the_sender_not_the_claimed_address(void) {
    name_res_feed_clear();
    const uint8_t ip4[4] = {10, 0, 0, 66};
    uint8_t       buf[64];
    int           len = make_response("wpad", 1, ip4, 4, buf, sizeof(buf));
    char          info[64] = "";
    llmnr_snoop_from_at("10.0.0.5", buf, len, info, sizeof(info), 1000);
    ASSERT_EQ(1, name_res_feed_count("10.0.0.5", 1000));
    ASSERT_EQ(0, name_res_feed_count("10.0.0.66", 1000));
}

static void test_three_names_from_one_sender_reach_three(void) {
    name_res_feed_clear();
    const uint8_t ip4[4] = {10, 0, 0, 66};
    const char   *names[] = {"wpad", "fileserver", "printer"};
    for (int i = 0; i < 3; i++) {
        uint8_t buf[64];
        int     len = make_response(names[i], 1, ip4, 4, buf, sizeof(buf));
        char    info[64] = "";
        llmnr_snoop_from_at("10.0.0.5", buf, len, info, sizeof(info), 1000);
    }
    ASSERT_EQ(3, name_res_feed_count("10.0.0.5", 1000));
}

static void test_a_query_feeds_nothing(void) {
    name_res_feed_clear();
    uint8_t buf[64];
    int     len = make_query("wpad", buf, sizeof(buf));
    char    info[64] = "";
    llmnr_snoop_from_at("10.0.0.5", buf, len, info, sizeof(info), 1000);
    ASSERT_EQ(0, name_res_feed_count("10.0.0.5", 1000));
}

void run_llmnr_snoop_tests(void) {
    TEST_SUITE("llmnr_snoop: protocol");
    RUN_TEST(test_query_is_recognised);
    RUN_TEST(test_a_response_is_recognised);
    RUN_TEST(test_aaaa_response_is_recognised);
    RUN_TEST(test_too_short_is_rejected);
    RUN_TEST(test_excessive_qdcount_is_rejected);

    TEST_SUITE("llmnr_snoop: feeds name_res (#220)");
    RUN_TEST(test_a_response_with_no_sender_feeds_nothing);
    RUN_TEST(test_a_response_feeds_the_sender_not_the_claimed_address);
    RUN_TEST(test_three_names_from_one_sender_reach_three);
    RUN_TEST(test_a_query_feeds_nothing);
}
