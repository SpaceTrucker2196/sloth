#include <string.h>
#include <stdint.h>
#include "runner.h"
#include "dhcp_snoop.h"
#include "dns.h"
#include "sensor_health.h"

/* Caller-owned result buffer for the dns.h lookups (#95). */
static char nb_[DNS_NAME_MAX];
#include "views/dhcp_snoop.h"

/* ── Packet builder ──────────────────────────────────────── */

/* DHCP header layout (RFC 2131):
 *   0     op       (1=request, 2=reply)
 *   1     htype    (1=Ethernet)
 *   2     hlen     (6)
 *   3     hops
 *   4-7   xid
 *   8-9   secs
 *   10-11 flags
 *   12-15 ciaddr
 *   16-19 yiaddr
 *   20-23 siaddr
 *   24-27 giaddr
 *   28-43 chaddr  (MAC in first 6 bytes)
 *   44-107 sname  (64 bytes)
 *   108-235 file  (128 bytes)
 *   236-239 magic cookie 0x63825363
 *   240+  options
 */

typedef struct {
    uint8_t  op;
    uint8_t  mac[6];
    uint32_t yiaddr;   /* offered IP, host order; 0 = unset */
    uint32_t ciaddr;   /* client IP, host order; 0 = unset */
    uint8_t  msg_type; /* DHCP option 53 */
    const char *hostname; /* option 12, or NULL */
    uint32_t router;       /* option 3, host order; 0 = omit (#263) */
    const uint8_t *opt121; /* option 121 raw bytes, or NULL to omit */
    int      opt121_len;
} dhcp_args_t;

static int build_dhcp(dhcp_args_t *a, uint8_t *buf, int bufsz) {
    if (bufsz < 300) return 0;
    memset(buf, 0, (size_t)bufsz);
    buf[0] = a->op;
    buf[1] = 1;           /* htype Ethernet */
    buf[2] = 6;           /* hlen */
    memcpy(buf + 28, a->mac, 6);

    /* yiaddr (network order) */
    buf[16] = (a->yiaddr >> 24) & 0xFF;
    buf[17] = (a->yiaddr >> 16) & 0xFF;
    buf[18] = (a->yiaddr >>  8) & 0xFF;
    buf[19] =  a->yiaddr        & 0xFF;
    /* ciaddr */
    buf[12] = (a->ciaddr >> 24) & 0xFF;
    buf[13] = (a->ciaddr >> 16) & 0xFF;
    buf[14] = (a->ciaddr >>  8) & 0xFF;
    buf[15] =  a->ciaddr        & 0xFF;

    /* magic cookie */
    buf[236] = 0x63; buf[237] = 0x82;
    buf[238] = 0x53; buf[239] = 0x63;

    int off = 240;
    /* option 53: message type */
    buf[off++] = 53; buf[off++] = 1; buf[off++] = a->msg_type;

    /* option 12: hostname */
    if (a->hostname) {
        int hlen = (int)strlen(a->hostname);
        buf[off++] = 12; buf[off++] = (uint8_t)hlen;
        memcpy(buf + off, a->hostname, (size_t)hlen);
        off += hlen;
    }
    /* option 3: router (RFC 2132 §3.5) */
    if (a->router) {
        buf[off++] = 3; buf[off++] = 4;
        buf[off++] = (a->router >> 24) & 0xFF;
        buf[off++] = (a->router >> 16) & 0xFF;
        buf[off++] = (a->router >>  8) & 0xFF;
        buf[off++] =  a->router        & 0xFF;
    }
    /* option 121: classless static routes (RFC 3442 §3), caller-built */
    if (a->opt121 && a->opt121_len > 0) {
        buf[off++] = 121; buf[off++] = (uint8_t)a->opt121_len;
        memcpy(buf + off, a->opt121, (size_t)a->opt121_len);
        off += a->opt121_len;
    }
    buf[off++] = 255; /* end */
    return off;
}

static uint8_t mac_a[6] = {0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33};
static uint8_t mac_b[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};

/* One RFC 3442 §3 route sub-encoding: prefix_len, its ceil(/8) significant
 * octets of prefix (most significant first), then the full 4-byte next
 * hop. Returns the number of bytes written, for concatenating routes. */
static int enc_route(uint8_t *out, uint8_t plen, uint32_t prefix,
                      uint32_t next_hop) {
    int n = 0;
    out[n++] = plen;
    int sig = (plen + 7) / 8;
    for (int b = 0; b < sig; b++)
        out[n++] = (uint8_t)(prefix >> (24 - 8 * b));
    out[n++] = (uint8_t)(next_hop >> 24);
    out[n++] = (uint8_t)(next_hop >> 16);
    out[n++] = (uint8_t)(next_hop >>  8);
    out[n++] = (uint8_t) next_hop;
    return n;
}

static void reset(void) {
    dhcp_snoop_clear();
    dns_init();
}

/* ── Protocol tests ──────────────────────────────────────── */

static void test_ack_fills_ip_and_hostname(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x33},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|50u,
        .msg_type = 5, .hostname = "myhost"
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_event_count);
    ASSERT_STR("192.168.1.50", s.dhcp_events[0].ip);
    ASSERT_STR("myhost",       s.dhcp_events[0].hostname);
    ASSERT_EQ(5, s.dhcp_events[0].msg_type);
}

static void test_ack_populates_dns_cache(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xDE,0xAD,0xBE,0xEF,0x00,0x01},
        .yiaddr = (10u<<24)|(0u<<16)|(0u<<8)|5u,
        .msg_type = 5, .hostname = "devbox"
    };
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    const char *resolved = dns_lookup_cached("10.0.0.5", nb_, sizeof(nb_));
    ASSERT(resolved != NULL && strcmp(resolved, "devbox") == 0);
}

static void test_discover_no_ip(void) {
    reset();
    dhcp_args_t a = {
        .op = 1, .mac = {0x11,0x22,0x33,0x44,0x55,0x66},
        .yiaddr = 0, .msg_type = 1, .hostname = "laptop"
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_event_count);
    ASSERT_EQ(1, s.dhcp_events[0].msg_type);
    /* no IP yet */
    ASSERT(s.dhcp_events[0].ip[0] == '\0' ||
           strcmp(s.dhcp_events[0].ip, "0.0.0.0") == 0);
}

static void test_discover_no_dns_cache(void) {
    /* DNS cache should NOT be updated for DISCOVER (no IP confirmed) */
    reset();
    dhcp_args_t a = {
        .op = 1, .mac = {0x11,0x22,0x33,0x44,0x55,0x77},
        .yiaddr = 0, .msg_type = 1, .hostname = "phantom"
    };
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    /* This suite is one of two that start the real resolver thread via
     * dns_init(), so a miss taken through the active half would put a
     * genuine PTR query on the wire from `make test`. Assert the
     * assertion itself stays passive (#84). */
    dns_resolver_stats_reset();
    /* no IP resolved for "phantom" */
    ASSERT(dns_lookup_cached("0.0.0.0", nb_, sizeof(nb_)) == NULL ||
           strcmp(dns_lookup_cached("0.0.0.0", nb_, sizeof(nb_)), "phantom") != 0);

    dns_resolver_stats_t st;
    dns_resolver_stats(&st);
    ASSERT_EQ(0, (int)st.resolve_requests);
    ASSERT_EQ(0, (int)st.resolve_enqueued);
}

static void test_request_uses_ciaddr(void) {
    reset();
    dhcp_args_t a = {
        .op = 1,
        .mac = {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF},
        .ciaddr = (172u<<24)|(16u<<16)|(0u<<8)|99u,
        .yiaddr = 0,
        .msg_type = 3, .hostname = "reqhost"
    };
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_event_count);
    ASSERT_STR("172.16.0.99", s.dhcp_events[0].ip);
}

static void test_dedup_same_mac(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x33},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|10u,
        .msg_type = 5, .hostname = "first"
    };
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    /* Same MAC, new IP/hostname */
    a.yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|20u;
    a.hostname = "second";
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_event_count);   /* still one entry */
    ASSERT_STR("192.168.1.20", s.dhcp_events[0].ip);
    ASSERT_STR("second",       s.dhcp_events[0].hostname);
}

static void test_different_mac_separate_entries(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .yiaddr = (10u<<24)|(0u<<16)|(0u<<8)|1u,
        .msg_type = 5, .hostname = "hostA"
    };
    memcpy(a.mac, mac_a, 6);
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    a.yiaddr = (10u<<24)|(0u<<16)|(0u<<8)|2u;
    a.hostname = "hostB";
    memcpy(a.mac, mac_b, 6);
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(2, s.dhcp_event_count);
}

static void test_too_short_rejected(void) {
    reset();
    uint8_t buf[239] = {0};
    char info[64] = "";
    ASSERT_EQ(0, dhcp_snoop(NULL, 0, buf, 239, info, sizeof(info)));
}

static void test_wrong_op_rejected(void) {
    reset();
    dhcp_args_t a = {
        .op = 3, .mac = {1,2,3,4,5,6},
        .msg_type = 5, .hostname = "x"
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(0, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
}

static void test_wrong_htype_rejected(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {1,2,3,4,5,6},
        .msg_type = 5, .hostname = "x"
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    buf[1] = 6;  /* token ring, not Ethernet */
    ASSERT_EQ(0, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
}

static void test_bad_magic_rejected(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {1,2,3,4,5,6},
        .msg_type = 5, .hostname = "x"
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    buf[236] = 0xDE; /* corrupt magic cookie */
    ASSERT_EQ(0, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
}

static void test_no_message_type_rejected(void) {
    /* Packet with valid header but no option 53 = unrecognised */
    reset();
    uint8_t buf[300]; memset(buf, 0, sizeof(buf));
    buf[0] = 2; buf[1] = 1; buf[2] = 6;
    buf[236]=0x63; buf[237]=0x82; buf[238]=0x53; buf[239]=0x63;
    buf[240] = 255; /* end immediately, no option 53 */
    char info[64] = "";
    ASSERT_EQ(0, dhcp_snoop(NULL, 0, buf, 241, info, sizeof(info)));
}

static void test_info_contains_hostname_and_ip(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x44},
        .yiaddr = (192u<<24)|(168u<<16)|(5u<<8)|1u,
        .msg_type = 5, .hostname = "infohost"
    };
    uint8_t buf[300]; char info[64] = "";
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));
    ASSERT(strstr(info, "infohost")    != NULL);
    ASSERT(strstr(info, "192.168.5.1") != NULL);
}

static void test_info_no_hostname(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x55},
        .yiaddr = (10u<<24)|(1u<<16)|(1u<<8)|9u,
        .msg_type = 5, .hostname = NULL
    };
    uint8_t buf[300]; char info[64] = "";
    int r = dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));
    ASSERT_EQ(1, r);
    ASSERT(strstr(info, "ACK") != NULL || strstr(info, "DHCP") != NULL);
}

static void test_last_seen_set(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0x01,0x02,0x03,0x04,0x05,0x06},
        .yiaddr = (1u<<24)|(2u<<16)|(3u<<8)|4u,
        .msg_type = 5, .hostname = "ts"
    };
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT(s.dhcp_events[0].last_seen > 0);
}

static void test_clear_empties_table(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x66},
        .yiaddr = (1u<<24)|(1u<<16)|(1u<<8)|1u,
        .msg_type = 5, .hostname = "clearme"
    };
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));
    dhcp_snoop_clear();

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(0, s.dhcp_event_count);
}

/* ── View draw / nav tests ───────────────────────────────── */

static void test_draw_empty_state(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    view_dhcp_snoop_draw(&s);   /* must not crash */
    ASSERT_EQ(0, s.dhcp_event_count);
}

static void test_draw_with_entries(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.dhcp_event_count = 2;
    snprintf(s.dhcp_events[0].mac,      18, "aa:bb:cc:11:22:33");
    snprintf(s.dhcp_events[0].ip,       46, "192.168.1.50");
    snprintf(s.dhcp_events[0].hostname, 64, "pc1");
    s.dhcp_events[0].msg_type  = 5;
    s.dhcp_events[0].last_seen = 1000000;
    snprintf(s.dhcp_events[1].mac,      18, "de:ad:be:ef:00:01");
    snprintf(s.dhcp_events[1].ip,       46, "192.168.1.51");
    s.dhcp_events[1].msg_type  = 3;
    s.dhcp_events[1].last_seen = 1000000;
    view_dhcp_snoop_draw(&s);   /* must not crash */
    ASSERT_EQ(2, s.dhcp_event_count);
}

static void test_nav_down_up(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.dhcp_event_count = 3;
    ASSERT_EQ(0, s.dhcp_event_sel);
    view_dhcp_snoop_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(1, s.dhcp_event_sel);
    view_dhcp_snoop_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(2, s.dhcp_event_sel);
    view_dhcp_snoop_key(&s, SLOTH_KEY_DOWN);   /* clamp */
    ASSERT_EQ(2, s.dhcp_event_sel);
    view_dhcp_snoop_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(1, s.dhcp_event_sel);
    view_dhcp_snoop_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(0, s.dhcp_event_sel);
    view_dhcp_snoop_key(&s, SLOTH_KEY_UP);   /* clamp */
    ASSERT_EQ(0, s.dhcp_event_sel);
}

static void test_clear_key_resets_state(void) {
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x77},
        .yiaddr = (1u<<24), .msg_type = 5, .hostname = "x"
    };
    uint8_t buf[300]; char info[64];
    dhcp_snoop(NULL, 0, buf, build_dhcp(&a, buf, sizeof(buf)), info, sizeof(info));

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    s.dhcp_event_sel = 1;
    ASSERT_GT(s.dhcp_event_count, 0);

    view_dhcp_snoop_key(&s, 'c');
    ASSERT_EQ(0, s.dhcp_event_count);
    ASSERT_EQ(0, s.dhcp_event_sel);
}

/* ── Entry point ────────────────────────────────────────── */

/* #138: option 12 (RFC 2132 §3.14) is stored through netstr_copy().
 * Mutation-proved: the memcpy restored in dhcp_snoop.c reddens it. */
static void test_hostname_control_octets_marked(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x34},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|51u,
        .msg_type = 5, .hostname = "evil\rhost\x1b"
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_event_count);
    ASSERT_STR("evil?host?", s.dhcp_events[0].hostname);
}

/* #110: already tallied since #91; now the shared stab_t eviction. The
 * test pins that the count survived the move and the victim is still
 * the least recently seen client. */
static void test_table_full_evicts_oldest_and_tallies(void) {
    reset();
    sh_evict_reset();
    uint8_t buf[512];
    dhcp_args_t a; memset(&a, 0, sizeof(a));
    a.op = 1; a.msg_type = 1;                   /* DISCOVER */
    a.mac[0] = 0x02; a.mac[1] = 0x44;
    for (int i = 0; i < MAX_DHCP_EVENTS; i++) {
        a.mac[4] = (uint8_t)(i >> 8); a.mac[5] = (uint8_t)i;
        int n = build_dhcp(&a, buf, sizeof(buf));
        ASSERT_EQ(dhcp_snoop(NULL, 0, buf, n, NULL, 0), 1);
    }
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_DHCP_EVENT), 0);
    a.mac[4] = 0xff; a.mac[5] = 0xff;
    int n = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(dhcp_snoop(NULL, 0, buf, n, NULL, 0), 1);
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_DHCP_EVENT), 1);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(s.dhcp_event_count, MAX_DHCP_EVENTS);
    int have_new = 0, have_first = 0;
    for (int i = 0; i < s.dhcp_event_count; i++) {
        if (strcmp(s.dhcp_events[i].mac, "02:44:00:00:ff:ff") == 0) have_new = 1;
        if (strcmp(s.dhcp_events[i].mac, "02:44:00:00:00:00") == 0) have_first = 1;
    }
    ASSERT(have_new);
    ASSERT(!have_first);
    reset();
}

/* ── Option 3 / 121 parsing (#263) ─────────────────────────── */

static void test_opt121_default_route_parsed(void) {
    reset();
    uint8_t route[16];
    int rn = enc_route(route, 0, 0, 0x0A0A0A01u);  /* 0.0.0.0/0 -> 10.10.10.1 */
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x33},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|50u, .msg_type = 5,
        .opt121 = route, .opt121_len = rn
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_events[0].route_count);
    ASSERT_EQ(0, (int)s.dhcp_events[0].routes[0].prefix_len);
    ASSERT_EQ(0, (int)s.dhcp_events[0].routes[0].prefix);
    ASSERT_EQ(0x0A0A0A01u, s.dhcp_events[0].routes[0].next_hop);
}

static void test_opt121_full_prefix_parsed(void) {
    reset();
    uint8_t route[16];
    int rn = enc_route(route, 32, 0xC0A80101u, 0x0A000001u);
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x34},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|51u, .msg_type = 5,
        .opt121 = route, .opt121_len = rn
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_events[0].route_count);
    ASSERT_EQ(32, (int)s.dhcp_events[0].routes[0].prefix_len);
    ASSERT_EQ(0xC0A80101u, s.dhcp_events[0].routes[0].prefix);
    ASSERT_EQ(0x0A000001u, s.dhcp_events[0].routes[0].next_hop);
}

/* A /12 route carries 2 significant octets (RFC 3442 §3); the decoded
 * prefix must come back left-aligned into the full 32 bits, zero-padded
 * past the 12 bits the wire actually sent — the shape rule_dhcp_opt121's
 * RFC 1918 check (172.16.0.0/12) depends on. */
static void test_opt121_partial_prefix_left_aligned(void) {
    reset();
    uint8_t route[16];
    int rn = enc_route(route, 12, 0xAC100000u, 0x0A000001u);
    ASSERT_EQ(7, rn);  /* 1 (plen) + 2 (sig octets) + 4 (next hop) */
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x35},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|52u, .msg_type = 5,
        .opt121 = route, .opt121_len = rn
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_events[0].route_count);
    ASSERT_EQ(12, (int)s.dhcp_events[0].routes[0].prefix_len);
    ASSERT_EQ(0xAC100000u, s.dhcp_events[0].routes[0].prefix);
}

static void test_opt121_multiple_routes_parsed(void) {
    reset();
    uint8_t opt[32];
    int n1 = enc_route(opt,     0,  0,          0x0A0A0A01u);
    int n2 = enc_route(opt+n1, 32, 0x08080808u, 0x0A0A0A02u);
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x36},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|53u, .msg_type = 5,
        .opt121 = opt, .opt121_len = n1 + n2
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(2, s.dhcp_events[0].route_count);
    ASSERT_EQ(0,  (int)s.dhcp_events[0].routes[0].prefix_len);
    ASSERT_EQ(32, (int)s.dhcp_events[0].routes[1].prefix_len);
    ASSERT_EQ(0x08080808u, s.dhcp_events[0].routes[1].prefix);
}

/* The option is cut mid-second-route: a full first route (9 bytes) plus
 * 3 trailing bytes too few for another. The parser must stop there, not
 * read past what olen says this option holds. */
static void test_opt121_truncated_second_route_stops_safely(void) {
    reset();
    uint8_t opt[32];
    int n1 = enc_route(opt, 32, 0x08080808u, 0x0A0A0A02u);  /* 9 bytes */
    opt[n1]     = 24;    /* a second route's prefix_len... */
    opt[n1 + 1] = 0xC0;  /* ...and one significant octet, then nothing  */
    opt[n1 + 2] = 0xA8;
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x37},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|54u, .msg_type = 5,
        .opt121 = opt, .opt121_len = n1 + 3
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(1, s.dhcp_events[0].route_count);
}

static void test_opt121_prefix_len_over_32_rejected(void) {
    reset();
    uint8_t opt[8] = { 33, 1, 2, 3, 4, 5 };  /* invalid plen, rest is junk */
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x38},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|55u, .msg_type = 5,
        .opt121 = opt, .opt121_len = sizeof(opt)
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(0, s.dhcp_events[0].route_count);
}

static void test_router_option_parsed(void) {
    reset();
    dhcp_args_t a = {
        .op = 2, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x39},
        .yiaddr = (192u<<24)|(168u<<16)|(1u<<8)|56u, .msg_type = 5,
        .router = 0x0A0A0A01u
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(0x0A0A0A01u, s.dhcp_events[0].router);
}

/* Option 3 / 121 are server-assigned (RFC 2132 §3.5, RFC 3442): a
 * BOOTREQUEST carrying them (a client never legitimately would) must not
 * be believed, the same care already given prl/vci (#155). */
static void test_router_and_routes_ignored_on_request(void) {
    reset();
    uint8_t route[16];
    int rn = enc_route(route, 0, 0, 0x0A0A0A01u);
    dhcp_args_t a = {
        .op = 1, .mac = {0xAA,0xBB,0xCC,0x11,0x22,0x3A},
        .ciaddr = (192u<<24)|(168u<<16)|(1u<<8)|57u, .msg_type = 3,
        .router = 0x0A0A0A02u, .opt121 = route, .opt121_len = rn
    };
    uint8_t buf[300]; char info[64] = "";
    int len = build_dhcp(&a, buf, sizeof(buf));
    ASSERT_EQ(1, dhcp_snoop(NULL, 0, buf, len, info, sizeof(info)));
    TEST_STATE(s); memset(&s, 0, sizeof(s));
    dhcp_snoop_snapshot(&s);
    ASSERT_EQ(0u, s.dhcp_events[0].router);
    ASSERT_EQ(0, s.dhcp_events[0].route_count);
}

void run_dhcp_snoop_tests(void) {
    TEST_SUITE("dhcp_snoop protocol");
    RUN_TEST(test_ack_fills_ip_and_hostname);
    RUN_TEST(test_ack_populates_dns_cache);
    RUN_TEST(test_discover_no_ip);
    RUN_TEST(test_discover_no_dns_cache);
    RUN_TEST(test_request_uses_ciaddr);
    RUN_TEST(test_dedup_same_mac);
    RUN_TEST(test_different_mac_separate_entries);
    RUN_TEST(test_too_short_rejected);
    RUN_TEST(test_wrong_op_rejected);
    RUN_TEST(test_wrong_htype_rejected);
    RUN_TEST(test_bad_magic_rejected);
    RUN_TEST(test_no_message_type_rejected);
    RUN_TEST(test_info_contains_hostname_and_ip);
    RUN_TEST(test_info_no_hostname);
    RUN_TEST(test_last_seen_set);
    RUN_TEST(test_clear_empties_table);

    TEST_SUITE("dhcp_snoop view");
    RUN_TEST(test_draw_empty_state);
    RUN_TEST(test_draw_with_entries);
    RUN_TEST(test_nav_down_up);
    RUN_TEST(test_clear_key_resets_state);
    RUN_TEST(test_hostname_control_octets_marked);
    RUN_TEST(test_table_full_evicts_oldest_and_tallies);

    TEST_SUITE("dhcp_snoop option 3 / 121 (#263)");
    RUN_TEST(test_opt121_default_route_parsed);
    RUN_TEST(test_opt121_full_prefix_parsed);
    RUN_TEST(test_opt121_partial_prefix_left_aligned);
    RUN_TEST(test_opt121_multiple_routes_parsed);
    RUN_TEST(test_opt121_truncated_second_route_stops_safely);
    RUN_TEST(test_opt121_prefix_len_over_32_rejected);
    RUN_TEST(test_router_option_parsed);
    RUN_TEST(test_router_and_routes_ignored_on_request);
}
