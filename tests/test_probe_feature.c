#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "runner.h"
#include "probe_feature.h"
#include "seqnum_track.h"
#include "siphash.h"

/* tests/test_probe_feature.c - the per-burst probe feature record
 * (#229 slice A1, include/probe_feature.h).
 *
 * Every element list here is built octet by octet from IEEE 802.11-2020
 * clause 9.4.2 (and WSC 2.0 section 12 for the WPS attributes). No
 * capture, no pcap, no address of a real device: the OUI 00:17:F2 and
 * the bodies under it are invented values in a real framing.
 *
 * Each refusal and each "does not" below was seen red under the
 * mutation its comment names, then restored. */

/* ── Builders ───────────────────────────────────────────────────── */

typedef struct { uint8_t b[600]; int n; int over; } ieb_t;

static void ie_put(ieb_t *l, uint8_t tag, const uint8_t *body, int len) {
    if (l->n + 2 + len > (int)sizeof(l->b)) { l->over = 1; return; }
    l->b[l->n++] = tag;
    l->b[l->n++] = (uint8_t)len;
    if (len > 0) memcpy(l->b + l->n, body, (size_t)len);
    l->n += len;
}

static void ie_ssid(ieb_t *l, const char *s) {
    ie_put(l, 0, (const uint8_t *)s, (int)strlen(s));
}

/* Element ID 255: the first body octet is the Element ID Extension. */
static void ie_ext(ieb_t *l, uint8_t ext, const uint8_t *content, int len) {
    uint8_t t[64];
    if (len > 63) { l->over = 1; return; }
    t[0] = ext;
    if (len > 0) memcpy(t + 1, content, (size_t)len);
    ie_put(l, 255, t, len + 1);
}

/* Vendor Specific (221): OUI, one type octet, then the body. */
static void ie_vendor(ieb_t *l, uint8_t o0, uint8_t o1, uint8_t o2,
                      uint8_t type, const uint8_t *body, int len) {
    uint8_t t[255];
    if (len > 251) { l->over = 1; return; }
    t[0] = o0; t[1] = o1; t[2] = o2; t[3] = type;
    if (len > 0) memcpy(t + 4, body, (size_t)len);
    ie_put(l, 221, t, len + 4);
}

static const uint8_t RATES_24[8] = { 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18, 0x24 };
static const uint8_t XRATES[4]   = { 0x30, 0x48, 0x60, 0x6c };
static const uint8_t RATES_5[8]  = { 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c };
static const uint8_t EXTCAP[8]   = { 0x04, 0x00, 0x08, 0x80, 0x00, 0x00, 0x00, 0x40 };
static const uint8_t VBODY[4]    = { 0x01, 0x02, 0x03, 0x04 };

/* 26 octets of HT Capabilities and 12 of VHT: the lengths are the
 * clause's, the content is a pattern. */
static void ht_body(uint8_t out[26])  { for (int i = 0; i < 26; i++) out[i] = (uint8_t)(0x20 + i); }
static void vht_body(uint8_t out[12]) { for (int i = 0; i < 12; i++) out[i] = (uint8_t)(0x90 + i); }

/* One invented model's 2.4 GHz probe request. `ssid` NULL means the
 * wildcard. Tag order: 0, 1, 3, 50, 45, 127, 221. */
static void phone_24(ieb_t *l, const char *ssid, uint8_t ds_channel) {
    uint8_t ht[26];
    ht_body(ht);
    memset(l, 0, sizeof(*l));
    ie_ssid(l, ssid ? ssid : "");
    ie_put(l, 1, RATES_24, 8);
    ie_put(l, 3, &ds_channel, 1);
    ie_put(l, 50, XRATES, 4);
    ie_put(l, 45, ht, 26);
    ie_put(l, 127, EXTCAP, 8);
    ie_vendor(l, 0x00, 0x17, 0xf2, 0x0a, VBODY, 4);
}

/* The same model on 5 GHz: other rates, no DSSS element, plus VHT. */
static void phone_5(ieb_t *l, const char *ssid) {
    uint8_t ht[26], vht[12];
    ht_body(ht);
    vht_body(vht);
    memset(l, 0, sizeof(*l));
    ie_ssid(l, ssid ? ssid : "");
    ie_put(l, 1, RATES_5, 8);
    ie_put(l, 45, ht, 26);
    ie_put(l, 127, EXTCAP, 8);
    ie_put(l, 191, vht, 12);
    ie_vendor(l, 0x00, 0x17, 0xf2, 0x0a, VBODY, 4);
}

static const uint8_t KEY1[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static const uint8_t KEY2[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17 };

/* Locally administered, individual: the shape of a randomised address. */
static const uint8_t MAC_A[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0xa1 };
static const uint8_t MAC_B[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0xb2 };
static const uint8_t MAC_G[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

static int all_zero(const void *p, size_t n) {
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++) if (b[i]) return 0;
    return 1;
}

/* ── Aggregator harness ─────────────────────────────────────────── */

static pfeat_agg_t   g_a;
static pfeat_burst_t g_out[80];
static int           g_nout;

static void on_burst(const pfeat_burst_t *b, void *ctx) {
    (void)ctx;
    if (g_nout < (int)(sizeof(g_out) / sizeof(g_out[0])))
        memcpy(&g_out[g_nout], b, sizeof(*b));
    g_nout++;
}

static void agg_start(const uint8_t key[16]) {
    g_nout = 0;
    memset(g_out, 0, sizeof(g_out));
    pfeat_agg_init(&g_a, key, on_burst, NULL);
}

static int feed_if(const uint8_t mac[6], uint8_t band, uint8_t ch, uint8_t ifidx,
                   uint64_t ts, uint16_t seq, const ieb_t *l) {
    pfeat_frame_t f;
    memset(&f, 0, sizeof(f));
    memcpy(f.ta, mac, 6);
    f.ts_us   = ts;
    f.band    = band;
    f.channel = ch;
    f.ifidx   = ifidx;
    f.rssi    = -60;
    f.seq     = seq;
    f.ies     = l->b;
    f.ielen   = l->n;
    return pfeat_agg_observe(&g_a, &f);
}

static int feed(const uint8_t mac[6], uint8_t band, uint64_t ts, uint16_t seq,
                const ieb_t *l) {
    return feed_if(mac, band, band == PFEAT_BAND_2G4 ? 6 : 36, 0, ts, seq, l);
}

/* A one-frame burst, closed and copied out, through a fresh aggregator. */
static void one_burst(pfeat_burst_t *out, const uint8_t mac[6], uint8_t band,
                      uint64_t ts, uint16_t seq, const ieb_t *l) {
    agg_start(KEY1);
    (void)feed(mac, band, ts, seq, l);
    (void)pfeat_agg_flush(&g_a, UINT64_MAX);
    memcpy(out, &g_out[0], sizeof(*out));
}

#define SEC 1000000ull

/* ── Extractor ──────────────────────────────────────────────────── */

static void test_extract_keeps_order_and_bits(void) {
    ieb_t l;
    pfeat_ie_t ie;
    pfeat_ssid_t ss;
    uint8_t ht[26];
    ht_body(ht);
    phone_24(&l, "homenet", 6);
    ASSERT_EQ(l.over, 0);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, KEY1, &ie, &ss), 0);

    static const uint16_t want[7] = { 0, 1, 3, 50, 45, 127, 221 };
    ASSERT_EQ(ie.n_tags, 7);
    for (int i = 0; i < 7; i++) ASSERT_EQ(ie.tags[i], want[i]);
    ASSERT_EQ(ie.tags_trunc, 0);

    ASSERT_EQ(ie.rates.present, 1);
    ASSERT_EQ(ie.rates.len, 8);
    ASSERT(memcmp(ie.rates.b, RATES_24, 8) == 0);
    ASSERT_EQ(ie.xrates.len, 4);
    ASSERT(memcmp(ie.xrates.b, XRATES, 4) == 0);
    ASSERT_EQ(ie.ht.len, 26);
    ASSERT(memcmp(ie.ht.b, ht, 26) == 0);
    ASSERT_EQ(ie.extcap.len, 8);
    ASSERT(memcmp(ie.extcap.b, EXTCAP, 8) == 0);
    ASSERT_EQ(ie.vht.present, 0);
    ASSERT_EQ(ie.he.present, 0);
    ASSERT_EQ(ie.eht.present, 0);

    ASSERT_EQ(ie.n_vendor, 1);
    ASSERT_EQ(ie.vendor[0].oui[0], 0x00);
    ASSERT_EQ(ie.vendor[0].oui[1], 0x17);
    ASSERT_EQ(ie.vendor[0].oui[2], 0xf2);
    ASSERT_EQ(ie.vendor[0].has_type, 1);
    ASSERT_EQ(ie.vendor[0].type, 0x0a);
    ASSERT_EQ(ie.vendor[0].wps, 0);
    ASSERT_EQ(ie.vendor[0].len, 4);
    ASSERT(memcmp(ie.vendor[0].body, VBODY, 4) == 0);

    ASSERT_EQ(ss.present, 1);
    ASSERT_EQ(ss.wildcard, 0);
    ASSERT(ss.digest == siphash24(KEY1, "homenet", 7));

    /* An empty list is a probe request with no elements, not a fault. */
    ASSERT_EQ(pfeat_ie_extract(l.b, 0, KEY1, &ie, &ss), 0);
    ASSERT_EQ(ie.n_tags, 0);
    ASSERT_EQ(ss.present, 0);
    /* No SSID wanted, no key needed. */
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), 0);
    ASSERT_EQ(ie.n_tags, 7);
}

/* Element ID 255: HE is extension 35 and EHT 108; any other extension
 * keeps its place in the order and nothing else.
 * (Seen red with 35 and 108 swapped in the extractor.) */
static void test_extract_extension_elements(void) {
    static const uint8_t he[5]  = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5 };
    static const uint8_t eht[3] = { 0xb1, 0xb2, 0xb3 };
    static const uint8_t oth[2] = { 0xc1, 0xc2 };
    ieb_t l;
    pfeat_ie_t ie;
    memset(&l, 0, sizeof(l));
    ie_ext(&l, 35, he, 5);
    ie_ext(&l, 2, oth, 2);
    ie_ext(&l, 108, eht, 3);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), 0);
    ASSERT_EQ(ie.n_tags, 3);
    ASSERT_EQ(ie.tags[0], PFEAT_TAG_EXT | 35);
    ASSERT_EQ(ie.tags[1], PFEAT_TAG_EXT | 2);
    ASSERT_EQ(ie.tags[2], PFEAT_TAG_EXT | 108);
    ASSERT_EQ(ie.he.present, 1);
    ASSERT_EQ(ie.he.len, 5);
    ASSERT(memcmp(ie.he.b, he, 5) == 0);
    ASSERT_EQ(ie.eht.present, 1);
    ASSERT_EQ(ie.eht.len, 3);
    ASSERT(memcmp(ie.eht.b, eht, 3) == 0);
}

/* A list cut anywhere but on an element boundary is rejected, and a
 * rejected list leaves both outputs zeroed.
 * (Seen red with the final `st == TLV_END` test replaced by `0`-always,
 * and with the two memsets after a failed walk removed.) */
static void test_truncated_lists_are_rejected(void) {
    ieb_t l;
    phone_24(&l, "homenet", 6);
    uint8_t boundary[600];
    memset(boundary, 0, sizeof(boundary));
    for (int off = 0; off < l.n; off += 2 + l.b[off + 1]) boundary[off] = 1;

    int rejected = 0, accepted = 0;
    for (int cut = 1; cut < l.n; cut++) {
        /* An allocation of exactly `cut` octets: an over-read is the
         * sanitizer's to see. */
        uint8_t *copy = malloc((size_t)cut);
        ASSERT(copy != NULL);
        if (!copy) return;
        memcpy(copy, l.b, (size_t)cut);
        pfeat_ie_t ie;
        pfeat_ssid_t ss;
        memset(&ie, 0xa5, sizeof(ie));
        memset(&ss, 0xa5, sizeof(ss));
        int rc = pfeat_ie_extract(copy, cut, KEY1, &ie, &ss);
        if (boundary[cut]) {
            ASSERT_EQ(rc, 0);
            accepted++;
        } else {
            ASSERT_EQ(rc, -1);
            ASSERT(all_zero(&ie, sizeof(ie)));
            ASSERT(all_zero(&ss, sizeof(ss)));
            rejected++;
        }
        free(copy);
    }
    ASSERT_EQ(accepted, 6);                 /* six inner boundaries */
    ASSERT_EQ(rejected, l.n - 1 - 6);

    /* A last element that claims one octet more than the list holds. */
    l.b[l.n - 10 + 1]++;                    /* the vendor element's length */
    pfeat_ie_t ie;
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), -1);
    ASSERT(all_zero(&ie, sizeof(ie)));
}

static int one_elem_rc(uint8_t tag, int len) {
    ieb_t l;
    uint8_t body[64];
    pfeat_ie_t ie;
    pfeat_ssid_t ss;
    memset(&l, 0, sizeof(l));
    memset(body, 0x41, sizeof(body));
    ie_put(&l, tag, body, len);
    return pfeat_ie_extract(l.b, l.n, KEY1, &ie, &ss);
}

static int two_elem_rc(uint8_t tag, int len) {
    ieb_t l;
    uint8_t body[64];
    pfeat_ie_t ie;
    pfeat_ssid_t ss;
    memset(&l, 0, sizeof(l));
    memset(body, 0x23, sizeof(body));   /* 0x23 = 35: also a valid HE ext id */
    ie_put(&l, tag, body, len);
    ie_put(&l, tag, body, len);
    return pfeat_ie_extract(l.b, l.n, KEY1, &ie, &ss);
}

/* Each length rule, with the nearest length that is accepted beside it.
 * (Seen red one rule at a time: each `return -1` of the switch in
 * extract() removed, and `len < 3` in vendor_put() relaxed.) */
static void test_malformed_elements_are_rejected(void) {
    ASSERT_EQ(one_elem_rc(0, 32), 0);       /* SSID, 9.4.2.2 */
    ASSERT_EQ(one_elem_rc(0, 33), -1);
    ASSERT_EQ(one_elem_rc(1, 0), -1);       /* Supported Rates, 9.4.2.3 */
    ASSERT_EQ(one_elem_rc(1, 1), 0);
    ASSERT_EQ(one_elem_rc(1, 8), 0);
    ASSERT_EQ(one_elem_rc(1, 9), -1);
    ASSERT_EQ(one_elem_rc(3, 0), -1);       /* DSSS Parameter Set, 9.4.2.4 */
    ASSERT_EQ(one_elem_rc(3, 1), 0);
    ASSERT_EQ(one_elem_rc(3, 2), -1);
    ASSERT_EQ(one_elem_rc(45, 25), -1);     /* HT Capabilities, 9.4.2.55 */
    ASSERT_EQ(one_elem_rc(45, 26), 0);
    ASSERT_EQ(one_elem_rc(45, 27), -1);
    ASSERT_EQ(one_elem_rc(191, 11), -1);    /* VHT Capabilities, 9.4.2.157 */
    ASSERT_EQ(one_elem_rc(191, 12), 0);
    ASSERT_EQ(one_elem_rc(191, 13), -1);
    ASSERT_EQ(one_elem_rc(50, 0), -1);      /* Extended Supported Rates */
    ASSERT_EQ(one_elem_rc(50, 1), 0);
    ASSERT_EQ(one_elem_rc(127, 0), -1);     /* Extended Capabilities */
    ASSERT_EQ(one_elem_rc(127, 1), 0);
    ASSERT_EQ(one_elem_rc(255, 0), -1);     /* no Element ID Extension */
    ASSERT_EQ(one_elem_rc(255, 1), 0);
    ASSERT_EQ(one_elem_rc(221, 2), -1);     /* shorter than an OUI */
    ASSERT_EQ(one_elem_rc(221, 3), 0);
    ASSERT_EQ(one_elem_rc(7, 0), 0);        /* an element not kept: any length */

    /* A second copy of a single-instance element. */
    ASSERT_EQ(two_elem_rc(0, 4), -1);
    ASSERT_EQ(two_elem_rc(1, 4), -1);
    ASSERT_EQ(two_elem_rc(3, 1), -1);
    ASSERT_EQ(two_elem_rc(45, 26), -1);
    ASSERT_EQ(two_elem_rc(50, 4), -1);
    ASSERT_EQ(two_elem_rc(127, 4), -1);
    ASSERT_EQ(two_elem_rc(191, 12), -1);
    ASSERT_EQ(two_elem_rc(255, 4), -1);     /* two HE (ext 0x23 = 35) */
    ASSERT_EQ(two_elem_rc(221, 8), 0);      /* vendor elements may repeat */
    ASSERT_EQ(two_elem_rc(7, 3), 0);        /* so may one this does not keep */

    /* Arguments. */
    pfeat_ie_t ie;
    pfeat_ssid_t ss;
    uint8_t b[2] = { 0, 0 };
    ASSERT_EQ(pfeat_ie_extract(b, -1, KEY1, &ie, &ss), -1);
    ASSERT_EQ(pfeat_ie_extract(NULL, 2, KEY1, &ie, &ss), -1);
    ASSERT_EQ(pfeat_ie_extract(b, 2, KEY1, NULL, &ss), -1);
    /* An SSID digest is wanted and there is no key to make it under. */
    ASSERT_EQ(pfeat_ie_extract(b, 2, NULL, &ie, &ss), -1);

    /* A vendor element of exactly an OUI has no type octet. */
    ieb_t l;
    static const uint8_t oui[3] = { 0x00, 0x17, 0xf2 };
    memset(&l, 0, sizeof(l));
    ie_put(&l, 221, oui, 3);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), 0);
    ASSERT_EQ(ie.vendor[0].has_type, 0);
    ASSERT_EQ(ie.vendor[0].len, 0);
}

/* More elements than the record keeps: the walk still validates all of
 * them and the record says it is short. */
static void test_overflow_is_flagged_not_dropped_silently(void) {
    ieb_t l;
    pfeat_ie_t ie;
    static const uint8_t one = 0x01;
    memset(&l, 0, sizeof(l));
    for (int i = 0; i < PFEAT_TAGS_MAX; i++) ie_put(&l, 7, &one, 1);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), 0);
    ASSERT_EQ(ie.n_tags, PFEAT_TAGS_MAX);
    ASSERT_EQ(ie.tags_trunc, 0);
    ie_put(&l, 7, &one, 1);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), 0);
    ASSERT_EQ(ie.n_tags, PFEAT_TAGS_MAX);
    ASSERT_EQ(ie.tags_trunc, 1);
    /* ... and a bad element after the last kept one still rejects. */
    ie_put(&l, 45, &one, 1);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), -1);

    memset(&l, 0, sizeof(l));
    for (int i = 0; i < PFEAT_VENDOR_MAX; i++)
        ie_vendor(&l, 0x00, 0x17, 0xf2, (uint8_t)i, VBODY, 4);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), 0);
    ASSERT_EQ(ie.n_vendor, PFEAT_VENDOR_MAX);
    ASSERT_EQ(ie.vendor_trunc, 0);
    ie_vendor(&l, 0x00, 0x17, 0xf2, 0x77, VBODY, 4);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, NULL, &ie, NULL), 0);
    ASSERT_EQ(ie.n_vendor, PFEAT_VENDOR_MAX);
    ASSERT_EQ(ie.vendor_trunc, 1);
    ASSERT_EQ(ie.vendor[PFEAT_VENDOR_MAX - 1].type, PFEAT_VENDOR_MAX - 1);
}

/* The DSSS Parameter Set's Current Channel is the channel the frame
 * went out on: one scan gives a different value per channel. It is
 * masked, and so is the SSID: two frames of one scan give one record.
 * (Seen red with the octet stored into the record under tag 3.) */
static void test_channel_and_ssid_do_not_reach_the_record(void) {
    ieb_t l1, l6;
    pfeat_ie_t a, b;
    phone_24(&l1, "homenet", 1);
    phone_24(&l6, "another-network", 6);
    ASSERT_EQ(pfeat_ie_extract(l1.b, l1.n, NULL, &a, NULL), 0);
    ASSERT_EQ(pfeat_ie_extract(l6.b, l6.n, NULL, &b, NULL), 0);
    ASSERT(memcmp(&a, &b, sizeof(a)) == 0);
    ASSERT_EQ(a.tags[2], 3);                /* the tag keeps its place */
    /* The control: a rate changed is seen. */
    l6.b[2 + 15 + 2 + 7]++;                 /* last octet of Supported Rates */
    ASSERT_EQ(pfeat_ie_extract(l6.b, l6.n, NULL, &b, NULL), 0);
    ASSERT(memcmp(&a, &b, sizeof(a)) != 0);
    ASSERT_EQ(b.rates.b[7], 0x25);
}

/* One WPS attribute: 2-octet type, 2-octet length, big endian. */
static int wps_attr(uint8_t *p, uint16_t type, const uint8_t *v, int len) {
    p[0] = (uint8_t)(type >> 8); p[1] = (uint8_t)type;
    p[2] = 0;                    p[3] = (uint8_t)len;
    memcpy(p + 4, v, (size_t)len);
    return 4 + len;
}

static void wps_list(ieb_t *l, uint16_t assoc, uint16_t cfgerr, uint16_t pwid,
                     uint16_t methods) {
    uint8_t w[64], v[2];
    int n = 0;
    v[0] = 0x10;
    n += wps_attr(w + n, 0x104a, v, 1);                    /* Version */
    v[0] = (uint8_t)(methods >> 8); v[1] = (uint8_t)methods;
    n += wps_attr(w + n, 0x1008, v, 2);                    /* Config Methods */
    v[0] = (uint8_t)(assoc >> 8); v[1] = (uint8_t)assoc;
    n += wps_attr(w + n, 0x1002, v, 2);                    /* Association State */
    v[0] = (uint8_t)(cfgerr >> 8); v[1] = (uint8_t)cfgerr;
    n += wps_attr(w + n, 0x1009, v, 2);                    /* Configuration Error */
    v[0] = (uint8_t)(pwid >> 8); v[1] = (uint8_t)pwid;
    n += wps_attr(w + n, 0x1012, v, 2);                    /* Device Password ID */
    memset(l, 0, sizeof(*l));
    ie_vendor(l, 0x00, 0x50, 0xf2, 0x04, w, n);
}

/* The three WPS attributes that report a registration's state are
 * masked: value octets zero, type and length kept. Config Methods is
 * not one of them and is seen.
 * (Seen red three times, each of the three types taken out of
 * wps_mask() in turn; and with the `wps_mask() != 0` rejection
 * removed.) */
static void test_wps_state_attributes_are_masked(void) {
    ieb_t la, lb;
    pfeat_ie_t a, b;
    wps_list(&la, 0x0000, 0x0000, 0x0000, 0x2108);
    ASSERT_EQ(pfeat_ie_extract(la.b, la.n, NULL, &a, NULL), 0);
    ASSERT_EQ(a.n_vendor, 1);
    ASSERT_EQ(a.vendor[0].wps, 1);
    ASSERT_EQ(a.vendor[0].len, 5 + 6 + 6 + 6 + 6);
    /* Config Methods' value at 5 + 4: kept. Association State's type
     * and length at 11: kept. */
    ASSERT_EQ(a.vendor[0].body[9], 0x21);
    ASSERT_EQ(a.vendor[0].body[10], 0x08);
    ASSERT_EQ(a.vendor[0].body[11], 0x10);
    ASSERT_EQ(a.vendor[0].body[12], 0x02);
    ASSERT_EQ(a.vendor[0].body[14], 0x02);

    wps_list(&lb, 0x0001, 0x0000, 0x0000, 0x2108);         /* state only */
    ASSERT_EQ(pfeat_ie_extract(lb.b, lb.n, NULL, &b, NULL), 0);
    ASSERT(memcmp(&a, &b, sizeof(a)) == 0);
    wps_list(&lb, 0x0000, 0x0012, 0x0000, 0x2108);         /* error only */
    ASSERT_EQ(pfeat_ie_extract(lb.b, lb.n, NULL, &b, NULL), 0);
    ASSERT(memcmp(&a, &b, sizeof(a)) == 0);
    wps_list(&lb, 0x0000, 0x0000, 0x0004, 0x2108);         /* password id only */
    ASSERT_EQ(pfeat_ie_extract(lb.b, lb.n, NULL, &b, NULL), 0);
    ASSERT(memcmp(&a, &b, sizeof(a)) == 0);

    wps_list(&lb, 0x0000, 0x0000, 0x0000, 0x2188);         /* Config Methods */
    ASSERT_EQ(pfeat_ie_extract(lb.b, lb.n, NULL, &b, NULL), 0);
    ASSERT(memcmp(&a, &b, sizeof(a)) != 0);
    ASSERT(a.vendor[0].hash != b.vendor[0].hash);

    /* Attributes that do not tile the element: the last one claims an
     * octet the element does not have. */
    la.b[la.n - 3]++;
    ASSERT_EQ(pfeat_ie_extract(la.b, la.n, NULL, &a, NULL), -1);
    /* The same bytes under another vendor type are not WPS and are not
     * walked. */
    la.b[5] = 0x02;
    ASSERT_EQ(pfeat_ie_extract(la.b, la.n, NULL, &a, NULL), 0);
    ASSERT_EQ(a.vendor[0].wps, 0);
}

/* ── Directed SSIDs ─────────────────────────────────────────────── */

/* A digest means something only under its key.
 * (Seen red with the key argument of siphash24() replaced by a fixed
 * all-zero key.) */
static void test_digests_differ_between_keys(void) {
    ieb_t l, m;
    pfeat_ie_t ie;
    pfeat_ssid_t s1, s2, s3, s4;
    phone_24(&l, "CorpNet-Guest-5G", 6);
    phone_24(&m, "CorpNet-Guest-5H", 6);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, KEY1, &ie, &s1), 0);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, KEY2, &ie, &s2), 0);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, KEY1, &ie, &s3), 0);
    ASSERT_EQ(pfeat_ie_extract(m.b, m.n, KEY1, &ie, &s4), 0);
    ASSERT(s1.digest != s2.digest);
    ASSERT(s1.digest == s3.digest);
    ASSERT(s1.digest != s4.digest);
    ASSERT(s1.digest != 0);

    /* The wildcard is counted and not digested. */
    phone_24(&l, NULL, 6);
    ASSERT_EQ(pfeat_ie_extract(l.b, l.n, KEY1, &ie, &s1), 0);
    ASSERT_EQ(s1.present, 1);
    ASSERT_EQ(s1.wildcard, 1);
    ASSERT(s1.digest == 0);
}

/* 1 when any 4 consecutive octets of `needle` occur in the region. */
static int holds_fragment(const void *region, size_t rn, const char *needle) {
    const uint8_t *r = region;
    size_t nl = strlen(needle);
    for (size_t k = 0; k + 4 <= nl; k++)
        for (size_t i = 0; i + 4 <= rn; i++)
            if (memcmp(r + i, needle + k, 4) == 0) return 1;
    return 0;
}

/* No SSID octets anywhere in the burst record, nor in the aggregator
 * that built it.
 * (Seen red with the digest replaced by the SSID's first eight
 * octets.) */
static void test_record_holds_no_plaintext_ssid(void) {
    static const char ssid[] = "CorpNet-Guest-5G";
    ieb_t l;
    phone_24(&l, ssid, 6);
    agg_start(KEY1);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 100, &l), PFEAT_OK);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 20000, 101, &l), PFEAT_OK);
    /* The harness itself can see the fragment in the frame it built. */
    ASSERT_EQ(holds_fragment(l.b, (size_t)l.n, ssid), 1);
    ASSERT_EQ(holds_fragment(&g_a, sizeof(g_a), ssid), 0);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 1);
    ASSERT_EQ(g_nout, 1);
    ASSERT_EQ(g_out[0].n_ssid, 1);
    ASSERT(g_out[0].ssid[0] == siphash24(KEY1, ssid, sizeof(ssid) - 1));
    ASSERT_EQ(holds_fragment(&g_out[0], sizeof(g_out[0]), ssid), 0);
}

/* ── Aggregator ─────────────────────────────────────────────────── */

/* A zeroed aggregator is off: it parses nothing, digests nothing and
 * stores nothing, and only pfeat_agg_init() with a key turns it on.
 * This is the test the future switch's "off builds no record" rests
 * on, because the call site in src/capture/probe.c is outside the test
 * build.
 * (Seen red with the `!a->on` return removed from pfeat_agg_observe(),
 * and with pfeat_agg_init() turning on without a key.) */
static void test_an_uninitialised_aggregator_builds_nothing(void) {
    ieb_t l;
    phone_24(&l, "homenet", 6);
    g_nout = 0;
    memset(&g_a, 0, sizeof(g_a));
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &l), PFEAT_OFF);
    pfeat_agg_hop(&g_a, 0, 1 * SEC);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 0);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 0);
    ASSERT(all_zero(&g_a, sizeof(g_a)));
    ASSERT_EQ(g_nout, 0);

    pfeat_agg_init(&g_a, NULL, on_burst, NULL);
    ASSERT_EQ(g_a.on, 0);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &l), PFEAT_OFF);
    ASSERT(all_zero(&g_a, sizeof(g_a)));

    ASSERT_EQ(pfeat_agg_observe(NULL, NULL), PFEAT_BAD_ARG);

    agg_start(KEY1);
    ASSERT_EQ(g_a.on, 1);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &l), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 1);
}

/* The window is 100 ms from the burst's first frame: 99,999 us is in,
 * 100,000 us is the next burst.
 * (Seen red with `<` made `<=` in in_window(), and with `>=` made `>`
 * in pfeat_agg_flush().) */
static void test_burst_closes_at_100_ms(void) {
    ieb_t l;
    phone_24(&l, "homenet", 1);
    agg_start(KEY1);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 1, 0, 1 * SEC, 100, &l), PFEAT_OK);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 6, 0, 1 * SEC + 20000, 101, &l), PFEAT_OK);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 11, 0, 1 * SEC + 99999, 102, &l), PFEAT_OK);
    ASSERT_EQ(g_nout, 0);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 1);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 1, 0, 1 * SEC + 100000, 103, &l), PFEAT_OK);
    ASSERT_EQ(g_nout, 1);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 1);

    const pfeat_burst_t *b = &g_out[0];
    ASSERT(memcmp(b->mac, MAC_A, 6) == 0);
    ASSERT_EQ(b->addr_local, 1);
    ASSERT_EQ(b->band, PFEAT_BAND_2G4);
    ASSERT_EQ(b->partial, 0);
    ASSERT_EQ(b->ie_varied, 0);
    ASSERT_EQ(b->n_frames, 3);
    ASSERT_EQ(b->frames_total, 3);
    ASSERT(b->first_us == 1 * SEC);
    ASSERT(b->last_us == 1 * SEC + 99999);
    ASSERT_EQ(b->seq_first, 100);
    ASSERT_EQ(b->seq_last, 102);
    ASSERT_EQ(b->frame[0].dt_us, 0);
    ASSERT_EQ(b->frame[1].dt_us, 20000);
    ASSERT_EQ(b->frame[2].dt_us, 99999);
    ASSERT_EQ(b->frame[0].channel, 1);
    ASSERT_EQ(b->frame[1].channel, 6);
    ASSERT_EQ(b->frame[2].channel, 11);
    ASSERT_EQ(b->frame[1].seq, 101);
    ASSERT_EQ(b->frame[1].rssi, -60);
    ASSERT_EQ(b->if_mask, 1);
    ASSERT_EQ(b->ie.n_tags, 7);

    /* The second burst has no later frame: only the flush closes it. */
    ASSERT_EQ(pfeat_agg_flush(&g_a, 1 * SEC + 100000 + 99999), 0);
    ASSERT_EQ(g_nout, 1);
    ASSERT_EQ(pfeat_agg_flush(&g_a, 1 * SEC + 100000 + 100000), 1);
    ASSERT_EQ(g_nout, 2);
    ASSERT_EQ(g_out[1].seq_first, 103);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 0);
    ASSERT_EQ(g_a.n_frames, 4);
    ASSERT_EQ(g_a.n_bursts, 2);

    /* A globally administered address is recorded as one. */
    ASSERT_EQ(feed(MAC_G, PFEAT_BAND_2G4, 9 * SEC, 1, &l), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 1);
    ASSERT_EQ(g_out[2].addr_local, 0);
}

/* Flush with a time before a burst began closes nothing, and a frame
 * stamped before its burst began starts a new one. UINT64_MAX is the
 * shutdown flush.
 * (Seen red with `now_us >= b->first_us` removed from the flush, where
 * the unsigned wrap would close the burst, and with in_window() made
 * to answer 1 for an earlier time.) */
static void test_time_stepping_back_does_not_wrap(void) {
    ieb_t l;
    phone_24(&l, NULL, 6);
    agg_start(KEY1);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 5 * SEC, 10, &l), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_flush(&g_a, 4 * SEC), 0);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 1);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 5 * SEC - 1, 11, &l), PFEAT_OK);
    ASSERT_EQ(g_nout, 1);
    ASSERT_EQ(g_out[0].n_frames, 1);
    ASSERT_EQ(g_out[0].wildcard, 1);
    ASSERT_EQ(g_out[0].n_ssid, 0);
    ASSERT_EQ(feed(MAC_B, PFEAT_BAND_2G4, 7 * SEC, 12, &l), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 2);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 2);
    ASSERT_EQ(g_nout, 3);
}

/* One address heard in two bands at once is two bursts: the key is
 * (address, band), because the elements are only comparable in-band.
 * (Seen red with the band test removed from find_slot().) */
static void test_bands_are_separate_bursts(void) {
    ieb_t l24, l5;
    phone_24(&l24, NULL, 6);
    phone_5(&l5, NULL);
    agg_start(KEY1);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &l24), PFEAT_OK);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_5G, 1 * SEC + 1000, 2, &l5), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 2);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 2);
    ASSERT_EQ(g_out[0].ie_varied, 0);
    ASSERT_EQ(g_out[1].ie_varied, 0);
    ASSERT_EQ(g_out[0].band + g_out[1].band, PFEAT_BAND_2G4 + PFEAT_BAND_5G);
}

/* (Seen red one clause at a time in pfeat_agg_observe()'s argument
 * test.) */
static void test_bad_arguments_and_bad_lists_open_nothing(void) {
    static const uint8_t group[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };
    ieb_t l, bad;
    phone_24(&l, NULL, 6);
    agg_start(KEY1);
    ASSERT_EQ(feed(group, PFEAT_BAND_2G4, 1 * SEC, 1, &l), PFEAT_BAD_ARG);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_NONE, 1 * SEC, 1, &l), PFEAT_BAD_ARG);
    ASSERT_EQ(feed(MAC_A, 4, 1 * SEC, 1, &l), PFEAT_BAD_ARG);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 6, PFEAT_IF_MAX, 1 * SEC, 1, &l), PFEAT_BAD_ARG);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 4096, &l), PFEAT_BAD_ARG);
    ASSERT_EQ(pfeat_agg_observe(&g_a, NULL), PFEAT_BAD_ARG);
    ASSERT_EQ(g_a.n_bad_arg, 6);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 0);

    bad = l;
    bad.n--;                                    /* cut inside the last element */
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &bad), PFEAT_BAD_IE);
    ASSERT_EQ(g_a.n_rejected, 1);
    ASSERT_EQ(g_a.n_frames, 0);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 0);

    /* The edges that are accepted. */
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_6G, 1, PFEAT_IF_MAX - 1, 1 * SEC, 4095, &l), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), 1);
    /* A bad list from an address with a burst open leaves it as it was. */
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_6G, 1 * SEC + 10, 1, &bad), PFEAT_BAD_IE);
    ASSERT_EQ(g_a.open[0].frames_total, 1);
}

/* A burst the receiver's hop cut is marked partial.
 * (Seen red with the HOP_TAIL assignment removed from pfeat_agg_hop();
 * with its interface test removed, the other-interface control goes
 * red; with its in_window() test removed, the late-hop control goes
 * red.) */
static void test_a_hop_marks_the_burst_partial(void) {
    ieb_t l;
    phone_24(&l, NULL, 1);
    agg_start(KEY1);
    /* Cut: two frames on interface 0, which retunes 30 ms in. */
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 1, 0, 1 * SEC, 1, &l), PFEAT_OK);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 1, 0, 1 * SEC + 10000, 2, &l), PFEAT_OK);
    /* Not cut: heard on interface 1 only, through the same time. */
    ASSERT_EQ(feed_if(MAC_B, PFEAT_BAND_2G4, 6, 1, 1 * SEC + 5000, 7, &l), PFEAT_OK);
    pfeat_agg_hop(&g_a, 0, 1 * SEC + 30000);
    ASSERT_EQ(pfeat_agg_flush(&g_a, 1 * SEC + 110000), 2);
    for (int i = 0; i < 2; i++) {
        if (memcmp(g_out[i].mac, MAC_A, 6) == 0)
            ASSERT_EQ(g_out[i].partial, PFEAT_PART_HOP_TAIL);
        else
            ASSERT_EQ(g_out[i].partial, 0);
    }
    ASSERT_EQ(g_out[0].partial + g_out[1].partial, PFEAT_PART_HOP_TAIL);

    /* A retune after the window ended cut nothing, even though the
     * burst is still open because no flush has run. */
    agg_start(KEY1);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 1, 0, 3 * SEC, 1, &l), PFEAT_OK);
    pfeat_agg_hop(&g_a, 0, 3 * SEC + 100000);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 1);
    ASSERT_EQ(g_out[0].partial, 0);

    /* An interface the aggregator has no slot for is ignored. */
    pfeat_agg_hop(&g_a, PFEAT_IF_MAX, 4 * SEC);
    ASSERT_EQ(g_a.hop_seen[PFEAT_IF_MAX - 1], 0);
}

/* A burst that begins just after a retune may have begun before it.
 * (Seen red with the HOP_HEAD assignment removed, with its `<` made
 * `<=`, and with the hop_seen test removed: an interface that never
 * retuned has a zero in hop_us, not a retune at time zero.) */
static void test_a_burst_begun_after_a_hop_is_partial(void) {
    ieb_t l;
    phone_24(&l, NULL, 1);
    agg_start(KEY1);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 1, 0, 50000, 1, &l), PFEAT_OK);
    ASSERT_EQ(g_a.open[0].partial, 0);
    agg_start(KEY1);
    pfeat_agg_hop(&g_a, 0, 1 * SEC);
    ASSERT_EQ(feed_if(MAC_A, PFEAT_BAND_2G4, 1, 0, 1 * SEC + 99999, 1, &l), PFEAT_OK);
    ASSERT_EQ(feed_if(MAC_B, PFEAT_BAND_2G4, 1, 0, 1 * SEC + 100000, 1, &l), PFEAT_OK);
    /* Interface 1 has not hopped. */
    ASSERT_EQ(feed_if(MAC_G, PFEAT_BAND_2G4, 1, 1, 1 * SEC + 50000, 1, &l), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 3);
    /* A frame stamped just before the retune is not after it. */
    {
        static const uint8_t mac_e[6] = { 0x0a, 0, 0, 0, 0, 0xe5 };
        pfeat_agg_hop(&g_a, 2, 9 * SEC);
        ASSERT_EQ(feed_if(mac_e, PFEAT_BAND_2G4, 1, 2, 9 * SEC - 1, 1, &l), PFEAT_OK);
        ASSERT_EQ(g_a.open[0].partial, 0);
        ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 1);
    }
    int seen = 0;
    for (int i = 0; i < 3; i++) {
        if (memcmp(g_out[i].mac, MAC_A, 6) == 0) {
            ASSERT_EQ(g_out[i].partial, PFEAT_PART_HOP_HEAD);
            seen++;
        } else {
            ASSERT_EQ(g_out[i].partial, 0);
        }
    }
    ASSERT_EQ(seen, 1);
}

/* Frames of one burst that differ in anything but SSID and channel
 * are noted; the record keeps the first frame's elements.
 * (Seen red with the ie_varied assignment removed.) */
static void test_elements_varying_inside_a_burst_are_noted(void) {
    ieb_t l1, l2, l3;
    phone_24(&l1, "one", 1);
    phone_24(&l2, "two", 6);
    phone_24(&l3, "one", 1);
    l3.b[5 + 2 + 7] = 0x6c;                     /* last Supported Rate */
    agg_start(KEY1);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &l1), PFEAT_OK);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 100, 2, &l2), PFEAT_OK);
    ASSERT_EQ(g_a.open[0].ie_varied, 0);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 200, 3, &l3), PFEAT_OK);
    ASSERT_EQ(g_a.open[0].ie_varied, 1);
    ASSERT_EQ(g_a.open[0].ie.rates.b[7], 0x24);
    ASSERT_EQ(g_a.open[0].n_ssid, 2);
}

/* The digest set: distinct values only, a flag when it overflows, the
 * wildcard counted apart. And the frame array: sixteen kept, all
 * counted, the last sequence number still the last heard.
 * (Seen red with the duplicate test removed, with ssid_trunc never
 * set, and with frames_total counted only for kept frames.) */
static void test_burst_caps(void) {
    ieb_t l;
    char name[16];
    agg_start(KEY1);
    for (int i = 0; i < PFEAT_SSID_MAX; i++) {
        snprintf(name, sizeof(name), "net-%d", i);
        phone_24(&l, name, 6);
        ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + (uint64_t)i, (uint16_t)i, &l), PFEAT_OK);
        ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + (uint64_t)i, (uint16_t)i, &l), PFEAT_OK);
    }
    ASSERT_EQ(g_a.open[0].n_ssid, PFEAT_SSID_MAX);
    ASSERT_EQ(g_a.open[0].ssid_trunc, 0);
    phone_24(&l, NULL, 6);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 50, 20, &l), PFEAT_OK);
    ASSERT_EQ(g_a.open[0].wildcard, 1);
    ASSERT_EQ(g_a.open[0].n_ssid, PFEAT_SSID_MAX);
    ASSERT_EQ(g_a.open[0].ssid_trunc, 0);
    phone_24(&l, "one-more", 6);
    ASSERT_EQ(feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 60, 21, &l), PFEAT_OK);
    ASSERT_EQ(g_a.open[0].n_ssid, PFEAT_SSID_MAX);
    ASSERT_EQ(g_a.open[0].ssid_trunc, 1);

    ASSERT_EQ(g_a.open[0].n_frames, PFEAT_FRAMES_MAX);
    ASSERT_EQ(g_a.open[0].frames_total, 2 * PFEAT_SSID_MAX + 2);
    ASSERT_EQ(g_a.open[0].seq_last, 21);
    ASSERT(g_a.open[0].last_us == 1 * SEC + 60);
}

/* A flood of addresses closes the oldest open burst early, marked, and
 * holds no more than PFEAT_OPEN_MAX.
 * (Seen red with the EVICTED mark removed, and with take_slot()
 * choosing the newest.) */
static void test_a_full_table_evicts_the_oldest_marked(void) {
    ieb_t l;
    uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 0 };
    phone_24(&l, NULL, 6);
    agg_start(KEY1);
    for (int i = 0; i < PFEAT_OPEN_MAX; i++) {
        mac[5] = (uint8_t)i;
        /* Slot 0 is not the oldest: address 3 is. */
        uint64_t ts = 1 * SEC + (uint64_t)(i == 3 ? 0 : 10 + i);
        ASSERT_EQ(feed(mac, PFEAT_BAND_2G4, ts, 1, &l), PFEAT_OK);
    }
    ASSERT_EQ(pfeat_agg_open_count(&g_a), PFEAT_OPEN_MAX);
    ASSERT_EQ(g_nout, 0);
    mac[5] = 0xee;
    ASSERT_EQ(feed(mac, PFEAT_BAND_2G4, 1 * SEC + 90, 1, &l), PFEAT_OK);
    ASSERT_EQ(pfeat_agg_open_count(&g_a), PFEAT_OPEN_MAX);
    ASSERT_EQ(g_nout, 1);
    ASSERT_EQ(g_out[0].mac[5], 3);
    ASSERT_EQ(g_out[0].partial, PFEAT_PART_EVICTED);
    ASSERT_EQ(g_a.n_evicted, 1);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), PFEAT_OPEN_MAX);
    for (int i = 1; i <= PFEAT_OPEN_MAX; i++) ASSERT_EQ(g_out[i].partial, 0);
}

/* ── Pair features ──────────────────────────────────────────────── */

/* The same elements heard on 2.4 and on 5 GHz are NOT compared: the
 * result is "no element comparison", not "distance zero". And two
 * lists that do differ give nothing across bands and their distance
 * inside one.
 * (Seen red with the band test removed from pfeat_pair(), and from
 * pfeat_cannot_link().) */
static void test_no_comparison_across_bands(void) {
    ieb_t l;
    pfeat_burst_t a, b;
    pfeat_pair_t p;
    phone_24(&l, NULL, 6);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &l);
    one_burst(&b, MAC_B, PFEAT_BAND_5G, 2 * SEC, 2, &l);
    ASSERT(memcmp(&a.ie, &b.ie, sizeof(a.ie)) == 0);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_valid, 0);
    ASSERT_EQ(p.ie_bits, 0);
    ASSERT_EQ(p.ie_presence, 0);
    ASSERT_EQ(p.ie_tags_differ, 0);
    /* The seam is not an element comparison and is still there. */
    ASSERT_EQ(p.seam_valid, 1);

    ieb_t l5;
    pfeat_burst_t c;
    phone_5(&l5, NULL);
    one_burst(&c, MAC_B, PFEAT_BAND_5G, 2 * SEC, 2, &l5);
    pfeat_pair(&a, &c, &p);
    ASSERT_EQ(p.ie_valid, 0);
    ASSERT_EQ(p.ie_bits, 0);
    ASSERT_EQ(p.ie_presence, 0);
    c.band = PFEAT_BAND_2G4;                    /* the control */
    pfeat_pair(&a, &c, &p);
    ASSERT_EQ(p.ie_valid, 1);
    ASSERT_GT(p.ie_bits, 0);
    ASSERT_EQ(p.ie_tags_differ, 1);

    pfeat_span_t sa, sb;
    pfeat_rules_t r;
    memset(&sa, 0, sizeof(sa));
    memset(&sb, 0, sizeof(sb));
    one_burst(&c, MAC_B, PFEAT_BAND_5G, 2 * SEC, 2, &l5);
    ASSERT_EQ(pfeat_span_add(&sa, &a), 0);
    ASSERT_EQ(pfeat_span_add(&sb, &c), 0);
    pfeat_cannot_link(&sa, &a, &sb, &c, &r);
    ASSERT_EQ(r.capability_checked, 0);         /* HT against HT+VHT, */
    ASSERT_EQ(r.capability, 0);                 /* but across bands   */
}

/* Two frames of one model that differ in a rate: the distance is the
 * bits that differ, counted by hand.
 * (Seen red with bits_differ() counting octets, and with the length
 * term dropped from elem_dist().) */
static void test_rates_distance(void) {
    ieb_t la, lb;
    pfeat_burst_t a, b;
    pfeat_pair_t p;
    phone_24(&la, NULL, 6);
    phone_24(&lb, NULL, 6);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &la);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &lb);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_valid, 1);
    ASSERT_EQ(p.ie_bits, 0);
    ASSERT_EQ(p.ie_tags_differ, 0);
    ASSERT_EQ(p.ie_presence, 0);
    ASSERT_EQ(p.ie_lower_bound, 0);

    /* Supported Rates octet 3: 0x16 -> 0x96, the basic-rate bit. One bit.
     * Extended Rates octet 0: 0x30 -> 0x3f. Four bits. */
    lb.b[2 + 2 + 3] = 0x96;
    lb.b[2 + 10 + 3 + 2] = 0x3f;
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &lb);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_bits_cap, 5);
    ASSERT_EQ(p.ie_bits_vendor, 0);
    ASSERT_EQ(p.ie_bits, 5);
    ASSERT_EQ(p.ie_tags_differ, 0);
    ASSERT_EQ(p.ie_presence, 0);

    /* Seven rates against eight, the seven equal: one octet, 8 bits. */
    ieb_t lc;
    uint8_t ht[26];
    ht_body(ht);
    memset(&lc, 0, sizeof(lc));
    ie_ssid(&lc, "");
    ie_put(&lc, 1, RATES_24, 7);
    ie_put(&lc, 3, RATES_24, 1);
    ie_put(&lc, 50, XRATES, 4);
    ie_put(&lc, 45, ht, 26);
    ie_put(&lc, 127, EXTCAP, 8);
    ie_vendor(&lc, 0x00, 0x17, 0xf2, 0x0a, VBODY, 4);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &lc);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_bits_cap, 8);
    ASSERT_EQ(p.ie_bits, 8);
    ASSERT_EQ(p.ie_tags_differ, 0);

    /* An element one side has and the other has not: all of its bits
     * (VHT, 12 octets = 96), counted once as presence, and the tag
     * lists differ. */
    uint8_t vht[12];
    vht_body(vht);
    ie_put(&la, 191, vht, 12);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &la);
    phone_24(&lb, NULL, 6);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &lb);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_presence, 1);
    ASSERT_EQ(p.ie_bits_cap, 96);
    ASSERT_EQ(p.ie_tags_differ, 1);
}

/* (Seen red with the vendor hash comparison removed: the
 * beyond-the-prefix case reads 0; and with the unmatched-element terms
 * removed.) */
static void test_vendor_body_distance(void) {
    static const uint8_t v2[4] = { 0x01, 0x02, 0x03, 0x07 };   /* 04^07: 2 bits */
    ieb_t la, lb;
    pfeat_burst_t a, b;
    pfeat_pair_t p;
    uint8_t ht[26];
    ht_body(ht);
    phone_24(&la, NULL, 6);
    memset(&lb, 0, sizeof(lb));
    ie_ssid(&lb, "");
    ie_put(&lb, 1, RATES_24, 8);
    ie_put(&lb, 3, RATES_24, 1);
    ie_put(&lb, 50, XRATES, 4);
    ie_put(&lb, 45, ht, 26);
    ie_put(&lb, 127, EXTCAP, 8);
    ie_vendor(&lb, 0x00, 0x17, 0xf2, 0x0a, v2, 4);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &la);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &lb);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_bits_vendor, 2);
    ASSERT_EQ(p.ie_bits_cap, 0);
    ASSERT_EQ(p.ie_bits, 2);
    ASSERT_EQ(p.ie_presence, 0);
    ASSERT_EQ(p.ie_lower_bound, 0);

    /* The same OUI under another type is another element: neither has
     * a partner, each counts whole (4 header + 4 body octets = 64 bits). */
    lb.b[lb.n - 5] = 0x0b;
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &lb);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_presence, 2);
    ASSERT_EQ(p.ie_bits_vendor, 128);
    ASSERT_EQ(p.ie_tags_differ, 0);             /* both lists end in 221 */

    /* Bodies of 40 octets that agree in the 32 kept and differ at
     * octet 35: at least one bit, and flagged a lower bound. */
    uint8_t long_a[40], long_b[40];
    for (int i = 0; i < 40; i++) long_a[i] = long_b[i] = (uint8_t)i;
    long_b[35] ^= 0xff;
    memset(&la, 0, sizeof(la));
    memset(&lb, 0, sizeof(lb));
    ie_vendor(&la, 0x00, 0x17, 0xf2, 0x0a, long_a, 40);
    ie_vendor(&lb, 0x00, 0x17, 0xf2, 0x0a, long_b, 40);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &la);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &lb);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_bits_vendor, 1);
    ASSERT_EQ(p.ie_lower_bound, 1);
    /* Equal long bodies: zero, and not a lower bound. */
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 2, &la);
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ie_bits_vendor, 0);
    ASSERT_EQ(p.ie_lower_bound, 0);
}

/* Burst shape: the mean difference of the gaps both bursts have.
 * (Seen red with the partial test removed from timing_dist().) */
static void test_timing_distance(void) {
    ieb_t l;
    pfeat_burst_t a, b;
    pfeat_pair_t p;
    phone_24(&l, NULL, 6);
    agg_start(KEY1);
    (void)feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 1, &l);
    (void)feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 20000, 2, &l);
    (void)feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 40000, 3, &l);
    (void)feed(MAC_B, PFEAT_BAND_2G4, 5 * SEC, 1, &l);
    (void)feed(MAC_B, PFEAT_BAND_2G4, 5 * SEC + 20000, 2, &l);
    (void)feed(MAC_B, PFEAT_BAND_2G4, 5 * SEC + 46000, 3, &l);
    (void)feed(MAC_B, PFEAT_BAND_2G4, 5 * SEC + 90000, 4, &l);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 2);
    a = g_out[0];
    b = g_out[1];
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.timing_valid, 1);
    ASSERT_EQ(p.timing_us, 3000);               /* (0 + 6000) / 2 gaps */
    ASSERT_EQ(p.frames_differ, 1);

    b.partial = PFEAT_PART_HOP_TAIL;            /* a cut burst has no shape */
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.timing_valid, 0);
    ASSERT_EQ(p.timing_us, 0);
    b.partial = 0;
    b.n_frames = 1;                             /* nor has a single frame */
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.timing_valid, 0);
}

/* Digest-set overlap, the seam and the sequence step across it.
 * (Seen red with the truncation test removed from ssid_overlap(), with
 * the seam's `<` made `<=`, and with the earlier burst taken to be the
 * first argument.) */
static void test_overlap_seam_and_sequence(void) {
    ieb_t l;
    pfeat_burst_t a, b;
    pfeat_pair_t p, q;
    agg_start(KEY1);
    phone_24(&l, "alpha", 6);
    (void)feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC, 4093, &l);
    phone_24(&l, "bravo", 6);
    (void)feed(MAC_A, PFEAT_BAND_2G4, 1 * SEC + 50000, 4094, &l);
    phone_24(&l, "bravo", 6);
    (void)feed(MAC_B, PFEAT_BAND_2G4, 1 * SEC + 550000, 2, &l);
    phone_24(&l, "charlie", 6);
    (void)feed(MAC_B, PFEAT_BAND_2G4, 1 * SEC + 560000, 3, &l);
    ASSERT_EQ(pfeat_agg_flush(&g_a, UINT64_MAX), 2);
    a = g_out[0];
    b = g_out[1];
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ssid_valid, 1);
    ASSERT_EQ(p.ssid_common, 1);
    ASSERT_EQ(p.ssid_union, 3);
    ASSERT_EQ(p.seam_valid, 1);
    ASSERT(p.seam_gap_us == 500000);
    ASSERT_EQ(p.seq_delta, 4);                  /* 4094 -> 2, modulo 4096 */

    /* The answer does not depend on which burst is named first. */
    pfeat_pair(&b, &a, &q);
    ASSERT(memcmp(&p, &q, sizeof(p)) == 0);

    /* A truncated set gives no overlap figure at all. */
    b.ssid_trunc = 1;
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ssid_valid, 0);
    ASSERT_EQ(p.ssid_common, 0);
    b.ssid_trunc = 0;
    /* Neither burst asked for a network: nothing to overlap. */
    a.n_ssid = 0;
    b.n_ssid = 0;
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.ssid_valid, 0);

    /* Bursts that touch in time have no seam. */
    b.first_us = a.last_us;
    pfeat_pair(&a, &b, &p);
    ASSERT_EQ(p.seam_valid, 0);
    ASSERT(p.seam_gap_us == 0);
    ASSERT_EQ(p.seq_delta, 0);

    /* NULL arguments give an all-invalid result, not a fault. */
    memset(&p, 0xa5, sizeof(p));
    pfeat_pair(&a, NULL, &p);
    ASSERT(all_zero(&p, sizeof(p)));
    pfeat_pair(&a, &b, NULL);
}

/* ── Cannot-link rules ──────────────────────────────────────────── */

static void span_of(pfeat_span_t *s, const pfeat_burst_t *b) {
    memset(s, 0, sizeof(*s));
    (void)pfeat_span_add(s, b);
}

/* Address A, then B, then A again: A was heard on both sides of B, so
 * they are two radios, whatever their elements say.
 * (Seen red with the interleaved assignment removed; the seq_delta
 * assertion here is the one that goes red without the modulus.) */
static void test_interleaved_addresses_cannot_link(void) {
    ieb_t l;
    pfeat_burst_t a1, b1, a2;
    pfeat_span_t sa, sb;
    pfeat_rules_t r;
    pfeat_pair_t p;
    phone_24(&l, NULL, 6);
    one_burst(&a1, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 10, &l);
    one_burst(&b1, MAC_B, PFEAT_BAND_2G4, 1 * SEC + 200000, 11, &l);
    one_burst(&a2, MAC_A, PFEAT_BAND_2G4, 1 * SEC + 400000, 12, &l);

    /* Before A is heard again nothing forbids the link: there is a
     * seam, and the elements are identical. */
    span_of(&sa, &a1);
    span_of(&sb, &b1);
    pfeat_cannot_link(&sa, &a1, &sb, &b1, &r);
    ASSERT_EQ(r.invalid, 0);
    ASSERT_EQ(r.same_address, 0);
    ASSERT_EQ(r.interleaved, 0);
    ASSERT_EQ(r.no_seam, 0);
    ASSERT_EQ(r.capability_checked, 1);
    ASSERT_EQ(r.capability, 0);

    ASSERT_EQ(pfeat_span_add(&sa, &a2), 0);
    ASSERT(sa.first_us == 1 * SEC);
    ASSERT(sa.last_us == 1 * SEC + 400000);
    pfeat_cannot_link(&sa, &a1, &sb, &b1, &r);
    ASSERT_EQ(r.interleaved, 1);
    ASSERT_EQ(r.no_seam, 1);
    /* The rule is not a feature: the pair's numbers still say the two
     * bursts look alike, and nothing in them carries the verdict. */
    pfeat_pair(&a1, &b1, &p);
    ASSERT_EQ(p.ie_valid, 1);
    ASSERT_EQ(p.ie_bits, 0);
    ASSERT_EQ(p.seq_delta, 1);
    /* Either order of the arguments. */
    pfeat_cannot_link(&sb, &b1, &sa, &a1, &r);
    ASSERT_EQ(r.interleaved, 1);
    ASSERT_EQ(r.no_seam, 1);
}

/* A link needs a seam: one address stopped, then the other started,
 * no more than PFEAT_SEAM_MAX_US later.
 * (Seen red with `<=` made `<` in seam_between(), and with the no_seam
 * assignment removed.) */
static void test_a_link_needs_a_seam(void) {
    ieb_t l;
    pfeat_burst_t a, b;
    pfeat_span_t sa, sb;
    pfeat_rules_t r;
    /* The seam is #94's, in microseconds. */
    ASSERT(PFEAT_SEAM_MAX_US == (uint64_t)SEQNUM_CORR_DT_MAX_S * 1000000u);

    phone_24(&l, NULL, 6);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 10, &l);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 1 * SEC + PFEAT_SEAM_MAX_US, 11, &l);
    span_of(&sa, &a);
    span_of(&sb, &b);
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.no_seam, 0);
    ASSERT_EQ(r.interleaved, 0);
    pfeat_cannot_link(&sb, &b, &sa, &a, &r);
    ASSERT_EQ(r.no_seam, 0);

    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 1 * SEC + PFEAT_SEAM_MAX_US + 1, 11, &l);
    span_of(&sb, &b);
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.no_seam, 1);
    ASSERT_EQ(r.interleaved, 0);                /* too late, not interleaved */
    pfeat_cannot_link(&sb, &b, &sa, &a, &r);
    ASSERT_EQ(r.no_seam, 1);

    /* Heard at the same instant: no seam, and interleaved. */
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 1 * SEC, 11, &l);
    span_of(&sb, &b);
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.no_seam, 1);
    ASSERT_EQ(r.interleaved, 1);
}

/* In one band, a different set of PHY capability elements is another
 * radio. Elements that varied inside a burst give no ruling.
 * (Seen red with the capability assignment removed, and with the
 * ie_varied test removed.) */
static void test_band_matched_capability_mismatch_cannot_link(void) {
    ieb_t l24, lv;
    pfeat_burst_t a, b;
    pfeat_span_t sa, sb;
    pfeat_rules_t r;
    uint8_t vht[12];
    vht_body(vht);
    phone_24(&l24, NULL, 6);
    phone_24(&lv, NULL, 6);
    ie_put(&lv, 191, vht, 12);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 10, &l24);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 11, &lv);
    span_of(&sa, &a);
    span_of(&sb, &b);
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.capability_checked, 1);
    ASSERT_EQ(r.capability, 1);
    ASSERT_EQ(r.interleaved, 0);
    ASSERT_EQ(r.no_seam, 0);

    /* HE against EHT: each of the four elements is its own bit. */
    static const uint8_t c[3] = { 1, 2, 3 };
    ieb_t lhe, leht;
    phone_24(&lhe, NULL, 6);
    phone_24(&leht, NULL, 6);
    ie_ext(&lhe, 35, c, 3);
    ie_ext(&leht, 108, c, 3);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 10, &lhe);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 11, &leht);
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.capability, 1);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 11, &lhe);
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.capability_checked, 1);
    ASSERT_EQ(r.capability, 0);

    /* A difference in content alone is distance, not this rule. */
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 10, &l24);
    l24.b[2 + 10 + 3 + 6 + 2] ^= 0x01;          /* first HT octet */
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 11, &l24);
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.capability_checked, 1);
    ASSERT_EQ(r.capability, 0);

    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 11, &lv);
    b.ie_varied = 1;
    pfeat_cannot_link(&sa, &a, &sb, &b, &r);
    ASSERT_EQ(r.capability_checked, 0);
    ASSERT_EQ(r.capability, 0);
}

/* With no evidence the answer is cannot-link; one address against
 * itself is not a link question at all.
 * (Seen red with the fail-closed block's three rule assignments
 * removed, with the span/burst address test removed from it, and with
 * its `set` test removed.) */
static void test_rules_fail_closed(void) {
    ieb_t l;
    pfeat_burst_t a, b;
    pfeat_span_t sa, sb, unset;
    pfeat_rules_t r;
    phone_24(&l, NULL, 6);
    one_burst(&a, MAC_A, PFEAT_BAND_2G4, 1 * SEC, 10, &l);
    one_burst(&b, MAC_B, PFEAT_BAND_2G4, 2 * SEC, 11, &l);
    span_of(&sa, &a);
    span_of(&sb, &b);
    memset(&unset, 0, sizeof(unset));

    pfeat_cannot_link(&sa, &a, &unset, &b, &r);
    ASSERT_EQ(r.invalid, 1);
    ASSERT_EQ(r.interleaved, 1);
    ASSERT_EQ(r.capability, 1);
    ASSERT_EQ(r.no_seam, 1);
    ASSERT_EQ(r.capability_checked, 0);
    pfeat_cannot_link(&sa, &a, NULL, &b, &r);
    ASSERT_EQ(r.invalid, 1);
    pfeat_cannot_link(&sa, NULL, &sb, &b, &r);
    ASSERT_EQ(r.invalid, 1);
    /* A burst handed in with another address's span. */
    pfeat_cannot_link(&sa, &b, &sb, &b, &r);
    ASSERT_EQ(r.invalid, 1);
    ASSERT_EQ(r.no_seam, 1);
    pfeat_cannot_link(&sa, &a, &sb, &a, &r);
    ASSERT_EQ(r.invalid, 1);
    pfeat_cannot_link(&sa, &a, &sb, &b, NULL);
    /* An unset span is all zeros, and so is this address: the span is
     * still unset. */
    {
        static const uint8_t mac_0[6] = { 0, 0, 0, 0, 0, 0 };
        pfeat_burst_t z;
        one_burst(&z, mac_0, PFEAT_BAND_2G4, 3 * SEC, 12, &l);
        pfeat_cannot_link(&sa, &a, &unset, &z, &r);
        ASSERT_EQ(r.invalid, 1);
        pfeat_cannot_link(&unset, &z, &sa, &a, &r);
        ASSERT_EQ(r.invalid, 1);
    }

    pfeat_cannot_link(&sa, &a, &sa, &a, &r);
    ASSERT_EQ(r.invalid, 0);
    ASSERT_EQ(r.same_address, 1);
    ASSERT_EQ(r.interleaved + r.capability + r.no_seam, 0);

    /* A span belongs to one address. */
    ASSERT_EQ(pfeat_span_add(&sa, &b), -1);
    ASSERT(memcmp(sa.mac, MAC_A, 6) == 0);
    ASSERT(sa.last_us == 1 * SEC);
    ASSERT_EQ(pfeat_span_add(NULL, &b), -1);
    ASSERT_EQ(pfeat_span_add(&sa, NULL), -1);
    /* It grows both ways. */
    a.first_us = 500000;
    a.last_us  = 600000;
    ASSERT_EQ(pfeat_span_add(&sa, &a), 0);
    ASSERT(sa.first_us == 500000);
    ASSERT(sa.last_us == 1 * SEC);
}

/* ── Wired to nothing ───────────────────────────────────────────── */

static int file_names(const char *path, const char *needle) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = sz >= 0 ? malloc((size_t)sz + 1) : NULL;
    int hit = 0;
    if (b) {
        size_t got = fread(b, 1, (size_t)sz, f);
        b[got] = '\0';
        hit = strstr(b, needle) != NULL;
        free(b);
    }
    fclose(f);
    return hit;
}

/* Slice A1 is the module alone. No file under src/ or include/ other
 * than its own two names a pfeat_ symbol or includes its header: the
 * capture path does not call it, and there is no switch for it in
 * either daemon's argument parser. The slice that wires it removes
 * this test on purpose, after the owner has ruled on the log.
 * (Seen red with a scratch file src/zz_mut.c holding one line,
 * `#include "probe_feature.h"`, and again with one holding a comment
 * that names pfeat_agg_observe.) */
static void test_nothing_calls_the_module(void) {
    static const char *const dirs[] = {
        "include", "src", "src/capture", "src/rf", "src/platform",
        "src/alerts", "src/views"
    };
    int files = 0, hits = 0, own = 0;
    for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {
        DIR *dir = opendir(dirs[d]);
        if (!dir) continue;
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            size_t n = strlen(de->d_name);
            if (n < 3 || (strcmp(de->d_name + n - 2, ".c") != 0 &&
                          strcmp(de->d_name + n - 2, ".h") != 0 &&
                          (n < 5 || strcmp(de->d_name + n - 4, ".def") != 0)))
                continue;
            char path[512];
            snprintf(path, sizeof(path), "%s/%s", dirs[d], de->d_name);
            files++;
            if (strcmp(path, "src/probe_feature.c") == 0 ||
                strcmp(path, "include/probe_feature.h") == 0) {
                own++;
                continue;
            }
            if (file_names(path, "pfeat_") || file_names(path, "PFEAT_") ||
                file_names(path, "probe_feature") ||
                file_names(path, "probe-feature")) {
                fprintf(stderr, "    %s names the probe feature module\n", path);
                hits++;
            }
        }
        closedir(dir);
    }
    ASSERT_EQ(own, 2);          /* the walk reached the module itself */
    ASSERT_GT(files, 300);
    ASSERT_EQ(hits, 0);
}

void run_probe_feature_tests(void) {
    TEST_SUITE("probe_feature: element extractor (#229 A1)");
    RUN_TEST(test_extract_keeps_order_and_bits);
    RUN_TEST(test_extract_extension_elements);
    RUN_TEST(test_truncated_lists_are_rejected);
    RUN_TEST(test_malformed_elements_are_rejected);
    RUN_TEST(test_overflow_is_flagged_not_dropped_silently);
    RUN_TEST(test_channel_and_ssid_do_not_reach_the_record);
    RUN_TEST(test_wps_state_attributes_are_masked);

    TEST_SUITE("probe_feature: directed SSIDs as keyed digests");
    RUN_TEST(test_digests_differ_between_keys);
    RUN_TEST(test_record_holds_no_plaintext_ssid);

    TEST_SUITE("probe_feature: burst aggregator");
    RUN_TEST(test_an_uninitialised_aggregator_builds_nothing);
    RUN_TEST(test_burst_closes_at_100_ms);
    RUN_TEST(test_time_stepping_back_does_not_wrap);
    RUN_TEST(test_bands_are_separate_bursts);
    RUN_TEST(test_bad_arguments_and_bad_lists_open_nothing);
    RUN_TEST(test_a_hop_marks_the_burst_partial);
    RUN_TEST(test_a_burst_begun_after_a_hop_is_partial);
    RUN_TEST(test_elements_varying_inside_a_burst_are_noted);
    RUN_TEST(test_burst_caps);
    RUN_TEST(test_a_full_table_evicts_the_oldest_marked);

    TEST_SUITE("probe_feature: pair features");
    RUN_TEST(test_no_comparison_across_bands);
    RUN_TEST(test_rates_distance);
    RUN_TEST(test_vendor_body_distance);
    RUN_TEST(test_timing_distance);
    RUN_TEST(test_overlap_seam_and_sequence);

    TEST_SUITE("probe_feature: cannot-link rules");
    RUN_TEST(test_interleaved_addresses_cannot_link);
    RUN_TEST(test_a_link_needs_a_seam);
    RUN_TEST(test_band_matched_capability_mismatch_cannot_link);
    RUN_TEST(test_rules_fail_closed);

    TEST_SUITE("probe_feature: wired to nothing");
    RUN_TEST(test_nothing_calls_the_module);
}
