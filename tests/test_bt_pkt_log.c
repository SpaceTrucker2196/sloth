#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "runner.h"
#include "sloth.h"
#include "ble_hci.h"
#include "bredr_bb.h"
#include "bt_pkt_log.h"
#include "bt_stream.h"
#include "btle_ll.h"
#include "data_socket.h"
#include "jsonl.h"
#include "tmp_dir.h"
#include "tui.h"
#include "views/bt_packets.h"

/*
 * The live Bluetooth packet log, its bt_packet record and the [^] view.
 *
 * Every record is built by hand from the layout it is read by, never
 * captured (agents/AGENTS.md, "No pcap fixtures"). The layouts are the
 * ones tests/test_ubertooth.c states at its head:
 *
 *   DLT 256 LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (tcpdump.org), LE:
 *     rf_channel(1) signal(1) noise(1) aa_offenses(1) ref_aa(4) flags(2)
 *     then the LE packet.
 *   LE packet, Core Specification v5.4 Vol 6 Part B §2.1, §2.3:
 *     AA(4 LE, 0x8E89BED6 on advertising) header(2: type b0-3, ChSel b5,
 *     TxAdd b6, RxAdd b7; Length) payload CRC(3)
 *   CRC, Vol 6 Part B §3.1.1: clause_crc24() below, the LFSR of the
 *     clause's figure position by position, kept apart from
 *     src/btle_ll.c's packed form.
 *   DLT 255 LINKTYPE_BLUETOOTH_BREDR_BB (tcpdump.org), LE:
 *     0 rf_channel  1 signal  8 LAP(3)+rsv  20 flags(2), 22 octets.
 */

#define TS 1700000000

static sloth_state_t g_s;

/* AdvA as transmitted (least significant octet first); a person reads
 * it c1:22:33:44:55:66. */
static const uint8_t ADVA[6] = { 0x66, 0x55, 0x44, 0x33, 0x22, 0xC1 };
static const uint8_t PEER[6] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x46 };

static void put16(uint8_t *b, uint16_t v) { b[0] = (uint8_t)v; b[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *b, uint32_t v) {
    b[0] = (uint8_t)v; b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16); b[3] = (uint8_t)(v >> 24);
}

/* Vol 6 Part B §3.1.1 as the clause draws it: 24 one-bit positions,
 * position 0 preset with CRCInit's least significant bit; each PDU bit
 * (least significant bit of each octet first) is XORed with position 23
 * and that feedback enters position 0 and the positions after the x,
 * x^3, x^4, x^6, x^9 and x^10 terms. Sent from position 23 down. */
static void clause_crc24(uint32_t init, const uint8_t *pdu, size_t n, uint8_t out[3]) {
    uint8_t pos[24];
    for (int i = 0; i < 24; i++) pos[i] = (uint8_t)((init >> i) & 1u);
    for (size_t k = 0; k < n * 8; k++) {
        uint8_t fb = (uint8_t)(pos[23] ^ ((pdu[k / 8] >> (k % 8)) & 1u));
        for (int i = 23; i > 0; i--) {
            pos[i] = pos[i - 1];
            if (i == 1 || i == 3 || i == 4 || i == 6 || i == 9 || i == 10)
                pos[i] ^= fb;
        }
        pos[0] = fb;
    }
    out[0] = out[1] = out[2] = 0;
    for (int k = 0; k < 24; k++)
        out[k / 8] |= (uint8_t)(pos[23 - k] << (k % 8));
}

/* A DLT 256 record: pseudo-header on RF channel `rf`, then the LE
 * packet with its right CRC when the Access Address is advertising's. */
static int le_rec(uint8_t *b, uint8_t rf, int8_t sig, uint32_t aa, uint8_t type,
                  int txadd, int rxadd, const uint8_t *payload, int plen) {
    b[0] = rf; b[1] = (uint8_t)sig; b[2] = (uint8_t)(int8_t)-90; b[3] = 0;
    put32(b + 4, BTLE_ADV_AA);
    put16(b + 8, BTLE_PHDR_SIGNAL_VALID);
    uint8_t *p = b + BTLE_PHDR_LEN;
    put32(p, aa);
    p[4] = (uint8_t)((type & 0x0F) | (txadd ? 0x40 : 0) | (rxadd ? 0x80 : 0));
    p[5] = (uint8_t)plen;
    if (plen) memcpy(p + 6, payload, (size_t)plen);
    int n = 6 + plen;
    if (aa == BTLE_ADV_AA) {
        clause_crc24(BTLE_ADV_CRC_INIT, p + 4, (size_t)(2 + plen), p + n);
        n += 3;
    }
    return BTLE_PHDR_LEN + n;
}

/* AdvA + Flags + Complete Local Name `name` (AD type 0x09). */
static int adv_payload(uint8_t *p, const char *name, size_t name_len) {
    int n = 0;
    memcpy(p, ADVA, 6); n = 6;
    p[n++] = 0x02; p[n++] = 0x01; p[n++] = 0x06;
    p[n++] = (uint8_t)(name_len + 1); p[n++] = 0x09;
    memcpy(p + n, name, name_len); n += (int)name_len;
    return n;
}

static int rec_adv_ind(uint8_t *b, uint8_t rf, int8_t sig) {
    uint8_t pl[40];
    int pn = adv_payload(pl, "node", 4);
    return le_rec(b, rf, sig, BTLE_ADV_AA, BTLE_ADV_IND, 1, 0, pl, pn);
}

static int bredr_rec(uint8_t *b, uint8_t rf, int8_t sig, uint32_t lap) {
    memset(b, 0, BREDR_BB_HDR_LEN);
    b[0] = rf; b[1] = (uint8_t)sig;
    b[8] = (uint8_t)lap; b[9] = (uint8_t)(lap >> 8); b[10] = (uint8_t)(lap >> 16);
    put16(b + 20, BREDR_F_SIGNAL_VALID);
    return BREDR_BB_HDR_LEN;
}

static void row_of(const uint8_t *rec, int n, bt_pkt_t *row) {
    btle_pkt_t p;
    btle_verdict_t v = btle_phdr_record_parse(rec, (size_t)n, &p);
    bt_pkt_from_le(&p, v, TS, row);
}

/* ── One record to one row ──────────────────────────────────────── */

static void test_adv_ind_row(void) {
    uint8_t b[64];
    bt_pkt_t r;
    row_of(b, rec_adv_ind(b, 12, -61), &r);
    ASSERT_EQ(r.phy, BT_PKT_LE);
    ASSERT_EQ((long long)r.ts, (long long)TS);
    ASSERT_STR(bt_pkt_kind_name(&r), "ADV_IND");
    ASSERT_EQ(r.has_chan, 1);
    ASSERT_EQ(r.rf_channel, 12);
    ASSERT_EQ(r.ch_index, 38);                 /* 2426 MHz, Vol 6 Part B §1.4.1 */
    ASSERT_EQ(r.has_rssi, 1);
    ASSERT_EQ(r.rssi, -61);
    ASSERT_EQ(r.crc, BTLE_CRC_OK);
    ASSERT_EQ(r.len, 15);
    ASSERT_EQ(r.truncated, 0);
    ASSERT_EQ(r.has_addr, 1);
    ASSERT_EQ(r.addr_random, 1);               /* TxAdd */
    static const uint8_t shown[6] = { 0xC1, 0x22, 0x33, 0x44, 0x55, 0x66 };
    ASSERT(memcmp(r.addr, shown, 6) == 0);     /* most significant first */
    ASSERT_EQ(r.has_peer, 0);
    ASSERT_EQ(r.has_aa, 0);
    ASSERT_STR(r.name, "node");
}

/* SCAN_REQ and CONNECT_IND are sent by the other side, so TxAdd is the
 * scanner's / initiator's type and RxAdd the advertiser's (§2.3.2.1,
 * §2.3.3.1). Seen to fail: with adv_is_rx fixed at 0 in
 * bt_pkt_from_le(), addr_random reads 1 and peer_random 0. */
static void test_scan_req_address_types_follow_the_sender(void) {
    uint8_t d[12], b[64];
    memcpy(d, PEER, 6); memcpy(d + 6, ADVA, 6);      /* ScanA, AdvA */
    int n = le_rec(b, 0, -70, BTLE_ADV_AA, BTLE_SCAN_REQ, 1, 0, d, 12);
    bt_pkt_t r;
    row_of(b, n, &r);
    ASSERT_STR(bt_pkt_kind_name(&r), "SCAN_REQ");
    ASSERT_EQ(r.ch_index, 37);
    ASSERT_EQ(r.has_addr, 1);
    ASSERT_EQ(r.addr[0], 0xC1);                      /* the advertiser */
    ASSERT_EQ(r.addr_random, 0);                     /* RxAdd 0 */
    ASSERT_EQ(r.has_peer, 1);
    ASSERT_EQ(r.peer[0], 0x46);                      /* the scanner */
    ASSERT_EQ(r.peer_random, 1);                     /* TxAdd 1 */
    ASSERT_STR(r.name, "");
}

/* A packet whose CRC failed is a row with its channel and signal and
 * nothing else. Seen to fail: with the `p->crc == BTLE_CRC_BAD` line
 * and the early return for it removed from bt_pkt_from_le(), the row
 * says ADV_IND with length 15. */
static void test_crc_bad_row_carries_no_decoded_field(void) {
    uint8_t b[64];
    int n = rec_adv_ind(b, 39, -80);
    b[BTLE_PHDR_LEN + 6] ^= 0x01;                    /* one bit of AdvA */
    bt_pkt_t r;
    row_of(b, n, &r);
    ASSERT_STR(bt_pkt_kind_name(&r), "CRC_BAD");
    ASSERT_EQ(r.crc, BTLE_CRC_BAD);
    ASSERT_EQ(r.ch_index, 39);
    ASSERT_EQ(r.rssi, -80);
    ASSERT_EQ(r.has_addr, 0);
    ASSERT_EQ(r.has_peer, 0);
    ASSERT_EQ(r.len, 0);
    ASSERT_EQ(r.pdu_type, 0);
    ASSERT_STR(r.name, "");
    static const uint8_t zero[6] = { 0 };
    ASSERT(memcmp(r.addr, zero, 6) == 0);
}

/* A data-channel PDU is someone's connection: its Access Address and
 * no more. */
static void test_data_pdu_row_is_its_access_address_only(void) {
    uint8_t pl[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4 }, b[64];
    int n = le_rec(b, 5, -55, 0xAF9A8B3Cu, 2, 0, 0, pl, 8);
    bt_pkt_t r;
    row_of(b, n, &r);
    ASSERT_STR(bt_pkt_kind_name(&r), "DATA");
    ASSERT_EQ(r.has_aa, 1);
    ASSERT_EQ(r.aa, 0xAF9A8B3Cu);
    ASSERT_EQ(r.ch_index, 4);                        /* RF 5 is data channel 4 */
    ASSERT_EQ(r.has_addr, 0);
    ASSERT_EQ(r.len, 0);
}

/* The name is the advertiser's text. Seen to fail: with name_copy()
 * a plain memcpy, the ESC and the 0xC3 octet reach the row. */
static void test_name_is_printable_ascii_only(void) {
    uint8_t pl[40], b[64];
    const char raw[] = { 'a', 0x1B, '[', 0x7F, (char)0xC3, 'z' };
    int pn = adv_payload(pl, raw, sizeof(raw));
    int n = le_rec(b, 0, -40, BTLE_ADV_AA, BTLE_ADV_IND, 0, 0, pl, pn);
    bt_pkt_t r;
    row_of(b, n, &r);
    ASSERT_STR(r.name, "a?[??z");
    ASSERT_EQ(r.addr_random, 0);
}

static void test_malformed_row(void) {
    uint8_t b[BTLE_PHDR_LEN + 2] = { 0 };
    bt_pkt_t r;
    row_of(b, (int)sizeof(b), &r);                   /* no room for a header */
    ASSERT_STR(bt_pkt_kind_name(&r), "MALFORMED");
    ASSERT_EQ(r.has_addr, 0);
    bt_pkt_from_le(NULL, BTLE_V_ADV, TS, &r);
    ASSERT_STR(bt_pkt_kind_name(&r), "MALFORMED");
}

/* BR/EDR: a LAP, never an address (src/bredr_bb.h, "LAP only"). */
static void test_bredr_rows(void) {
    uint8_t b[32];
    bredr_bb_t x;
    bt_pkt_t r;
    ASSERT_EQ(bredr_bb_parse(b, (size_t)bredr_rec(b, 39, -48, 0x123456), &x), 0);
    bt_pkt_from_bredr(&x, TS, &r);
    ASSERT_EQ(r.phy, BT_PKT_BREDR);
    ASSERT_STR(bt_pkt_kind_name(&r), "BR/EDR");
    ASSERT_EQ(r.lap, 0x123456u);
    ASSERT_EQ(r.rf_channel, 39);
    ASSERT_EQ(r.ch_index, -1);
    ASSERT_EQ(r.rssi, -48);
    ASSERT_EQ(r.has_addr, 0);
    ASSERT_EQ(bredr_bb_parse(b, (size_t)bredr_rec(b, 3, -60, BREDR_GIAC), &x), 0);
    bt_pkt_from_bredr(&x, TS, &r);
    ASSERT_STR(bt_pkt_kind_name(&r), "INQUIRY");
}

/* ── The ring ───────────────────────────────────────────────────── */

static void log_n(int n) {
    for (int i = 0; i < n; i++) {
        bt_pkt_t r;
        memset(&r, 0, sizeof(r));
        r.ts = TS + i;
        r.ch_index = -1;
        bt_pkt_log_record(&r);
    }
}

static void test_ring_keeps_the_newest_newest_first(void) {
    memset(&g_s, 0, sizeof(g_s));
    log_n(MAX_BT_PKTS + 10);
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ(g_s.bt_pkt_count, MAX_BT_PKTS);
    ASSERT_EQ((long long)g_s.bt_pkt_total, MAX_BT_PKTS + 10);
    ASSERT_EQ((long long)g_s.bt_pkts[0].seq, MAX_BT_PKTS + 10);
    ASSERT_EQ((long long)g_s.bt_pkts[0].ts, (long long)TS + MAX_BT_PKTS + 9);
    ASSERT_EQ((long long)g_s.bt_pkts[MAX_BT_PKTS - 1].seq, 11);
}

/* Each packet reaches the stream once, oldest first; what the ring
 * lost shows as a gap in seq. Seen to fail: with `g_taken = g_total`
 * removed from bt_pkt_log_take_new(), the second take returns 3 again. */
static void test_take_new_gives_each_packet_once(void) {
    static bt_pkt_t out[MAX_BT_PKTS];
    ASSERT_EQ(bt_pkt_log_take_new(out, MAX_BT_PKTS), 0);
    log_n(3);
    ASSERT_EQ(bt_pkt_log_take_new(out, MAX_BT_PKTS), 3);
    ASSERT_EQ((long long)out[0].seq, 1);
    ASSERT_EQ((long long)out[2].seq, 3);
    ASSERT_EQ(bt_pkt_log_take_new(out, MAX_BT_PKTS), 0);
    log_n(2);
    ASSERT_EQ(bt_pkt_log_take_new(out, 1), 1);       /* the cap keeps the newest */
    ASSERT_EQ((long long)out[0].seq, 5);
    log_n(MAX_BT_PKTS + 4);
    ASSERT_EQ(bt_pkt_log_take_new(out, MAX_BT_PKTS), MAX_BT_PKTS);
    ASSERT_EQ((long long)out[0].seq, 5 + 4 + 1);     /* 6..9 were lost */
    /* No reader: the mark moves, nothing is copied. */
    log_n(2);
    ASSERT_EQ(bt_pkt_log_take_new(NULL, 0), 0);
    ASSERT_EQ(bt_pkt_log_take_new(out, MAX_BT_PKTS), 0);
}

static void test_drop_rows_keeps_seq_going(void) {
    static bt_pkt_t out[MAX_BT_PKTS];
    memset(&g_s, 0, sizeof(g_s));
    log_n(5);
    bt_pkt_log_drop_rows();
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ(g_s.bt_pkt_count, 0);
    ASSERT_EQ((long long)g_s.bt_pkt_total, 5);
    ASSERT_EQ(bt_pkt_log_take_new(out, MAX_BT_PKTS), 0);   /* nothing pending */
    log_n(1);
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ((long long)g_s.bt_pkts[0].seq, 6);
}

/* Held, the rows stay as they were and only the total moves. Seen to
 * fail: with the `!s->bt_pkt_paused` test removed from
 * bt_pkt_log_snapshot(), the count reads 5. */
static void test_pause_holds_the_rows(void) {
    memset(&g_s, 0, sizeof(g_s));
    log_n(2);
    bt_pkt_log_snapshot(&g_s);
    g_s.bt_pkt_paused = 1;
    log_n(3);
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ(g_s.bt_pkt_count, 2);
    ASSERT_EQ((long long)g_s.bt_pkts[0].seq, 2);
    ASSERT_EQ((long long)g_s.bt_pkt_total, 5);
    g_s.bt_pkt_paused = 0;
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ(g_s.bt_pkt_count, 5);
    g_s.bt_pkt_sel = 99;
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ(g_s.bt_pkt_sel, 4);
}

/* ── Through the stream ─────────────────────────────────────────── */

static int file_hdr(uint8_t *b, uint32_t dlt) {
    put32(b, 0xA1B2C3D4u);
    put16(b + 4, 2); put16(b + 6, 4);
    put32(b + 8, 0); put32(b + 12, 0);
    put32(b + 16, 65535); put32(b + 20, dlt);
    return 24;
}

static int file_rec(uint8_t *b, uint32_t ts, const uint8_t *d, int len) {
    put32(b, ts); put32(b + 4, 0); put32(b + 8, (uint32_t)len); put32(b + 12, (uint32_t)len);
    memcpy(b + 16, d, (size_t)len);
    return 16 + len;
}

static bt_stream_t g_st;

static void test_stream_records_become_rows(void) {
    static uint8_t f[1024];
    uint8_t r[64];
    int n = file_hdr(f, BTLE_DLT_LL_PHDR);
    int rn = rec_adv_ind(r, 0, -50);
    n += file_rec(f + n, TS, r, rn);
    r[BTLE_PHDR_LEN + 7] ^= 0x10;                    /* the same, bit-errored */
    n += file_rec(f + n, TS + 1, r, rn);
    memset(&g_s, 0, sizeof(g_s));
    bt_stream_configure();
    bt_stream_init(&g_st);
    ASSERT_EQ(bt_stream_feed(&g_st, f, (size_t)n, TS + 5), 1);
    bt_stream_snapshot(&g_s);
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ((long long)g_s.btcap.recv, 2);
    ASSERT_EQ(g_s.bt_pkt_count, 2);                  /* one row per record */
    ASSERT_STR(bt_pkt_kind_name(&g_s.bt_pkts[0]), "CRC_BAD");
    ASSERT_EQ((long long)g_s.bt_pkts[0].ts, (long long)TS + 1);
    ASSERT_STR(bt_pkt_kind_name(&g_s.bt_pkts[1]), "ADV_IND");
    ASSERT_STR(g_s.bt_pkts[1].name, "node");

    /* BR/EDR: a row per parsed packet, inquiry included. */
    bt_pkt_log_clear();
    n = file_hdr(f, BREDR_DLT_BB);
    rn = bredr_rec(r, 10, -44, 0xABCDEF);
    n += file_rec(f + n, TS, r, rn);
    rn = bredr_rec(r, 11, -45, BREDR_GIAC);
    n += file_rec(f + n, TS, r, rn);
    bt_stream_init(&g_st);
    ASSERT_EQ(bt_stream_feed(&g_st, f, (size_t)n, TS + 5), 1);
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ(g_s.bt_pkt_count, 2);
    ASSERT_STR(bt_pkt_kind_name(&g_s.bt_pkts[0]), "INQUIRY");
    ASSERT_EQ(g_s.bt_pkts[1].lap, 0xABCDEFu);
}

/* ── bt_packet ──────────────────────────────────────────────────── */

static void test_record_lines(void) {
    uint8_t b[64];
    char line[1024];
    bt_pkt_t r;
    row_of(b, rec_adv_ind(b, 12, -61), &r);
    r.seq = 7;
    jsonl_bt_packet_line(&r, line, sizeof(line));
    ASSERT_STR(line,
        "{\"type\":\"bt_packet\",\"ts\":1700000000,\"seq\":7,\"phy\":\"le\","
        "\"pdu\":\"ADV_IND\",\"rf\":12,\"ch\":38,\"rssi\":-61,\"crc\":\"ok\","
        "\"len\":15,\"addr\":\"c1:22:33:44:55:66\",\"addr_type\":\"random\","
        "\"name\":\"node\"}");

    uint8_t d[12];
    memcpy(d, PEER, 6); memcpy(d + 6, ADVA, 6);
    row_of(b, le_rec(b, 0, -70, BTLE_ADV_AA, BTLE_SCAN_REQ, 1, 0, d, 12), &r);
    r.seq = 8;
    jsonl_bt_packet_line(&r, line, sizeof(line));
    ASSERT_STR(line,
        "{\"type\":\"bt_packet\",\"ts\":1700000000,\"seq\":8,\"phy\":\"le\","
        "\"pdu\":\"SCAN_REQ\",\"rf\":0,\"ch\":37,\"rssi\":-70,\"crc\":\"ok\","
        "\"len\":12,\"addr\":\"c1:22:33:44:55:66\",\"addr_type\":\"public\","
        "\"peer\":\"46:05:04:03:02:01\",\"peer_type\":\"random\"}");

    int n = rec_adv_ind(b, 39, -80);
    b[BTLE_PHDR_LEN + 6] ^= 0x01;
    row_of(b, n, &r);
    r.seq = 9;
    jsonl_bt_packet_line(&r, line, sizeof(line));
    ASSERT_STR(line,
        "{\"type\":\"bt_packet\",\"ts\":1700000000,\"seq\":9,\"phy\":\"le\","
        "\"pdu\":\"CRC_BAD\",\"rf\":39,\"ch\":39,\"rssi\":-80,\"crc\":\"bad\"}");

    uint8_t pl[4] = { 9, 9, 9, 9 };
    row_of(b, le_rec(b, 5, -55, 0xAF9A8B3Cu, 2, 0, 0, pl, 4), &r);
    r.seq = 10;
    jsonl_bt_packet_line(&r, line, sizeof(line));
    ASSERT_STR(line,
        "{\"type\":\"bt_packet\",\"ts\":1700000000,\"seq\":10,\"phy\":\"le\","
        "\"pdu\":\"DATA\",\"rf\":5,\"ch\":4,\"rssi\":-55,\"aa\":\"af9a8b3c\"}");

    bredr_bb_t x;
    ASSERT_EQ(bredr_bb_parse(b, (size_t)bredr_rec(b, 39, -48, 0x123456), &x), 0);
    bt_pkt_from_bredr(&x, TS, &r);
    r.seq = 11;
    jsonl_bt_packet_line(&r, line, sizeof(line));
    ASSERT_STR(line,
        "{\"type\":\"bt_packet\",\"ts\":1700000000,\"seq\":11,\"phy\":\"bredr\","
        "\"pdu\":\"BR/EDR\",\"rf\":39,\"rssi\":-48,\"lap\":\"123456\"}");
}

static char *slurp_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;
    static char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static int connect_unix(const char *path) {
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    if (c < 0) return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
    if (connect(c, (struct sockaddr *)&a, sizeof(a)) != 0) { close(c); return -1; }
    return c;
}

static size_t drain(int c, char *buf, size_t cap) {
    int fl = fcntl(c, F_GETFL, 0);
    fcntl(c, F_SETFL, fl | O_NONBLOCK);
    size_t got = 0;
    int idle = 0;
    while (idle < 3 && got + 1 < cap) {
        ssize_t n = read(c, buf + got, cap - 1 - got);
        if (n > 0) { got += (size_t)n; idle = 0; continue; }
        if (n == 0) break;
        data_socket_tick();
        idle++;
    }
    buf[got] = '\0';
    return got;
}

/* The record goes to a data-socket reader and never to the -o file:
 * its rate is the neighbourhood's choice, and the file is the forensic
 * log. Seen to fail: with jsonl_emit_bt_packets() calling emit_line()
 * in place of jsonl_emit_line_socket(), the file holds the line; with
 * the no-client branch not moving the mark, the reader gets seq 1. */
static void test_record_reaches_the_socket_and_never_the_file(void) {
    char fpath[TEST_TMP_MAX], spath[TEST_TMP_MAX], spec[TEST_TMP_MAX + 8];
    snprintf(fpath, sizeof(fpath), "%s/sloth-test-btpkt-%d.jsonl", test_tmpdir(), (int)getpid());
    snprintf(spath, sizeof(spath), "%s/sloth-test-btpkt-%d.sock", test_tmpdir(), (int)getpid());
    snprintf(spec, sizeof(spec), "unix:%s", spath);
    unlink(fpath);
    ASSERT(jsonl_open(fpath));

    /* A file sink alone: nothing is written, and the packet is spent. */
    log_n(1);
    jsonl_emit_bt_packets();

    ASSERT_EQ(data_socket_init(spec), 0);
    int c = connect_unix(spath);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);
    log_n(2);
    jsonl_emit_bt_packets();
    jsonl_emit_bt_packets();                         /* once each */

    static char got[8192];
    drain(c, got, sizeof(got));
    ASSERT(strstr(got, "\"type\":\"bt_packet\"") != NULL);
    ASSERT(strstr(got, "\"seq\":1,") == NULL);       /* before the reader came */
    ASSERT(strstr(got, "\"seq\":2,") != NULL);
    ASSERT(strstr(got, "\"seq\":3,") != NULL);
    int lines = 0;
    for (const char *p = got; (p = strstr(p, "bt_packet")) != NULL; p++) lines++;
    ASSERT_EQ(lines, 2);

    if (c >= 0) close(c);
    data_socket_cleanup();
    jsonl_close();
    const char *file = slurp_file(fpath);
    ASSERT(file != NULL);
    if (file) ASSERT(strstr(file, "bt_packet") == NULL);
    unlink(fpath);
}

/* ── [^] view ───────────────────────────────────────────────────── */

static void test_view_empty_states(void) {
    memset(&g_s, 0, sizeof(g_s));
    ASSERT_EQ(tui_init_offscreen(33, 100), 0);
    tui_test_erase();
    view_bt_packets_draw(&g_s);
    ASSERT_SCREEN_HAS("BT packets: 0");
    ASSERT_SCREEN_HAS("stream off");
    ASSERT_SCREEN_HAS("--bt-capture");
    g_s.btcap.configured = 1;
    g_s.btcap.state = BT_CAP_WAITING;
    tui_test_erase();
    view_bt_packets_draw(&g_s);
    ASSERT_SCREEN_HAS("stream waiting");
    ASSERT_SCREEN_HAS("no packets yet");
}

static void seed_view(void) {
    uint8_t b[64], d[12];
    bt_pkt_t r;
    memset(&g_s, 0, sizeof(g_s));
    g_s.btcap.configured  = 1;
    g_s.btcap.state       = BT_CAP_STREAMING;
    g_s.btcap.channels_of = 40;
    for (int i = 0; i < 60; i++) {
        row_of(b, rec_adv_ind(b, 12, (int8_t)(-40 - i % 30)), &r);
        bt_pkt_log_record(&r);
    }
    memcpy(d, PEER, 6); memcpy(d + 6, ADVA, 6);
    row_of(b, le_rec(b, 0, -70, BTLE_ADV_AA, BTLE_SCAN_REQ, 1, 0, d, 12), &r);
    bt_pkt_log_record(&r);
    bt_pkt_log_snapshot(&g_s);
}

static void test_view_populated_fits_100x33(void) {
    seed_view();
    ASSERT_EQ(tui_init_offscreen(33, 100), 0);
    tui_test_erase();
    view_bt_packets_draw(&g_s);
    char line[4096];
    int over = 0, rows = 0;
    for (int y = 0; y < 33; y++) {
        if (tui_test_line(y, line, sizeof(line)) < 0) break;
        int cells = 0;
        for (const char *p = line; *p; p++)
            if (((unsigned char)*p & 0xC0) != 0x80) cells++;
        if (cells >= 100) over++;
        if (strstr(line, "c1:22:33:44:55:66")) rows++;
    }
    if (over) tui_test_dump(stderr);
    ASSERT_EQ(over, 0);
    ASSERT(rows > 10);
    ASSERT(rows < 61);                               /* paged */
    ASSERT_SCREEN_HAS("BT packets: 61");
    ASSERT_SCREEN_HAS("stream streaming");
    ASSERT_SCREEN_HAS("1 of 40 channels");
    ASSERT_SCREEN_HAS("SCAN_REQ");                   /* the newest, on top */
    ASSERT_SCREEN_HAS("46:05:04:03:02:01 R");
    ASSERT_SCREEN_HAS("c1:22:33:44:55:66 P");
    ASSERT_SCREEN_HAS("ADV_IND");
    ASSERT_SCREEN_HAS("node");
    ASSERT_SCREEN_LACKS("[PAUSED]");
}

static void test_view_keys(void) {
    seed_view();
    view_bt_packets_key(&g_s, SLOTH_KEY_DOWN);       /* live: no selection */
    ASSERT_EQ(g_s.bt_pkt_sel, 0);
    view_bt_packets_key(&g_s, 'p');
    ASSERT_EQ(g_s.bt_pkt_paused, 1);
    view_bt_packets_key(&g_s, SLOTH_KEY_DOWN);
    view_bt_packets_key(&g_s, SLOTH_KEY_DOWN);
    view_bt_packets_key(&g_s, SLOTH_KEY_UP);
    ASSERT_EQ(g_s.bt_pkt_sel, 1);
    ASSERT_EQ(tui_init_offscreen(33, 100), 0);
    tui_test_erase();
    view_bt_packets_draw(&g_s);
    ASSERT_SCREEN_HAS("[PAUSED]");
    view_bt_packets_key(&g_s, ' ');
    ASSERT_EQ(g_s.bt_pkt_paused, 0);
    view_bt_packets_key(&g_s, 'c');
    ASSERT_EQ(g_s.bt_pkt_count, 0);
    bt_pkt_log_snapshot(&g_s);
    ASSERT_EQ(g_s.bt_pkt_count, 0);
    ASSERT_EQ((long long)g_s.bt_pkt_total, 61);
}

/* 'p' and 'c' select NTP and FragAttacks everywhere else (#13). */
static void test_view_claims_its_keys(void) {
    ASSERT_EQ(view_for_key('^'), VIEW_BT_PACKETS);
    ASSERT(view_claims_key(VIEW_BT_PACKETS, 'p'));
    ASSERT(view_claims_key(VIEW_BT_PACKETS, 'C'));
    ASSERT(!view_claims_key(VIEW_BT_PACKETS, 'i'));
    ASSERT(!view_claims_key(VIEW_ICMP, 'p'));
}

void run_bt_pkt_log_tests(void) {
    TEST_SUITE("bt_pkt_log: one record to one row");
    RUN_TEST(test_adv_ind_row);
    RUN_TEST(test_scan_req_address_types_follow_the_sender);
    RUN_TEST(test_crc_bad_row_carries_no_decoded_field);
    RUN_TEST(test_data_pdu_row_is_its_access_address_only);
    RUN_TEST(test_name_is_printable_ascii_only);
    RUN_TEST(test_malformed_row);
    RUN_TEST(test_bredr_rows);

    TEST_SUITE("bt_pkt_log: the ring");
    RUN_TEST(test_ring_keeps_the_newest_newest_first);
    RUN_TEST(test_take_new_gives_each_packet_once);
    RUN_TEST(test_drop_rows_keeps_seq_going);
    RUN_TEST(test_pause_holds_the_rows);
    RUN_TEST(test_stream_records_become_rows);

    TEST_SUITE("bt_packet record");
    RUN_TEST(test_record_lines);
    RUN_TEST(test_record_reaches_the_socket_and_never_the_file);

    TEST_SUITE("view_bt_packets");
    RUN_TEST(test_view_empty_states);
    RUN_TEST(test_view_populated_fits_100x33);
    RUN_TEST(test_view_keys);
    RUN_TEST(test_view_claims_its_keys);
}
