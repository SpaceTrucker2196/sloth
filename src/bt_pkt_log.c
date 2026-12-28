#include <pthread.h>
#include <string.h>
#include "bt_pkt_log.h"
#include "ble_snoop.h"

/* Contract in bt_pkt_log.h. */

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static bt_pkt_t g_ring[MAX_BT_PKTS];
static int      g_head;            /* next write */
static int      g_count;
static uint64_t g_total;           /* seq of the newest entry */
static uint64_t g_taken;           /* seq the stream has been given up to */

/* A local name is the advertiser's text. Kept as printable ASCII only,
 * so a row and a JSON string can carry it as it is. */
static void name_copy(char *dst, const char *src) {
    size_t n = strnlen(src, BT_PKT_NAME_MAX);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
    }
    dst[n] = '\0';
}

/* On the air an address goes least significant octet first; a person
 * reads it the other way round. */
static void addr_msb(uint8_t dst[6], const uint8_t air[6]) {
    for (int i = 0; i < 6; i++) dst[i] = air[5 - i];
}

void bt_pkt_from_le(const btle_pkt_t *p, btle_verdict_t v, time_t ts,
                    bt_pkt_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->phy      = BT_PKT_LE;
    out->ts       = ts;
    out->ch_index = -1;
    if (!p) { out->verdict = (uint8_t)BTLE_V_MALFORMED; return; }
    /* A failed CRC is the whole verdict (bt_stream.c holds the same
     * line): nothing else in the record is believed. */
    if (p->crc == BTLE_CRC_BAD) v = BTLE_V_CRC_BAD;
    out->verdict = (uint8_t)v;
    out->crc     = p->crc;
    if (p->has_phdr && p->channel_index >= 0) {
        out->has_chan   = 1;
        out->rf_channel = p->rf_channel;
        out->ch_index   = p->channel_index;
        if (p->signal_valid) { out->has_rssi = 1; out->rssi = p->signal_dbm; }
    }
    if (v == BTLE_V_MALFORMED || v == BTLE_V_CRC_BAD) return;
    out->pdu_type  = p->pdu_type;
    out->len       = p->len_claimed;
    out->truncated = p->truncated ? 1 : 0;
    if (v == BTLE_V_DATA) {
        out->has_aa = 1;
        out->aa     = p->aa;
        return;
    }
    /* TxAdd is the sender's address type and RxAdd the other one's
     * (Vol 6 Part B §2.3). The advertiser sends every PDU here but
     * SCAN_REQ and CONNECT_IND, which the scanner / initiator sends. */
    int adv_is_rx = v == BTLE_V_SCAN_REQ || v == BTLE_V_CONNECT_IND;
    if (p->has_adva) {
        out->has_addr    = 1;
        out->addr_random = (adv_is_rx ? p->rxadd : p->txadd) ? 1 : 0;
        addr_msb(out->addr, p->adva);
    }
    if (p->has_peer) {
        out->has_peer    = 1;
        out->peer_random = (adv_is_rx ? p->txadd : p->rxadd) ? 1 : 0;
        addr_msb(out->peer, p->peer);
    }
    if (v == BTLE_V_ADV) {
        ble_adv_report_t r;
        if (btle_adv_report(p, &r) && r.has_local_name)
            name_copy(out->name, r.local_name);
    }
}

void bt_pkt_from_bredr(const bredr_bb_t *b, time_t ts, bt_pkt_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->phy      = BT_PKT_BREDR;
    out->ts       = ts;
    out->ch_index = -1;
    if (!b) return;
    out->has_chan   = 1;
    out->rf_channel = b->rf_channel;
    if (b->signal_valid) { out->has_rssi = 1; out->rssi = b->signal_dbm; }
    out->lap = b->lap;
    out->iac = b->iac ? 1 : 0;
}

void bt_pkt_log_record(const bt_pkt_t *e) {
    if (!e) return;
    pthread_mutex_lock(&g_mu);
    g_ring[g_head]     = *e;
    g_ring[g_head].seq = ++g_total;
    g_head = (g_head + 1) % MAX_BT_PKTS;
    if (g_count < MAX_BT_PKTS) g_count++;
    pthread_mutex_unlock(&g_mu);
}

void bt_pkt_log_snapshot(sloth_state_t *s) {
    if (!s) return;
    pthread_mutex_lock(&g_mu);
    s->bt_pkt_total = g_total;
    if (!s->bt_pkt_paused) {
        for (int i = 0; i < g_count; i++)
            s->bt_pkts[i] = g_ring[(g_head - 1 - i + MAX_BT_PKTS) % MAX_BT_PKTS];
        s->bt_pkt_count = g_count;
    }
    pthread_mutex_unlock(&g_mu);
    if (s->bt_pkt_sel >= s->bt_pkt_count)
        s->bt_pkt_sel = s->bt_pkt_count > 0 ? s->bt_pkt_count - 1 : 0;
    if (s->bt_pkt_sel < 0) s->bt_pkt_sel = 0;
}

int bt_pkt_log_take_new(bt_pkt_t *out, int max) {
    int n = 0;
    pthread_mutex_lock(&g_mu);
    if (out && max > 0) {
        uint64_t pending = g_total - g_taken;
        if (pending > (uint64_t)g_count) pending = (uint64_t)g_count;
        if (pending > (uint64_t)max)     pending = (uint64_t)max;
        /* The newest `pending`, oldest of them first. */
        for (int i = (int)pending - 1; i >= 0; i--)
            out[n++] = g_ring[(g_head - 1 - i + MAX_BT_PKTS) % MAX_BT_PKTS];
    }
    g_taken = g_total;
    pthread_mutex_unlock(&g_mu);
    return n;
}

void bt_pkt_log_drop_rows(void) {
    pthread_mutex_lock(&g_mu);
    g_head  = 0;
    g_count = 0;
    g_taken = g_total;
    pthread_mutex_unlock(&g_mu);
}

void bt_pkt_log_clear(void) {
    pthread_mutex_lock(&g_mu);
    g_head  = 0;
    g_count = 0;
    g_total = 0;
    g_taken = 0;
    pthread_mutex_unlock(&g_mu);
}

const char *bt_pkt_kind_name(const bt_pkt_t *e) {
    if (!e) return "";
    if (e->phy == BT_PKT_BREDR) return e->iac ? "INQUIRY" : "BR/EDR";
    switch ((btle_verdict_t)e->verdict) {
    case BTLE_V_MALFORMED: return "MALFORMED";
    case BTLE_V_CRC_BAD:   return "CRC_BAD";
    case BTLE_V_DATA:      return "DATA";
    default: break;
    }
    /* Advertising physical channel PDU types, Core Specification v5.4
     * Vol 6 Part B §2.3, Table 2.3. */
    switch (e->pdu_type) {
    case BTLE_ADV_IND:          return "ADV_IND";
    case BTLE_ADV_DIRECT_IND:   return "ADV_DIRECT_IND";
    case BTLE_ADV_NONCONN_IND:  return "ADV_NONCONN_IND";
    case BTLE_SCAN_REQ:         return "SCAN_REQ";
    case BTLE_SCAN_RSP:         return "SCAN_RSP";
    case BTLE_CONNECT_IND:      return "CONNECT_IND";
    case BTLE_ADV_SCAN_IND:     return "ADV_SCAN_IND";
    case BTLE_ADV_EXT_IND:      return "ADV_EXT_IND";
    case BTLE_AUX_CONNECT_RSP:  return "AUX_CONNECT_RSP";
    default:                    return "RESERVED";
    }
}
