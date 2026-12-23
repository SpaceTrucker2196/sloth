#include <string.h>
#include <pthread.h>

#include "iso_port_steal.h"
#include "dot11_frame.h"
#include "sensor_health.h"
#include "ev_cite.h"
#include "sloth_clock.h"

static iso_sta_t       g_tbl[MAX_ISO_STA];
static int             g_count;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

/* Caller holds g_mu. */
static iso_sta_t *entry_for(const uint8_t mac[6], time_t now) {
    int free_slot = -1, oldest = 0;
    for (int i = 0; i < MAX_ISO_STA; i++) {
        if (g_tbl[i].in_use && memcmp(g_tbl[i].mac, mac, 6) == 0)
            return &g_tbl[i];
        if (!g_tbl[i].in_use && free_slot < 0) free_slot = i;
        if (g_tbl[i].last_seen < g_tbl[oldest].last_seen) oldest = i;
    }
    int slot = free_slot >= 0 ? free_slot : oldest;
    if (free_slot < 0) sh_evict_note(SH_EVICT_ISO_STA);
    else g_count++;
    memset(&g_tbl[slot], 0, sizeof(g_tbl[slot]));
    memcpy(g_tbl[slot].mac, mac, 6);
    g_tbl[slot].first_seen = now;
    g_tbl[slot].in_use     = 1;
    return &g_tbl[slot];
}

/* Two BSSIDs are "one AP or one ESS" when they differ in at most
 * ISO_BSSID_RELATED_MAX_DIFF_BYTES of their six octets. See the header
 * comment for why this reuses EVIL_TWIN's sibling-address reasoning
 * without its band requirement. */
static int bssid_related(const uint8_t a[6], const uint8_t b[6]) {
    int diff = 0;
    for (int i = 0; i < 6; i++) if (a[i] != b[i]) diff++;
    return diff <= ISO_BSSID_RELATED_MAX_DIFF_BYTES;
}

void iso_observe(const uint8_t *dot11, int len, int channel,
                 time_t now_sec, long now_usec, int8_t rssi) {
    dot11_frame_t f;
    dot11_frame_decode(dot11, len, NULL, &f);
    iso_observe_frame(&f, channel, now_sec, now_usec, rssi);
}

void iso_observe_frame(const dot11_frame_t *f, int channel,
                       time_t now_sec, long now_usec, int8_t rssi) {
    if (!f || !f->p || f->len < 24) return;
    if (f->type != 2) return;                    /* not a data frame */
    /* Port stealing is the station -> AP direction: the forged frame is
     * what re-points the AP's forwarding table. A WDS/mesh frame
     * (to_ds && from_ds) has no single BSSID and is out of scope. */
    if (!f->to_ds || f->from_ds) return;

    const uint8_t *bssid = f->bssid;   /* STA -> AP (Table 9-26): A1 */
    const uint8_t *sta   = f->sa;      /* A2 */
    if (!bssid || !sta) return;

    uint16_t seq = (f->seq_num >= 0) ? (uint16_t)f->seq_num : 0xFFFF;
    int64_t  now_us = (int64_t)now_sec * 1000000 + (now_usec > 0 ? now_usec : 0);

    pthread_mutex_lock(&g_mu);
    iso_sta_t *e = entry_for(sta, now_sec);
    e->last_seen = now_sec;

    if (e->last_us > 0 && memcmp(e->last_bssid, bssid, 6) != 0) {
        int64_t gap = now_us - e->last_us;
        if (gap < 0) gap = -gap;
        if (gap <= (int64_t)ISO_OVERLAP_MS * 1000 &&
            bssid_related(e->last_bssid, bssid)) {
            e->overlap_count++;
            e->last_overlap_ts      = now_sec;
            e->last_overlap_arrival = sloth_wall();
            memcpy(e->overlap_bssid_a, e->last_bssid, 6);
            memcpy(e->overlap_bssid_b, bssid, 6);
            e->overlap_channel_a = e->last_channel;
            e->overlap_channel_b = channel;
            e->overlap_seq_a     = e->last_seq;
            e->overlap_seq_b     = seq;
            e->overlap_gap_ms    = (int)(gap / 1000);
            ev_cite_push(e->ev_ids, ISO_PORT_STEAL_EVIDENCE_IDS,
                        &e->ev_n, &e->ev_head, e->last_ev);
            ev_cite_push(e->ev_ids, ISO_PORT_STEAL_EVIDENCE_IDS,
                        &e->ev_n, &e->ev_head, f->event_id);
        }
    }

    memcpy(e->last_bssid, bssid, 6);
    e->last_us      = now_us;
    e->last_channel = channel;
    e->last_rssi    = rssi;
    e->last_seq     = seq;
    e->last_ev      = f->event_id;
    pthread_mutex_unlock(&g_mu);
}

int iso_port_steal_evidence(const iso_sta_t *e, uint64_t *out, int max) {
    if (!e) return 0;
    return ev_cite_flatten(e->ev_ids, ISO_PORT_STEAL_EVIDENCE_IDS,
                           e->ev_n, e->ev_head, out, max);
}

int iso_sta_lookup(const uint8_t mac[6], iso_sta_t *out) {
    if (!mac || !out) return 0;
    int found = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < MAX_ISO_STA; i++) {
        if (g_tbl[i].in_use && memcmp(g_tbl[i].mac, mac, 6) == 0) {
            *out = g_tbl[i];
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

int iso_sta_count(void) {
    pthread_mutex_lock(&g_mu);
    int n = g_count;
    pthread_mutex_unlock(&g_mu);
    return n;
}

int iso_sta_snapshot(iso_sta_t *out, int max) {
    if (!out || max <= 0) return 0;
    int n = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < MAX_ISO_STA && n < max; i++)
        if (g_tbl[i].in_use) out[n++] = g_tbl[i];
    pthread_mutex_unlock(&g_mu);
    return n;
}

void iso_sta_clear(void) {
    pthread_mutex_lock(&g_mu);
    memset(g_tbl, 0, sizeof(g_tbl));
    g_count = 0;
    pthread_mutex_unlock(&g_mu);
}
