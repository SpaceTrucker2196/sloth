#include <pthread.h>
#include <string.h>
#include "drone.h"
#include "bytes.h"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static drone_t g_drones[DRONE_MAX];
static int     g_n;

/* The row for `mac`, made when new. A full table drops its oldest row:
 * a transmitter that stopped is the one to lose. */
static drone_t *row_locked(const uint8_t mac[6], time_t ts) {
    for (int i = 0; i < g_n; i++)
        if (memcmp(g_drones[i].mac, mac, 6) == 0) return &g_drones[i];
    int slot = g_n;
    if (g_n < DRONE_MAX) {
        g_n++;
    } else {
        slot = 0;
        for (int i = 1; i < g_n; i++)
            if (g_drones[i].last_seen < g_drones[slot].last_seen) slot = i;
    }
    drone_t *d = &g_drones[slot];
    memset(d, 0, sizeof(*d));
    memcpy(d->mac, mac, 6);
    d->first_seen = ts;
    return d;
}

static void keep_locked(const uint8_t mac[6], const remote_id_frame_t *f,
                        uint8_t via, int have_rssi, int8_t rssi, time_t ts) {
    drone_t *d = row_locked(mac, ts);
    d->via |= via;
    d->last_seen = ts;
    if (have_rssi) d->rssi = rssi;
    d->frames++;
    for (int i = 0; i < f->n; i++) {
        const remote_id_msg_t *m = &f->msg[i];
        if (!m->decoded) continue;
        switch (m->type) {
        case REMOTE_ID_T_BASIC:
            d->have_basic = 1;
            d->id_type = m->u.basic.id_type;
            d->ua_type = m->u.basic.ua_type;
            memcpy(d->id, m->u.basic.text, sizeof(d->id));
            d->id[sizeof(d->id) - 1] = '\0';
            break;
        case REMOTE_ID_T_LOCATION:
            d->have_location = 1;
            d->loc = m->u.location;
            d->loc_seen = ts;
            break;
        case REMOTE_ID_T_SYSTEM:
            d->have_system = 1;
            d->sys = m->u.system;
            d->sys_seen = ts;
            break;
        default:
            break;
        }
    }
}

int drone_note_ble(const uint8_t mac[6], uint16_t uuid16,
                   const uint8_t *data, size_t len, int clipped,
                   int have_rssi, int8_t rssi, time_t ts) {
    if (!mac || !data || clipped || uuid16 != REMOTE_ID_UUID16) return 0;
    remote_id_frame_t f;
    if (remote_id_ble_decode(uuid16, data, len, &f) != REMOTE_ID_OK) return 0;
    pthread_mutex_lock(&g_mu);
    keep_locked(mac, &f, DRONE_VIA_BLE, have_rssi, rssi, ts);
    pthread_mutex_unlock(&g_mu);
    return 1;
}

int drone_note_beacon_ies(const uint8_t bssid[6], const uint8_t *ies,
                          int ies_len, int8_t signal, time_t ts) {
    if (!bssid || !ies || ies_len <= 0) return 0;
    int kept = 0;
    tlv_it_t it;
    uint16_t tag;
    int elen;
    const uint8_t *body;
    tlv_init(&it, ies, ies_len);
    while (tlv_next(&it, &tag, &elen, &body) == TLV_OK) {
        /* Cheap test first: every beacon passes through here. */
        if (tag != 221 || elen < 4 || body[0] != 0xFA || body[1] != 0x0B ||
            body[2] != 0xBC)
            continue;
        remote_id_frame_t f;
        if (remote_id_beacon_decode(body, (size_t)elen, &f) != REMOTE_ID_OK)
            continue;
        pthread_mutex_lock(&g_mu);
        keep_locked(bssid, &f, DRONE_VIA_BEACON, signal != 0, signal, ts);
        pthread_mutex_unlock(&g_mu);
        kept++;
    }
    return kept;
}

int drone_snapshot(drone_t *out, int max) {
    if (!out || max <= 0) return 0;
    pthread_mutex_lock(&g_mu);
    int n = g_n < max ? g_n : max;
    drone_t tmp[DRONE_MAX];
    memcpy(tmp, g_drones, sizeof(drone_t) * (size_t)g_n);
    int m = g_n;
    pthread_mutex_unlock(&g_mu);
    /* newest first; at most DRONE_MAX rows */
    for (int i = 1; i < m; i++) {
        drone_t k = tmp[i];
        int j = i - 1;
        while (j >= 0 && tmp[j].last_seen < k.last_seen) { tmp[j + 1] = tmp[j]; j--; }
        tmp[j + 1] = k;
    }
    memcpy(out, tmp, sizeof(drone_t) * (size_t)n);
    return n;
}

void drone_clear(void) {
    pthread_mutex_lock(&g_mu);
    memset(g_drones, 0, sizeof(g_drones));
    g_n = 0;
    pthread_mutex_unlock(&g_mu);
}
