#include "eap_tls_reassemble.h"
#include <string.h>
#include "eap_parse.h"

/* Contract in eap_tls_reassemble.h. No output of any kind on purpose:
 * nothing this module does may leave through anything but the two
 * functions below, so the "wired to nothing" claim is checkable by
 * grep, not just by reading. */

static int mac_eq(const uint8_t *a, const uint8_t *b) {
    return memcmp(a, b, 6) == 0;
}

static eap_tls_session_t *find_slot(eap_tls_reasm_t *r,
                                    const uint8_t *station_mac,
                                    const uint8_t *bssid) {
    for (int i = 0; i < r->n; i++) {
        eap_tls_session_t *s = &r->slot[i];
        if (s->in_use && mac_eq(s->station_mac, station_mac) &&
            mac_eq(s->bssid, bssid))
            return s;
    }
    return NULL;
}

/* Find the pair's session, or make room for a new one. Every slot
 * 0..r->n is in_use once taken (a session is never retired on its
 * own -- only reused by eviction), so "table full" is exactly
 * r->n == EAP_TLS_REASM_MAX_SESSIONS. */
static eap_tls_session_t *find_or_create(eap_tls_reasm_t *r,
                                         const uint8_t *station_mac,
                                         const uint8_t *bssid,
                                         uint64_t now_us) {
    eap_tls_session_t *s = find_slot(r, station_mac, bssid);
    if (s) return s;

    if (r->n < EAP_TLS_REASM_MAX_SESSIONS) {
        s = &r->slot[r->n++];
    } else {
        s = &r->slot[0];
        for (int i = 1; i < EAP_TLS_REASM_MAX_SESSIONS; i++)
            if (r->slot[i].last_us < s->last_us) s = &r->slot[i];
        r->evictions++;
    }
    memset(s, 0, sizeof(*s));
    memcpy(s->station_mac, station_mac, 6);
    memcpy(s->bssid, bssid, 6);
    s->in_use  = 1;
    s->last_us = now_us;
    return s;
}

void eap_tls_reasm_init(eap_tls_reasm_t *r) {
    memset(r, 0, sizeof(*r));
}

int eap_tls_reasm_feed(eap_tls_reasm_t *r,
                       const uint8_t station_mac[6], const uint8_t bssid[6],
                       int flags, const uint8_t *tls, int tls_len,
                       uint64_t now_us,
                       const uint8_t **out_buf, int *out_len) {
    if (!r || !station_mac || !bssid) return 0;

    if (flags & EAP_TLS_FLAG_START) {
        eap_tls_session_t *s = find_slot(r, station_mac, bssid);
        if (s) {
            s->len       = 0;
            s->truncated = 0;
            s->last_us   = now_us;
        }
    }

    if (tls_len <= 0 || !tls) return 0;

    eap_tls_session_t *s = find_or_create(r, station_mac, bssid, now_us);
    if (s->len == 0) s->truncated = 0;   /* starting a fresh flight */

    int room = (int)EAP_TLS_REASM_MAX_BYTES - (int)s->len;
    int take = tls_len > room ? room : tls_len;
    if (take < tls_len) s->truncated = 1;
    if (take > 0) {
        memcpy(s->buf + s->len, tls, (size_t)take);
        s->len = (uint16_t)(s->len + take);
    }
    s->last_us = now_us;

    if (!(flags & EAP_TLS_FLAG_MORE) && s->len > 0) {
        if (out_buf) *out_buf = s->buf;
        if (out_len) *out_len = s->len;
        s->len = 0;
        return 1;
    }
    return 0;
}

int eap_tls_reasm_truncated(const eap_tls_reasm_t *r,
                            const uint8_t station_mac[6],
                            const uint8_t bssid[6]) {
    if (!r || !station_mac || !bssid) return 0;
    for (int i = 0; i < r->n; i++) {
        const eap_tls_session_t *s = &r->slot[i];
        if (s->in_use && mac_eq(s->station_mac, station_mac) &&
            mac_eq(s->bssid, bssid))
            return s->truncated;
    }
    return 0;
}
