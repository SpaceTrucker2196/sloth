#include "eap_session.h"
#include "eap_parse.h"
#include "sha256.h"
#include <string.h>

/* Contract in eap_session.h. No output of any kind on purpose, same
 * rule as the two modules this one calls: nothing here may leave
 * through anything but the four functions below. */

static int mac_eq(const uint8_t *a, const uint8_t *b) {
    return memcmp(a, b, 6) == 0;
}

/* Bounded string copy, always NUL-terminated within dstsz -- no
 * stdio call, same as the two sibling modules. */
static void clamp_copy(char *dst, size_t dstsz, const char *src) {
    size_t n = strlen(src);
    if (n > dstsz - 1) n = dstsz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static sloth_eap_session_t *find_slot(eap_session_tab_t *t,
                                      const uint8_t *station_mac,
                                      const uint8_t *bssid) {
    for (int i = 0; i < t->n; i++) {
        sloth_eap_session_t *s = &t->slot[i];
        if (s->in_use && mac_eq(s->station_mac, station_mac) &&
            mac_eq(s->bssid, bssid))
            return s;
    }
    return NULL;
}

/* Find the pair's session, or make room for a new one, without
 * disturbing any field but the identity ones set below -- a cert
 * already decoded for this pair must survive the eviction scan
 * finding nothing else to take. */
static sloth_eap_session_t *find_or_create(eap_session_tab_t *t,
                                           const uint8_t *station_mac,
                                           const uint8_t *bssid,
                                           time_t now) {
    sloth_eap_session_t *s = find_slot(t, station_mac, bssid);
    if (s) { s->last_seen = now; return s; }

    if (t->n < EAP_SESSION_MAX) {
        s = &t->slot[t->n++];
    } else {
        s = &t->slot[0];
        for (int i = 1; i < EAP_SESSION_MAX; i++)
            if (t->slot[i].last_seen < s->last_seen) s = &t->slot[i];
        t->evictions++;
    }
    memset(s, 0, sizeof(*s));
    memcpy(s->station_mac, station_mac, 6);
    memcpy(s->bssid, bssid, 6);
    s->in_use    = 1;
    s->last_seen = now;
    return s;
}

void eap_session_init(eap_session_tab_t *t) {
    memset(t, 0, sizeof(*t));
    eap_tls_reasm_init(&t->reasm);
}

void eap_session_identity(eap_session_tab_t *t,
                          const uint8_t station_mac[6],
                          const uint8_t bssid[6],
                          const char *identity, time_t now) {
    if (!t || !station_mac || !bssid || !identity) return;
    sloth_eap_session_t *s = find_or_create(t, station_mac, bssid, now);

    /* Same classification eap_track.c uses for the TUI counter:
     * anonymous, anonymous@realm or a bare @realm is not a leak. */
    int anon = (strncmp(identity, "anonymous", 9) == 0) ||
               identity[0] == '@';
    clamp_copy(s->outer_identity, sizeof(s->outer_identity), identity);
    s->outer_set  = 1;
    s->outer_leak = (uint8_t)!anon;
}

int eap_session_tls_fragment(eap_session_tab_t *t,
                             const uint8_t station_mac[6],
                             const uint8_t bssid[6],
                             int flags, const uint8_t *tls, int tls_len,
                             uint64_t now_us, time_t now) {
    if (!t || !station_mac || !bssid) return 0;

    sloth_eap_session_t *s = find_or_create(t, station_mac, bssid, now);

    const uint8_t *flight = NULL;
    int flight_len = 0;
    int done = eap_tls_reasm_feed(&t->reasm, station_mac, bssid, flags,
                                  tls, tls_len, now_us, &flight, &flight_len);
    if (!done) return 0;

    const uint8_t *der = NULL;
    int der_len = 0;
    if (!tls_extract_leaf_cert(flight, flight_len, &der, &der_len))
        return 0;

    x509_leaf_t leaf;
    if (!x509_leaf_parse(der, (size_t)der_len, &leaf)) return 0;

    sha256_ctx_t sha;
    sha256_init(&sha);
    sha256_update(&sha, der, (size_t)der_len);
    sha256_final(&sha, s->cert_sha256);

    s->have_cert = 1;
    clamp_copy(s->subject_cn, sizeof(s->subject_cn), leaf.subject_cn);
    s->has_subject_cn = leaf.has_subject_cn;
    clamp_copy(s->issuer_cn, sizeof(s->issuer_cn), leaf.issuer_cn);
    s->has_issuer_cn = leaf.has_issuer_cn;
    s->san_dns_n = leaf.san_dns_n;
    for (int i = 0; i < leaf.san_dns_n; i++)
        clamp_copy(s->san_dns[i], sizeof(s->san_dns[i]), leaf.san_dns[i]);
    s->not_before   = leaf.not_before;
    s->not_after    = leaf.not_after;
    s->has_validity = leaf.has_validity;
    s->self_signed  = leaf.self_signed;
    return 1;
}

const sloth_eap_session_t *eap_session_find(const eap_session_tab_t *t,
                                            const uint8_t station_mac[6],
                                            const uint8_t bssid[6]) {
    if (!t || !station_mac || !bssid) return NULL;
    for (int i = 0; i < t->n; i++) {
        const sloth_eap_session_t *s = &t->slot[i];
        if (s->in_use && mac_eq(s->station_mac, station_mac) &&
            mac_eq(s->bssid, bssid))
            return s;
    }
    return NULL;
}
