#include "eap_track.h"
#include "eap_parse.h"
#include "sensor_health.h"
#include "sloth_clock.h"
#include "stab.h"
#include <stdio.h>
#include <string.h>
#include <pthread.h>

static pthread_mutex_t   g_mu = PTHREAD_MUTEX_INITIALIZER;

static int radius_key_eq(const void *row, const void *key) {
    return memcmp(((const rogue_radius_ap_t *)row)->bssid, key, 6) == 0;
}

/* One posture row per BSSID. STAB_OLDEST (#110): a BSSID is the
 * transmitter's to choose, so a spray of them must churn the table and
 * be counted (evict_rogue_radius), not stop it learning. */
STAB_DECL(g_tab, rogue_radius_ap_t, MAX_ROGUE_RADIUS, last_seen, STAB_OLDEST,
          SH_EVICT_ROGUE_RADIUS, NULL, radius_key_eq);

/* Caller holds g_mu. */
static rogue_radius_ap_t *radius_get(const uint8_t *bssid, time_t now) {
    int created;
    rogue_radius_ap_t *r = stab_get(&g_tab, bssid, now, &created);
    if (created) {
        memcpy(r->bssid, bssid, 6);
        r->first_seen = now;
    }
    return r;
}

/* ── TLS-in-EAP session tracking (#65, CVE-2023-52160) ─────
 *
 * One row per (BSSID, STA) conversation in flight. The question is
 * whether the AP ever presented a server identity before the client
 * accepted it, so the row exists only between the first TLS-bearing
 * frame and the EAP-Success that resolves it.
 *
 * Bounded and LRU-evicted: an attacker spraying half-finished
 * handshakes must not be able to make this allocate. */
#define EAP_SESSIONS_MAX 64

typedef struct {
    uint8_t bssid[6];
    uint8_t sta[6];
    uint8_t eap_type;        /* PEAP / TLS / TTLS */
    uint8_t server_hello;    /* AP presented a ServerHello */
    uint8_t certificate;     /* AP presented a Certificate */
    uint8_t in_use;
    time_t  last_seen;
} eap_session_t;

static eap_session_t g_sess[EAP_SESSIONS_MAX];

/* #273 week 3: the (station, bssid) outer-identity / server-certificate
 * assembler, fed from the same frames as g_sess above. Zero-initialised
 * by BSS, same as g_sess and g_tab; eap_track_clear() re-zeroes it
 * through eap_session_init() for tests. */
static eap_session_tab_t g_eap_sessions;

/* Caller holds g_mu. */
static eap_session_t *session_for(const uint8_t *bssid, const uint8_t *sta,
                                  time_t now) {
    int free_slot = -1, oldest = 0;
    for (int i = 0; i < EAP_SESSIONS_MAX; i++) {
        if (g_sess[i].in_use &&
            memcmp(g_sess[i].bssid, bssid, 6) == 0 &&
            memcmp(g_sess[i].sta,   sta,   6) == 0) return &g_sess[i];
        if (!g_sess[i].in_use && free_slot < 0) free_slot = i;
        if (g_sess[i].last_seen < g_sess[oldest].last_seen) oldest = i;
    }
    int slot = free_slot >= 0 ? free_slot : oldest;
    /* No free slot: an unresolved conversation is dropped to make room
     * (#91 slice 3). This is the bucket an attacker spraying half-
     * finished handshakes fills, so it is worth surfacing. */
    if (free_slot < 0) sh_evict_note(SH_EVICT_EAP_SESSION);
    memset(&g_sess[slot], 0, sizeof(g_sess[slot]));
    memcpy(g_sess[slot].bssid, bssid, 6);
    memcpy(g_sess[slot].sta,   sta,   6);
    g_sess[slot].in_use    = 1;
    g_sess[slot].last_seen = now;
    return &g_sess[slot];
}

void eap_track_observe(const uint8_t *bssid, const uint8_t *sta,
                       int from_ap, const uint8_t *eap_pkt,
                       int eap_len, time_t now) {
    eap_info_t info;
    if (!bssid || !eap_parse(eap_pkt, eap_len, &info)) return;

    /* Success resolves a session rather than describing a method, so it
     * is handled before the type check that drops it. */
    if (info.code == EAP_CODE_SUCCESS || info.code == EAP_CODE_FAILURE) {
        if (!sta) return;
        pthread_mutex_lock(&g_mu);
        eap_session_t *ss = NULL;
        for (int i = 0; i < EAP_SESSIONS_MAX; i++) {
            if (g_sess[i].in_use &&
                memcmp(g_sess[i].bssid, bssid, 6) == 0 &&
                memcmp(g_sess[i].sta,   sta,   6) == 0) { ss = &g_sess[i]; break; }
        }
        if (ss) {
            /* Only a Success counts. A Failure means the client refused
             * — which is the supplicant behaving correctly, and turning
             * that into a finding would alert on the safe outcome. */
            if (info.code == EAP_CODE_SUCCESS) {
                /* #273: tls_scan_handshake() above only ever sees one
                 * EAP fragment at a time and refuses a continuation
                 * fragment by design (its own comment), so a
                 * Certificate split across fragments is invisible to
                 * it even though it arrived. The session assembler
                 * reassembles the whole flight and may have decoded a
                 * leaf certificate this scan missed — and a
                 * Certificate message is never sent except as part of
                 * a flight that began with a ServerHello, so a
                 * certificate confirmed this way implies the
                 * ServerHello too. Folding that in here withdraws
                 * PEAP_NO_SERVER_CERT for a session the more accurate
                 * detector actually saw succeed. */
                const sloth_eap_session_t *es =
                    eap_session_find(&g_eap_sessions, sta, bssid);
                int cert_confirmed  = ss->certificate || (es && es->have_cert);
                int hello_confirmed = ss->server_hello || cert_confirmed;

                if (!hello_confirmed || !cert_confirmed) {
                    rogue_radius_ap_t *r = radius_get(bssid, now);
                    r->last_seen = now;
                    r->nocert_sessions++;
                    if (!hello_confirmed) r->nocert_no_hello++;
                    memcpy(r->last_nocert_sta, sta, 6);
                    r->last_nocert_ts = now;
                }
            }
            ss->in_use = 0;      /* resolved either way */
        }
        pthread_mutex_unlock(&g_mu);
        return;
    }

    /* Only method-bearing frames carry a type; Success/Failure don't. */
    if (info.type < 0) return;

    pthread_mutex_lock(&g_mu);

    /* TLS-in-EAP: record what the AP presented. Only AP→STA frames can
     * establish a server identity — a Certificate travelling the other
     * way is the *client* authenticating, which is not this question. */
    if (sta && eap_type_is_tls_based(info.type)) {
        eap_session_t *ss = session_for(bssid, sta, now);
        ss->eap_type  = (uint8_t)info.type;
        ss->last_seen = now;
        if (from_ap && info.tls && info.tls_len > 0) {
            int sh = 0, cert = 0;
            tls_scan_handshake(info.tls, info.tls_len, &sh, &cert);
            if (sh)   ss->server_hello = 1;
            if (cert) ss->certificate  = 1;
            /* #273: feed the same AP-sourced fragment to the session
             * assembler, which reassembles across fragments instead of
             * scanning one at a time — the flight a continuation
             * fragment belongs to, tls_scan_handshake() above cannot
             * see at all. Only from_ap, same reason as above: the
             * client's own fragments are a different flight under the
             * same key and must not be spliced into the AP's. Not
             * fed: a bare EAP_TLS_FLAG_START frame with no TLS bytes
             * (tls_len == 0) never reaches eap_tls_reasm_feed()'s own
             * start-of-flight reset, so a session that abandons a
             * flight mid-fragment and restarts without ever sending a
             * fresh Start carrying data keeps the old partial bytes —
             * a known, unfixed gap, not exercised by a test. */
            eap_session_tls_fragment(&g_eap_sessions, sta, bssid,
                                     info.tls_flags, info.tls, info.tls_len,
                                     (uint64_t)sloth_mono_ms(), now);
        }
    }

    rogue_radius_ap_t *r = radius_get(bssid, now);
    r->last_seen = now;
    if (info.type < 32) r->eap_types_seen |= (uint32_t)(1u << info.type);
    if (eap_type_is_weak(info.type)) r->weak_method = 1;
    if (info.code == EAP_CODE_RESPONSE && info.type == EAP_TYPE_IDENTITY &&
        info.identity[0]) {
        /* An identity that isn't an anonymous outer identity
         * (anonymous@..., @realm) is a real username leak. */
        const char *id = info.identity;
        int anon = (strncmp(id, "anonymous", 9) == 0) || id[0] == '@';
        if (!anon) {
            r->identity_leaks++;
            snprintf(r->last_identity, sizeof(r->last_identity), "%s", id);
        }
        /* #273: record the raw identity regardless of anon — the
         * session assembler does its own anonymous/@realm
         * classification (same rule as above) to set outer_leak. */
        if (sta) eap_session_identity(&g_eap_sessions, sta, bssid, id, now);
    }
    pthread_mutex_unlock(&g_mu);
}

void eap_track_snapshot(sloth_state_t *s) {
    if (!s) return;
    pthread_mutex_lock(&g_mu);
    s->rogue_radius_count = stab_snapshot(&g_tab, s->rogue_radius,
                                          MAX_ROGUE_RADIUS);
    pthread_mutex_unlock(&g_mu);
}

void eap_track_clear(void) {
    pthread_mutex_lock(&g_mu);
    stab_clear(&g_tab);
    memset(g_sess, 0, sizeof(g_sess));
    eap_session_init(&g_eap_sessions);
    pthread_mutex_unlock(&g_mu);
}

int eap_track_eap_session(const uint8_t *bssid, const uint8_t *sta,
                          sloth_eap_session_t *out) {
    if (!bssid || !sta || !out) return 0;
    pthread_mutex_lock(&g_mu);
    const sloth_eap_session_t *s = eap_session_find(&g_eap_sessions, sta, bssid);
    int found = s != NULL;
    if (found) memcpy(out, s, sizeof(*out));
    pthread_mutex_unlock(&g_mu);
    return found;
}

int eap_track_sessions_snapshot(sloth_eap_session_t *out, int max) {
    if (!out || max <= 0) return 0;
    pthread_mutex_lock(&g_mu);
    int n = 0;
    for (int i = 0; i < EAP_SESSION_MAX && n < max; i++) {
        if (g_eap_sessions.slot[i].in_use) out[n++] = g_eap_sessions.slot[i];
    }
    pthread_mutex_unlock(&g_mu);
    return n;
}
