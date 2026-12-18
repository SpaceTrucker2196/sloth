#include <stdio.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <arpa/inet.h>

#include "sloth.h"
#include "sloth_clock.h"
#include "netstr.h"
#include "nbns_snoop.h"
#include "dns.h"
#include "stab.h"
#include "dns_wire.h"
#include "bytes.h"
#include "name_res_feed.h"

/* ── Internal table ──────────────────────────────────────── */

static pthread_mutex_t g_mu    = PTHREAD_MUTEX_INITIALIZER;

/* Bounded table (#110): STAB_REFUSE_AGING, same reasoning as the mDNS
 * service table — rows are local NetBIOS names, a name heard within the
 * hour outranks a newcomer, and a newcomer that finds no stale row to
 * reclaim is refused and tallied as evict_nbns_name rather than silently
 * dropped forever, which is what this table did before. */
#define NBNS_NAME_AGE_S 3600
typedef struct { const char *name; uint8_t sfx; } nbns_key_t;
static int key_eq(const void *row, const void *key) {
    const nbns_name_t *e = row; const nbns_key_t *k = key;
    return e->suffix == k->sfx && strcmp(e->name, k->name) == 0;
}
STAB_DECL_AGE(g_names, nbns_name_t, MAX_NBNS_NAMES, last_seen,
              STAB_REFUSE_AGING, NBNS_NAME_AGE_S, SH_EVICT_NBNS_NAME,
              NULL, key_eq);

/* ── NetBIOS First Level Encoding (RFC 1001 §14.1) ─────── */

/* Decode 32 encoded bytes → 15-char name (spaces stripped) + suffix. */
static void decode_nb_name(const uint8_t *enc, char *out, int outsz,
                            uint8_t *sfx) {
    uint8_t raw[16];
    for (int i = 0; i < 16; i++) {
        uint8_t hi = (uint8_t)((enc[i * 2]     - 'A') & 0x0F);
        uint8_t lo = (uint8_t)((enc[i * 2 + 1] - 'A') & 0x0F);
        raw[i] = (uint8_t)((hi << 4) | lo);
    }
    if (sfx) *sfx = raw[15];
    int len = 15;
    while (len > 0 && raw[len - 1] == ' ') len--;
    if (len >= outsz) len = outsz - 1;
    netstr_copy(out, (size_t)outsz, raw, (size_t)len);   /* #138 */
}

/* ── Table helpers ───────────────────────────────────────── */

/* NULL when the table is full and no row is NBNS_NAME_AGE_S stale;
 * stab_get has tallied that refusal. */
static nbns_name_t *find_or_create(const char *name, uint8_t sfx, time_t now) {
    nbns_key_t key = { name, sfx };
    int created;
    nbns_name_t *e = stab_get(&g_names, &key, now, &created);
    if (e && created) {
        snprintf(e->name, sizeof(e->name), "%s", name);
        e->suffix = sfx;
    }
    return e;
}

/* ── Public API ──────────────────────────────────────────── */

/* Core of nbns_snoop_at() / nbns_snoop_from_at(): sender_ip is the
 * packet's source IP for the #220 feed, NULL for the plain entry
 * points that do not know or care about it. */
static int nbns_core(const char *sender_ip, const uint8_t *msg, int len,
                     char *info, int infosz, time_t now) {
    if (len < 12) return 0;

    uint16_t flags   = be16(msg + 2);
    int      is_resp = (flags >> 15) & 1;
    uint16_t qdcount = be16(msg + 4);
    uint16_t ancount = be16(msg + 6);

    if (qdcount > 8 || ancount > 8) return 0;

    const uint8_t *p   = msg + 12;
    const uint8_t *end = msg + len;

    /* Process questions — extract queried name even on queries. */
    for (int i = 0; i < qdcount; i++) {
        char    name[16] = ""; uint8_t sfx = 0;
        int     got_name = 0;
        if (p < end && *p == 0x20 && p + 34 <= end) {
            decode_nb_name(p + 1, name, sizeof(name), &sfx);
            got_name = name[0] != '\0';
        }
        /* RFC 1002 §4.1: NBNS names are DNS names (§4.1.1 allows
         * compression), so the shared walker steps over them. */
        int na = dns_skip_name(msg, len, (int)(p - msg));
        if (na < 0 || na + 4 > len) return 0;
        const uint8_t *after = msg + na;
        p = after + 4; /* skip QTYPE + QCLASS */

        if (!is_resp && got_name) {
            pthread_mutex_lock(&g_mu);
            nbns_name_t *e = find_or_create(name, sfx, now);
            if (e) e->last_seen = now;
            pthread_mutex_unlock(&g_mu);
            if (info && infosz > 0)
                snprintf(info, (size_t)infosz, "NBNS %s?", name);
        }
    }

    if (!is_resp) return (info && info[0]) ? 1 : 0;

    /* Parse answer RRs. */
    for (int i = 0; i < ancount && p < end; i++) {
        char    name[16] = ""; uint8_t sfx = 0;
        int     got_name = 0;
        if (p < end && *p == 0x20 && p + 34 <= end) {
            decode_nb_name(p + 1, name, sizeof(name), &sfx);
            got_name = name[0] != '\0';
        }
        int na = dns_skip_name(msg, len, (int)(p - msg));
        if (na < 0 || na + 10 > len) break;
        const uint8_t *after = msg + na;

        uint16_t       rtype  = be16(after);
        uint16_t       rdlen  = be16(after + 8);
        const uint8_t *rdata  = after + 10;
        if (na + 10 + (int)rdlen > len) break;

        /* NB record (0x0020): 2-byte flags + 4-byte IPv4 */
        if (rtype == 0x0020 && rdlen >= 6 && got_name) {
            char ip[INET_ADDRSTRLEN] = "";
            inet_ntop(AF_INET, rdata + 2, ip, sizeof(ip));
            pthread_mutex_lock(&g_mu);
            nbns_name_t *e = find_or_create(name, sfx, now);
            if (e) {
                if (ip[0]) snprintf(e->ip, sizeof(e->ip), "%s", ip);
                e->last_seen = now;
            }
            pthread_mutex_unlock(&g_mu);
            if (ip[0]) {
                dns_set_resolved(ip, name);
                if (sender_ip) name_res_feed(sender_ip, name, NAME_RES_PROTO_NBNS, now);
                if (info && infosz > 0)
                    snprintf(info, (size_t)infosz,
                             "NBNS %s -> %s", name, ip);
            }
        }

        p = rdata + rdlen;
    }

    return (info && info[0]) ? 1 : 0;
}

int nbns_snoop_at(const uint8_t *msg, int len, char *info, int infosz,
                  time_t now) {
    return nbns_core(NULL, msg, len, info, infosz, now);
}

int nbns_snoop(const uint8_t *msg, int len, char *info, int infosz) {
    return nbns_snoop_at(msg, len, info, infosz, sloth_wall());
}

int nbns_snoop_from_at(const char *sender_ip, const uint8_t *msg, int len,
                       char *info, int infosz, time_t now) {
    return nbns_core(sender_ip, msg, len, info, infosz, now);
}

int nbns_snoop_from(const char *sender_ip, const uint8_t *msg, int len,
                    char *info, int infosz) {
    return nbns_snoop_from_at(sender_ip, msg, len, info, infosz, sloth_wall());
}

void nbns_snapshot(sloth_state_t *s) {
    pthread_mutex_lock(&g_mu);
    s->nbns_count = stab_snapshot(&g_names, s->nbns_names, MAX_NBNS_NAMES);
    pthread_mutex_unlock(&g_mu);
}

void nbns_clear(void) {
    pthread_mutex_lock(&g_mu);
    stab_clear(&g_names);
    pthread_mutex_unlock(&g_mu);
}
