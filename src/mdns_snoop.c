#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <time.h>

#include "mdns_snoop.h"
#include "sloth_clock.h"
#include "netstr.h"
#include "dns.h"
#include "stab.h"
#include "dns_wire.h"
#include "bytes.h"
#include "name_res_feed.h"

/* ── Internal state ──────────────────────────────────────── */

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

/* Bounded table (#110): STAB_REFUSE_AGING. Before this the table refused
 * every new instance for the life of the process once 64 had been seen,
 * and nothing reported it. Rows name local, long-lived services, so a
 * row advertised in the last hour outranks one the segment has only just
 * started to announce: a new instance is admitted only by reclaiming a
 * row unseen for MDNS_SERVICE_AGE_S, otherwise it is refused and the
 * refusal is tallied as evict_mdns_service. g_mu is held by the caller
 * across every table access, so the table itself runs unlocked.
 *
 * The key is compared on the stored width. instance[] is 64 bytes and a
 * DNS name can be 255: a full-length strcmp against the truncated copy
 * never matched, so one long-named service created a new row per packet
 * and, under the old refuse-forever rule, could fill the table with
 * copies of itself in 64 packets. */
#define MDNS_SERVICE_AGE_S 3600
static int key_eq(const void *row, const void *key) {
    const mdns_service_t *e = row;
    return strncmp(e->instance, (const char *)key, sizeof(e->instance) - 1) == 0;
}
STAB_DECL_AGE(g_svcs, mdns_service_t, MAX_MDNS_SERVICES, last_seen,
              STAB_REFUSE_AGING, MDNS_SERVICE_AGE_S, SH_EVICT_MDNS_SERVICE,
              NULL, key_eq);

/* ── Helpers ─────────────────────────────────────────────── */

/* Every mDNS name — instance, service type, SRV target, the owner name
 * an A/AAAA record is matched on — is read here, so C0/DEL become '?'
 * once, at the source (#138), and the comparisons below run on the same
 * marked text the table stores. The wire decoding itself is
 * dns_read_name()'s (#131); it copies raw, so the marking stays here. */
static int read_name(const uint8_t *msg, int msglen, int off,
                     char *buf, int bufsz) {
    char raw[256];
    int  next = dns_read_name(msg, msglen, off, raw, (int)sizeof(raw));
    netstr_copy(buf, (size_t)bufsz, (const uint8_t *)raw, strlen(raw));
    return next;
}

/* Extract _proto._transport from a name such as "Dev._http._tcp.local".
   Walks to the first label that begins with '_', copies it and the next
   label into buf.  Sets buf="" on failure. */
static void extract_service(const char *name, char *buf, int sz) {
    buf[0] = '\0';
    const char *p = name;
    while (p && *p) {
        if (*p == '_') {
            const char *dot1 = strchr(p, '.');
            if (!dot1) break;
            const char *dot2 = strchr(dot1 + 1, '.');
            int len = dot2 ? (int)(dot2 - p) : (int)strlen(p);
            if (len >= sz) len = sz - 1;
            memcpy(buf, p, (size_t)len);
            buf[len] = '\0';
            return;
        }
        p = strchr(p, '.');
        if (p) p++;
    }
}

/* NULL when the table is full and no row is MDNS_SERVICE_AGE_S stale;
 * stab_get has tallied that refusal. */
static mdns_service_t *find_or_create(const char *instance, time_t now) {
    int created;
    mdns_service_t *e = stab_get(&g_svcs, instance, now, &created);
    if (e && created)
        snprintf(e->instance, sizeof(e->instance), "%s", instance);
    return e;
}

/* Walk count RRs at msg[*off]; updates *off.  Returns services touched.
 * sender_ip, if not NULL, is the packet's source IP; each A/AAAA record
 * feeds it to name_res_feed (#220) alongside the owner name. */
static int process_rrs(const char *sender_ip, const uint8_t *msg, int len,
                       int *off, int count, time_t now) {
    int updated = 0;
    for (int i = 0; i < count; i++) {
        char rname[256];
        int noff = read_name(msg, len, *off, rname, sizeof(rname));
        if (noff < 0 || noff + 10 > len) return updated;

        uint16_t type  = be16(msg + noff);
        /* CLASS field: strip cache-flush bit (0x8000) per RFC 6762 §11 */
        uint16_t rdlen = be16(msg + noff + 8);
        int      rdata = noff + 10;
        if (rdata + (int)rdlen > len) return updated;

        if (type == 12) {
            /* PTR: rname=service_type, rdata=instance_name */
            char instance[256];
            if (read_name(msg, len, rdata, instance, sizeof(instance)) >= 0) {
                mdns_service_t *e = find_or_create(instance, now);
                if (e) {
                    if (!e->service[0])
                        extract_service(rname, e->service, sizeof(e->service));
                    e->last_seen = now;
                    updated++;
                }
            }
        } else if (type == 33 && rdlen >= 7) {
            /* SRV: rname=instance_name, rdata=priority(2)+weight(2)+port(2)+target */
            char host[256];
            if (read_name(msg, len, rdata + 6, host, sizeof(host)) >= 0) {
                mdns_service_t *e = find_or_create(rname, now);
                if (e) {
                    e->port = be16(msg + rdata + 4);
                    snprintf(e->host, sizeof(e->host), "%.63s", host);
                    if (!e->service[0])
                        extract_service(rname, e->service, sizeof(e->service));
                    e->last_seen = now;
                    updated++;
                }
            }
        } else if (type == 1 && rdlen == 4) {
            /* A record: inject hostname→IP into DNS cache */
            struct in_addr a;
            memcpy(&a, msg + rdata, 4);
            char ip[46];
            inet_ntop(AF_INET, &a, ip, sizeof(ip));
            dns_set_resolved(ip, rname);
            if (sender_ip) name_res_feed(sender_ip, rname, NAME_RES_PROTO_MDNS, now);
            /* fill ip in any service whose host matches this name */
            int cnt = stab_count(&g_svcs);
            for (int j = 0; j < cnt; j++) {
                mdns_service_t *sv = stab_at(&g_svcs, j);
                if (strcmp(sv->host, rname) == 0) {
                    snprintf(sv->ip, sizeof(sv->ip), "%s", ip);
                    sv->last_seen = now;
                    updated++;
                }
            }
        } else if (type == 28 && rdlen == 16) {
            /* AAAA record */
            struct in6_addr a6;
            memcpy(&a6, msg + rdata, 16);
            char ip[46];
            inet_ntop(AF_INET6, &a6, ip, sizeof(ip));
            dns_set_resolved(ip, rname);
            if (sender_ip) name_res_feed(sender_ip, rname, NAME_RES_PROTO_MDNS, now);
            int cnt = stab_count(&g_svcs);
            for (int j = 0; j < cnt; j++) {
                mdns_service_t *sv = stab_at(&g_svcs, j);
                if (strcmp(sv->host, rname) == 0 && !sv->ip[0]) {
                    snprintf(sv->ip, sizeof(sv->ip), "%s", ip);
                    sv->last_seen = now;
                    updated++;
                }
            }
        }

        *off = rdata + rdlen;
    }
    return updated;
}

/* ── Public API ──────────────────────────────────────────── */

/* Core of mdns_snoop_at() / mdns_snoop_from_at(): sender_ip is the
 * packet's source IP for the #220 feed, NULL for the plain entry
 * points that do not know or care about it. */
static int mdns_core(const char *sender_ip, const uint8_t *msg, int len,
                     time_t now) {
    if (len < 12) return 0;

    int qdcount = (int)be16(msg + 4);
    int ancount = (int)be16(msg + 6);
    int nscount = (int)be16(msg + 8);
    int arcount = (int)be16(msg + 10);

    if (qdcount > 32 || ancount > 64 || nscount > 64 || arcount > 64) return 0;

    /* skip question section */
    int off = 12;
    for (int q = 0; q < qdcount; q++) {
        char tmp[256];
        int noff = read_name(msg, len, off, tmp, sizeof(tmp));
        if (noff < 0 || noff + 4 > len) return 0;
        off = noff + 4;
    }

    pthread_mutex_lock(&g_mu);
    int updated = 0;
    updated += process_rrs(sender_ip, msg, len, &off, ancount, now);
    updated += process_rrs(sender_ip, msg, len, &off, nscount, now);
    updated += process_rrs(sender_ip, msg, len, &off, arcount, now);
    pthread_mutex_unlock(&g_mu);

    return updated;
}

int mdns_snoop_at(const uint8_t *msg, int len, time_t now) {
    return mdns_core(NULL, msg, len, now);
}

int mdns_snoop(const uint8_t *msg, int len) {
    return mdns_snoop_at(msg, len, sloth_wall());
}

int mdns_snoop_from_at(const char *sender_ip, const uint8_t *msg, int len,
                       time_t now) {
    return mdns_core(sender_ip, msg, len, now);
}

int mdns_snoop_from(const char *sender_ip, const uint8_t *msg, int len) {
    return mdns_snoop_from_at(sender_ip, msg, len, sloth_wall());
}

void mdns_snapshot(sloth_state_t *s) {
    pthread_mutex_lock(&g_mu);
    s->mdns_count = stab_snapshot(&g_svcs, s->mdns_services, MAX_MDNS_SERVICES);
    pthread_mutex_unlock(&g_mu);
}

void mdns_clear(void) {
    pthread_mutex_lock(&g_mu);
    stab_clear(&g_svcs);
    pthread_mutex_unlock(&g_mu);
}
