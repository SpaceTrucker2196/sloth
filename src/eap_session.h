#ifndef EAP_SESSION_H
#define EAP_SESSION_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "eap_tls_reassemble.h"
#include "x509_leaf.h"

/* Per-(station, bssid) EAP session record (#273 week 2). Fed from the
 * capture path since week 3: src/eap_track.c :: eap_track_observe()
 * calls eap_session_identity() on every EAP-Response/Identity and
 * eap_session_tls_fragment() on every AP-sourced TLS-based fragment,
 * and src/eap_track.c :: eap_track_eap_session() is the read side. No
 * alert, no JSONL and no schema read this yet — those, and
 * `--preflight --learn-eap`, remain #273 week 2/3.
 *
 * This is the assembler the issue's design calls `sloth_eap_session_t`
 * for. It is the first thing that actually calls the two week-1/2
 * modules that have sat unwired until now:
 *   - eap_tls_reasm_feed()     reassembles one TLS flight across
 *                              fragmented EAP-TLS/TTLS/PEAP packets;
 *   - tls_extract_leaf_cert()  finds that flight's Certificate message
 *                              and returns the leaf entry's raw DER;
 *   - x509_leaf_parse()        reads the leaf's TBSCertificate fields.
 * A SHA-256 of the leaf DER (src/sha256.h) is taken here, since no
 * earlier module had a reason to hash anything.
 *
 * The outer identity (already parsed by eap_parse() as
 * eap_info_t.identity, and already classified by eap_track.c for the
 * TUI counter) is recorded here too, so one record eventually carries
 * everything issue #273's EAP_CERT_* rules and eap_baseline store need
 * to compare against a per-SSID baseline. Still unbuilt: the baseline
 * store, the three cert alert rules, the JSONL record and
 * `--preflight --learn-eap` (#273 week 2/3, named in the issue). */

#define EAP_SESSION_MAX 64   /* live (station, bssid) pairs */

typedef struct {
    uint8_t station_mac[6];
    uint8_t bssid[6];
    uint8_t in_use;
    time_t  last_seen;

    /* Outer identity (EAP-Response/Identity). outer_set is 0 until one
     * has been observed at all; outer_leak is only meaningful once
     * outer_set is 1. Classification matches eap_track.c's: anonymous,
     * anonymous@realm or a bare @realm is not a leak. */
    char    outer_identity[64];
    uint8_t outer_set;
    uint8_t outer_leak;

    /* Last successfully decoded server leaf certificate. A flight that
     * completes with no Certificate message, or one whose DER fails to
     * parse, leaves these at whatever the previous success left — same
     * "no update keeps the row's values" rule src/db.c's write_drones()
     * uses, so a later fragment with nothing new can't erase evidence a
     * rule still needs to see. */
    uint8_t have_cert;
    uint8_t cert_sha256[32];
    char    subject_cn[X509_LEAF_MAX_NAME];
    uint8_t has_subject_cn;
    char    issuer_cn[X509_LEAF_MAX_NAME];
    uint8_t has_issuer_cn;
    char    san_dns[X509_LEAF_MAX_SAN][X509_LEAF_MAX_NAME];
    uint8_t san_dns_n;
    int64_t not_before;
    int64_t not_after;
    uint8_t has_validity;
    uint8_t self_signed;
} sloth_eap_session_t;

typedef struct {
    sloth_eap_session_t slot[EAP_SESSION_MAX];
    eap_tls_reasm_t     reasm;   /* the TLS-flight buffer, same keying */
    int                 n;       /* slots ever taken into use */
    uint32_t            evictions;
} eap_session_tab_t;

void eap_session_init(eap_session_tab_t *t);

/* Record an outer identity observed for (station_mac, bssid). */
void eap_session_identity(eap_session_tab_t *t,
                          const uint8_t station_mac[6],
                          const uint8_t bssid[6],
                          const char *identity, time_t now);

/* Feed one EAP-TLS/TTLS/PEAP fragment -- exactly what eap_parse()
 * leaves as tls_flags / tls / tls_len -- for (station_mac, bssid) at
 * time now_us (reassembly clock, see eap_tls_reassemble.h) and now
 * (wall clock, for this table's own eviction). Returns 1 when this
 * fragment completed a flight whose Certificate message decoded into
 * the session's cert fields; 0 otherwise (flight still in progress,
 * no Certificate in a completed flight, or its DER failed to parse). */
int eap_session_tls_fragment(eap_session_tab_t *t,
                             const uint8_t station_mac[6],
                             const uint8_t bssid[6],
                             int flags, const uint8_t *tls, int tls_len,
                             uint64_t now_us, time_t now);

/* The session for (station_mac, bssid), or NULL if none is held. */
const sloth_eap_session_t *eap_session_find(const eap_session_tab_t *t,
                                             const uint8_t station_mac[6],
                                             const uint8_t bssid[6]);

#endif /* EAP_SESSION_H */
