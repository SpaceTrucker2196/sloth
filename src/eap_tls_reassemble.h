#ifndef EAP_TLS_REASSEMBLE_H
#define EAP_TLS_REASSEMBLE_H

#include <stddef.h>
#include <stdint.h>

/* TLS-record reassembly across fragmented EAP-TLS/TTLS/PEAP packets
 * (#273, week 1). WIRED TO NOTHING: no switch, no rule, no record, no
 * call from the capture path; neither daemon links a symbol of it.
 *
 * src/eap_parse.c :: tls_scan_handshake() already looks for a
 * ServerHello/Certificate pair inside one EAP-TLS packet's TLS bytes,
 * but a continuation fragment carries no record header of its own (its
 * entry guard refuses one on purpose), so a certificate chain that
 * spans more than one fragment -- the normal case for anything but a
 * tiny self-signed leaf -- never reaches it. This module reassembles
 * the TLS byte stream a "flight" (RFC 5216 terms it that way: the
 * server's TLS messages between one pause for the client) spans across
 * EAP-TLS fragments, so the caller can hand the WHOLE flight to
 * tls_scan_handshake() instead of one fragment at a time.
 *
 * RFC 5216 §3.1 EAP-TLS packet format: after the Flags octet [+ a
 * 4-byte TLS Message Length when Flags.L is set] comes a run of raw
 * TLS record bytes. Flags.M means "more fragments of this flight
 * follow"; the fragment that clears it is the flight's last piece.
 * Flags.S marks the TLS-Start message that opens a brand-new
 * conversation, with no TLS bytes attached to the flag itself.
 * EAP-TTLS (RFC 5281) and PEAP share the same fragmentation octet.
 *
 * Session key is (station_mac, bssid) -- the inner EAP conversation
 * does not carry its own identifier, so the caller's capture context
 * is the only handle. No allocation, no clock of its own: every
 * timestamp is the caller's. */

#define EAP_TLS_REASM_MAX_SESSIONS 128   /* live (station, bssid) pairs */
#define EAP_TLS_REASM_MAX_BYTES   4096   /* bytes held per session */

typedef struct {
    uint8_t  station_mac[6];
    uint8_t  bssid[6];
    uint8_t  in_use;
    uint8_t  truncated;      /* the flight now held overran the buffer */
    uint16_t len;            /* bytes of the flight in progress (or just
                               * delivered, until the next fragment) */
    uint64_t last_us;        /* for least-recently-fed eviction */
    uint8_t  buf[EAP_TLS_REASM_MAX_BYTES];
} eap_tls_session_t;

typedef struct {
    eap_tls_session_t slot[EAP_TLS_REASM_MAX_SESSIONS];
    int      n;          /* slots ever taken into use, <= MAX_SESSIONS */
    uint32_t evictions;   /* least-recently-fed session dropped for room.
                            * Own counter in this slice; folds into
                            * sensor_health's sh_evict_t the day something
                            * actually calls this module. */
} eap_tls_reasm_t;

void eap_tls_reasm_init(eap_tls_reasm_t *r);

/* Feed one EAP-TLS/TTLS/PEAP fragment's Flags octet and TLS-record
 * bytes -- exactly what eap_parse() leaves in an eap_info_t as
 * tls_flags / tls / tls_len -- for the (station_mac, bssid) pair that
 * heard it, at time now_us (any monotonic microsecond clock; only
 * relative order and spacing matter, and only for eviction order).
 *
 * Returns 1 and points out_buf / out_len at the flight's bytes, in
 * order, when this fragment is a flight's last piece (EAP_TLS_FLAG_MORE
 * clear) and the flight holds at least one byte. The pointer is into
 * this session's own buffer: valid until the next eap_tls_reasm_feed()
 * call for the SAME (station_mac, bssid) pair, so the caller must
 * consume it (hand it to a scanner) before feeding that pair again.
 *
 * Returns 0, leaving out_buf / out_len untouched, for a fragment that
 * only grows a flight still in progress (EAP_TLS_FLAG_MORE set), or
 * that carries no TLS bytes and no EAP_TLS_FLAG_START (nothing to do --
 * an empty fragment-ACK response is exactly this and is never mistaken
 * for a zero-length flight).
 *
 * EAP_TLS_FLAG_START clears whatever the (station_mac, bssid) pair's
 * session was holding before anything else happens this call: a Start
 * opens a brand-new TLS conversation (RFC 5216 §3.1), and a fragment
 * left over from a previous one would otherwise be stitched onto the
 * new one's bytes. A Start fragment that names a pair with no session
 * yet is a no-op -- there is nothing to clear, and no slot is spent on
 * it until a fragment with actual bytes arrives.
 *
 * At most EAP_TLS_REASM_MAX_SESSIONS (station_mac, bssid) pairs are
 * held at once; a new pair beyond that evicts the least-recently-fed
 * one and counts it in r->evictions. A flight over
 * EAP_TLS_REASM_MAX_BYTES is kept up to the limit -- the overrun bytes
 * are dropped, never wrapped over the buffer's start -- and flagged;
 * see eap_tls_reasm_truncated(). */
int eap_tls_reasm_feed(eap_tls_reasm_t *r,
                       const uint8_t station_mac[6], const uint8_t bssid[6],
                       int flags, const uint8_t *tls, int tls_len,
                       uint64_t now_us,
                       const uint8_t **out_buf, int *out_len);

/* 1 if the flight currently held (in progress, or just delivered and
 * not yet overwritten by a later fragment) for (station_mac, bssid)
 * overran EAP_TLS_REASM_MAX_BYTES. 0 if the pair holds no session, or
 * never overran. */
int eap_tls_reasm_truncated(const eap_tls_reasm_t *r,
                            const uint8_t station_mac[6],
                            const uint8_t bssid[6]);

#endif /* EAP_TLS_REASSEMBLE_H */
