#ifndef ISO_PORT_STEAL_H
#define ISO_PORT_STEAL_H

#include <stdint.h>
#include <time.h>

#include "dot11_frame.h"

/* ── Client-isolation port stealing (AirSnitch, NDSS 2026, §V-B;
 * MacStealer, CVE-2022-47522) ──
 *
 * Client isolation on a guest, hotel, clinic or retail network keeps
 * one associated station from reaching another's traffic. The AirSnitch
 * paper (Vanhoef et al., NDSS 2026) shows the control fails on every
 * router the authors tested, by several primitives; this module is the
 * first of them. "Port stealing" abuses the AP's own forwarding table:
 * a station that transmits a ToDS data frame with another client's
 * source address makes the AP re-point that client's downlink port at
 * the attacker, which MacStealer (the same primitive, CVE-2022-47522)
 * names independently.
 *
 * The signal is in the clear on WPA2 and WPA3 alike — ToDS, the BSSID
 * and the transmitter address are MAC-header fields, never encrypted
 * (IEEE 802.11-2020 §9.2.4.1.7 family) — so sloth needs no key to see
 * it: one non-AP MAC sending ToDS data to two BSSIDs of one physical
 * AP or ESS within a short window is not something one honest,
 * half-duplex radio can produce on its own. It is either a station
 * roaming (sequential, no overlap) or a second transmitter claiming
 * the first one's address (overlapping).
 *
 * Scope of this slice (#277, the port-steal primitive alone). AirSnitch
 * names three further primitives this module does not build:
 * group-key (GTK) abuse of a forged group frame, a broadcast WNM-Sleep
 * Mode Response, and a wireless station spoofing the wired gateway's
 * MAC. Each is a separate detector with its own fixture and is tracked
 * on the parent issue. Two corroborating signals the issue also
 * describes — a split in the per-BSSID sequence-number stream, and a
 * stable two-cluster RSSI split — are deliberately NOT built here: the
 * issue states both are corroboration only ("raises confidence and
 * does not fire alone"), so the port-steal signal alone, gated on
 * timing and BSSID relation, is complete without them. Follow-up,
 * tracked on #277; the last-seen sequence number and RSSI per BSSID
 * are kept and shown in the finding's detail so an operator can read
 * them, but neither gates the fire.
 *
 * "One physical AP or one ESS" (the issue's own qualifier — without it,
 * a MAC on two completely unrelated networks within the window would
 * also fire, which is not this primitive) is read the same way
 * EVIL_TWIN's dual-band sibling check does (src/alerts/rules_twin.c,
 * `twin_pair_is_sibling()`): two BSSIDs that differ in at most a
 * handful of octets are one vendor's numbering of one box's radios or
 * VAPs. That check also requires the two to be on different bands,
 * which a same-band MBSSID set is not; the address-distance test alone
 * is reused here and the band requirement is dropped, which is a
 * narrower-on-safety, wider-on-recall change from the EVIL_TWIN
 * reading of it — flagged as a judgement call rather than inherited
 * silently (agents/dark-factory.md §4.2). */

#define MAX_ISO_STA                128
#define ISO_PORT_STEAL_EVIDENCE_IDS 4
/* Default window: two BSSIDs each seeing the MAC inside this many ms
 * of each other is the overlap the issue's design names. Not yet a
 * --tune knob (follow-up) — every other constant a first detector
 * slice in this tree ships with starts this way (PM_FORGE_REPORT_SECS,
 * QUEUE_EVICT_WINDOW_MS). */
#define ISO_OVERLAP_MS             2000
/* Two BSSIDs are "one AP or one ESS" when they differ in at most this
 * many of their six octets — the same bound EVIL_TWIN's sibling check
 * uses (TWIN_SIBLING_MAX_DIFF_BYTES, src/alerts.h), reused as a literal
 * here rather than via an include: that header is the alert engine's
 * and this module is the capture-thread table underneath it, the same
 * layering pm_forge.c and queue_evict.c already keep. */
#define ISO_BSSID_RELATED_MAX_DIFF_BYTES 2

typedef struct {
    uint8_t  mac[6];              /* the non-AP station */

    /* The most recent ToDS data frame this STA sent, to any BSSID.
     * Updated on every matching frame; compared against the next one
     * that names a different, related BSSID. last_us == 0 means no
     * frame has been recorded yet (a freshly created or restored row,
     * never a real frame — the table starts an entry at its first
     * frame, so this is "cannot say", the same convention
     * twin_ap_few_beacons documents for a zero frame_count). */
    uint8_t  last_bssid[6];
    int64_t  last_us;             /* sec*1000000 + usec, frame capture time */
    int      last_channel;
    int8_t   last_rssi;
    uint16_t last_seq;            /* -1 is not representable; 0xFFFF = unset */
    uint64_t last_ev;             /* evidence-ring id of that frame, 0 = none */

    uint32_t overlap_count;              /* lifetime */
    time_t   last_overlap_ts;            /* triggering frame's capture time */
    /* Host clock when the overlap was processed (sloth_wall()), not
     * the capture time above — the same split pm_forge.c's
     * last_contradiction_arrival keeps, and for the same reason:
     * rule_iso_port_steal's recency bound ages against the alert
     * pass's own clock, so a --replay of an old savefile still
     * reports. */
    time_t   last_overlap_arrival;
    uint8_t  overlap_bssid_a[6];  /* the earlier BSSID of the triggering pair */
    uint8_t  overlap_bssid_b[6];  /* the later one */
    int      overlap_channel_a, overlap_channel_b;
    uint16_t overlap_seq_a, overlap_seq_b;
    int      overlap_gap_ms;      /* time between the two frames, >= 0 */

    uint64_t ev_ids[ISO_PORT_STEAL_EVIDENCE_IDS];
    uint8_t  ev_n, ev_head;

    time_t   first_seen;
    time_t   last_seen;
    uint8_t  in_use;
} iso_sta_t;

/* The byte entry point, for the tests and fuzz harnesses written
 * against it (#130's convention): decodes once and hands the view on. */
void iso_observe(const uint8_t *dot11, int len, int channel,
                 time_t now_sec, long now_usec, int8_t rssi);
/* The same, on a frame the capture callback has already decoded. Only
 * ToDS/!FromDS data frames (station -> AP) carry the signal this
 * module tracks; every other frame is ignored. Capture thread. */
void iso_observe_frame(const dot11_frame_t *f, int channel,
                       time_t now_sec, long now_usec, int8_t rssi);

/* Copy the entry for `mac` into *out under the lock. Returns 1 when found. */
int  iso_sta_lookup(const uint8_t mac[6], iso_sta_t *out);
/* Entries currently tracked. */
int  iso_sta_count(void);
/* Copy every live entry into out[0..max-1]; returns how many were
 * written. One lock acquisition for the whole table. */
int  iso_sta_snapshot(iso_sta_t *out, int max);
/* The row's cited event IDs, oldest first, at most `max`. Pure
 * function of the row, so it works on a snapshot copy. */
int  iso_port_steal_evidence(const iso_sta_t *e, uint64_t *out, int max);
void iso_sta_clear(void);

#endif
