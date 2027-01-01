#ifndef JSONL_H
#define JSONL_H

#include "sloth.h"

/* Optional JSONL forensic export.
 *
 * Disabled until jsonl_open() is called. All emit functions are no-ops
 * when the file isn't open, so log modules can call them unconditionally. */

/* Opened append-only, created 0600; an existing file must be a regular
 * file owned by the effective uid with no group/other bits and a single
 * link, and a symlink is refused (#87). Returns 0 on failure, reason in
 * jsonl_error(). */
int  jsonl_open  (const char *path);     /* returns 0 on failure */
const char *jsonl_error(void);
/* Records that failed to reach the file since jsonl_open(). The first
 * failure is also printed to stderr. */
int  jsonl_write_failures(void);
void jsonl_close (void);
int  jsonl_is_open(void);

/* The hash chain over the -o file (#251, src/jsonl_chain.h): a chain
 * record after every n records, 0 off (the default). Set before
 * jsonl_open(), which starts a segment. jsonl_chain_head() seals the
 * pending block and gives the head (the last chain record's seq and
 * the SHA-256 of its line); 0 when the chain is off or no file is
 * open. */
void jsonl_chain_set(unsigned n);
int  jsonl_chain_enabled(void);
int  jsonl_chain_head(unsigned long long *seq, char hex[65]);

/* Per-type emitters. Each writes one JSON object terminated by '\n'. */
void jsonl_emit_dns  (const dns_log_entry_t  *e);
void jsonl_emit_tls  (const tls_log_entry_t  *e);
void jsonl_emit_quic (const quic_log_entry_t *e);
void jsonl_emit_http (const http_log_entry_t *e);
void jsonl_emit_ntp  (const ntp_log_entry_t  *e);
void jsonl_emit_icmp (const icmp_log_entry_t *e);
void jsonl_emit_alert(const alert_t          *a);
void jsonl_emit_cleartext_cred(const cleartext_cred_t *r);

/* Incident-lifecycle event (#98). `event` is the record type — one of
 * "alert.create", "alert.update", "alert.escalate", "alert.resolve".
 * `ts` is the wall-clock time of the transition (not necessarily
 * a->last_evaluated: a resolve is decided after the last evaluation).
 * `prev_sev` is the severity before the transition, or -1 when there
 * was none. `reason` is the resolve cause ("expired", "evicted",
 * "cleared", and from #148 BEACONING's "displaced" and "drained" —
 * docs/wiki/jsonl-schema.md has the table); NULL on every other event.
 * Additive: these are new record types, and the legacy `alert` record
 * is still emitted unchanged on every create. */
void jsonl_emit_alert_event(const alert_t *a, const char *event, time_t ts,
                            int prev_sev, const char *reason);
/* The finding lifecycle's counts for one kind (#245): the `alert_lifecycle`
 * record, emitted by the engine as a preliminary opens, is confirmed or
 * is withdrawn, so it is change-only by construction. */
void jsonl_emit_alert_lifecycle(alert_type_t type, time_t ts);

/* Snapshot emitter — one line per active flow in s->conns. Driven by the
 * poll loop (≈1 Hz), not by an event ring. Consumers rebuild their table
 * from the latest snapshot keyed by (src, dst, proto). */
void jsonl_emit_connections(const sloth_state_t *s);

/* Snapshot emitter — one line per detected twin episode. Same cadence
 * and pattern as jsonl_emit_connections; consumers key by
 * (ssid, real_bssid, twin_bssid). */
void jsonl_emit_twin_episodes(const sloth_state_t *s);

/* ── Per-view snapshot emitters ──────────────────────────────
 *
 * Each emits one JSONL line per entry in the named table, once per
 * poll. Designed for live consumers (e.g. the iOS client) that
 * reconstruct each view from the latest snapshot — late-joining
 * clients pick up state on the next tick. Aggregate driver below
 * walks them all in one call. */
void jsonl_emit_ifaces        (const sloth_state_t *s);
void jsonl_emit_sensors       (const sloth_state_t *s);
void jsonl_emit_wifi_merged   (const sloth_state_t *s);
void jsonl_emit_wifi_df       (const sloth_state_t *s);
void jsonl_emit_arp           (const sloth_state_t *s);
void jsonl_emit_dhcp_leases   (const sloth_state_t *s);
void jsonl_emit_wifi_aps      (const sloth_state_t *s);
void jsonl_emit_wifi_stas     (const sloth_state_t *s);
void jsonl_emit_top_hosts     (const sloth_state_t *s);
void jsonl_emit_devices       (const sloth_state_t *s);
void jsonl_emit_beacons       (const sloth_state_t *s);
/* Change-only, one per BSSID that ever sent a regulatory element (#101). */
void jsonl_emit_wifi_regulatory(const sloth_state_t *s);
void jsonl_emit_deauths       (const sloth_state_t *s);
void jsonl_emit_probe_clients (const sloth_state_t *s);
void jsonl_emit_pnl_clients   (const sloth_state_t *s);
void jsonl_emit_seqnum_clients(const sloth_state_t *s);
void jsonl_emit_seqnum_correlations(const sloth_state_t *s);
void jsonl_emit_channels      (const sloth_state_t *s);
void jsonl_emit_assocs        (const sloth_state_t *s);
void jsonl_emit_assoc_reqs    (const sloth_state_t *s);
void jsonl_emit_btm_steers    (const sloth_state_t *s);
void jsonl_emit_csa_events    (const sloth_state_t *s);
void jsonl_emit_rrm_pairs     (const sloth_state_t *s);
void jsonl_emit_mlds          (const sloth_state_t *s);
void jsonl_emit_cp_events     (const sloth_state_t *s);
void jsonl_emit_eapol_events  (const sloth_state_t *s);
void jsonl_emit_mdns_services (const sloth_state_t *s);
void jsonl_emit_nbns_names    (const sloth_state_t *s);
void jsonl_emit_ssdp_devices  (const sloth_state_t *s);
void jsonl_emit_onvif_devices (const sloth_state_t *s);
void jsonl_emit_scan_entries  (const sloth_state_t *s);
void jsonl_emit_packets       (sloth_state_t *s);
void jsonl_emit_processes     (const sloth_state_t *s);
void jsonl_emit_ndp_ras       (const sloth_state_t *s);
void jsonl_emit_smb_sessions  (const sloth_state_t *s);
void jsonl_emit_kerb_events   (const sloth_state_t *s);
void jsonl_emit_ldap_events   (const sloth_state_t *s);
void jsonl_emit_bgp_sessions  (const sloth_state_t *s);
void jsonl_emit_ssh_flows     (const sloth_state_t *s);
void jsonl_emit_rdp_flows     (const sloth_state_t *s);
void jsonl_emit_snmp_flows    (const sloth_state_t *s);
void jsonl_emit_mqtt_flows    (const sloth_state_t *s);
/* #144 slice 4: BLE advertisers and the BLE findings, change-only. */
void jsonl_emit_ble_devices   (const sloth_state_t *s);
void jsonl_emit_drones        (void);   /* #265 slice 4, JSONL 2.24.0 */
/* One eap_session per live (station, bssid) row in src/eap_track.c's
 * table (src/eap_session.h, #273): the outer identity and decoded
 * server-certificate facts the EAP_CERT_* rules compare against the
 * operator's baseline. Change-only, JSONL 2.27.0. */
void jsonl_emit_eap_sessions  (void);
void jsonl_emit_ble_alerts    (const sloth_state_t *s);
/* The live Bluetooth packet log (src/bt_pkt_log.h), JSONL 2.26.0: one
 * bt_packet per packet off the Ubertooth stream since the last call,
 * to the data socket only. */
void jsonl_emit_bt_packets    (void);
/* One bt_packet line for `e`, no newline. The emitter's builder, and
 * what tests/test_bt_pkt_log.c reads. */
void jsonl_bt_packet_line     (const bt_pkt_t *e, char *buf, int sz);
/* GNSS observation (2026-11-02): gnss_fix, gnss_sky and one gnss_sat per
 * satellite in view, change-only on src/gps.c's banded signatures; a
 * no-op without a --gps reader. */
void jsonl_emit_gnss          (const sloth_state_t *s);
/* ADS-B (#26 slice 1): one adsb_aircraft per aircraft the --adsb decoder
 * lists, change-only on src/adsb.h's held bands, and one "gone" record
 * per row retired this poll; a no-op without --adsb. */
void jsonl_emit_adsb          (const sloth_state_t *s);
/* APRS (2026-11-05): one aprs_packet per packet Dire Wolf decoded (each
 * once, off src/aprs.c's ring), and one aprs_station per station,
 * change-only on aprs_station_sig() plus "gone"; a no-op without
 * --aprs. */
void jsonl_emit_aprs          (const sloth_state_t *s);

/* rtl_433 (#208): one rtl433_device per (model, id) row the --rtl433
 * event log fed, change-only on rtl433_device_sig() plus the
 * heartbeat; no "gone" record, because the table retires nothing by
 * age. A no-op without --rtl433. */
void jsonl_emit_rtl433        (const sloth_state_t *s);

/* Victron (--victron): one victron_device per address row of sloth-va's
 * file, change-only on victron_device_sig() plus the heartbeat. A no-op
 * without --victron. */
void jsonl_emit_victron       (const sloth_state_t *s);

/* VDL Mode 2 (#301 slice 2, JSONL 2.30.0): one vdl2_station per
 * (address, address type) row the --vdl2 file fed, change-only on
 * vdl2_station_sig() plus the heartbeat; no "gone" record, because the
 * table retires nothing by age. sloth-rf's alone: sloth-wifi does not
 * link it (the Makefile's check_wifi_no_rf). A no-op without --vdl2. */
void jsonl_emit_vdl2          (const sloth_state_t *s);

/* Sensor self-report (#91 slice 3). Unlike every emitter above this is a
 * SINGLETON, not one line per table row: "healthy with no detections"
 * and "not observing" were indistinguishable precisely because an idle
 * sensor emitted nothing, so this record has to exist when no other does.
 *
 * Carries the monitor radio's requested vs confirmed channel and lifetime
 * retune failures (#91 slice 1), both capture workers' liveness plus the
 * classified reason a dead one ended and libpcap's own text for it, the
 * wrap-safe pcap_stats() totals and this tick's deltas (#91 slice 2), and
 * the table-overflow tally.
 *
 * Additive: a new record type; no existing record, field or name changes
 * (MISSION §4.3). Change-only on the shared snapshot cache — see
 * jsonl.c for which fields are in the signature and why the raw packet
 * counters deliberately are not. */
void jsonl_emit_sensor_health (const sloth_state_t *s);

/* The operator's designated networks (src/ownership.h), JSONL 1.2.0:
 * `ownership`, change-only on the shared snapshot cache, so written on
 * the first tick, on any change and on the 300 s heartbeat. A consumer
 * that connects late has it within one heartbeat. */
void jsonl_emit_ownership(void);

/* The KARMA and key-harvest evidence tables (#187, #172), JSONL 1.3.0:
 * `karma_suspect`, `harvest_station`, `harvest_chain`, change-only per
 * row, and a `"state":"gone"` record when a row leaves its table.
 * jsonl_lures_reset() forgets the rows written (tests). */
void jsonl_emit_lures(const sloth_state_t *s);
void jsonl_lures_reset(void);
/* Forget which aprs_packet was last written (src/jsonl_rf.c). */
void jsonl_aprs_reset(void);

/* One flat record built from a field list, for a module that shapes
 * its own records (src/sys_status.c: sys_status, sys_sensor,
 * source_status, receiver_hw). Strings go through the same escaping as
 * every other record's; JSONL_F_FIXED is written with `dp` decimals and
 * no locale. A no-op with no sink open. */
enum { JSONL_F_STR = 0, JSONL_F_INT, JSONL_F_FIXED };
typedef struct {
    const char *key;
    int         kind;      /* JSONL_F_* */
    const char *s;
    long long   i;
    double      d;
    int         dp;
} jsonl_field_t;
void jsonl_emit_fields(const char *type, time_t ts, const jsonl_field_t *f, int n);

/* Umbrella — calls every per-view snapshot emitter. Driven once per
 * poll from main.c after the underlying tables have been refreshed.
 * Connections and twin_episode are emitted separately because they
 * predate this set; this function is purely additive. */
void jsonl_emit_state_snapshots(sloth_state_t *s);

/* sloth-rf's tick (#213, src/jsonl_rf.c): the sensor registry, the GNSS,
 * ADS-B, APRS and rtl_433 records, the host status and its source rows,
 * and jsonl_emit_sensor_health_rf() last. The same emitters `sloth`
 * runs for those records, so the two daemons write them alike. */
void jsonl_emit_state_rf(sloth_state_t *s);
/* sloth-rf's sensor_health: the blocks a daemon with no capture writes,
 * and "daemon":"rf". `sloth`'s is jsonl_emit_sensor_health(), with
 * "daemon":"wifi". */
void jsonl_emit_sensor_health_rf(const sloth_state_t *s);

/* Clear the change-only emission cache (issue #42) so the next snapshot
 * re-emits a full baseline. Called on sink (re)open; exposed for tests. */
void jsonl_dedup_reset(void);

#endif /* JSONL_H */
