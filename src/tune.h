#ifndef SLOTH_TUNE_H
#define SLOTH_TUNE_H

#include <stdio.h>
#include <stddef.h>

/* ── Operator-tunable detector thresholds (#82) ───────────────────
 *
 * Every behavioural threshold in src/alerts.c was a #define, so the
 * owner's "each behind a config knob" (2026-09-30, #82) had nothing to
 * hang on. One flag per threshold would mean ~20 new permanent CLI
 * contracts and one more for every future detector, so the surface is
 * a single repeatable flag over a named registry instead (owner
 * decision, 2026-10-04):
 *
 *     sloth --tune dns.tunnel_label_thresh=40 --tune ssh.brute_force=20
 *     sloth --tune-list
 *
 * Adding a detector threshold costs a registry row and an enum member,
 * not a flag. An unknown name or an out-of-range value is a startup
 * error, never a silently ignored argument — a threshold the operator
 * believes they set but did not is worse than no knob at all.
 *
 * The id is what detectors use, so the hot path is an array index and
 * not a string compare; the name exists for the CLI, --tune-list and
 * the export.
 *
 * Deliberately NOT tunable: the RECON_CONF_* confidence weights in
 * src/alerts/rules_wifi_mgmt.c. Those decide how much a corroborator is worth, not
 * when a rule fires — retuning them rewrites what a confidence
 * percentage means in the export, which is #89/#90 territory and not
 * an operator dial.
 *
 * A raised threshold can silence a detector, so a run with any knob
 * off its default says so in sensor_health (`tuned`) and in the TUI
 * health strip: a quiet sensor and a detuned one must not look alike
 * to whoever reads the export. */

typedef enum {
    TUNE_KARMA_SSID_THRESH = 0,
    TUNE_DNS_TUNNEL_LABEL_THRESH,
    TUNE_DNS_TUNNEL_LONG_HITS,
    TUNE_DNS_TUNNEL_TOTAL_THRESH,
    TUNE_ICMP_TUNNEL_MIN_PAYLOAD,
    TUNE_ICMP_TUNNEL_THRESHOLD,
    TUNE_ICMP_TUNNEL_WINDOW_S,
    TUNE_SSID_CONFUSION_THRESH,
    TUNE_MGMT_FUZZ_WARN,
    TUNE_MGMT_FUZZ_CRIT,
    /* #269: frames heard from a BSSID before MGMT_FUZZ may fire at
       all — the counters are a running sum, so with no floor a single
       frame carrying every fault kind reaches MGMT_FUZZ_WARN on its
       own and the rate band reads "per 100 frames" off a denominator
       of 1. */
    TUNE_MGMT_FUZZ_MIN_FRAMES,
    TUNE_EVIL_TWIN_PROXIMITY_DBM,
    TUNE_DEAUTH_TWIN_WIN_SECS,
    TUNE_TWIN_STEER_WINDOW_S,
    TUNE_TWIN_LATE_ARRIVAL_S,
    TUNE_TWIN_CRIT_MIN_BEACONS,
    TUNE_RECON_SUSTAIN_S,
    TUNE_RECON_SUSTAIN_PROBES,
    TUNE_KERB_PREAUTH_BURST,
    TUNE_LDAP_SEARCH_FLOOD,
    TUNE_BGP_NOTIFICATION_BURST,
    TUNE_SSH_BRUTE_FORCE,
    TUNE_RDP_BRUTE_FORCE,
    /* #202: the sliding window ssh.brute_force / rdp.brute_force count
     * inside, in seconds. See src/flood_window.h. */
    TUNE_SSH_BRUTE_WINDOW_S,
    TUNE_RDP_BRUTE_WINDOW_S,
    TUNE_SNMP_COMMUNITY_BRUTE,
    TUNE_MQTT_BRUTE_CONNECTS,
    TUNE_MQTT_BRUTE_FAILS,
    /* #203: the sliding window snmp.community_brute and
     * mqtt.brute_connects / mqtt.brute_fails count inside, in seconds. */
    TUNE_SNMP_BRUTE_WINDOW_S,
    TUNE_MQTT_BRUTE_WINDOW_S,
    /* #82's own three, folded in 2026-10-05. They shipped first as
     * --wps-pin-brute-cycles / --wps-lockout-cycles /
     * --wps-pbc-concurrent in d652502, which answered the same owner
     * decision the other way. Those flags still work and are now
     * aliases onto these rows, so the registry is the single source of
     * truth and — the part that was actually broken — a WPS threshold
     * moved by flag now reaches `tuned` and the health strip instead of
     * silencing a detector with no record in the export. */
    TUNE_WPS_PIN_BRUTE_CYCLES,
    TUNE_WPS_LOCKOUT_CYCLES,
    TUNE_WPS_PBC_CONCURRENT,
    /* Storage floors, not detector thresholds. See the note beside
       their rows in tune.c for why these alone may be 0. */
    TUNE_STORAGE_MIN_FREE_MB,
    TUNE_STORAGE_MIN_FREE_INODES,
    TUNE_STORAGE_MIN_FREE_PCT,
    /* Per-alert pcap export policy (#96). See the rows in tune.c. */
    TUNE_PCAP_MIN_SEVERITY,
    TUNE_PCAP_KEY_COOLDOWN_SECS,
    /* #166: the age window of the --pcap-dir sweep (src/alert_pcap.h). */
    TUNE_PCAP_RETAIN_DAYS,
    /* Data-socket hygiene (#135): per-peer slot cap and idle timeout.
       Neither is a detector threshold. See the rows in tune.c. */
    TUNE_SOCKET_MAX_PER_PEER,
    TUNE_SOCKET_IDLE_SECS,
    /* #120: the five runtime flags that parsed with atoi() or a private
       strtol, now aliases onto these rows so the flag and --tune share
       one validation and both reach `tuned`. Retention and cadence, not
       detector thresholds — see the rows in tune.c. */
    TUNE_CORRELATE_RETAIN_SECS,
    TUNE_HANDSHAKE_RETENTION_DAYS,
    TUNE_DB_INTERVAL_SECS,
    TUNE_DB_RETAIN_DAYS,
    TUNE_DB_MAX_MB,
    /* #120: the compile-time detector thresholds that were still
       #defines outside this registry. The #define stays as the shipped
       default (tune.c reads it); the use site reads the knob. */
    TUNE_SCAN_PORT_THRESH,
    TUNE_DEAUTH_FLOOD_THRESH,
    TUNE_DEAUTH_FLOOD_WINDOW_S,
    TUNE_BEACON_FLOOD_THRESH,
    TUNE_BEACON_FLOOD_WINDOW_S,
    TUNE_AUTH_FLOOD_THRESH,
    TUNE_AUTH_FLOOD_WINDOW_S,
    TUNE_ASSOC_FLOOD_THRESH,
    TUNE_ASSOC_FLOOD_WINDOW_S,
    TUNE_PROBE_FLOOD_FRAMES,
    TUNE_PROBE_FLOOD_WINDOW_S,
    TUNE_BTM_ABUSE_THRESH,
    TUNE_BTM_ABUSE_WINDOW_S,
    TUNE_SAQ_FLOOD_THRESH,
    TUNE_SAQ_FLOOD_WINDOW_S,
    TUNE_RTS_FLOOD_RATE,
    TUNE_RTS_FLOOD_SUSTAIN_S,
    TUNE_BD_MIN_SAMPLES,
    TUNE_BD_MIN_INTERVAL_S,
    TUNE_BD_MAX_JITTER_PCT,
    TUNE_BD_MIN_SAMPLES_V2,
    TUNE_BD_MIN_CONCENTRATION_PCT,
    TUNE_BD_MAX_FINDINGS,               /* #148 */
    TUNE_QUEUE_EVICT_WINDOW_MS,
    TUNE_QUEUE_EVICT_MIN_FRAMES,
    TUNE_QUEUE_EVICT_REPORT_SECS,
    TUNE_TRANSIT_GAP_SECS,
    TUNE_TRANSIT_WINDOW_SECS,
    TUNE_TRANSIT_RECUR_THRESH,
    TUNE_PRESENCE_SWING_DBM,
    TUNE_PRESENCE_TRANSIENT_MAX_S,
    TUNE_PRESENCE_VISITOR_MIN_S,
    TUNE_PRESENCE_RESIDENT_MIN_S,
    TUNE_PRESENCE_MIN_SAMPLES,
    TUNE_SEQNUM_CORR_SEQ_WINDOW,
    TUNE_SEQNUM_CORR_DT_MAX_S,
    /* #82, 2026-10-19 ruling: the two Pixie-Dust windows. Windows, not
       counts — unlike the three WPS rows above, the owner put these on
       the registry explicitly. See src/wps_track.h. */
    TUNE_WPS_PIXIE_SILENCE_S,
    TUNE_WPS_PIXIE_SUCCESS_WINDOW_S,
    /* #106 round 2: how recent a LAN camera row must be to be joined
       to the device record holding its IP. See src/camera_join.h. */
    TUNE_CAM_JOIN_FRESH_SECS,
    /* #144 slice 4: BLE_ADV_FLOOD's window and its two numeric gates,
       and BLE_HID_UNEXPECTED's rotation form. None has a cited basis
       for where legitimate traffic stops — see src/ble_detect.h — which
       is why all of BLE_ADV_FLOOD's gates are required together. */
    TUNE_BLE_FLOOD_WINDOW_S,
    TUNE_BLE_FLOOD_DISTINCT_ADDRS,
    TUNE_BLE_FLOOD_RATE,
    TUNE_BLE_HID_ROTATE_ADDRS,
    TUNE_BLE_HID_ROTATE_WINDOW_S,
    /* 2026-10-26: the RSSI distance data point (src/rf_distance.h).
       Model coefficients and a calibration distance, not detector
       thresholds - no rule reads the estimate. */
    TUNE_RF_PATH_LOSS_N_2G,
    TUNE_RF_PATH_LOSS_N_5G,
    TUNE_RF_PATH_LOSS_N_6G,
    TUNE_RF_MEDIAN_K,
    TUNE_RF_REF_DIST_DM,
    /* 2026-11-06: the receive antenna's gain, dB, per receiver. */
    TUNE_RF_RX_GAIN_DB_WIFI,
    TUNE_RF_RX_GAIN_DB_BLE,
    /* 2026-10-27: --location / --gps (src/gps.h). Sampling and
       freshness knobs for the position stamp, not detector thresholds:
       no rule reads a position. */
    TUNE_GPS_MIN_MOVE_M,
    TUNE_GPS_SAMPLE_S,
    TUNE_GPS_MAX_FIX_AGE_S,
    /* 2026-11-03: the four GNSS rules (src/alerts/rules_gnss.c). Each
       default is argued from research/gnss/ in the rule's comment and
       in docs/wiki/cli-reference.md; where the research says no
       published threshold exists the default is the conservative one
       and the comment says so. */
    TUNE_GNSS_JAM_CN0_DROP_DB,
    TUNE_GNSS_JAM_WINDOW_S,
    TUNE_GNSS_JAM_IND,
    TUNE_GNSS_JAM_HOLD_S,
    TUNE_GNSS_SPOOF_CN0_HIGH_DB,
    TUNE_GNSS_SPOOF_HIGH_SATS,
    TUNE_GNSS_SPOOF_CN0_MEAN_DB,
    TUNE_GNSS_SPOOF_CN0_SD_DB,
    TUNE_GNSS_SPOOF_MIN_SATS,
    TUNE_GNSS_SPOOF_WINDOW_S,
    TUNE_GNSS_TIME_JUMP_MS,
    TUNE_GNSS_POS_JUMP_K,
    /* #186: ADSB_EMERGENCY (src/alerts/rules_adsb.c). How long the
       aircraft's emergency condition must hold, by its own messages,
       before LOW becomes WARN. */
    TUNE_ADSB_EMERG_HOLD_S,
    /* #187 S2: KARMA_PROBE_FORGE's count and window. See
       src/karma_detect.h. */
    TUNE_KARMA_FORGE_SSIDS,
    TUNE_KARMA_FORGE_WINDOW_S,
    /* #187, 2026-11-12: the association window that makes it CRIT. */
    TUNE_KARMA_FORGE_ASSOC_S,
    /* #172: PMKID_HARVEST and HANDSHAKE_HARVEST. Each default is argued
       in src/harvest_track.h; none comes from a source. */
    TUNE_HARVEST_WINDOW_S,
    TUNE_HARVEST_MIN_BSSIDS,
    TUNE_HARVEST_UNANSWERED_PCT,
    TUNE_HARVEST_DEAUTH_MIN,
    TUNE_HARVEST_RECONNECT_S,
    /* #190: age window for the per-session report files. Retention, not
       a detector threshold — see the row in tune.c. */
    TUNE_REPORT_RETAIN_DAYS,
    /* #239: the --db purge of random addresses that did not repeat.
       Retention, not a detector threshold — see the row in tune.c. */
    TUNE_RETENTION_RANDOM_REPEAT_S,
    /* #242 item 4: SENSOR_SUPPRESSED's three signals. Defaults measured
       on the reference sensor, not cited: see src/alerts.h. */
    TUNE_SUPPRESS_EVICT_PER_MIN,
    TUNE_SUPPRESS_DROP_PCT,
    TUNE_SUPPRESS_DROP_MIN,
    TUNE_SUPPRESS_SILENT_INTERVALS,
    /* #248: the fourth signal, cue refusals at a limit. Unmeasured. */
    TUNE_SUPPRESS_CUE_REFUSED_PER_MIN,
    /* #220, research/tools/responder.md rule (a): distinct
       LLMNR/NBT-NS names (mDNS excluded, #288) one responder must
       answer within the (fixed) 900s window to raise NR_POISON. */
    TUNE_NR_POISON_N,
    /* #288: the much higher N applied to the mDNS-inclusive count when
       the non-mDNS count above does not reach TUNE_NR_POISON_N — an
       honest avahi/Bonjour host's own multi-name answers. */
    TUNE_NR_POISON_N_MDNS,
    /* sloth#256 step 2 (--site-move-km): metres between the last
       position before a session and the first one in it that open a
       new site epoch. Owner ruling 2026-11-28: default 1 km. */
    TUNE_SITE_MOVE_M,
    /* #300 slice 1: consecutive beacons with Ext Cap bit 84 set and a
       valid, last-element MME before a BSSID's bp_state promotes to
       PROTECTED, and of another stream before it replaces the one
       being followed (src/bcn_prot.c). */
    TUNE_BP_CONSEC_MME,
    /* #300: how long a BSSID must have protected its beacons before
       their loss is BCN_PROT_DOWNGRADE. */
    TUNE_BP_MIN_HOLD_S,
    TUNE_COUNT
} tune_id_t;

typedef struct {
    const char *name;   /* CLI name, "family.knob" */
    long        def;    /* shipped default — the value before #82 */
    long        lo;     /* inclusive bounds; outside them is a startup error */
    long        hi;
    const char *unit;   /* for --tune-list; never parsed */
} tune_spec_t;

/* Current value. O(1) — detectors call this per packet. An id outside
   the enum returns 0, which no caller can produce. */
long tune_val(tune_id_t id);

/* Registry row, or NULL for an out-of-range id. */
const tune_spec_t *tune_spec(tune_id_t id);

/* Apply one "name=value". Returns 0, or -1 with a reason in err (unknown
   name, missing '=', non-numeric, trailing garbage, out of range). */
int tune_set(const char *spec, char *err, size_t errsz);

/* How many knobs sit off their default. 0 on an untouched run. */
int tune_non_default(void);

/* Every knob, one per line: name, default, current, unit. --tune-list. */
void tune_print_list(FILE *out);

/* Comma-joined "name=value" for the knobs off default, "" when none.
   Truncates cleanly at n. Feeds sensor_health's `tuned`. */
void tune_format_non_default(char *buf, size_t n);

/* Parse `value` strictly and set knob `id` — the --tune validation for
   a flag that aliases one row (#120). Returns 0, or -1 with a reason in
   err that names the knob (missing value, non-numeric, trailing
   garbage, out of range); on -1 the previous value stands. This is what
   replaced atoi() behind --correlate-retain, --db-* and --wps-*: "10x"
   and "" are refused, not read as 10 and 0. */
int tune_set_value(tune_id_t id, const char *value, char *err, size_t errsz);

/* Set by id, bypassing name lookup. Returns 1 when accepted, 0 when out
   of range and the previous value stands — the 1/0 shape the
   alerts_set_wps_* aliases already published, so folding them onto the
   registry did not change their contract. */
int tune_set_id(tune_id_t id, long v);

/* Back to shipped defaults. Tests only; main() never calls it. */
void tune_reset(void);

#endif /* SLOTH_TUNE_H */
