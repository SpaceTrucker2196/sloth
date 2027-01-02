#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>

#include "tune.h"

/* The headers that own the #defines the #120 rows default to. The
 * #define stays the shipped value and the single place it is written;
 * the row reads it rather than restating the number, so the two cannot
 * drift apart. */
#include "sloth.h"
#include "action_snoop.h"
#include "alerts.h"
#include "alert_pcap.h"
#include "camera_join.h"
#include "beacon_detect.h"
#include "ble_detect.h"
#include "ctrl_frames.h"
#include "db.h"
#include "eapol_log.h"
#include "karma_detect.h"
#include "posture.h"
#include "harvest_track.h"
#include "presence.h"
#include "rf_distance.h"
#include "name_res_feed.h"
#include "queue_evict.h"
#include "seqnum_track.h"
#include "transit.h"
#include "wps_track.h"

/* Indexed by tune_id_t — the order here must match the enum, which
 * g_specs_match_enum_order in tests/test_tune.c pins by name so a
 * reordering cannot silently remap a detector's threshold onto another
 * rule's value.
 *
 * Bounds are deliberately wide: the point is to let an operator who
 * knows their segment move a threshold, not to second-guess them. They
 * exclude only values that would make the rule meaningless — a count
 * below 1 fires on nothing or everything, a window of 0 seconds has no
 * window. The upper bounds keep a value inside the int fields the
 * detectors store them in. */
static const tune_spec_t g_specs[TUNE_COUNT] = {
    /* No higher than the beacon history holds (MAX_AP_SSID_HISTORY): a
     * BSSID's ssid_history_n never passes it, so a larger threshold
     * would switch KARMA_AP off without a word. */
    { "karma.ssid_thresh",          3,   2,   MAX_AP_SSID_HISTORY, "distinct SSIDs from one BSSID" },
    { "dns.tunnel_label_thresh",    30,  8,   255,    "label bytes" },
    { "dns.tunnel_long_hits",       8,   2,   1000,   "long labels per host" },
    { "dns.tunnel_total_thresh",    15,  2,   1000,   "queries per host" },
    { "icmp.tunnel_min_payload",    64,  8,   1472,   "bytes past the echo header" },
    { "icmp.tunnel_threshold",      8,   2,   1000,   "oversized echoes per pair per window" },
    { "icmp.tunnel_window_s",       60,  5,   3600,   "seconds" },
    { "ssid.confusion_thresh",      3,   2,   64,     "confusable SSIDs" },
    { "mgmt.fuzz_warn",             3,   1,   1000,   "malformed mgmt frames (WARN)" },
    { "mgmt.fuzz_crit",             5,   1,   1000,   "malformed mgmt frames (CRIT)" },
    { "mgmt.fuzz_min_frames",       3,   1,   100000, "frames heard from a BSSID before MGMT_FUZZ may fire" },
    { "twin.proximity_dbm",         15,  1,   100,    "dBm gap between twins" },
    { "deauth.twin_window_s",       5,   1,   600,    "seconds" },
    { "twin.steer_window_s",        300, 10,  3600,   "seconds a BTM steer marks a twin" },
    { "twin.late_arrival_s",        TWIN_LATE_ARRIVAL_DEFAULT_S, 30, 86400,
                                                  "seconds after the original a twin counts as late" },
    { "twin.crit_min_beacons",      TWIN_CRIT_MIN_BEACONS_DEFAULT, 1, 1000,
                                                  "beacons from a twin half before its reading may carry CRIT" },
    { "recon.sustain_s",            600, 10,  86400,  "seconds of probing" },
    { "recon.sustain_probes",       20,  2,   10000,  "probes" },
    { "kerb.preauth_burst",         5,   2,   1000,   "pre-auth failures" },
    { "ldap.search_flood",          50,  2,   10000,  "searches" },
    { "bgp.notification_burst",     3,   2,   1000,   "NOTIFICATIONs" },
    /* #202: windowed, like deauth/probe — the ring holds at most
     * FLOOD_WIN_CAP recent events, so a threshold past it could never
     * be reached and would silently disable the rule. 1000 was never
     * reachable even before #202 (MAX_SSH_FLOWS/MAX_RDP_FLOWS churn
     * long before one pair's lifetime count got there), so the lower
     * bound is a correction, not a behaviour change for anyone who set
     * one under 32. */
    { "ssh.brute_force",            10,  2,   FLOOD_WIN_CAP, "attempts in the window" },
    { "rdp.brute_force",            10,  2,   FLOOD_WIN_CAP, "attempts in the window" },
    { "ssh.brute_window_s",         60,  5,   3600,   "seconds (sliding)" },
    { "rdp.brute_window_s",         60,  5,   3600,   "seconds (sliding)" },
    /* #203: windowed, same correction as ssh/rdp above — a threshold
     * past FLOOD_WIN_CAP could never be reached. snmp.community_brute
     * notes guesses the full 8-entry community set cannot hold too, so
     * the whole 2..32 range is reachable. */
    { "snmp.community_brute",       5,   2,   FLOOD_WIN_CAP, "communities tried in the window" },
    { "mqtt.brute_connects",        10,  2,   FLOOD_WIN_CAP, "CONNECTs in the window" },
    { "mqtt.brute_fails",           5,   2,   FLOOD_WIN_CAP, "refused CONNECTs in the window" },
    { "snmp.brute_window_s",        60,  5,   3600,   "seconds (sliding)" },
    { "mqtt.brute_window_s",        60,  5,   3600,   "seconds (sliding)" },
    /* lo is 1, not 2 like the counts above: these three inherit the
     * contract alerts_set_wps_* published in d652502, which rejects
     * "zero or less" and accepts 1. Widening a shipped CLI validation
     * would be the contract break this reconciliation exists to avoid. */
    { "wps.pin_brute_cycles",       5,   1,   1000,   "M1-M3-NACK restart cycles per 60 s" },
    { "wps.lockout_cycles",         2,   1,   1000,   "locked-unlocked cycles per hour" },
    { "wps.pbc_concurrent",         2,   1,   1000,   "concurrent PBC enrollees (fires when exceeded)" },
    /* The only rows whose `lo` is 0, and the only ones that are not
     * detector thresholds. 0 means "no floor", which is a meaningful
     * setting here in a way that a count of 0 never is for a rule —
     * and it is the DEFAULT, because refusing to write is a behaviour
     * change every existing deployment would inherit on upgrade, and
     * because the right floor depends on the operator's disk.
     *
     * Both exist because of a measured failure rather than a guess
     * (src/fs_capacity.h has the numbers): on the owner's monitor host
     * --pcap-dir held 15.9M files and had consumed ~93% of the
     * filesystem's inodes while disk sat at 39% used. A byte floor
     * alone would never have fired. Hence two floors, and hence the
     * inode one being checked first. */
    { "storage.min_free_mb",        0,   0,   4194304, "MB that must stay free, or 0 for no absolute floor" },
    { "storage.min_free_inodes",    0,   0,   100000000, "free inodes that must remain, or 0 for no absolute floor" },
    /* The one that is ON by default, and the only one that can be: the
     * floor which protected the host this was measured on was 1.5M
     * inodes — 5% of its 30M-inode filesystem, and enough to refuse
     * every write on a small one. A default has to be relative or it is
     * wrong for one size of deployment or the other.
     *
     * 5% because that is what the measurement supported: at 93% of the
     * host's inodes consumed by one directory, 5% free is roughly
     * 1.5M — still hundreds of thousands of alert pcaps of headroom,
     * while leaving the machine able to create files for anything else.
     * The cap of 50 is there because a floor above half the filesystem
     * is a way to disable writing rather than to protect it. */
    { "storage.min_free_pct",       5,   0,   50,     "percent of the filesystem that must stay free, 0 for none" },
    /* Per-alert pcap export policy (#96). Both default to KEEPING LESS,
     * and both open all the way up, so a full capture is two knobs away
     * rather than a rebuild.
     *
     * These exist because of what the unfiltered behaviour actually
     * produced on a live sensor: 16,131,622 files and 78 GB in
     * --pcap-dir, 17.9 per second, of which 98.6% were one WARN-severity
     * rule (BEACONING) re-exported after every alert-engine eviction.
     * Measured across the whole corpus, those 16.1M files held about
     * 191 distinct (destination, port) pairs — a couple of hundred real
     * findings, written millions of times.
     *
     * min_severity 2 (CRIT) is not a new policy: `--help` has always
     * said "when a critical alert fires", and the export never checked.
     * This makes the code keep the promise the CLI already made. 0 keeps
     * every alert that carries a match_ip, which is the old behaviour.
     *
     * key_cooldown_secs exists because a re-fire is not new evidence.
     * It has to key on the alert KEY rather than the incident: eviction
     * wipes the entry, the next fire for the same key calls
     * incident_id_make() again, so the incident id is fresh even though
     * the finding is not. An hour bounds a recurring finding to 24
     * captures a day instead of 86,400. 0 disables it. */
    { "pcap.min_severity",          2,   0,   2,      "0=any alert, 1=WARN and up, 2=CRIT only" },
    { "pcap.key_cooldown_secs",     3600, 0, 86400,   "seconds before the same alert key exports again, 0 for none" },
    /* #166, owner ruling 2026-10-26: alert pcaps are kept two weeks.
     * Retention, not a detector threshold. 0 keeps them forever — the
     * pre-#166 behaviour, and the same meaning 0 has on
     * handshake.retention_days, so the two sweeps read alike. The cap is
     * ten years: a window longer than that is "forever" said less
     * clearly, and 0 already says it. */
    { "pcap.retain_days",           ALERT_PCAP_DEFAULT_RETAIN_DAYS, 0, ALERT_PCAP_MAX_RETAIN_DAYS, "days alert pcaps in --pcap-dir are kept, 0 for forever" },
    /* Data-socket hygiene (#135). Neither is a detector threshold.
     *
     * max_per_peer bounds how many of the listener's 16 client slots one
     * peer may hold at once — one uid on `unix:` (SO_PEERCRED), one
     * address on `tcp:` (getpeername), and one shared bucket for any
     * peer the kernel cannot identify, which fails closed rather than
     * open. Before it, one local account (or, with
     * --data-socket-allow-remote, one host) could take every slot and
     * every other consumer got ECONNREFUSED-by-neglect (CWE-770). 16 is
     * MAX_CLIENTS, i.e. no per-peer limit at all.
     *
     * idle_secs closes a client that has made no progress — accepted,
     * offered a record, or had bytes taken by the kernel — for that
     * long, WHATEVER its queue holds. The 30 s stall timer only ran
     * while bytes were queued, so a client sloth never needed to write
     * to held its slot forever. 900 is three JSONL heartbeats
     * (3 × JSONL_HEARTBEAT_SECS): a live consumer is offered a record at
     * least every 300 s, so one that has seen nothing for three of them
     * is not a consumer any more. 0 = off, a meaningful setting the way
     * storage.min_free_* 0 is; a dropped client that reconnects gets
     * the full baseline again (#47), so the cost of a false positive is
     * one reconnect, not lost data. */
    { "socket.max_per_peer",        4,   1,   16,     "concurrent data-socket clients one peer may hold (16 = no per-peer cap)" },
    { "socket.idle_secs",           900, 0,   86400,  "seconds without progress before a data-socket client is closed, 0 for never" },
    /* ── #120: the five flags that parsed with atoi() ─────────────
     *
     * Retention and cadence, not detector thresholds. The flags are now
     * aliases onto these rows via tune_set_value(), so "--db-max-mb 5x"
     * is refused instead of read as 5 and "--db-retain-days abc" is
     * refused instead of read as 0 (which silently meant "default").
     *
     * Bounds keep each shipped contract where one was published:
     * handshake.retention_days is exactly what --handshake-retention
     * already accepted (0 = keep forever, 100 y cap); db.max_mb keeps 0
     * as "unlimited". correlate.retain_secs and the two db windows had
     * no upper bound at all — atoi() accepted anything — so the caps
     * here are new, and wide: a week of correlation evidence, a century
     * of rows, a day between writes. */
    { "correlate.retain_secs",      SEQNUM_CORR_RETAIN_S, 1, 604800, "seconds a seqnum correlation's evidence stays current" },
    { "handshake.retention_days",   EAPOL_DEFAULT_RETENTION_DAYS, 0, EAPOL_MAX_RETENTION_DAYS, "days exported crackable material is kept, 0 for forever" },
    { "db.interval_secs",           DB_DEFAULT_INTERVAL_S, 1, 86400, "seconds between --db write ticks" },
    { "db.retain_days",             DB_DEFAULT_RETAIN_DAYS, 1, 36500, "days observation rows are kept in --db (entities 3x, findings 12x)" },
    { "db.max_mb",                  DB_DEFAULT_MAX_MB, 0, 4194304, "MiB size target for --db, 0 for unlimited" },
    /* ── #120: compile-time detector thresholds ───────────────────
     *
     * Each default IS the #define it replaced at the use site. Where a
     * count is stored in a fixed ring, `hi` is that ring's size: a
     * threshold above the number of events the detector can hold would
     * never fire, which is a way to disable a rule rather than tune it.
     * The 256 / 512 literals are rings private to beacon_snoop.c
     * (BEACON_NEW_TS_RING), assoc_track.c (ASSOC_REQ_RING),
     * action_snoop.c (BTM_EVT_RING) and auth_track.c (AUTH_RING). */
    { "scan.port_thresh",           SCAN_PORT_THRESH, 2, MAX_SCAN_PORTS, "distinct local service ports from one IP" },
    { "deauth.flood_thresh",        DEAUTH_FLOOD_THRESH, 2, FLOOD_WIN_CAP, "distinct deauth/disassoc frames per window" },
    { "deauth.flood_window_s",      DEAUTH_FLOOD_WIN_SECS, 1, 600, "seconds (sliding)" },
    { "beacon.flood_thresh",        BEACON_FLOOD_THRESH, 2, 256, "distinct new BSSIDs per window" },
    { "beacon.flood_window_s",      BEACON_FLOOD_WIN_SECS, 1, 3600, "seconds" },
    { "auth.flood_thresh",          AUTH_FLOOD_THRESH, 2, 512, "auth frames to one BSSID per window" },
    { "auth.flood_window_s",        AUTH_FLOOD_WIN_SECS, 1, 3600, "seconds" },
    { "assoc.flood_thresh",         ASSOC_FLOOD_THRESH, 2, 256, "(re)assoc requests to one BSSID per window" },
    { "assoc.flood_window_s",       ASSOC_FLOOD_WIN_SECS, 1, 3600, "seconds" },
    { "probe.flood_frames",         PROBE_FLOOD_FRAMES, 2, FLOOD_WIN_CAP, "probe requests from one TA per window" },
    { "probe.flood_window_s",       PROBE_FLOOD_WIN_SECS, 1, 600, "seconds (sliding)" },
    { "btm.abuse_thresh",           BTM_ABUSE_THRESH, 2, 256, "disassoc-imminent BTM requests per (BSSID, STA) per window" },
    { "btm.abuse_window_s",         BTM_ABUSE_WIN_SECS, 1, 3600, "seconds" },
    { "saq.flood_thresh",           SAQ_FLOOD_THRESH, 2, SAQ_FLOOD_THRESH * 4, "SA Query frames per (BSSID, STA) per window" },
    { "saq.flood_window_s",         SAQ_FLOOD_WIN_SECS, 1, 3600, "seconds" },
    { "rts.flood_rate",             RTS_FLOOD_RATE, 1, 100000, "RTS frames per second from one TA" },
    { "rts.flood_sustain_s",        RTS_FLOOD_SUSTAIN_S, 1, 3600, "seconds the rate must be held" },
    /* Beaconing (C2) detector. The two ratios are whole percent because
     * the registry is integer-only; BD_*_RATIO are defined from these,
     * and 25/100.0 and 60/100.0 are the same doubles 0.25 and 0.60
     * were. Sample counts cap at BD_MAX_SAMPLES, the per-flow ring. */
    { "bd.min_samples",             BD_MIN_SAMPLES, 3, BD_MAX_SAMPLES, "samples before the v1 low-jitter test" },
    { "bd.min_interval_s",          BD_MIN_INTERVAL_S, 1, 86400, "seconds; shorter mean/median periods are heartbeats" },
    { "bd.max_jitter_pct",          BD_MAX_JITTER_PCT, 1, 100, "v1: stddev/mean, percent" },
    { "bd.min_samples_v2",          BD_MIN_SAMPLES_V2, 3, BD_MAX_SAMPLES, "samples before the v2 concentration test" },
    { "bd.min_concentration_pct",   BD_MIN_CONCENTRATION_PCT, 1, 100, "v2: gaps within 30% of the median, percent" },
    /* #148: a cap on findings, not a threshold — it decides how many
     * strong tracks get their own incident, never whether one is strong.
     * Ceiling BD_MAX_FINDINGS_HI; see beacon_detect.h for both numbers. */
    { "bd.max_findings",            BD_MAX_FINDINGS, 1, BD_MAX_FINDINGS_HI, "open per-destination BEACONING findings; the rest are one overflow finding" },
    { "queue_evict.window_ms",      QUEUE_EVICT_WINDOW_MS, 1, 10000, "ms after a session change that counts as a release" },
    { "queue_evict.min_frames",     QUEUE_EVICT_MIN_FRAMES, 2, 1000, "distinct downlink frames in that window" },
    { "queue_evict.report_secs",    QUEUE_EVICT_REPORT_SECS, 1, 86400, "seconds a release stays reportable" },
    { "transit.gap_secs",           TRANSIT_GAP_SECS, 1, 86400, "seconds between observations that make separate passes" },
    { "transit.window_secs",        TRANSIT_WINDOW_SECS, 60, 604800, "seconds passes are counted over" },
    { "transit.recur_thresh",       TRANSIT_RECUR_THRESH, 2, MAX_TRANSIT_PASSES, "passes in the window" },
    /* Presence classification. No ordering is enforced between the
     * dwell thresholds: visitor above resident only makes VISITOR
     * unreachable, which is the operator's call, not a crash. */
    { "presence.swing_dbm",         PRESENCE_SWING_DBM, 1, 100, "dB rise and fall around a transit peak" },
    { "presence.transient_max_s",   PRESENCE_TRANSIENT_MAX_S, 1, 86400, "max dwell, seconds, for a transit verdict" },
    { "presence.visitor_min_s",     PRESENCE_VISITOR_MIN_S, 1, 86400, "dwell seconds for VISITOR" },
    { "presence.resident_min_s",    PRESENCE_RESIDENT_MIN_S, 1, 604800, "dwell seconds for RESIDENT" },
    { "presence.min_samples",       PRESENCE_MIN_SAMPLES, 3, RSSI_WIN_SAMPLES, "RSSI samples before a trajectory claim" },
    { "seqnum.corr_seq_window",     SEQNUM_CORR_SEQ_WINDOW, 1, 4095, "forward sequence-number advance across a MAC change" },
    { "seqnum.corr_dt_max_s",       SEQNUM_CORR_DT_MAX_S, 1, 3600, "seconds between the two trails" },
    /* #82 Pixie-Dust. The silence floor is 1, not 0: zero would call an
     * attempt abandoned in the same second its M3 arrived, before M4
     * could. The success window floor is the silence ceiling, so the
     * look-back can always cover at least one abandoned attempt; a week
     * is the ceiling because the session table's LRU, not this knob,
     * is what bounds memory. */
    { "wps.pixie_silence_s",        WPS_PIXIE_SILENCE_S, 1, 3600, "seconds of silence after M3 with no M4" },
    { "wps.pixie_success_window_s", WPS_PIXIE_SUCCESS_WINDOW_S, 3600, 604800, "seconds an abandoned M3 run is correlated with a completed registration" },
    /* #106 round 2. An IP is only a key while the address has not
     * changed hands; the floor is one SSDP max-age half-period, the
     * ceiling a week (the reuse risk the operator takes on). */
    { "camera.join_fresh_secs",     CAM_JOIN_FRESH_SECS, 900, 604800, "seconds a LAN camera row stays joinable to the device holding its IP" },
    /* #144 slice 4. The address gate counts FRESH addresses (review:
     * a crowd of genuine advertisers is many addresses, few of them
     * new). Its ceiling stays BLE_FLOOD_ADDR_CAP: the fresh count is
     * Bloom-backed and under-counts as a window fills, so a gate far
     * above the exact set's size would be judged on the lossy part. The rotation window floor is one
     * minute and its ceiling a day; the address floor is 2, since one
     * new address is not a rotation. */
    { "ble.flood_window_s",         BLE_FLOOD_WINDOW_S, 1, 600, "seconds per BLE_ADV_FLOOD window (tumbling)" },
    { "ble.flood_distinct_addrs",   BLE_FLOOD_DISTINCT_ADDRS, 2, BLE_FLOOD_ADDR_CAP, "advertiser addresses new to one spam-listed key per window (not heard on it in the two windows before)" },
    { "ble.flood_rate",             BLE_FLOOD_RATE, 1, 10000, "advertisements per second on that key, over the whole window" },
    { "ble.hid_rotate_addrs",       BLE_HID_ROTATE_ADDRS, 2, MAX_BLE_DEVICES, "new random addresses advertising a HID appearance on one sensor per window" },
    { "ble.hid_rotate_window_s",    BLE_HID_ROTATE_WINDOW_S, 60, 86400, "seconds in the BLE_HID_UNEXPECTED rotation window; also how long a sensor listens before the form can fire" },
    /* RSSI distance (2026-10-26). N x 10 from ITU-R P.1238-10 Table 2
     * (residential); the bounds bracket its corridor ~18 and its worst
     * ~44 rows. ref_dist_dm 0 is "no calibration", which is why it alone
     * among these may be 0. research/papers/rssi-distance-estimation.md. */
    { "rf.path_loss_n_2g",          RF_N_2G_X10, RF_N_X10_LO, RF_N_X10_HI, "distance power loss coefficient N x10, 2.4 GHz Wi-Fi and BLE (ITU-R P.1238-10 residential 28)" },
    { "rf.path_loss_n_5g",          RF_N_5G_X10, RF_N_X10_LO, RF_N_X10_HI, "N x10, 5 GHz (P.1238-10 5.2 GHz residential 30)" },
    { "rf.path_loss_n_6g",          RF_N_6G_X10, RF_N_X10_LO, RF_N_X10_HI, "N x10, 6 GHz (no P.1238 row; the 5 GHz value)" },
    { "rf.median_k",                RF_MEDIAN_K, 1, RF_RAW_MAX, "RSSI samples the distance median takes" },
    { "rf.ref_dist_dm",             0, 0, RF_REF_DIST_DM_HI, "decimetres from the sensor to the --my-bssid AP for distance calibration, 0 for none" },
    /* The receive antenna's gain (2026-11-06, owner: a 9 dBi antenna on
     * the Wi-Fi monitor radio). The model's reference loss assumes 0 dBi
     * at the receiver; a gain G raises every RSSI by G, which read raw
     * puts the device 10^(G/10N) nearer. Subtracted before the distance
     * is solved, unless a --my-bssid calibration is in force for the
     * band (its measured offset already holds the gain). */
    { "rf.rx_gain_db_wifi",         0, RF_RX_GAIN_DB_LO, RF_RX_GAIN_DB_HI, "receive antenna gain, dBi, of the Wi-Fi monitor radio; subtracted from RSSI before the distance estimate (a --my-bssid calibration supersedes it)" },
    { "rf.rx_gain_db_ble",          0, RF_RX_GAIN_DB_LO, RF_RX_GAIN_DB_HI, "receive antenna gain, dBi, of the BLE receiver; subtracted from RSSI before the distance estimate" },
    /* --location / --gps (2026-10-27, src/gps.h). A device position is
     * sampled when the fix has moved min_move_m since the device's last
     * sample or sample_s have elapsed; a fix older than max_fix_age_s
     * stamps nothing (a fixed --location then stands in, if given). */
    { "gps.min_move_m",             5, 0, 100000, "metres the GPS fix must move before a device position is sampled again" },
    { "gps.sample_s",               60, 1, 86400, "at rest: sensor track interval; device keep-alive is 10x this" },
    { "gps.max_fix_age_s",          30, 1, 3600, "seconds after which a GPS fix is stale and stamps nothing" },
    /* The GNSS rules (2026-11-03, src/alerts/rules_gnss.c; bases in
     * research/gnss/). The series the jamming rule reads holds 300 s and
     * its baseline takes the 60 s before the window, so the window stops
     * well short of that and the hold one point short. time_jump_ms cannot go under 200: the
     * gpsd time HOWTO's in-band delay "may ... jump by 200mSec", so a
     * smaller step is link wobble by the source's own account. */
    { "gnss.jam_cn0_drop_db",       10, 1, 60, "dB the tracked satellites' median C/N0 must fall within gnss.jam_window_s, against the 60 s before it, for GNSS_JAMMING" },
    { "gnss.jam_window_s",          10, 2, 120, "seconds the GNSS_JAMMING C/N0 collapse must happen within" },
    { "gnss.jam_ind",               128, 1, 255, "u-blox jamInd (0..255, CW only, uncalibrated) at or above which the indicator path counts" },
    { "gnss.jam_hold_s",            30, 2, 299, "seconds jamInd must hold at or above gnss.jam_ind for GNSS_JAMMING" },
    { "gnss.spoof_cn0_high_db",     53, 30, 99, "dB-Hz at or above which a used satellite's C/N0 counts as too high (GNSS_SPOOF_SUSPECT heuristic 1)" },
    { "gnss.spoof_high_sats",       4, 1, GNSS_MAX_SATS, "used satellites that must be that high at once (four is what a position fix needs)" },
    { "gnss.spoof_cn0_mean_db",     45, 20, 99, "dB-Hz mean C/N0 over the used set above which a uniform set counts (heuristic 2)" },
    { "gnss.spoof_cn0_sd_db",       1, 1, 20, "dB the C/N0 spread over the used set must stay under (heuristic 2)" },
    { "gnss.spoof_min_sats",        6, 3, GNSS_MAX_SATS, "used satellites with a C/N0 the spread is taken over (heuristic 2)" },
    { "gnss.spoof_window_s",        300, 10, 3600, "seconds in which two GNSS_SPOOF_SUSPECT heuristics must both have been seen" },
    { "gnss.time_jump_ms",          1000, 200, 3600000, "ms the receiver's time must step against the host's monotonic clock between fixes for GNSS_TIME_JUMP" },
    { "gnss.pos_jump_k",            3, 1, 100, "multiplier on the two fixes' eph in the GNSS_POSITION_JUMP bound" },
    /* #186, src/alerts/rules_adsb.c. Below ADSB_EXPIRE_S (60): a hold
     * the table cannot keep a row for could never be reached. */
    { "adsb.emerg_hold_s",          10, 2, 59, "seconds an aircraft's emergency squawk or status must hold, by its own messages, before ADSB_EMERGENCY goes from LOW to WARN" },
    /* #187 S2, KARMA_PROBE_FORGE (src/karma_detect.h argues both
     * defaults). The count's ceiling is the per-row SSID set: a
     * threshold above what a row can hold would never fire. */
    { "karma.forge_ssids",          KARMA_FORGE_SSID_MIN_DEFAULT, 2, KARMA_FORGE_MAX_SSIDS, "distinct never-beaconed SSIDs one BSSID answered directed probes for" },
    { "karma.forge_window_s",       KARMA_FORGE_WINDOW_DEFAULT_S, 10, 86400, "seconds an answered SSID stays on the forge row" },
    /* #187, 2026-11-12. The ceiling is the default forge window: an
     * association later than the row keeps its names is never read. */
    { "karma.forge_assoc_s",        KARMA_FORGE_ASSOC_DEFAULT_S, 5, KARMA_FORGE_WINDOW_DEFAULT_S, "seconds after a forged probe answer in which the answered station's association under that name makes KARMA_PROBE_FORGE CRIT" },
    /* #172 (src/harvest_track.h argues each default). The BSSID count's
     * ceiling is the per-station target table, the deauth count's floor
     * 1 (one frame is a legitimate setting, if a noisy one), and the
     * window's floor is the reconnect window's ceiling so a chain is
     * never aged out before it could complete. */
    { "harvest.window_s",           HARVEST_WINDOW_DEFAULT_S, 600, 86400, "seconds a soliciting station's targets and a BSSID's harvest victims stay counted" },
    { "harvest.min_bssids",         HARVEST_MIN_BSSIDS_DEFAULT, 2, HARVEST_MAX_TGT, "distinct BSSIDs that answered one station with an M1 it left unanswered" },
    { "harvest.unanswered_pct",     HARVEST_UNANSWERED_PCT_DEFAULT, 1, 100, "percent of a station's M1-answering BSSIDs left without an M2" },
    { "harvest.deauth_min",         HARVEST_DEAUTH_MIN_DEFAULT, 1, 1000, "distinct deauth/disassoc frames claimed from the BSSID before a fresh M1/M2" },
    { "harvest.reconnect_s",        HARVEST_RECONNECT_DEFAULT_S, 1, 600, "seconds from the last such frame to the fresh M1/M2 pair" },
    /* #190: report.<start>.md / report.<mtime>.unclean.md beside
     * --report, the files --report-history and the live report's
     * killed-session hand-off create. One small file per session, so
     * the window is generous: a quarter of records. Swept at start and
     * at shutdown, and only on a run using --report-interval or
     * --report-history. 0 keeps them forever, the meaning 0 has on
     * pcap.retain_days and handshake.retention_days; the cap is theirs
     * (ten years). */
    { "report.retain_days",         POSTURE_DEFAULT_RETAIN_DAYS, 0, 3650, "days per-session report records are kept beside --report, 0 for forever" },
    /* #239, owner ruling 2026-11-20: a locally administered address
     * heard for no longer than this, past DB_RANDOM_PURGE_AGE_S and with
     * nothing grouping it with an SSID, leaves `devices` for a count in
     * random_devices_daily. 0 purges only the one-tick rows; the cap is
     * a day, past which "did not repeat" stops meaning anything. */
    { "retention.random_repeat_s",  DB_RANDOM_REPEAT_DEFAULT_S, 0, 86400, "seconds a random address may be heard for and still be purged from --db after 7 days" },
    /* #242 item 4, SENSOR_SUPPRESSED (src/alerts.h gives the measured
     * baseline each default sits above). The drop share's floor is 1 %:
     * an integer percent, and 0 would read every drop as suppression.
     * The silent run's floor is 2: one quiet minute on a hopped channel
     * is a lull. */
    { "suppress.evict_per_min",     SUPPRESS_EVICT_PER_MIN_DEFAULT, 1, 10000000, "evictions in one minute from one synthesis table (flow rings and evidence_frame not judged) for SENSOR_SUPPRESSED" },
    { "suppress.drop_pct",          SUPPRESS_DROP_PCT_DEFAULT, 1, 100, "percent of a capture handle's received frames dropped (ps_drop + ps_ifdrop) in one minute for SENSOR_SUPPRESSED" },
    { "suppress.drop_min",          SUPPRESS_DROP_MIN_DEFAULT, 1, 10000000, "drops a handle must also have in that minute" },
    { "suppress.silent_intervals",  SUPPRESS_SILENT_INTERVALS_DEFAULT, 2, 60, "consecutive coverage intervals a visited channel that was heard before hears nothing while its band is heard" },
    /* #248: --cue refusals at a limit (active, rate, share) in one
     * minute. No baseline: --cue is new; see src/alerts.h. */
    { "suppress.cue_refused_per_min", SUPPRESS_CUE_REFUSED_PER_MIN_DEFAULT, 1, 100000, "--cue refusals at a limit (active, rate or share) in one minute for SENSOR_SUPPRESSED" },
    /* #220, research/tools/responder.md rule (a): capped at
     * NAME_RES_MAX_NAMES, the per-responder ring size — above it the
     * rule could never fire. The window (900s) is not yet a knob; see
     * name_res_feed.h. */
    { "nr.poison_n", NAME_RES_POISON_N_DEFAULT, 1, NAME_RES_MAX_NAMES, "distinct LLMNR/NBT-NS names (mDNS excluded, #288) one responder must answer within 900s for NR_POISON" },
    /* #288: field data (19 WARN incidents, one CHD sensor, ~3.8 days) -
     * every one an honest mDNS multi-name host or the sensor's own
     * avahi traffic, none an LLMNR/NBT-NS answer. An mDNS-only
     * responder now needs this much higher bar instead of nr.poison_n;
     * default is NAME_RES_MAX_NAMES, the per-responder ring size, same
     * ceiling reasoning as nr.poison_n's row above. */
    { "nr.poison_n_mdns", NAME_RES_POISON_N_MDNS_DEFAULT, 1, NAME_RES_MAX_NAMES, "distinct names (mDNS included) one responder must answer within 900s for NR_POISON when its non-mDNS count alone does not reach nr.poison_n" },
    /* sloth#256 step 2: the owner's default (2026-11-28) is 1 km; 0
     * turns the check off. The top is more than half the Earth's
     * circumference, so no move passes it by accident of the bound. */
    { "site.move_m", 1000, 0, 20000000, "metres the sensor's first position in a session must lie from the last one before it to open a new site epoch (SENSOR_RELOCATED); 0 turns it off" },
    /* #300: both defaults are the issue's proposal, not measured. */
    { "bp.consec_mme", 5, 1, 1000, "consecutive qualifying beacons before a BSSID's beacon-protection state promotes to PROTECTED" },
    { "bp.min_hold_s", 3600, 0, 2592000, "seconds a BSSID must have protected its beacons before the loss of that protection is BCN_PROT_DOWNGRADE" },
};

/* Lazily seeded from g_specs on first read, so a test that forgets
 * tune_reset() still sees defaults rather than zeroes. */
static long g_val[TUNE_COUNT];
static int  g_seeded;

static void seed(void) {
    if (g_seeded) return;
    for (int i = 0; i < TUNE_COUNT; i++) g_val[i] = g_specs[i].def;
    g_seeded = 1;
}

long tune_val(tune_id_t id) {
    if (id < 0 || id >= TUNE_COUNT) return 0;
    seed();
    return g_val[id];
}

const tune_spec_t *tune_spec(tune_id_t id) {
    if (id < 0 || id >= TUNE_COUNT) return NULL;
    return &g_specs[id];
}

void tune_reset(void) {
    g_seeded = 0;
    seed();
}

int tune_set(const char *spec, char *err, size_t errsz) {
    seed();
    if (!spec || !*spec) {
        if (err && errsz) snprintf(err, errsz, "empty --tune argument");
        return -1;
    }
    const char *eq = strchr(spec, '=');
    if (!eq || eq == spec) {
        if (err && errsz)
            snprintf(err, errsz, "expected name=value, got '%.60s'", spec);
        return -1;
    }

    size_t nlen = (size_t)(eq - spec);
    int idx = -1;
    for (int i = 0; i < TUNE_COUNT; i++) {
        if (strlen(g_specs[i].name) == nlen &&
            strncmp(g_specs[i].name, spec, nlen) == 0) { idx = i; break; }
    }
    if (idx < 0) {
        if (err && errsz)
            snprintf(err, errsz, "unknown knob '%.*s' (see --tune-list)",
                     (int)nlen, spec);
        return -1;
    }

    return tune_set_value((tune_id_t)idx, eq + 1, err, errsz);
}

int tune_set_value(tune_id_t id, const char *vs, char *err, size_t errsz) {
    if (id < 0 || id >= TUNE_COUNT) {
        if (err && errsz) snprintf(err, errsz, "no such knob");
        return -1;
    }
    seed();
    /* strtol, then insist the whole tail was consumed: "10x" and "" are
     * rejected rather than read as 10 and 0. An operator who mistypes a
     * threshold must not get a silently different one. */
    if (!vs || !*vs) {
        if (err && errsz)
            snprintf(err, errsz, "%s: missing value", g_specs[id].name);
        return -1;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(vs, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') {
        if (err && errsz)
            snprintf(err, errsz, "%s: '%.40s' is not an integer",
                     g_specs[id].name, vs);
        return -1;
    }
    if (v < g_specs[id].lo || v > g_specs[id].hi) {
        if (err && errsz)
            snprintf(err, errsz, "%s: %ld out of range [%ld, %ld]",
                     g_specs[id].name, v, g_specs[id].lo, g_specs[id].hi);
        return -1;
    }
    g_val[id] = v;
    return 0;
}

int tune_set_id(tune_id_t id, long v) {
    if (id < 0 || id >= TUNE_COUNT) return 0;
    seed();
    if (v < g_specs[id].lo || v > g_specs[id].hi) return 0;
    g_val[id] = v;
    return 1;
}

int tune_non_default(void) {
    seed();
    int n = 0;
    for (int i = 0; i < TUNE_COUNT; i++)
        if (g_val[i] != g_specs[i].def) n++;
    return n;
}

void tune_print_list(FILE *out) {
    if (!out) return;
    seed();
    fprintf(out, "%-28s %8s %8s  %s\n", "knob", "default", "current", "unit");
    for (int i = 0; i < TUNE_COUNT; i++)
        fprintf(out, "%-28s %8ld %8ld  %s\n",
                g_specs[i].name, g_specs[i].def, g_val[i], g_specs[i].unit);
}

void tune_format_non_default(char *buf, size_t n) {
    if (!buf || !n) return;
    buf[0] = '\0';
    seed();
    size_t off = 0;
    for (int i = 0; i < TUNE_COUNT; i++) {
        if (g_val[i] == g_specs[i].def) continue;
        int w = snprintf(buf + off, n - off, "%s%s=%ld",
                         off ? "," : "", g_specs[i].name, g_val[i]);
        if (w < 0 || (size_t)w >= n - off) { buf[off] = '\0'; return; }
        off += (size_t)w;
    }
}
