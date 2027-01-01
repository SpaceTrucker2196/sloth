/* Schema v1 for the embedded SQLite sink (#42).
 *
 * Kept in its own translation unit, and compiled unconditionally, so
 * the MISSION §2 guardrail tests can assert on the DDL text without
 * linking SQLite. Those tests are the enforcement mechanism for the
 * rules in the comments below — a future column addition that violates
 * one turns the suite red rather than relying on a reviewer noticing.
 *
 * Shape follows the maintainer classification in #42: every high-volume
 * snapshot type collapses to an **entity** table keyed by its natural
 * identity with first_seen / last_seen, so the row count is bounded by
 * the fixed arrays in sloth.h rather than by uptime. Event tables
 * (append-only, SIEM-relevant) and the telemetry types that are dropped
 * entirely are not part of this commit — see db.h.
 *
 * Every table carries first_seen / last_seen. That pair is what turns a
 * snapshot stream into a queryable history: "who was here between 2 and
 * 4 AM" is a range scan, not a log grep. */

#include <stdio.h>

#include "db.h"

/* random_devices_daily (#239, schema v17). One row per UTC day (of the
 * purged row's first_seen) and `sources` bitmask: how many random
 * addresses the retention step purged from `devices`, the earliest
 * first_seen and the latest last_seen among them. Only ever added to,
 * never aged out (no retention tier names it), so a reader can total
 * the random devices a sensor heard over its whole life after their
 * rows are gone. Counts and times only: no address, no SSID. Shared
 * by the unconditional schema and the v16 -> v17 step. */
#define RANDOM_DEVICES_DAILY_DDL \
    "CREATE TABLE IF NOT EXISTS random_devices_daily (" \
    "  day        TEXT NOT NULL," \
    "  sources    INTEGER NOT NULL," \
    "  count      INTEGER NOT NULL DEFAULT 0," \
    "  first_seen INTEGER NOT NULL," \
    "  last_seen  INTEGER NOT NULL," \
    "  PRIMARY KEY (day, sources)" \
    ");\n"

/* coverage_intervals (#242 item 2, schema v18). One row per closed
 * coverage interval (src/cov_interval.h), the `coverage_interval`
 * record's figures: when, how long, the radio time by band, the frames
 * by class, the drops (NULL: not measured) and, as the record writes
 * them, the per-channel list and the sources at the end. last_seen is
 * the interval's end, the column the observation tier ages rows out
 * by. Counts and states only: no address, no SSID. Shared by the
 * unconditional schema and the v17 -> v18 step. */
#define COVERAGE_INTERVALS_DDL \
    "CREATE TABLE IF NOT EXISTS coverage_intervals (" \
    "  start       INTEGER NOT NULL," \
    "  last_seen   INTEGER NOT NULL," \
    "  dur_ms      INTEGER NOT NULL," \
    "  radio_ms    INTEGER NOT NULL DEFAULT 0," \
    "  ms_24       INTEGER NOT NULL DEFAULT 0," \
    "  ms_5        INTEGER NOT NULL DEFAULT 0," \
    "  ms_5dfs     INTEGER NOT NULL DEFAULT 0," \
    "  ms_6        INTEGER NOT NULL DEFAULT 0," \
    "  ms_unknown  INTEGER NOT NULL DEFAULT 0," \
    "  f_beacon    INTEGER NOT NULL DEFAULT 0," \
    "  f_probe     INTEGER NOT NULL DEFAULT 0," \
    "  f_auth      INTEGER NOT NULL DEFAULT 0," \
    "  f_assoc     INTEGER NOT NULL DEFAULT 0," \
    "  f_deauth    INTEGER NOT NULL DEFAULT 0," \
    "  f_action    INTEGER NOT NULL DEFAULT 0," \
    "  f_ctrl      INTEGER NOT NULL DEFAULT 0," \
    "  f_data      INTEGER NOT NULL DEFAULT 0," \
    "  f_eapol     INTEGER NOT NULL DEFAULT 0," \
    "  f_other     INTEGER NOT NULL DEFAULT 0," \
    "  f_fcs_bad   INTEGER NOT NULL DEFAULT 0," \
    "  cap_drop    INTEGER," \
    "  cap_ifdrop  INTEGER," \
    "  mon_drop    INTEGER," \
    "  mon_ifdrop  INTEGER," \
    "  chan_overflow INTEGER NOT NULL DEFAULT 0," \
    "  chans       TEXT NOT NULL DEFAULT '[]'," \
    "  sources     TEXT NOT NULL DEFAULT '[]'" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_coverage_intervals_last_seen" \
    "  ON coverage_intervals(last_seen);\n"

/* twin_evidence_snapshots (#228 step 5, owner ruling 2026-11-25, schema
 * v20). One row per EVIL_TWIN candidate pair, overwritten with the
 * latest evaluation every poll — unlike every other table in this file,
 * deliberately not latched to a high-water mark (include/sloth.h's
 * twin_evidence_snap_t comment has the reason: a label store needs the
 * feature vector as most recently observed, not the loudest it ever
 * got). On the finding tier (src/db.c TIER_FINDING), same as
 * karma_candidates and rogue_radius: evidence outlives nothing less
 * than the alert it justifies. Never exported to JSONL, never shared
 * with the fleet (local-only per the ruling). Shared by the
 * unconditional schema and the v19 -> v20 step. */
#define TWIN_EVIDENCE_SNAPSHOTS_DDL \
    "CREATE TABLE IF NOT EXISTS twin_evidence_snapshots (" \
    "  ssid           TEXT NOT NULL," \
    "  real_bssid     TEXT NOT NULL," \
    "  twin_bssid     TEXT NOT NULL," \
    "  confidence     INTEGER NOT NULL DEFAULT 0," \
    "  diff_oui       INTEGER NOT NULL DEFAULT 0," \
    "  same_oui       INTEGER NOT NULL DEFAULT 0," \
    "  hashes_differ  INTEGER NOT NULL DEFAULT 0," \
    "  late_arrival   INTEGER NOT NULL DEFAULT 0," \
    "  attacker_oui   INTEGER NOT NULL DEFAULT 0," \
    "  steered        INTEGER NOT NULL DEFAULT 0," \
    "  self_steer     INTEGER NOT NULL DEFAULT 0," \
    "  sibling        INTEGER NOT NULL DEFAULT 0," \
    "  nbr_claim      INTEGER NOT NULL DEFAULT 0," \
    "  carrier_ssid   INTEGER NOT NULL DEFAULT 0," \
    "  mesh_vap       INTEGER NOT NULL DEFAULT 0," \
    "  faint          INTEGER NOT NULL DEFAULT 0," \
    "  inv_mismatch   INTEGER NOT NULL DEFAULT 0," \
    "  inv_approved   INTEGER NOT NULL DEFAULT 0," \
    "  inv_consulted  INTEGER NOT NULL DEFAULT 0," \
    "  positive       INTEGER NOT NULL DEFAULT 0," \
    "  context        INTEGER NOT NULL DEFAULT 0," \
    "  hard           INTEGER NOT NULL DEFAULT 0," \
    "  first_seen     INTEGER NOT NULL," \
    "  last_seen      INTEGER NOT NULL," \
    "  PRIMARY KEY (ssid, real_bssid, twin_bssid)" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_twin_evidence_snapshots_last_seen" \
    "  ON twin_evidence_snapshots(last_seen);\n"

/* question_status (#244, schema v22). One row each time a site
 * question's answer changes in this daemon (src/questions_live.h): the
 * question, its status word, the reason, its indicators' coverage
 * counts (NULL while not assessed) and the open findings' count, kinds
 * and incident ids. last_seen is when the answer was taken, the column
 * the observation tier ages rows out by. Words, counts and incident ids
 * beside the operator's own question text: no address, no SSID. Shared
 * by the unconditional schema and the v21 -> v22 step. */
#define QUESTION_STATUS_DDL \
    "CREATE TABLE IF NOT EXISTS question_status (" \
    "  last_seen   INTEGER NOT NULL," \
    "  daemon      TEXT NOT NULL," \
    "  qid         TEXT NOT NULL," \
    "  priority    INTEGER NOT NULL," \
    "  question    TEXT NOT NULL," \
    "  source      TEXT NOT NULL," \
    "  status      TEXT NOT NULL," \
    "  why         TEXT NOT NULL DEFAULT ''," \
    "  kinds       INTEGER NOT NULL," \
    "  observable  INTEGER," \
    "  partly      INTEGER," \
    "  blind       INTEGER," \
    "  n_alerts    INTEGER NOT NULL DEFAULT 0," \
    "  found       TEXT NOT NULL DEFAULT ''," \
    "  ids         TEXT NOT NULL DEFAULT ''" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_question_status_last_seen" \
    "  ON question_status(last_seen);\n" \
    "CREATE INDEX IF NOT EXISTS idx_question_status_qid" \
    "  ON question_status(qid, last_seen);\n"

/* probe_history (2026-11-27, schema v23): directed probe requests
 * counted per (transmitter MAC, SSID, 600 s bucket), src/probe_hist.h.
 * `bucket` is the bucket's start in Unix seconds (UTC, a multiple of
 * 600); `count` the probes heard in it; first_seen / last_seen the
 * first and last of them, so last_seen < bucket + 600 and the
 * observation tier ages a row out by when its last probe was heard. A
 * wildcard probe is never a row. `ssid` is the SSID element as
 * pnl_ssids stores it (C0 and DEL as '?', other octets kept, so not
 * always UTF-8). The primary key is the writer's upsert target and the
 * per-device read; idx_probe_history_last_seen is the retention sweep's
 * and "the last N hours" read's; idx_probe_history_ssid is "one SSID
 * over time". Shared by the unconditional schema and the v22 -> v23
 * step. */
#define PROBE_HISTORY_DDL \
    "CREATE TABLE IF NOT EXISTS probe_history (" \
    "  mac        TEXT NOT NULL," \
    "  ssid       TEXT NOT NULL," \
    "  bucket     INTEGER NOT NULL," \
    "  count      INTEGER NOT NULL," \
    "  first_seen INTEGER NOT NULL," \
    "  last_seen  INTEGER NOT NULL," \
    "  PRIMARY KEY (mac, ssid, bucket)" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_probe_history_last_seen" \
    "  ON probe_history(last_seen);\n" \
    "CREATE INDEX IF NOT EXISTS idx_probe_history_ssid" \
    "  ON probe_history(ssid, bucket);\n"

/* Schema v25 (#256, owner rulings 2026-11-28): site epochs. A sensor
 * moves; `sites` holds one row per stay, in order, the open one with
 * `ended` NULL. `how` says what opened it: 'first' (the first session
 * of a file with no site), 'label' (--site-label changed between two
 * sessions) or 'operator' (--site-epoch). `lat` and `lon` are for the
 * move detector (a later step) and stay NULL until it fills them; they
 * are the operator's own position, personal, and never in a fleet
 * export (ruling 7).
 *
 * sessions, alerts and alert_incidents carry `site_id` (their own
 * column comments). `device_sites` is a device's first and last seen at
 * each site, beside the devices row, whose span stays the whole file's.
 * `exact` is 1 for a row the writer kept while the site was open, and 0
 * for one --site-epoch derived from the devices row's two ends, where
 * only that one sighting at the site is known.
 *
 * Shared by the unconditional schema and the v24 -> v25 step. */
#define SITES_DDL \
    "CREATE TABLE IF NOT EXISTS sites (" \
    "  id      INTEGER PRIMARY KEY AUTOINCREMENT," \
    "  label   TEXT," \
    "  started INTEGER NOT NULL," \
    "  ended   INTEGER," \
    "  lat     REAL," \
    "  lon     REAL," \
    "  how     TEXT NOT NULL" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_sites_started ON sites(started);\n" \
    "CREATE TABLE IF NOT EXISTS device_sites (" \
    "  mac        TEXT NOT NULL," \
    "  site_id    INTEGER NOT NULL," \
    "  first_seen INTEGER NOT NULL," \
    "  last_seen  INTEGER NOT NULL," \
    "  exact      INTEGER NOT NULL DEFAULT 1," \
    "  PRIMARY KEY (mac, site_id)" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_device_sites_last_seen" \
    "  ON device_sites(last_seen);\n" \
    "CREATE INDEX IF NOT EXISTS idx_device_sites_site" \
    "  ON device_sites(site_id, last_seen);\n"

/* Schema v26 (#265 slice 3, owner ruling 2026-12-15 "Store it, never
 * share"): drones heard by their ASTM F3411 Remote ID, from sloth-wifi's
 * drone table (src/drone.c). Every value is a claim by the transmitter;
 * nothing in Remote ID is authenticated.
 *
 * `drones` is one row per transmitter address, its newest state.
 * `via` is a bit set: 1 BLE service data, 2 Wi-Fi beacon. `rssi` is the
 * last frame's, NULL when not known. `id_type`, `ua_type` and `uas_id`
 * are the Basic ID message's ([ODID] ODID_idtype, ODID_uatype; the ID
 * as text for types 1 and 2 only, else NULL); NULL with no Basic ID
 * heard. The Location columns are NULL with no Location heard, each one
 * also NULL when its message said "unknown": lat/lon degrees, alt_geo_m
 * and alt_baro_m metres, height_m metres over `height_ref` (1 ground,
 * 0 takeoff), speed_mps ground speed, track_deg 0-359, vspeed_mps up
 * positive, `status` the raw ODID_status; `loc_seen` when the newest
 * Location was heard. The op_* columns are the System message's
 * operator position: where a person stands. sloth.db keeps it like
 * other heard rows, and it is never in a fleet export (the owner's
 * ruling); `op_loc_type` 0 takeoff, 1 live, 2 fixed; `op_seen` when the
 * newest System message was heard.
 *
 * `drone_track` is one row per transmitter and second in which a
 * Location with a position was the newest: the path, never the
 * operator. No row has a 0,0 position that the message did not give.
 *
 * Both tables are on the observation tier. Shared by the unconditional
 * schema and the v25 -> v26 step. */
#define DRONES_DDL \
    "CREATE TABLE IF NOT EXISTS drones (" \
    "  mac         TEXT PRIMARY KEY," \
    "  via         INTEGER NOT NULL," \
    "  first_seen  INTEGER NOT NULL," \
    "  last_seen   INTEGER NOT NULL," \
    "  frames      INTEGER NOT NULL," \
    "  rssi        INTEGER," \
    "  id_type     INTEGER," \
    "  ua_type     INTEGER," \
    "  uas_id      TEXT," \
    "  status      INTEGER," \
    "  lat         REAL," \
    "  lon         REAL," \
    "  alt_geo_m   REAL," \
    "  alt_baro_m  REAL," \
    "  height_m    REAL," \
    "  height_ref  INTEGER," \
    "  speed_mps   REAL," \
    "  track_deg   INTEGER," \
    "  vspeed_mps  REAL," \
    "  loc_seen    INTEGER," \
    "  op_loc_type INTEGER," \
    "  op_lat      REAL," \
    "  op_lon      REAL," \
    "  op_alt_m    REAL," \
    "  op_seen     INTEGER" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_drones_last_seen ON drones(last_seen);\n" \
    "CREATE TABLE IF NOT EXISTS drone_track (" \
    "  mac        TEXT NOT NULL," \
    "  last_seen  INTEGER NOT NULL," \
    "  lat        REAL NOT NULL," \
    "  lon        REAL NOT NULL," \
    "  alt_geo_m  REAL," \
    "  height_m   REAL," \
    "  speed_mps  REAL," \
    "  track_deg  INTEGER," \
    "  PRIMARY KEY (mac, last_seen)" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_drone_track_last_seen" \
    "  ON drone_track(last_seen);\n"

/* eap_baseline (#273 week 2, schema v27). The operator's reference for
 * one SSID's enterprise (802.1X) exchange, same role as `sites`: set by
 * the operator (today by hand; `--preflight --learn-eap` is a later
 * slice of #273) rather than derived from what a rule observed, so it
 * is never aged out by any retention tier and never rewritten by
 * db_tick() — only db_eap_baseline_write()/_delete() touch it, and
 * nothing calls those yet outside tests.
 *
 * `eap_baseline` is the header, one row per SSID: the expected
 * `Subject CN` / `Issuer CN` (either may be unset — NULL — if the
 * operator only wants the cert-hash or identity-policy half of the
 * baseline) and the outer-identity policy ('free' default, matching
 * "no policy enforced yet" rather than silently assuming the
 * strictest). `learned_at` is when the baseline itself was last
 * (re)written, not a span, which is why this table is exempted in
 * test_schema_tables_have_seen_columns — the same exemption `sites`
 * has, for the same reason (one stay / one baseline per row, not an
 * observation with a first and last sighting).
 *
 * The multi-valued fields the issue's design calls BLOB[] / TEXT[] are
 * child tables, not an array column — the schema has no array type and
 * every existing one-to-many field in this file (beacon_ap_ssids,
 * scan_entry_ports, device_sites) is already a child table keyed by its
 * parent plus the value. Each child row *does* carry first_seen/
 * last_seen: when that particular cert hash / SAN name / allowed BSSID
 * was first added to the baseline and when it was last reconfirmed, so
 * a rotation (old cert's last_seen stops moving, new cert's first_seen
 * starts) is visible without a history table. `eap_baseline_certs`
 * holds one or more expected leaf SHA-256 hashes (lowercase hex, same
 * encoding alert_pcap.c and evidence_export.c already use for a
 * capture's SHA-256) during a cert rotation window. `eap_baseline_san`
 * holds the expected `subjectAltName` dNSName entries. The BSSID
 * allow-list is optional per SSID — an empty child table means "every
 * BSSID advertising this SSID is in scope", not "none are".
 *
 * All four tables are outside TIER_OBSERVATION / TIER_ENTITY /
 * TIER_FINDING in src/db.c, by the same omission that keeps `sites` and
 * `random_devices_daily` unpruned: operator-authored reference data, not
 * an observation to age out.
 *
 * Not wired to anything yet: no rule reads this table (that is #273's
 * next slice, the three EAP_CERT_* rules), no JSONL record, no CLI
 * flag. Shared by the unconditional schema and the v26 -> v27 step. */
#define EAP_BASELINE_DDL \
    "CREATE TABLE IF NOT EXISTS eap_baseline (" \
    "  ssid             TEXT PRIMARY KEY," \
    "  subject_cn       TEXT," \
    "  issuer_cn        TEXT," \
    "  identity_policy  TEXT NOT NULL DEFAULT 'free'," \
    "  learned_at       INTEGER NOT NULL" \
    ");\n" \
    "CREATE TABLE IF NOT EXISTS eap_baseline_certs (" \
    "  ssid        TEXT NOT NULL," \
    "  leaf_sha256 TEXT NOT NULL," \
    "  first_seen  INTEGER NOT NULL," \
    "  last_seen   INTEGER NOT NULL," \
    "  PRIMARY KEY (ssid, leaf_sha256)" \
    ");\n" \
    "CREATE TABLE IF NOT EXISTS eap_baseline_san (" \
    "  ssid        TEXT NOT NULL," \
    "  dns         TEXT NOT NULL," \
    "  first_seen  INTEGER NOT NULL," \
    "  last_seen   INTEGER NOT NULL," \
    "  PRIMARY KEY (ssid, dns)" \
    ");\n" \
    "CREATE TABLE IF NOT EXISTS eap_baseline_bssid_allow (" \
    "  ssid        TEXT NOT NULL," \
    "  bssid       TEXT NOT NULL," \
    "  first_seen  INTEGER NOT NULL," \
    "  last_seen   INTEGER NOT NULL," \
    "  PRIMARY KEY (ssid, bssid)" \
    ");\n"

/* vdl2_stations (#301 slice 2, schema v28, 2026-12-31): the VDL Mode 2
 * transmitters sloth-rf's --vdl2 reader heard (src/vdl2.c's table), one
 * row per (address, address type): the AVLC address is 27 bits on the
 * air, three of type and 24 of address, so an aircraft and a ground
 * station may carry the same 24. The inventory, one row per station
 * and never one per frame; sloth-wifi writes none (src/db.c, the
 * g_rf_side test).
 *
 * `addr` and `dst_addr` are six lower-case hex digits, the spelling
 * adsb_aircraft.hex has, so an aircraft's row joins its ADS-B row on
 * the text (dumpvdl2 writes them upper-case). Every other TEXT column
 * is one of sloth's own words for an enumeration (src/vdl2.h:
 * vdl2_addr_type_name() and its four siblings), never a string read
 * from dumpvdl2's file; NULL where the frame said nothing. No payload,
 * no registration, no owner, no receiving-site name: src/vdl2.h, "WHAT
 * IS NOT STORED".
 *
 * first_seen is the earliest and last_seen the latest across runs;
 * msgs and payloads are the counts of the newest run's row (the table
 * is memory, so they restart with the daemon or when the row was
 * evicted and came back: not a sum). cr, frame_type, cmd and the
 * destination are the newest frame's; freq_hz, the levels, the skew,
 * the FEC and burst figures are the newest frame's that carried one.
 * Shared by the unconditional schema and the v27 -> v28 step. */
#define VDL2_STATIONS_DDL \
    "CREATE TABLE IF NOT EXISTS vdl2_stations (" \
    "  addr         TEXT NOT NULL," \
    "  addr_type    TEXT NOT NULL," \
    "  first_seen   INTEGER NOT NULL," \
    "  last_seen    INTEGER NOT NULL," \
    "  msgs         INTEGER NOT NULL DEFAULT 0," \
    "  payloads     INTEGER NOT NULL DEFAULT 0," \
    "  status       TEXT," \
    "  cr           TEXT," \
    "  frame_type   TEXT," \
    "  cmd          TEXT," \
    "  dst_addr     TEXT," \
    "  dst_type     TEXT," \
    "  freq_hz      INTEGER," \
    "  sig_dbfs     REAL," \
    "  noise_dbfs   REAL," \
    "  skew_ppm     REAL," \
    "  fec_octets   INTEGER," \
    "  burst_octets INTEGER," \
    "  PRIMARY KEY (addr, addr_type)" \
    ");\n" \
    "CREATE INDEX IF NOT EXISTS idx_vdl2_stations_last_seen" \
    "  ON vdl2_stations(last_seen);\n"

static const char SCHEMA_SQL[] =
    /* ── meta ────────────────────────────────────────────── */
    "CREATE TABLE IF NOT EXISTS meta ("
    "  key   TEXT PRIMARY KEY,"
    "  value TEXT NOT NULL"
    ");\n"

    /* ── survey sessions (#56) ───────────────────────────── *
     * One row per run. "New since last survey" is a comparison against
     * the previous session's end, and without this the operator would
     * have to remember when they last visited. */
    "CREATE TABLE IF NOT EXISTS sessions ("
    "  id         INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  started    INTEGER NOT NULL,"
    "  ended      INTEGER,"
    "  site_label TEXT,"
    /* v25 (#256): the site epoch the session ran in (sites.id), NULL
     * for a session from before site epochs that no --site-epoch has
     * placed. */
    "  site_id    INTEGER"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_sessions_started ON sessions(started);\n"

    SITES_DDL

    /* ── devices — synthesised profiles keyed by MAC ──────── */
    "CREATE TABLE IF NOT EXISTS devices ("
    "  mac           TEXT PRIMARY KEY,"
    "  ip            TEXT,"
    "  hostname      TEXT,"
    "  vendor        TEXT,"
    "  last_ssid     TEXT,"
    "  is_ap         INTEGER NOT NULL DEFAULT 0,"
    "  signal_dbm    INTEGER,"
    "  probe_count   INTEGER NOT NULL DEFAULT 0,"
    "  sources       INTEGER NOT NULL DEFAULT 0,"
    "  risk_signals  INTEGER NOT NULL DEFAULT 0,"
    "  risk_level    INTEGER NOT NULL DEFAULT 0,"
    "  first_seen    INTEGER NOT NULL,"
    "  last_seen     INTEGER NOT NULL,"
    /* Camera identity (#106 round 2, schema v6). Discrete values only:
     * device_class is device_class_t, cam_signals the CAM_SIG_* mask.
     * Listed last and in the order MIGRATE_V5_SQL adds them, so a
     * migrated v5 file and a fresh v6 file have the same column order. */
    "  device_class  INTEGER NOT NULL DEFAULT 0,"
    "  camera_vendor TEXT,"
    "  camera_model  TEXT,"
    "  setup_mode    INTEGER NOT NULL DEFAULT 0,"
    "  cam_signals   INTEGER NOT NULL DEFAULT 0,"
    /* #155 classifier output (schema v7), after the v6 columns and in
     * MIGRATE_V6_SQL's order for the same reason. cam_evidence and
     * cam_vetoes are the CAM_EV_* / CAM_VETO_* masks, device_class may
     * now be 3 (not-camera). dhcp_prl / dhcp_vci are the client's own
     * DHCP options 55 / 60: an option-code list and a vendor class
     * string, neither a secret (MISSION §2 guardrail tests). */
    "  cam_score     INTEGER NOT NULL DEFAULT 0,"
    "  cam_evidence  INTEGER NOT NULL DEFAULT 0,"
    "  cam_vetoes    INTEGER NOT NULL DEFAULT 0,"
    "  cam_conflict  INTEGER NOT NULL DEFAULT 0,"
    "  dhcp_prl      TEXT,"
    "  dhcp_vci      TEXT"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen);\n"
    /* "What arrived when": slothweb's History strip counts rows per
     * first_seen cell, and without this a range on first_seen is a
     * scan of the table. An index, like a new table, needs no
     * DB_SCHEMA_VERSION bump: CREATE INDEX IF NOT EXISTS runs on every
     * open, so a v7 file written before it gains it on its next open,
     * and no stored value changes (tests/test_db.c ::
     * test_current_file_gains_the_first_seen_indexes). The one-time
     * build is measured in docs/wiki/sqlite-schema.md. */
    "CREATE INDEX IF NOT EXISTS idx_devices_first_seen ON devices(first_seen);\n"

    /* ── PNL — the 15%-of-volume type, as <=2048 rows ─────── *
     * Split client/SSID so the SSID set is queryable: "which devices
     * remember network X" is the deanonymisation question, and it is a
     * join here rather than a scan of repeated JSON arrays. */
    "CREATE TABLE IF NOT EXISTS pnl_clients ("
    "  mac         TEXT PRIMARY KEY,"
    "  mac_random  INTEGER NOT NULL DEFAULT 0,"
    "  probe_count INTEGER NOT NULL DEFAULT 0,"
    "  os_fp       TEXT,"
    "  phy         TEXT,"
    /* 1 when an association request corroborated the tier rather than
     * it being inferred from probes alone (#60). Without it a stored
     * tier is a floor of unknown tightness. */
    "  phy_confirmed INTEGER NOT NULL DEFAULT 0,"
    "  first_seen  INTEGER NOT NULL,"
    "  last_seen   INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS pnl_ssids ("
    "  mac        TEXT NOT NULL,"
    "  ssid       TEXT NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (mac, ssid)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_pnl_ssids_ssid ON pnl_ssids(ssid);\n"

    /* ── probe clients — unassociated 802.11 devices ──────── */
    "CREATE TABLE IF NOT EXISTS probe_clients ("
    "  mac         TEXT PRIMARY KEY,"
    "  ssid        TEXT,"
    "  signal_dbm  INTEGER,"
    "  channel     INTEGER,"
    "  frame_count INTEGER NOT NULL DEFAULT 0,"
    /* presence_class_t (#53) — 0 unknown, 1 passing, 2 visitor,
     * 3 resident. Persisted as the strongest verdict ever reached, so a
     * device that demonstrably drove past stays "passing" in the record
     * even after the trajectory has aged out of the live ring. */
    "  presence    INTEGER NOT NULL DEFAULT 0,"
    "  first_seen  INTEGER NOT NULL,"
    "  last_seen   INTEGER NOT NULL"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_probe_presence ON probe_clients(presence);\n"

    /* ── APs ──────────────────────────────────────────────── *
     * beacon_aps is the passive monitor-mode inventory; wifi_aps is
     * the nl80211 scan list. Kept apart because they are different
     * observations with different trust: one is what we heard on the
     * air, the other is what the kernel reports. */
    "CREATE TABLE IF NOT EXISTS beacon_aps ("
    "  bssid       TEXT PRIMARY KEY,"
    "  ssid        TEXT,"
    "  signal_dbm  INTEGER,"
    "  channel     INTEGER,"
    "  enc         TEXT,"
    "  beacon_ms   INTEGER,"
    "  pairwise    TEXT,"
    "  group_ciph  TEXT,"
    "  akm         TEXT,"
    "  mfp         INTEGER,"
    "  vendor      TEXT,"
    "  has_wps     INTEGER NOT NULL DEFAULT 0,"
    "  wps_state   INTEGER,"
    "  wps_locked  INTEGER,"
    "  phy         TEXT,"
    /* WPA_DG_* bits — the weaker lanes this AP advertises beside its
     * primary one (#62). Historical posture is the point: an operator
     * asking "was this AP in transition mode in March" needs the answer
     * to have been recorded in March. */
    "  downgrade_flags INTEGER NOT NULL DEFAULT 0,"
    "  akm_bits    INTEGER NOT NULL DEFAULT 0,"
    /* sloth_ch_width_t (#66's in-memory field, #207's persisted one):
     * 0 unknown, else MHz, 8080 for 80+80 non-contiguous. Upgrade-only,
     * like the in-memory merge in beacon_snoop.c — a beacon that omits
     * the operation IE it last carried does not erase what a fuller
     * one already established. */
    "  operating_width INTEGER NOT NULL DEFAULT 0,"
    "  revealed    INTEGER NOT NULL DEFAULT 0,"
    "  frame_count INTEGER NOT NULL DEFAULT 0,"
    "  has_qbss    INTEGER NOT NULL DEFAULT 0,"
    "  qbss_stations  INTEGER,"
    "  qbss_chan_util INTEGER,"
    "  first_seen  INTEGER NOT NULL,"
    "  last_seen   INTEGER NOT NULL"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_beacon_aps_ssid ON beacon_aps(ssid);\n"
    /* Distinct SSIDs per BSSID — the KARMA/PineAP signal, and the
     * multi-VAP topology record. */
    "CREATE TABLE IF NOT EXISTS beacon_ap_ssids ("
    "  bssid      TEXT NOT NULL,"
    "  ssid       TEXT NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (bssid, ssid)"
    ");\n"
    /* Posture over time, per (SSID, BSSID, AKM set) — issue #74.
     *
     * beacon_aps cannot answer this. Its akm_bits column is OR'd on
     * conflict, deliberately, so it records that an AP has *ever*
     * offered SAE and *ever* offered PSK — which makes transition mode
     * and a config regression identical there. A row per distinct AKM
     * set, with its own first_seen/last_seen, separates them by time:
     * transition mode is one row carrying both families, a regression
     * is two rows that do not overlap. */
    "CREATE TABLE IF NOT EXISTS ssid_akm_history ("
    "  ssid       TEXT NOT NULL,"
    "  bssid      TEXT NOT NULL,"
    "  akm_bits   INTEGER NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (ssid, bssid, akm_bits)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_ssid_akm_ssid ON ssid_akm_history(ssid);\n"
    "CREATE TABLE IF NOT EXISTS wifi_aps ("
    "  bssid      TEXT PRIMARY KEY,"
    "  ssid       TEXT,"
    "  signal_dbm INTEGER,"
    "  channel    INTEGER,"
    "  enc        TEXT,"
    "  status     INTEGER,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"

    /* ── stations and associations ───────────────────────── */
    "CREATE TABLE IF NOT EXISTS wifi_stas ("
    "  mac            TEXT PRIMARY KEY,"
    "  signal_dbm     INTEGER,"
    "  tx_rate_kbps   INTEGER,"
    "  rx_rate_kbps   INTEGER,"
    "  connected_secs INTEGER,"
    "  inactive_ms    INTEGER,"
    "  tx_bytes       INTEGER,"
    "  rx_bytes       INTEGER,"
    "  first_seen     INTEGER NOT NULL,"
    "  last_seen      INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS assocs ("
    "  bssid       TEXT NOT NULL,"
    "  sta_mac     TEXT NOT NULL,"
    "  ssid        TEXT,"
    "  sta_random  INTEGER NOT NULL DEFAULT 0,"
    "  source      INTEGER NOT NULL DEFAULT 0,"
    "  channel     INTEGER,"
    "  signal_dbm  INTEGER,"
    "  frame_count INTEGER NOT NULL DEFAULT 0,"
    "  first_seen  INTEGER NOT NULL,"
    "  last_seen   INTEGER NOT NULL,"
    "  PRIMARY KEY (bssid, sta_mac)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_assocs_sta ON assocs(sta_mac);\n"

    /* What the client asked for, beside what it was granted (#60).
     * Keyed the same as assocs so the two join directly. downgrade_flags
     * records an ask that weakened against the previous one from the
     * same pair — the observable form of the CVE-2023-52424 signature.
     *
     * No key material: AKM and cipher selections are suite *identifiers*
     * (00-0F-AC type numbers), not secrets, and nothing derived from a
     * handshake lands here. */
    "CREATE TABLE IF NOT EXISTS assoc_reqs ("
    "  bssid           TEXT NOT NULL,"
    "  sta_mac         TEXT NOT NULL,"
    "  requested_ssid  TEXT,"
    "  is_reassoc      INTEGER NOT NULL DEFAULT 0,"
    "  listen_interval INTEGER,"
    "  akm_bits        INTEGER NOT NULL DEFAULT 0,"
    "  pairwise_bits   INTEGER NOT NULL DEFAULT 0,"
    "  requested_mfp   INTEGER NOT NULL DEFAULT 0,"
    "  supported_rates INTEGER NOT NULL DEFAULT 0,"
    "  phy             TEXT,"
    "  vendor_ie_hash  INTEGER NOT NULL DEFAULT 0,"
    "  downgrade_flags INTEGER NOT NULL DEFAULT 0,"
    "  prev_akm_bits   INTEGER NOT NULL DEFAULT 0,"
    "  prev_mfp        INTEGER NOT NULL DEFAULT 0,"
    "  first_seen      INTEGER NOT NULL,"
    "  last_seen       INTEGER NOT NULL,"
    "  PRIMARY KEY (bssid, sta_mac)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_assoc_reqs_sta ON assoc_reqs(sta_mac);\n"
    "CREATE INDEX IF NOT EXISTS idx_assoc_reqs_dg  ON assoc_reqs(downgrade_flags)"
    "  WHERE downgrade_flags <> 0;\n"

    /* ── 802.11v BTM steering (#59) ───────────────────────
     *
     * Detector evidence for ALERT_TYPE_BTM_ABUSE, and the record of
     * ordinary steering alongside it — the two are the same frame and
     * only the rate and the Disassociation Imminent bit separate them,
     * so storing only the alerting subset would leave no baseline to
     * judge the next one against.
     *
     * candidates is a comma-joined BSSID list, not a child table: it is
     * a short list read whole, never joined against, and a second table
     * would cost a foreign key and a retention rule for no query anyone
     * would write.
     *
     * A new table needs no version bump — db_open applies the schema
     * after the version check, and CREATE TABLE IF NOT EXISTS creates
     * what is missing regardless of the file's stamped version. #60
     * slice 5a's v2 -> v3 bump was taken for assoc_reqs even though, by
     * this same rule, that table needed none (METRICS.md row 60e); this
     * table rides the v3 stamp the same way assoc_reqs could have ridden
     * v2. See db.h for the full v1 -> v7 chain. */
    "CREATE TABLE IF NOT EXISTS btm_requests ("
    "  bssid            TEXT NOT NULL,"
    "  sta_mac          TEXT NOT NULL,"
    "  req_count        INTEGER NOT NULL DEFAULT 0,"
    "  imminent_count   INTEGER NOT NULL DEFAULT 0,"
    "  last_request_mode INTEGER NOT NULL DEFAULT 0,"
    "  disassoc_timer   INTEGER NOT NULL DEFAULT 0,"
    "  validity_interval INTEGER NOT NULL DEFAULT 0,"
    "  candidates       TEXT,"
    "  candidate_count  INTEGER NOT NULL DEFAULT 0,"
    "  first_seen       INTEGER NOT NULL,"
    "  last_seen        INTEGER NOT NULL,"
    "  PRIMARY KEY (bssid, sta_mac)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_btm_sta ON btm_requests(sta_mac);\n"
    "CREATE INDEX IF NOT EXISTS idx_btm_forcing ON btm_requests(imminent_count)"
    "  WHERE imminent_count > 0;\n"

    /* ── multi-radio merge (#21) ──────────────────────────── */
    "CREATE TABLE IF NOT EXISTS wifi_merged ("
    "  entity       TEXT PRIMARY KEY,"
    "  sensor_mask  INTEGER NOT NULL DEFAULT 0,"
    "  seen_by      INTEGER NOT NULL DEFAULT 0,"
    "  best_rssi    INTEGER,"
    "  best_sensor  INTEGER,"
    "  channel      INTEGER,"
    "  freq_mhz     INTEGER,"
    "  observations INTEGER NOT NULL DEFAULT 0,"
    "  first_seen   INTEGER NOT NULL,"
    "  last_seen    INTEGER NOT NULL"
    ");\n"

    /* ── IP-layer entities ───────────────────────────────── */
    "CREATE TABLE IF NOT EXISTS arp ("
    "  ip         TEXT NOT NULL,"
    "  mac        TEXT NOT NULL,"
    "  iface      TEXT,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (ip, mac)"
    ");\n"
    "CREATE TABLE IF NOT EXISTS dhcp_leases ("
    "  ip         TEXT PRIMARY KEY,"
    "  hostname   TEXT,"
    "  expire     INTEGER,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS top_hosts ("
    "  ip         TEXT PRIMARY KEY,"
    "  hostname   TEXT,"
    "  owner      TEXT,"
    "  conn_count INTEGER NOT NULL DEFAULT 0,"
    "  rx_bytes   INTEGER NOT NULL DEFAULT 0,"
    "  tx_bytes   INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"

    /* ── service discovery ───────────────────────────────── */
    "CREATE TABLE IF NOT EXISTS mdns_services ("
    "  instance   TEXT PRIMARY KEY,"
    "  service    TEXT,"
    "  host       TEXT,"
    "  ip         TEXT,"
    "  port       INTEGER,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS nbns_names ("
    "  name       TEXT NOT NULL,"
    "  suffix     INTEGER NOT NULL,"
    "  ip         TEXT,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (name, suffix)"
    ");\n"
    "CREATE TABLE IF NOT EXISTS ssdp_devices ("
    "  usn        TEXT PRIMARY KEY,"
    "  ip         TEXT,"
    "  type       TEXT,"
    "  location   TEXT,"
    "  nts        TEXT,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"

    /* ── IPv6 router advertisements ──────────────────────── */
    "CREATE TABLE IF NOT EXISTS ndp_ras ("
    "  src_ip          TEXT PRIMARY KEY,"
    "  src_mac         TEXT,"
    "  cur_hop_limit   INTEGER,"
    "  flags           INTEGER,"
    "  router_lifetime INTEGER,"
    "  ra_count        INTEGER NOT NULL DEFAULT 0,"
    "  first_seen      INTEGER NOT NULL,"
    "  last_seen       INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS ndp_ra_prefixes ("
    "  src_ip     TEXT NOT NULL,"
    "  prefix     TEXT NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (src_ip, prefix)"
    ");\n"


    /* ── protocol flows ──────────────────────────────────── *
     * Aggregates per endpoint pair, not per packet: the row is "what
     * has this pair done", which is what the brute-force and burst
     * rules key on. Counters keep a high-water mark on upsert because
     * the in-memory rings reset a flow's counts when it is evicted.
     *
     * MISSION §2 note: identifiers that were exposed in the clear
     * (RDP mstshash usernames, MQTT usernames, SSH server banners) are
     * kept — they are the exposure *fact*, the same call cleartext_cred
     * makes. SNMP community strings are NOT kept, in either the v1/v2c
     * or "last seen" form: a community string is a shared secret, so
     * persisting it in a long-lived general-purpose DB is the same
     * blast-radius trade the schema refuses for PMKIDs. The distinct
     * community *count* is retained, which is what the brute-force
     * detector actually keys on. */
    "CREATE TABLE IF NOT EXISTS bgp_sessions ("
    "  peer_a             TEXT NOT NULL,"
    "  peer_b             TEXT NOT NULL,"
    "  open_count         INTEGER NOT NULL DEFAULT 0,"
    "  update_count       INTEGER NOT NULL DEFAULT 0,"
    "  notification_count INTEGER NOT NULL DEFAULT 0,"
    "  keepalive_count    INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (peer_a, peer_b)"
    ");\n"
    "CREATE TABLE IF NOT EXISTS ssh_flows ("
    "  src_ip        TEXT NOT NULL,"
    "  dst_ip        TEXT NOT NULL,"
    "  banner_count  INTEGER NOT NULL DEFAULT 0,"
    "  server_banner TEXT,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (src_ip, dst_ip)"
    ");\n"
    "CREATE TABLE IF NOT EXISTS rdp_flows ("
    "  src_ip            TEXT NOT NULL,"
    "  dst_ip            TEXT NOT NULL,"
    "  connect_req_count INTEGER NOT NULL DEFAULT 0,"
    "  last_cookie       TEXT,"
    "  proto_mask        INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (src_ip, dst_ip)"
    ");\n"
    "CREATE TABLE IF NOT EXISTS snmp_flows ("
    "  src_ip          TEXT NOT NULL,"
    "  dst_ip          TEXT NOT NULL,"
    "  get_count       INTEGER NOT NULL DEFAULT 0,"
    "  getnext_count   INTEGER NOT NULL DEFAULT 0,"
    "  getbulk_count   INTEGER NOT NULL DEFAULT 0,"
    "  set_count       INTEGER NOT NULL DEFAULT 0,"
    "  response_count  INTEGER NOT NULL DEFAULT 0,"
    "  trap_count      INTEGER NOT NULL DEFAULT 0,"
    "  version         INTEGER,"
    /* count only — see the MISSION §2 note above */
    "  community_count INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (src_ip, dst_ip)"
    ");\n"
    "CREATE TABLE IF NOT EXISTS mqtt_flows ("
    "  src_ip             TEXT NOT NULL,"
    "  dst_ip             TEXT NOT NULL,"
    "  connect_count      INTEGER NOT NULL DEFAULT 0,"
    "  connack_fail_count INTEGER NOT NULL DEFAULT 0,"
    "  subscribe_count    INTEGER NOT NULL DEFAULT 0,"
    "  publish_count      INTEGER NOT NULL DEFAULT 0,"
    "  proto_level        INTEGER,"
    "  last_username      TEXT,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (src_ip, dst_ip)"
    ");\n"
    "CREATE TABLE IF NOT EXISTS ldap_events ("
    "  src_ip           TEXT PRIMARY KEY,"
    "  bind_count       INTEGER NOT NULL DEFAULT 0,"
    "  bind_anon_count  INTEGER NOT NULL DEFAULT 0,"
    "  search_count     INTEGER NOT NULL DEFAULT 0,"
    "  search_ref_count INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS kerb_events ("
    "  src_ip                 TEXT PRIMARY KEY,"
    "  as_req_count           INTEGER NOT NULL DEFAULT 0,"
    "  as_rep_count           INTEGER NOT NULL DEFAULT 0,"
    "  tgs_req_count          INTEGER NOT NULL DEFAULT 0,"
    "  tgs_rep_count          INTEGER NOT NULL DEFAULT 0,"
    "  preauth_required_count INTEGER NOT NULL DEFAULT 0,"
    "  preauth_failed_count   INTEGER NOT NULL DEFAULT 0,"
    "  principal_unknown_count INTEGER NOT NULL DEFAULT 0,"
    "  error_other_count      INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS smb_sessions ("
    "  client_ip   TEXT NOT NULL,"
    "  server_ip   TEXT NOT NULL,"
    "  server_port INTEGER NOT NULL,"
    "  dialect     TEXT,"
    "  obs_count   INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (client_ip, server_ip, server_port)"
    ");\n"


    /* ── events (append-per-episode, SIEM-relevant) ──────── *
     *
     * Keyed by episode identity rather than by tick: an alert that
     * persists for an hour is one row whose count and last_seen
     * advance, not 3600 rows. Same reasoning as the entity tables —
     * the file has to stay bounded to be useful.
     *
     * MISSION §2, enforced by tests in tests/test_db.c:
     *
     *  - cleartext_creds records the *fact* of exposure and the
     *    username, never the password. `pw_observed` is a 0/1 flag and
     *    is named to match the JSONL field exactly; there is no column
     *    a password could occupy.
     *  - eapol_events records that a handshake or PMKID was observed —
     *    `has_pmkid` is likewise a 0/1 flag. The PMKID, ANonce, SNonce
     *    and MIC themselves have no columns anywhere. Crackable
     *    material stays in the --eapol-dir file the operator explicitly
     *    asked for; a long-lived general-purpose DB is the wrong place
     *    to accumulate it. */
    "CREATE TABLE IF NOT EXISTS alerts ("
    "  key        TEXT NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  type       INTEGER NOT NULL,"
    "  sev        INTEGER NOT NULL,"
    "  title      TEXT,"
    "  detail     TEXT,"
    "  technique  TEXT,"
    "  match_ip   TEXT,"
    "  match_port INTEGER,"
    "  count      INTEGER NOT NULL DEFAULT 0,"
    /* #170 (schema v8): one row per finding, not per incident. A
     * finding is every incident of one key while its row is retained;
     * the incidents themselves are the JSONL lifecycle stream's (#98).
     * `reopens` counts the incidents after the first that this row
     * absorbed. `incident_id` is the latest of them, the join into
     * that stream, and `incident_count` that incident's own count as
     * last written, which is what lets `count` sum across incidents
     * without double-counting the one still open.
     * `incident_first_seen` is that incident's start: first_seen..
     * last_seen spans every incident and the quiet gaps between them,
     * so a "was it firing at t" question reads this column, not
     * first_seen. Listed last and in MIGRATE_V7_SQL's order, so a
     * migrated v7 file and a fresh v8 file have the same column
     * order. */
    "  reopens        INTEGER NOT NULL DEFAULT 0,"
    "  incident_id    TEXT,"
    "  incident_count INTEGER NOT NULL DEFAULT 0,"
    "  incident_first_seen INTEGER,"
    /* Schema v9 (2026-10-27, --location / --gps): where the sensor was
     * when the row's CURRENT incident opened. WGS84 decimal degrees,
     * alt_m above mean sea level, acc_m an estimate of horizontal error
     * (HDOP x 5 m, or gpsd's eph), loc_src 'gps' or 'fixed', loc_ts the
     * fix's wall time. All NULL when unstamped - never 0,0, which is a
     * real place. Listed last and in MIGRATE_V8_SQL's order. */
    "  lat     REAL,"
    "  lon     REAL,"
    "  alt_m   REAL,"
    "  acc_m   REAL,"
    "  loc_src TEXT,"
    "  loc_ts  INTEGER,"
    /* v25 (#256): the site epoch open when the row was first written
     * (sites.id). A finding whose key fires again at a later site keeps
     * this; each of its incidents carries its own in alert_incidents.
     * NULL on a row from before site epochs that no --site-epoch has
     * placed. */
    "  site_id INTEGER,"
    "  PRIMARY KEY (key, first_seen)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen);\n"
    "CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(sev);\n"
    /* Alert episodes begun per History cell; see idx_devices_first_seen.
     * first_seen never changes on an episode's upsert, so the index
     * costs an entry per new episode and nothing per tick. */
    "CREATE INDEX IF NOT EXISTS idx_alerts_first_seen ON alerts(first_seen);\n"

    /* Schema v11 (#175): one row per incident. The alerts row above is
     * the finding (every incident of its key, #170) and stays as it is:
     * its sev is the peak and its count the sum across incidents, which
     * is right for the finding and wrong for "how bad was it in this
     * window". This table holds each incident's own figures so a range
     * read can ask that. Written by the --db writer from the engine's
     * snapshot every tick and from its open / severity / resolve hook
     * (src/alerts.h alerts_set_incident_hook), so an incident evicted
     * between two ticks still gets its last figures and its close.
     *
     * `first_seen` is the incident's own start (the engine's
     * first_detected; the alerts row's incident_first_seen while it is
     * the latest), `sev` its severity as last written and `peak_sev`
     * the highest it reached, `count` its evaluations and
     * `observations` its evidence changes (the engine's two counters,
     * docs/wiki/jsonl-schema.md). `closed_at` and `reason` are its
     * alert.resolve: NULL while open, or while the file never saw the
     * resolve (a sensor stopped mid-incident). No detail column: the
     * finding's detail is on the alerts row, and the audited-detail gate
     * slothweb reads it through (web_alertdb.h) stays the one way out.
     *
     * Keyed by (key, incident_id): the id hashes the key, the wall
     * second the incident opened and a per-process sequence number
     * (incident_id_make()), so two runs' incidents of one key share a
     * row only if both opened in the same wall second at the same
     * sequence number - a clock set back across a restart, nothing a
     * running clock produces. Bounded per key at DB_INCIDENTS_PER_KEY
     * (src/db.c), oldest first, and retained on the finding tier. A
     * migrated v10 file gets it from this same unconditional schema, so
     * it and a fresh v11 file agree. */
    "CREATE TABLE IF NOT EXISTS alert_incidents ("
    "  key          TEXT NOT NULL,"
    "  incident_id  TEXT NOT NULL,"
    "  type         INTEGER NOT NULL,"
    "  first_seen   INTEGER NOT NULL,"
    "  last_seen    INTEGER NOT NULL,"
    "  sev          INTEGER NOT NULL,"
    "  peak_sev     INTEGER NOT NULL,"
    "  count        INTEGER NOT NULL DEFAULT 0,"
    "  observations INTEGER NOT NULL DEFAULT 0,"
    "  closed_at    INTEGER,"
    "  reason       TEXT,"
    /* Schema v19 (#246, src/alert_quality.h): how the incident's
     * evidence was observed. `complete` 'full' or 'partial' and, beside
     * 'partial', `complete_why` (a cov_reason_t word); `latency_ms` the
     * oldest cited frame to the incident's opening; `corroboration` the
     * monitor radios that delivered a cited frame; `src_state` 'ok',
     * 'stale' or 'down', the rule's input at the last write. Each NULL
     * while not known, never 0 or ''. Listed last and in
     * MIGRATE_V18_SQL's order, so a migrated v18 file and a fresh v19
     * file have the same column order. */
    "  complete      TEXT,"
    "  complete_why  TEXT,"
    "  latency_ms    INTEGER,"
    "  corroboration INTEGER,"
    "  src_state     TEXT,"
    /* Schema v21 (#245, src/alert_lifecycle.h): the finding lifecycle.
     * `state` 'preliminary', 'confirmed', 'withdrawn' or 'lapsed' (NULL
     * on every row an earlier build wrote, and on one a build before
     * JSONL 2.21.0 wrote under --no-preliminary);
     * `prelim_at` / `confirmed_at` only on an incident that began
     * preliminary; `withdraw_why` beside 'withdrawn'. Last and in
     * MIGRATE_V20_SQL's order, as the v19 columns are. */
    "  state         TEXT,"
    "  prelim_at     INTEGER,"
    "  confirmed_at  INTEGER,"
    "  withdraw_why  TEXT,"
    /* v25 (#256): the site epoch the incident opened in, by the same
     * rule as alerts.site_id. Before the key, in MIGRATE_V24_SQL's
     * order, as the v19 and v21 columns are. */
    "  site_id       INTEGER,"
    "  PRIMARY KEY (key, incident_id)"
    ");\n"
    /* A key's incidents in order (the alert page, the per-key bound)
     * and a range's (History), each an index seek. */
    "CREATE INDEX IF NOT EXISTS idx_alert_incidents_key"
    " ON alert_incidents(key, first_seen);\n"
    "CREATE INDEX IF NOT EXISTS idx_alert_incidents_last_seen"
    " ON alert_incidents(last_seen);\n"

    "CREATE TABLE IF NOT EXISTS cleartext_creds ("
    "  ts          INTEGER NOT NULL,"
    "  src         TEXT NOT NULL,"
    "  dst         TEXT NOT NULL,"
    "  dst_port    INTEGER NOT NULL,"
    "  protocol    TEXT NOT NULL,"
    "  username    TEXT,"
    /* the exposure fact, never the secret */
    "  pw_observed INTEGER NOT NULL DEFAULT 0,"
    "  first_seen  INTEGER NOT NULL,"
    "  last_seen   INTEGER NOT NULL,"
    "  PRIMARY KEY (ts, src, dst, dst_port, protocol)"
    ");\n"

    "CREATE TABLE IF NOT EXISTS eapol_events ("
    "  bssid              TEXT NOT NULL,"
    "  sta_mac            TEXT NOT NULL,"
    "  ts                 INTEGER NOT NULL,"
    "  msg_num            INTEGER NOT NULL,"
    "  ssid               TEXT,"
    /* the observation fact; the material itself has no column */
    "  has_pmkid          INTEGER NOT NULL DEFAULT 0,"
    "  handshake_complete INTEGER NOT NULL DEFAULT 0,"
    "  signal_dbm         INTEGER,"
    "  channel            INTEGER,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (bssid, sta_mac, ts, msg_num)"
    ");\n"

    "CREATE TABLE IF NOT EXISTS deauth_events ("
    "  src        TEXT NOT NULL,"
    "  dst        TEXT NOT NULL,"
    "  bssid      TEXT NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  reason     INTEGER,"
    "  subtype    INTEGER,"
    "  obs_count  INTEGER NOT NULL DEFAULT 0,"
    "  flood      INTEGER NOT NULL DEFAULT 0,"
    "  PRIMARY KEY (src, dst, bssid, first_seen)"
    ");\n"

    "CREATE TABLE IF NOT EXISTS seqnum_correlations ("
    "  mac_a        TEXT NOT NULL,"
    "  mac_b        TEXT NOT NULL,"
    "  mac_a_random INTEGER NOT NULL DEFAULT 0,"
    "  mac_b_random INTEGER NOT NULL DEFAULT 0,"
    "  gap          INTEGER,"
    "  dt_ms        INTEGER,"
    "  a_count      INTEGER NOT NULL DEFAULT 0,"
    "  b_count      INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (mac_a, mac_b)"
    ");\n"

    "CREATE TABLE IF NOT EXISTS twin_episodes ("
    "  ssid               TEXT NOT NULL,"
    "  real_bssid         TEXT NOT NULL,"
    "  twin_bssid         TEXT NOT NULL,"
    "  enc                TEXT,"
    "  real_rssi          INTEGER,"
    "  twin_rssi          INTEGER,"
    "  rssi_swing_dbm     INTEGER,"
    "  attack_in_progress INTEGER NOT NULL DEFAULT 0,"
    "  attacker_oui       INTEGER NOT NULL DEFAULT 0,"
    "  hash_mismatch      INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (ssid, real_bssid, twin_bssid)"
    ");\n"

    TWIN_EVIDENCE_SNAPSHOTS_DDL

    /* Flagged entries only (#41): an unflagged scan_entry is one host
     * touching a couple of ports, which is ordinary traffic, and
     * persisting it would put the CDN false positives #41 removed
     * straight back into the durable record. */
    "CREATE TABLE IF NOT EXISTS scan_entries ("
    "  ip         TEXT PRIMARY KEY,"
    "  port_count INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS scan_entry_ports ("
    "  ip         TEXT NOT NULL,"
    "  port       INTEGER NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (ip, port)"
    ");\n"


    /* ── detector evidence (#30 / #31) ───────────────────── *
     *
     * karma_ap_t and rogue_radius_ap_t have no jsonl_emit_* at all —
     * they are TUI-only and vanish on exit. Their alerts fire, so the
     * *fact* that something was detected survives in `alerts`, but the
     * evidence that justified it (SSID/PNL overlap, IE uniformity, the
     * deauth chain, which EAP methods were offered, how many identities
     * leaked) does not. That is the difference between "sloth said this
     * AP was a Pineapple" and being able to show why.
     *
     * Both are bounded tiny — 64 + 32 rows — so this is close to free.
     *
     * MISSION §2: last_identity is a leaked EAP username, not a
     * secret. Same call cleartext_creds makes — the exposure fact and
     * the identifier, never the credential. */
    /* karma_candidates. `pnl_best` is the hits from the single
     * most-corroborating station — the measure that decides severity and
     * the KARMA_W_PNL_OVERLAP confidence weight (#90), as distinct from
     * `pnl_overlap`, which is the union across all nearby clients.
     *
     * It is a column because without it a stored `score` could not be
     * re-derived from its stored inputs, and provenance of evidence is
     * what #90 is about. Adding it cost a schema bump with no migration
     * path — src/db.c refuses a file whose schema_version differs — so
     * it was raised for an owner ruling rather than taken as a side
     * effect of a detection change. Ruled 2026-10-13: add it. */
    "CREATE TABLE IF NOT EXISTS karma_candidates ("
    "  bssid           TEXT PRIMARY KEY,"
    "  ssid_count      INTEGER NOT NULL DEFAULT 0,"
    "  pnl_overlap     INTEGER NOT NULL DEFAULT 0,"
    "  pnl_best        INTEGER NOT NULL DEFAULT 0,"
    "  pnl_jaccard_ppm INTEGER NOT NULL DEFAULT 0,"
    "  ie_uniform      INTEGER NOT NULL DEFAULT 0,"
    "  deauth_chain    INTEGER NOT NULL DEFAULT 0,"
    "  score           INTEGER NOT NULL DEFAULT 0,"
    "  top_ssid        TEXT,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"
    "CREATE TABLE IF NOT EXISTS rogue_radius ("
    "  bssid          TEXT PRIMARY KEY,"
    "  eap_types_seen INTEGER NOT NULL DEFAULT 0,"
    "  weak_method    INTEGER NOT NULL DEFAULT 0,"
    "  identity_leaks INTEGER NOT NULL DEFAULT 0,"
    "  last_identity  TEXT,"
    /* CVE-2023-52160 evidence (#65). The alert persists in `alerts`
     * either way; this is the per-AP counter behind it, so a later
     * reader can ask "how many clients accepted no server here" rather
     * than counting alert episodes. */
    "  nocert_sessions INTEGER NOT NULL DEFAULT 0,"
    "  nocert_no_hello INTEGER NOT NULL DEFAULT 0,"
    "  last_nocert_sta TEXT,"
    "  last_nocert_ts  INTEGER,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL"
    ");\n"

    /* ── passive sensor registry (#28) ───────────────────── */
    /* --gps (2026-10-27, src/position_track.h). Where the SENSOR was
     * when it heard a device: one row per sample, taken when the fix
     * moved gps.min_move_m or gps.sample_s passed. Not the device's
     * position - sloth has no bearing. rssi is the device's last Wi-Fi
     * signal in dBm, NULL when none. Observation tier. */
    /* The sample's time is `last_seen` so the retention sweep, which
     * ages every table by that column, covers both tables unchanged. */
    "CREATE TABLE IF NOT EXISTS device_positions ("
    "  mac       TEXT NOT NULL,"
    "  last_seen INTEGER NOT NULL,"
    "  lat   REAL NOT NULL,"
    "  lon   REAL NOT NULL,"
    "  acc_m REAL,"
    "  rssi  INTEGER,"
    "  PRIMARY KEY (mac, last_seen)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_device_positions_last_seen"
    " ON device_positions(last_seen);\n"
    /* The sensor's own track on the same sampling rule. */
    "CREATE TABLE IF NOT EXISTS sensor_positions ("
    "  last_seen INTEGER PRIMARY KEY,"
    "  lat     REAL NOT NULL,"
    "  lon     REAL NOT NULL,"
    "  alt_m   REAL,"
    "  acc_m   REAL,"
    "  loc_src TEXT NOT NULL,"
    "  sats    INTEGER,"
    "  hdop    REAL"
    ");\n"

    /* GNSS observation (2026-11-02, docs/wiki/gnss.md). The receiver's
     * own sky and clock, written on the same banded change-only rule as
     * the gnss_fix / gnss_sat JSONL records (src/gps.c
     * gps_gnss_*_sig), so the row rate is the record rate: a steady sky
     * is one row per 300 s heartbeat, a satellite crossing a band is one
     * row. Observation tier; `last_seen` keeps the retention sweep
     * unchanged. */
    "CREATE TABLE IF NOT EXISTS gnss_fixes ("
    "  last_seen INTEGER PRIMARY KEY,"
    "  src       TEXT NOT NULL,"
    "  mode      INTEGER NOT NULL,"
    "  status    INTEGER,"
    "  nsat      INTEGER,"
    "  usat      INTEGER,"
    "  hdop      REAL,"
    "  vdop      REAL,"
    "  pdop      REAL,"
    "  eph       REAL,"
    "  epv       REAL,"
    "  lat       REAL,"
    "  lon       REAL,"
    "  alt_m     REAL,"
    "  speed_mps REAL,"
    "  track_deg REAL,"
    "  time_off_ms INTEGER,"
    "  jam       INTEGER,"
    "  cn0_mean  REAL"
    ");\n"
    /* One row per satellite per change: the key is the pass's time and
     * the satellite's identity (PRN is the one member gpsd always
     * writes; gnssid is -1 from an NMEA-only gpsd). */
    "CREATE TABLE IF NOT EXISTS gnss_sightings ("
    "  last_seen INTEGER NOT NULL,"
    "  gnssid    INTEGER NOT NULL,"
    "  prn       INTEGER NOT NULL,"
    "  svid      INTEGER,"
    "  el        INTEGER,"
    "  az        INTEGER,"
    "  cn0       REAL,"
    "  used      INTEGER NOT NULL DEFAULT 0,"
    "  health    INTEGER,"
    "  PRIMARY KEY (last_seen, gnssid, prn)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_gnss_sightings_last_seen"
    " ON gnss_sightings(last_seen);\n"

    /* ADS-B (#26, schema v12, docs/wiki/adsb.md): what the --adsb
     * decoder listed. adsb_aircraft is the inventory, one row per
     * address ever seen (the entity tier); adsb_sightings one row per
     * meaningful change of an aircraft (the adsb_aircraft JSONL
     * record's rule: altitude band, position cell, squawk, emergency,
     * callsign, category, or the 300 s heartbeat), its track over time
     * (the observation tier). hex is sloth's own spelling: six
     * lower-case hex digits, `~`-prefixed for a non-ICAO address. */
    "CREATE TABLE IF NOT EXISTS adsb_aircraft ("
    "  hex            TEXT PRIMARY KEY,"
    "  non_icao       INTEGER NOT NULL DEFAULT 0,"
    "  first_seen     INTEGER NOT NULL,"
    "  last_seen      INTEGER NOT NULL,"
    "  visit_first    INTEGER NOT NULL,"
    "  visits         INTEGER NOT NULL DEFAULT 1,"
    "  sightings      INTEGER NOT NULL DEFAULT 1,"
    "  flight         TEXT,"
    "  squawk         TEXT,"
    "  category       TEXT,"
    "  source_type    TEXT,"
    "  emergency_seen INTEGER NOT NULL DEFAULT 0,"
    "  alt_min        INTEGER,"
    "  alt_max        INTEGER,"
    "  gs_max         REAL,"
    "  rssi_max       REAL,"
    "  messages       INTEGER,"
    "  pos_seen       INTEGER NOT NULL DEFAULT 0"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_adsb_aircraft_last_seen"
    " ON adsb_aircraft(last_seen);\n"
    "CREATE TABLE IF NOT EXISTS adsb_sightings ("
    "  last_seen  INTEGER NOT NULL,"
    "  hex        TEXT NOT NULL,"
    "  heard      INTEGER,"
    "  flight     TEXT,"
    "  squawk     TEXT,"
    "  emergency  TEXT,"
    "  category   TEXT,"
    "  on_ground  INTEGER NOT NULL DEFAULT 0,"
    "  alt_baro   INTEGER,"
    "  alt_geom   INTEGER,"
    "  alt_band   INTEGER,"
    "  gs         REAL,"
    "  track      REAL,"
    "  baro_rate  INTEGER,"
    "  lat        REAL,"
    "  lon        REAL,"
    "  rssi       REAL,"
    "  messages   INTEGER,"
    "  source_type TEXT,"
    "  PRIMARY KEY (last_seen, hex)"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_adsb_sightings_last_seen"
    " ON adsb_sightings(last_seen);\n"
    "CREATE INDEX IF NOT EXISTS idx_adsb_sightings_hex"
    " ON adsb_sightings(hex, last_seen);\n"

    /* APRS (schema v13, docs/wiki/aprs.md): what the --aprs Dire Wolf
     * log carried. aprs_stations is the inventory, one row per source
     * callsign ever heard (the entity tier): earliest first seen, latest
     * last seen (Dire Wolf's utime of the packet), visits (one more each
     * time sloth's own first_seen for the call moves: it expired and
     * came back), packets, the newest position, symbol, comment, status
     * and system it sent, whether any packet was heard direct, the best
     * audio level and the newest heard-via. aprs_packets is one row per
     * packet (the observation tier): no key of its own, since one
     * packet is often heard twice in a second, direct and through a
     * digipeater. Every text column is what a transmitter chose. */
    "CREATE TABLE IF NOT EXISTS aprs_stations ("
    "  call         TEXT PRIMARY KEY,"
    "  first_seen   INTEGER NOT NULL,"
    "  last_seen    INTEGER NOT NULL,"
    "  visit_first  INTEGER NOT NULL,"
    "  visits       INTEGER NOT NULL DEFAULT 1,"
    "  packets      INTEGER NOT NULL DEFAULT 1,"
    "  via          TEXT,"
    "  heard_direct INTEGER NOT NULL DEFAULT 0,"
    "  best_level   INTEGER,"
    "  dti          TEXT,"
    "  symbol       TEXT,"
    "  lat          REAL,"
    "  lon          REAL,"
    "  pos_ts       INTEGER,"
    "  comment      TEXT,"
    "  status       TEXT,"
    "  system       TEXT,"
    /* v24 (#254 slice 4): */
    "  is_igate     INTEGER NOT NULL DEFAULT 0,"
    "  messages     INTEGER NOT NULL DEFAULT 0"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_aprs_stations_last_seen"
    " ON aprs_stations(last_seen);\n"
    "CREATE TABLE IF NOT EXISTS aprs_packets ("
    "  last_seen  INTEGER NOT NULL,"
    "  source     TEXT NOT NULL,"
    "  heard      TEXT,"
    "  dti        TEXT,"
    "  name       TEXT,"
    "  symbol     TEXT,"
    "  lat        REAL,"
    "  lon        REAL,"
    "  speed_kt   REAL,"
    "  course     REAL,"
    "  alt_m      REAL,"
    "  level      INTEGER,"
    "  status     TEXT,"
    "  comment    TEXT,"
    /* v24 (#254 slice 4): the AGW path's own fields (docs/wiki/aprs.md).
     * wx_has is the APRS_WX_* bitmask (src/aprs_ax25.h); a wx_* value
     * column is meaningful only when its bit is set, else NULL. */
    "  tocall           TEXT,"
    "  path             TEXT,"
    "  is_igate         INTEGER NOT NULL DEFAULT 0,"
    "  msg_kind         INTEGER NOT NULL DEFAULT 0,"
    "  msg_addressee    TEXT,"
    "  wx_has           INTEGER NOT NULL DEFAULT 0,"
    "  wx_wind_dir_deg  INTEGER,"
    "  wx_wind_mph      INTEGER,"
    "  wx_gust_mph      INTEGER,"
    "  wx_temp_f        INTEGER,"
    "  wx_rain_1h_cin   INTEGER,"
    "  wx_rain_24h_cin  INTEGER,"
    "  wx_rain_mid_cin  INTEGER,"
    "  wx_humidity_pct  INTEGER,"
    "  wx_pressure_dmbar INTEGER,"
    "  wx_luminosity_wm2 INTEGER"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_aprs_packets_last_seen"
    " ON aprs_packets(last_seen);\n"
    "CREATE INDEX IF NOT EXISTS idx_aprs_packets_source"
    " ON aprs_packets(source, last_seen);\n"

    /* Victron (schema v15, docs/wiki/victron.md): what --victron read
     * from sloth-va's file. victron_devices is the inventory, one row
     * per device address (the entity tier): the owner's serial and
     * sloth-va's model name when known, the newest Instant Readout
     * record type, GATT session outcome and that session's service
     * list, when each path last delivered, and sloth's own counts since
     * it started. victron_readings is one row per write of a device's
     * values (the observation tier), at most one a DB_VICTRON_MIN_S per
     * device: the latest of each allow-listed value as sloth's table
     * held it (sticky, so a value a record did not carry is the last one
     * that did), NULL never heard, and `src` the path the newest values
     * came from. No column holds a PIN, a key or the device's own name. */
    "CREATE TABLE IF NOT EXISTS victron_devices ("
    "  mac          TEXT PRIMARY KEY,"
    "  first_seen   INTEGER NOT NULL,"
    "  last_seen    INTEGER NOT NULL,"
    "  serial       TEXT,"
    "  model        TEXT,"
    "  record       TEXT,"
    "  session      TEXT,"
    "  services     TEXT,"
    "  last_readout INTEGER,"
    "  last_gatt    INTEGER,"
    "  readings     INTEGER NOT NULL DEFAULT 0,"
    "  sessions     INTEGER NOT NULL DEFAULT 0,"
    "  rssi         INTEGER"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_victron_devices_last_seen"
    " ON victron_devices(last_seen);\n"
    "CREATE TABLE IF NOT EXISTS victron_readings ("
    "  last_seen     INTEGER NOT NULL,"
    "  mac           TEXT NOT NULL,"
    "  src           TEXT NOT NULL,"
    "  rssi          INTEGER,"
    "  voltage_v     REAL,"
    "  aux_voltage_v REAL,"
    "  mid_voltage_v REAL,"
    "  input_v       REAL,"
    "  output_v      REAL,"
    "  current_a     REAL,"
    "  power_w       REAL,"
    "  consumed_ah   REAL,"
    "  soc_pct       REAL,"
    "  ttg_min       REAL,"
    "  temperature_c REAL,"
    "  alarm_reason  INTEGER,"
    "  aux_input     INTEGER,"
    "  device_state  INTEGER,"
    "  charger_error INTEGER,"
    "  off_reason    INTEGER,"
    "  ac_voltage_v  REAL,"
    "  ac_current_a  REAL,"
    "  ac_apparent_va REAL"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_victron_readings_last_seen"
    " ON victron_readings(last_seen);\n"
    "CREATE INDEX IF NOT EXISTS idx_victron_readings_mac"
    " ON victron_readings(mac, last_seen);\n"

    "CREATE TABLE IF NOT EXISTS sensors ("
    "  kind       INTEGER NOT NULL,"
    "  iface      TEXT NOT NULL,"
    "  name       TEXT,"
    "  state      INTEGER NOT NULL DEFAULT 0,"
    "  observed   INTEGER NOT NULL DEFAULT 0,"
    "  first_seen INTEGER NOT NULL,"
    "  last_seen  INTEGER NOT NULL,"
    "  PRIMARY KEY (kind, iface)"
    ");\n"

    RANDOM_DEVICES_DAILY_DDL

    COVERAGE_INTERVALS_DDL
    QUESTION_STATUS_DDL
    PROBE_HISTORY_DDL
    DRONES_DDL
    EAP_BASELINE_DDL
    VDL2_STATIONS_DDL;

/* Applied before the version check — see db.h. */
static const char META_SQL[] =
    "CREATE TABLE IF NOT EXISTS meta ("
    "  key   TEXT PRIMARY KEY,"
    "  value TEXT NOT NULL"
    ");\n";

/* v1 -> v2 (#53 retroactive): probe_clients gained `presence` (the
 * presence_class_t verdict) without a bump at the time, so a v1 file
 * failed at schema application with a confusing SQL error. Additive: a
 * v1 row's presence reads 0 (unknown), same as a fresh row would before
 * its first classification. */
static const char MIGRATE_V1_SQL[] =
    "ALTER TABLE probe_clients ADD COLUMN presence INTEGER NOT NULL"
    " DEFAULT 0;\n";

/* v2 -> v3 (#60 slice 5a): no ALTER statement. assoc_reqs is a new
 * table — CREATE TABLE IF NOT EXISTS below creates it regardless of the
 * file's stamped version, so there is nothing here to add a column to.
 * The step exists only to advance the stamp past the historical bump;
 * see the comment on btm_requests above and METRICS.md row 60e. */
static const char MIGRATE_V2_SQL[] = "";

/* v3 -> v4 (#60/#62/#65, batched — METRICS.md row "v4"/03f977d): four
 * columns across three tables, deferred and taken together rather than
 * as three separate breaks. Additive only, same as every step here. */
static const char MIGRATE_V3_SQL[] =
    "ALTER TABLE pnl_clients ADD COLUMN phy_confirmed INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE beacon_aps ADD COLUMN downgrade_flags INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE beacon_aps ADD COLUMN akm_bits INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE rogue_radius ADD COLUMN nocert_sessions INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE rogue_radius ADD COLUMN nocert_no_hello INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE rogue_radius ADD COLUMN last_nocert_sta TEXT;\n"
    "ALTER TABLE rogue_radius ADD COLUMN last_nocert_ts INTEGER;\n";

/* v4 -> v5 (#90): karma_candidates gained `pnl_best` so a stored score
 * can be re-derived from its stored inputs. */
static const char MIGRATE_V4_SQL[] =
    "ALTER TABLE karma_candidates ADD COLUMN pnl_best INTEGER NOT NULL"
    " DEFAULT 0;\n";

/* v5 -> v6 (#106 round 2): the one migration, and additive only. Each
 * statement appends a column with a default; none rewrites a value
 * already in the file, so a v5 forensic record reads the same after it
 * as before. A NOT NULL column needs its DEFAULT here for ALTER TABLE to
 * accept it on a table that already has rows. Run inside one
 * transaction by db.c, with the version stamp, so a file is never left
 * half-migrated. */
static const char MIGRATE_V5_SQL[] =
    "ALTER TABLE devices ADD COLUMN device_class  INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE devices ADD COLUMN camera_vendor TEXT;\n"
    "ALTER TABLE devices ADD COLUMN camera_model  TEXT;\n"
    "ALTER TABLE devices ADD COLUMN setup_mode    INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE devices ADD COLUMN cam_signals   INTEGER NOT NULL DEFAULT 0;\n";

/* v6 -> v7 (#155): the camera classifier's score, evidence and veto
 * masks, its conflict flag, and the DHCP options 55 / 60 display
 * fields. Additive only, as v5 -> v6: every value a v6 file holds
 * reads the same after it. A v6 row's device_class was 0..2 and stays
 * so; 3 only appears in rows this build writes. */
static const char MIGRATE_V6_SQL[] =
    "ALTER TABLE devices ADD COLUMN cam_score     INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE devices ADD COLUMN cam_evidence  INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE devices ADD COLUMN cam_vetoes    INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE devices ADD COLUMN cam_conflict  INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE devices ADD COLUMN dhcp_prl      TEXT;\n"
    "ALTER TABLE devices ADD COLUMN dhcp_vci      TEXT;\n";

/* v7 -> v8 (#170): the alerts table gains the per-finding reopen
 * counter, the incident join and the incident's start. Additive only:
 * a v7 row keeps every value it holds, including the duplicate rows
 * the pre-#170 engine wrote (one per evict-and-refire); folding those
 * is the opt-in offline copy `--db-compact-alerts`, never this step. A
 * v7 row reads as reopens 0, no incident, incident_count 0 and no
 * incident_first_seen (a reader falls back to first_seen, which on a
 * v7 row WAS the incident's start) - the first v8 write to it is then
 * a new incident on an old finding, which it is. */
static const char MIGRATE_V7_SQL[] =
    "ALTER TABLE alerts ADD COLUMN reopens        INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE alerts ADD COLUMN incident_id    TEXT;\n"
    "ALTER TABLE alerts ADD COLUMN incident_count INTEGER NOT NULL DEFAULT 0;\n"
    "ALTER TABLE alerts ADD COLUMN incident_first_seen INTEGER;\n";

/* v8 -> v9 (2026-10-27): the alerts table gains the location stamp.
 * Additive only, every column nullable with no default: a v8 row reads
 * as unstamped, which it was. */
static const char MIGRATE_V8_SQL[] =
    "ALTER TABLE alerts ADD COLUMN lat     REAL;\n"
    "ALTER TABLE alerts ADD COLUMN lon     REAL;\n"
    "ALTER TABLE alerts ADD COLUMN alt_m   REAL;\n"
    "ALTER TABLE alerts ADD COLUMN acc_m   REAL;\n"
    "ALTER TABLE alerts ADD COLUMN loc_src TEXT;\n"
    "ALTER TABLE alerts ADD COLUMN loc_ts  INTEGER;\n";

/* v9 -> v10 (2026-11-02): no ALTER. gnss_fixes and gnss_sightings are
 * new tables on the unconditional schema; the step is the stamp. */
static const char MIGRATE_V9_SQL[] = "";

/* v10 -> v11 (#175): no ALTER. alert_incidents is a new table on the
 * unconditional schema, so the step is the stamp, as v9 -> v10 was. No
 * row is written into it from the alerts table: a v10 row's sev is the
 * peak and its count the sum over every incident it absorbed, which no
 * single incident had, so a backfilled row would record figures that
 * were never observed. The first v11 tick writes the incidents open
 * then; a key with no incident rows is read from its alerts row, as
 * before (docs/wiki/sqlite-schema.md). */
static const char MIGRATE_V10_SQL[] = "";

/* v11 -> v12 (#26, 2026-11-05): no ALTER. adsb_aircraft and
 * adsb_sightings are new tables on the unconditional schema; the step
 * is the stamp, as v10 -> v11 was. Nothing is backfilled: no earlier
 * file recorded an aircraft. */
static const char MIGRATE_V11_SQL[] = "";

/* v12 -> v13 (2026-11-05): no ALTER. aprs_stations and aprs_packets
 * are new tables on the unconditional schema; the step is the stamp,
 * as v11 -> v12 was. Nothing is backfilled: no earlier file recorded a
 * packet. */
static const char MIGRATE_V12_SQL[] = "";

/* v13 -> v14 (#207 slice 1): beacon_aps gains operating_width, the
 * sloth_ch_width_t column that lets a reader draw a BSS's occupied
 * bandwidth instead of assuming 20 MHz. Additive, default 0 (unknown):
 * an older row simply has no width yet, which is the honest state for
 * a BSS this build never re-heard a beacon from. */
static const char MIGRATE_V13_SQL[] =
    "ALTER TABLE beacon_aps ADD COLUMN operating_width INTEGER NOT NULL"
    " DEFAULT 0;\n";

/* Victron (schema v15; the three ac_* names v16): the victron_readings
 * value columns in the order db.c's write_victron() binds them from ?5
 * (its INSERT's column list; the table itself holds the v16 columns
 * last, where ALTER put them); each is the value of
 * that name on sloth's allow-list (src/victron.c VALS[];
 * tests/test_db.c holds the two equal). From DB_VICTRON_FIRST_ENUM on
 * they are enumerations, stored as integers. slothweb's history route
 * reads the same list, so a column it names is one sloth writes. */
static const char *const VICTRON_COLS[] = {
    "voltage_v", "aux_voltage_v", "mid_voltage_v", "input_v", "output_v",
    "current_a", "power_w", "consumed_ah", "soc_pct", "ttg_min",
    "temperature_c", "ac_voltage_v", "ac_current_a", "ac_apparent_va",
    "alarm_reason", "aux_input", "device_state", "charger_error",
    "off_reason",
};

const char *db_victron_col(int i) {
    int n = (int)(sizeof(VICTRON_COLS) / sizeof(VICTRON_COLS[0]));
    return i >= 0 && i < n ? VICTRON_COLS[i] : NULL;
}

/* v14 -> v15 (2026-11-15, docs/wiki/victron.md): no ALTER.
 * victron_devices and victron_readings are new tables on the
 * unconditional schema; the step is the stamp, as v12 -> v13 was.
 * Nothing is backfilled: no earlier file recorded a Victron reading. */
static const char MIGRATE_V14_SQL[] = "";

/* v15 -> v16 (2026-11-16, docs/wiki/victron.md): the inverter record's
 * AC output. Three nullable columns on victron_readings; an existing
 * row has none of them, which is what it recorded. */
static const char MIGRATE_V15_SQL[] =
    "ALTER TABLE victron_readings ADD COLUMN ac_voltage_v REAL;\n"
    "ALTER TABLE victron_readings ADD COLUMN ac_current_a REAL;\n"
    "ALTER TABLE victron_readings ADD COLUMN ac_apparent_va REAL;\n";

/* v16 -> v17 (#239, 2026-11-20): random_devices_daily, the rollup the
 * random-address purge counts into. Created here rather than left to
 * the unconditional schema alone, so the table and the stamp land in
 * the step's one transaction. Nothing is backfilled: no earlier build
 * purged a row, so there is nothing to count. */
static const char MIGRATE_V16_SQL[] = RANDOM_DEVICES_DAILY_DDL;

/* v17 -> v18 (#242 item 2, 2026-11-23): coverage_intervals, the
 * per-minute coverage record. Created here, with its index, so the
 * table and the stamp land in the step's one transaction. Nothing is
 * backfilled: no earlier build measured an interval. */
static const char MIGRATE_V17_SQL[] = COVERAGE_INTERVALS_DDL;

/* v18 -> v19 (#246, 2026-11-23): the quality fields of each incident,
 * five nullable columns on alert_incidents. An existing row keeps NULL
 * in all five: it was written before anything assessed it, which is
 * what NULL says. Nothing is backfilled. */
static const char MIGRATE_V18_SQL[] =
    "ALTER TABLE alert_incidents ADD COLUMN complete TEXT;\n"
    "ALTER TABLE alert_incidents ADD COLUMN complete_why TEXT;\n"
    "ALTER TABLE alert_incidents ADD COLUMN latency_ms INTEGER;\n"
    "ALTER TABLE alert_incidents ADD COLUMN corroboration INTEGER;\n"
    "ALTER TABLE alert_incidents ADD COLUMN src_state TEXT;\n";

/* v19 -> v20 (#228 step 5, 2026-11-26): twin_evidence_snapshots, the
 * per-pair evidence vector a future training pass reads. Created here,
 * with its index, so the table and the stamp land in the step's one
 * transaction. Nothing is backfilled: no earlier build recorded one. */
static const char MIGRATE_V19_SQL[] = TWIN_EVIDENCE_SNAPSHOTS_DDL;

/* v20 -> v21 (#245, 2026-11-25): the finding lifecycle, four nullable
 * columns on alert_incidents. An existing row keeps NULL in all four:
 * it was written before any incident had a state. Nothing is
 * backfilled. */
static const char MIGRATE_V20_SQL[] =
    "ALTER TABLE alert_incidents ADD COLUMN state TEXT;\n"
    "ALTER TABLE alert_incidents ADD COLUMN prelim_at INTEGER;\n"
    "ALTER TABLE alert_incidents ADD COLUMN confirmed_at INTEGER;\n"
    "ALTER TABLE alert_incidents ADD COLUMN withdraw_why TEXT;\n";

/* v21 -> v22 (#244, 2026-11-25): question_status, a new table and its
 * indexes. No existing table or value changes. */
static const char MIGRATE_V21_SQL[] = QUESTION_STATUS_DDL;

/* v22 -> v23 (2026-11-27): probe_history, a new table and its indexes.
 * No existing table or value changes. */
static const char MIGRATE_V22_SQL[] = PROBE_HISTORY_DDL;

/* v23 -> v24 (#254 slice 4, 2026-12-09): the AGW path's own fields.
 * Both tables already exist from v13 onward, so (unlike v12 -> v13)
 * this is a real ALTER step, not a stamp. Additive only: an existing
 * aprs_stations row reads is_igate 0 and messages 0 (neither was
 * tracked before); an existing aprs_packets row reads tocall, path and
 * msg_addressee NULL, is_igate 0, msg_kind 0 and wx_has 0 - every one
 * of which is honest, since the CSV path this row came from never had
 * any of them. */
static const char MIGRATE_V23_SQL[] =
    "ALTER TABLE aprs_stations ADD COLUMN is_igate INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE aprs_stations ADD COLUMN messages INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE aprs_packets ADD COLUMN tocall TEXT;\n"
    "ALTER TABLE aprs_packets ADD COLUMN path TEXT;\n"
    "ALTER TABLE aprs_packets ADD COLUMN is_igate INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE aprs_packets ADD COLUMN msg_kind INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE aprs_packets ADD COLUMN msg_addressee TEXT;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_has INTEGER NOT NULL"
    " DEFAULT 0;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_wind_dir_deg INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_wind_mph INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_gust_mph INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_temp_f INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_rain_1h_cin INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_rain_24h_cin INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_rain_mid_cin INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_humidity_pct INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_pressure_dmbar INTEGER;\n"
    "ALTER TABLE aprs_packets ADD COLUMN wx_luminosity_wm2 INTEGER;\n";

/* v24 -> v25 (#256, 2026-12-14): site epochs. `sites` and
 * `device_sites` are created (the same DDL the unconditional schema
 * carries) and sessions, alerts and alert_incidents gain `site_id`.
 * Additive only: every existing row reads site_id NULL, which is what
 * it recorded, since nothing knew a site before. No site is made here:
 * the first session of the upgraded build opens one, and the operator
 * places the history with --site-epoch. The three ALTERs are not in
 * this text: db.c runs one for each of the three tables the file has
 * (migrate_sited()), because a file from before alert_incidents has
 * two of them and the all-or-nothing table guard would skip all three. */
static const char MIGRATE_V24_SQL[] = SITES_DDL;

/* v25 -> v26 (#265 slice 3, 2026-12-15): drones and drone_track, two
 * new tables and their indexes. No existing table or value changes. */
static const char MIGRATE_V25_SQL[] = DRONES_DDL;

/* v26 -> v27 (#273 week 2, 2026-12-17): eap_baseline and its three
 * child tables, created (the same DDL the unconditional schema
 * carries). No existing table or value changes, and nothing is wired
 * to read or write these yet outside tests. */
static const char MIGRATE_V26_SQL[] = EAP_BASELINE_DDL;

/* v27 -> v28 (#301 slice 2, 2026-12-31): vdl2_stations and its index,
 * created (the same DDL the unconditional schema carries). No existing
 * table or value changes. */
static const char MIGRATE_V27_SQL[] = VDL2_STATIONS_DDL;

const char *db_schema_sql(void)        { return SCHEMA_SQL; }
const char *db_schema_meta_sql(void)   { return META_SQL; }
int db_schema_version(void)            { return DB_SCHEMA_VERSION; }
const char *db_schema_migrate_v1_sql(void) { return MIGRATE_V1_SQL; }
const char *db_schema_migrate_v2_sql(void) { return MIGRATE_V2_SQL; }
const char *db_schema_migrate_v3_sql(void) { return MIGRATE_V3_SQL; }
const char *db_schema_migrate_v4_sql(void) { return MIGRATE_V4_SQL; }
const char *db_schema_migrate_v5_sql(void) { return MIGRATE_V5_SQL; }
const char *db_schema_migrate_v6_sql(void) { return MIGRATE_V6_SQL; }
const char *db_schema_migrate_v7_sql(void) { return MIGRATE_V7_SQL; }
const char *db_schema_migrate_v8_sql(void) { return MIGRATE_V8_SQL; }
const char *db_schema_migrate_v9_sql(void) { return MIGRATE_V9_SQL; }
const char *db_schema_migrate_v10_sql(void) { return MIGRATE_V10_SQL; }
const char *db_schema_migrate_v11_sql(void) { return MIGRATE_V11_SQL; }
const char *db_schema_migrate_v12_sql(void) { return MIGRATE_V12_SQL; }
const char *db_schema_migrate_v13_sql(void) { return MIGRATE_V13_SQL; }
const char *db_schema_migrate_v14_sql(void) { return MIGRATE_V14_SQL; }
const char *db_schema_migrate_v15_sql(void) { return MIGRATE_V15_SQL; }
const char *db_schema_migrate_v16_sql(void) { return MIGRATE_V16_SQL; }
const char *db_schema_migrate_v17_sql(void) { return MIGRATE_V17_SQL; }
const char *db_schema_migrate_v18_sql(void) { return MIGRATE_V18_SQL; }
const char *db_schema_migrate_v19_sql(void) { return MIGRATE_V19_SQL; }
const char *db_schema_migrate_v20_sql(void) { return MIGRATE_V20_SQL; }
const char *db_schema_migrate_v21_sql(void) { return MIGRATE_V21_SQL; }
const char *db_schema_migrate_v22_sql(void) { return MIGRATE_V22_SQL; }
const char *db_schema_migrate_v23_sql(void) { return MIGRATE_V23_SQL; }
const char *db_schema_migrate_v24_sql(void) { return MIGRATE_V24_SQL; }
const char *db_schema_migrate_v25_sql(void) { return MIGRATE_V25_SQL; }
const char *db_schema_migrate_v26_sql(void) { return MIGRATE_V26_SQL; }
const char *db_schema_migrate_v27_sql(void) { return MIGRATE_V27_SQL; }

/* --print-schema (#185 item 4). The statements a new file gets, in the
 * order db_open() applies them, then the version row check_version()
 * writes into it - so loading this text into an empty database gives
 * the tables, indexes and meta row the daemon would have created. The
 * PRAGMAs db_open() also runs (auto_vacuum, WAL, synchronous,
 * foreign_keys) are storage settings, not schema, and are named in the
 * header comment rather than emitted. Compiled unconditionally with the
 * rest of this file, so a WITH_SQLITE=0 build prints the same text: the
 * DDL is the contract whether or not this build can write it. */
int db_schema_print(FILE *out) {
    fprintf(out,
            "-- sloth database schema, DB_SCHEMA_VERSION %d (src/db_schema.c).\n"
            "-- The same DDL creates a new sloth-wifi --db and sloth-rf --db.\n"
            "-- A file a daemon migrated from an older version has the same\n"
            "-- columns, but ALTER TABLE ADD COLUMN appends them, so their\n"
            "-- order and sqlite_master's text differ: name columns, never\n"
            "-- read them by position or compare the CREATE text.\n"
            "-- A daemon also runs PRAGMA auto_vacuum=INCREMENTAL,\n"
            "-- journal_mode=WAL, synchronous=NORMAL and foreign_keys=ON on\n"
            "-- the files it opens; those are storage settings, not schema.\n",
            DB_SCHEMA_VERSION);
    fputs(SCHEMA_SQL, out);
    fprintf(out, "INSERT INTO meta (key,value) VALUES ('schema_version','%d');\n",
            DB_SCHEMA_VERSION);
    return ferror(out) ? -1 : 0;
}
