/* Embedded SQLite sink — issue #42.
 *
 * The JSONL log is the *wire format* (a contract other tools consume);
 * this is the *retained artifact*. A run with `-o` writes ~38 GB/day
 * because snapshot rows re-serialise every poll; the same information
 * as durable state is 15-350 MB, because sloth's cardinality is bounded
 * by construction — every entity table in sloth.h is a fixed array.
 *
 * Design constraints, all load-bearing:
 *
 *  - **Reads sloth_state_t directly, never the jsonl emitters.** Every
 *    jsonl_emit_* opens with any_sink(), which is false when neither -o
 *    nor --data-socket is active, so a --db-only run would silently
 *    write an empty database. Routing through jsonl_changed() would
 *    also make last_seen lag by up to the 300 s heartbeat and couple
 *    durable state to a wire-format optimisation.
 *
 *  - **Fail-open, always.** Any SQLite error disables further writes
 *    and reports once. A database problem must never kill a capture —
 *    the operator loses persistence, not visibility.
 *
 *  - **No query surface.** MISSION §4 rules out remote control. This is
 *    a local file sink; it is never exposed over the data socket and
 *    gets no RPC. Operators query with the sqlite3 CLI.
 *
 *  - **Schema-level MISSION §2 guardrails.** No password column on
 *    credential exposures; no PMKID / nonce / MIC columns on EAPOL.
 *    Crackable material stays in the --eapol-dir file the operator
 *    explicitly asked for rather than accumulating in a long-lived
 *    general-purpose DB. Enforced by tests, not just convention. */

#ifndef SLOTH_DB_H
#define SLOTH_DB_H

#include <stdio.h>

#include "sloth.h"

/* Schema version stamped into the meta table. db_open() refuses a file
 * whose version differs from this build.
 *
 * Bump this whenever an EXISTING table changes shape. Adding a whole
 * new table is safe without a bump — the schema runs
 * CREATE TABLE IF NOT EXISTS on every open, so an older file simply
 * gains it. Adding a *column* to an existing table is NOT safe that
 * way, because CREATE TABLE IF NOT EXISTS is a no-op on a table that
 * already exists and the new column never appears.
 *
 * v2: probe_clients.presence (#53) was added without a bump, so a v1
 * file fails at schema application with a confusing SQL error instead
 * of the clear version message. Bumped retroactively; v1 files are
 * refused with an explanation. */
/* Bumped to 5 on 2026-10-13: karma_candidates gained `pnl_best` so a
 * stored score can be re-derived from its stored inputs (#90).
 *
 * Bumped to 6 on 2026-10-20: devices gained the camera identity columns
 * (#106 round 2, ordered by the issue's 2026-10-19 plan).
 *
 * Migration path, by design (owner ruling 2026-10-21, replacing the
 * earlier "no migration path by design"): every schema bump ships its
 * migration from the previous version in the same change, and the steps
 * chain, so a file of any supported age is brought forward one version
 * at a time inside db_open(). A migration preserves forensic values: it
 * adds columns or tables with defaults, and where a change would alter
 * the meaning of stored data it keeps the old column or table and adds
 * the new one beside it - it never rewrites a recorded value in place.
 * Each step runs in one BEGIN IMMEDIATE transaction and is tested on a
 * file built at the previous version, including the failure case that
 * leaves the file unchanged. Only a file from a NEWER build is refused.
 *
 * Bumped to 7 on 2026-10-21: devices gained the #155 camera classifier
 * columns (cam_score, cam_evidence, cam_vetoes, cam_conflict) and the
 * DHCP options 55 / 60 display fields, with the v6 -> v7 step in the
 * same change.
 *
 * The chain now runs the full v1 -> v7 (#154, #145), so any file this
 * build has ever written opens and migrates. v1 -> v2 (#53 retroactive)
 * adds probe_clients.presence. v2 -> v3 (#60 slice 5a) adds no column at
 * all: assoc_reqs is a new table, and the unconditional schema below
 * creates it on any version via CREATE TABLE IF NOT EXISTS, so that step
 * only advances the stamp — METRICS.md row 60e shows the historical bump
 * was taken for a table that needed none, which is why it has no SQL
 * here. v3 -> v4 (#60/#62/#65, batched) adds pnl_clients.phy_confirmed,
 * beacon_aps.downgrade_flags/akm_bits and four rogue_radius nocert_*
 * columns. v4 -> v5 (#90) adds karma_candidates.pnl_best.
 *
 * Bumped to 8 on 2026-10-26: alerts gained reopens, incident_id,
 * incident_count and incident_first_seen (#170), the row becoming one
 * per finding rather than one per incident. The v7 -> v8 step adds the
 * four columns and touches no row; the duplicates an older build wrote stay until the
 * operator runs --db-compact-alerts on a copy. */
/* Bumped to 9 on 2026-10-27 (--location / --gps): alerts gained the
 * location stamp (lat, lon, alt_m, acc_m, loc_src, loc_ts), all
 * nullable, NULL meaning "not stamped". The v8 -> v9 step adds the six
 * columns and touches no row. device_positions and sensor_positions
 * are new tables and ride the unconditional schema. */
/* Bumped to 10 on 2026-11-02 (GNSS observation, docs/wiki/gnss.md):
 * gnss_fixes and gnss_sightings are new tables and ride the
 * unconditional schema; the v9 -> v10 step is a stamp alone, as
 * v2 -> v3 was. No existing table or value changes. */
/* Bumped to 11 on 2026-11-03 (#175): alert_incidents is a new table,
 * one row per incident beside the per-finding alerts row, and rides the
 * unconditional schema; the v10 -> v11 step is a stamp alone. The
 * alerts table is unchanged. */
/* Bumped to 12 on 2026-11-05 (#26, docs/wiki/adsb.md): adsb_aircraft
 * and adsb_sightings are new tables and ride the unconditional schema;
 * the v11 -> v12 step is a stamp alone. No existing table changes. */
/* Bumped to 13 on 2026-11-05 (docs/wiki/aprs.md): aprs_stations and
 * aprs_packets are new tables and ride the unconditional schema; the
 * v12 -> v13 step is a stamp alone. No existing table changes. */
/* Bumped to 14 on 2026-11-15 (#207 slice 1): beacon_aps gains
 * operating_width (sloth_ch_width_t: 0 unknown, else MHz, 8080 for
 * 80+80), so a reader can draw a BSS's occupied bandwidth instead of
 * assuming 20 MHz. The v13 -> v14 step is a single ALTER TABLE ADD
 * COLUMN, default 0. No existing column or value changes. */
/* Bumped to 15 on 2026-11-15 (docs/wiki/victron.md): victron_devices
 * and victron_readings are new tables and ride the unconditional
 * schema; the v14 -> v15 step is a stamp alone. No existing table
 * changes. */
/* Bumped to 16 on 2026-11-16 (docs/wiki/victron.md): victron_readings
 * gains ac_voltage_v, ac_current_a and ac_apparent_va, the inverter
 * record's AC output. The v15 -> v16 step is three ALTER TABLE ADD
 * COLUMN, all nullable. No existing column or value changes. */
/* Bumped to 17 on 2026-11-20 (#239, owner ruling of that day):
 * random_devices_daily is a new table, the count per UTC day and
 * `sources` of the random addresses the retention step purges from
 * `devices`. The v16 -> v17 step creates it (CREATE TABLE IF NOT
 * EXISTS, the same DDL the unconditional schema carries) with the
 * stamp in one transaction. No existing table or value changes. */
/* Bumped to 18 on 2026-11-23 (#242 item 2): coverage_intervals is a
 * new table, one row per minute of what the monitor radios did (time
 * by channel and band, frames by class, capture drops, the sources at
 * the interval's end; src/cov_interval.h), on the observation tier.
 * The v17 -> v18 step creates it and its index (the same DDL the
 * unconditional schema carries) with the stamp in one transaction. No
 * existing table or value changes. */
/* Bumped to 19 on 2026-11-23 (#246): alert_incidents gains the quality
 * fields of each incident (src/alert_quality.h): complete,
 * complete_why, latency_ms, corroboration and src_state. The v18 -> v19
 * step is five ALTER TABLE ADD COLUMN, all nullable: an incident an
 * earlier build recorded was not assessed, and NULL says so. No
 * existing column or value changes. */
/* Bumped to 20 on 2026-11-26 (#228 step 5, owner ruling 2026-11-25):
 * twin_evidence_snapshots, one row per EVIL_TWIN candidate pair holding
 * the evidence vector behind its confidence. The v19 -> v20 step is
 * CREATE TABLE IF NOT EXISTS and its index, the same DDL the
 * unconditional schema carries: a new table, no existing table or
 * value changes. */
/* Bumped to 21 (#245, built 2026-11-25 as v20, renumbered when rebased
 * over #228's v20 on 2026-11-27): alert_incidents gains the finding
 * lifecycle (src/alert_lifecycle.h): state, prelim_at, confirmed_at and
 * withdraw_why, and a preliminary or withdrawn incident is now a row
 * (it is still not an `alerts` row: that table holds findings). The
 * v20 -> v21 step is four ALTER TABLE ADD COLUMN, all nullable. No
 * existing column or value changes. */
/* Bumped to 22 (#244, built 2026-11-25 as v21, renumbered 2026-11-27): question_status is a new table,
 * one row each time a site question's answer changes in the daemon
 * (src/questions_live.h), on the observation tier. The v21 -> v22 step
 * creates it and its indexes (the same DDL the unconditional schema
 * carries) with the stamp in one transaction. No existing table or
 * value changes. */
/* Bumped to 23 on 2026-11-27 (owner request, the Probes tab's
 * waterfall): probe_history is a new table, directed probe requests
 * counted per (MAC, SSID, 10-minute bucket) (src/probe_hist.h), on the
 * observation tier. The v22 -> v23 step creates it and its indexes (the
 * same DDL the unconditional schema carries) with the stamp in one
 * transaction. No existing table or value changes. */
/* Bumped to 24 (#254 slice 4): the fields the --aprs-agw path reads off
 * the AX.25 frame that Dire Wolf's -L CSV log never carried (the
 * sloth-mesh#15 gap this issue was filed to close). aprs_stations gains
 * is_igate and messages; aprs_packets gains tocall, path, is_igate,
 * msg_kind, msg_addressee and the ten wx_* weather columns. Additive
 * only: a v23 row reads every new column at its default (0/NULL),
 * which is what it recorded - nothing decoded any of this before. */
/* Bumped to 25 (#256, owner rulings 2026-11-28): site epochs. New
 * tables `sites` and `device_sites`; sessions, alerts and
 * alert_incidents gain `site_id`. Additive only: a v24 row reads
 * site_id NULL (no site was known), and the step makes no site. */
/* Bumped to 26 (#265 slice 3, owner ruling 2026-12-15 "Store it, never
 * share"): drones and drone_track are new tables, the Remote ID
 * transmitters sloth-wifi heard and their paths, on the observation
 * tier (src/db_schema.c, DRONES_DDL). The v25 -> v26 step creates them
 * and their indexes with the stamp in one transaction. No existing
 * table or value changes. */
/* Bumped to 27 on 2026-12-17 (#273 week 2): eap_baseline and its three
 * child tables (eap_baseline_certs, eap_baseline_san,
 * eap_baseline_bssid_allow) are new tables, the operator's per-SSID
 * EAP/802.1X reference (expected server cert, SAN names, outer-identity
 * policy, an optional BSSID allow-list) — src/db_schema.c,
 * EAP_BASELINE_DDL. Outside every retention tier, same reasoning as
 * `sites`: operator-authored reference data, never aged out and never
 * written by db_tick(). The v26 -> v27 step creates them with the
 * stamp in one transaction. No existing table or value changes, and
 * nothing calls db_eap_baseline_write()/_read()/_delete() yet outside
 * tests. */
/* Bumped to 28 on 2026-12-31 (#301 slice 2, docs/wiki/vdl2.md):
 * vdl2_stations is a new table, the VDL Mode 2 transmitters sloth-rf's
 * --vdl2 reader heard, one row per (address, address type), on the
 * entity tier beside adsb_aircraft, aprs_stations and victron_devices
 * (src/db_schema.c, VDL2_STATIONS_DDL). Enumerations as sloth's own
 * words and numbers only: no text of dumpvdl2's file reaches a column.
 * The v27 -> v28 step creates the table and its index with the stamp
 * in one transaction. No existing table or value changes. */
#define DB_SCHEMA_VERSION 28

/* The least time between two drains of the probe counter into
 * probe_history (src/probe_hist.h), and a drain at db_close(). Each
 * drain is one upsert per key heard since the last, inside the tick's
 * own transaction, so a key is written at most
 * PROBE_HIST_BUCKET_S / DB_PROBE_HIST_FLUSH_S times a bucket however
 * often it probes; a killed process loses at most this much. */
#define DB_PROBE_HIST_FLUSH_S 60

/* The random-address purge (#239, owner ruling 2026-11-20). A devices
 * row whose MAC is locally administered, last heard more than
 * DB_RANDOM_PURGE_AGE_S ago, heard for no longer than the
 * retention.random_repeat_s knob (default DB_RANDOM_REPEAT_DEFAULT_S)
 * and grouped with no SSID by any other table is counted into
 * random_devices_daily and deleted with the per-MAC rows that exist
 * only for it. The list of what groups a row is in src/db.c
 * (RD_SELECT_SQL) and docs/wiki/retention.md. It runs in passes: each
 * hourly db_maintain() starts one (or continues one still walking), and
 * each batch examines at most
 * DB_RANDOM_PURGE_SCAN devices rows by rowid, one batch per
 * maintenance call and per tick until the pass has walked the table,
 * so a large first purge never stalls a tick. */
#define DB_RANDOM_PURGE_AGE_S      (7 * 24 * 3600)
#define DB_RANDOM_REPEAT_DEFAULT_S 600
#define DB_RANDOM_PURGE_SCAN       1024

/* The least time between two victron_readings rows of one device.
 * sloth-va writes a readout every 30 s and a session every 300 s; one
 * row a minute keeps a month of three devices near 130k rows. */
#define DB_VICTRON_MIN_S 60

/* The incidents kept per key in alert_incidents (#175), newest first
 * by first_seen. A key evicted under pressure re-fires as a new
 * incident every tick (#170's churn), so without a bound one key could
 * write a row a tick; trimmed whenever the writer writes an incident of
 * the key that the engine's hook reported (every new incident is one).
 * slothweb's alert page reads at most
 * WEB_ADB_INCIDENTS (2000) of them, so this is the tighter cap. */
#define DB_INCIDENTS_PER_KEY 256

/* How long a statement on sloth's connection waits out another
 * connection's lock before failing busy. A reader of the file (the
 * sqlite3 CLI, slothweb) can hold one briefly: a WAL reader recovering
 * a crashed run's -wal, a rollback-mode reader's shared lock. Without
 * a wait, db_open()'s first PRAGMA meeting one fails the open, and a
 * --db that cannot be opened stops sloth starting. */
#define DB_BUSY_MS 1000

/* ── AKM regression (#74 Detector B, temporal half) ──────────────────
 *
 * An SSID that was SAE-only on one BSSID for a sustained window and is
 * PSK-only on that same BSSID now. The concurrent form — two BSSIDs
 * disagreeing at the same moment — is ALERT_TYPE_SAE_PSK_SPLIT and
 * needs no history; this is the other one, and it cannot be answered
 * without a persisted file.
 *
 * Note the sustain requirement is what makes it a regression rather
 * than a sample. A single beacon caught mid-`--hop` says nothing about
 * what the AP was configured as, so the SAE window has to have been
 * observed across at least DB_AKM_SUSTAIN_S. That in turn means a fresh
 * database is silent here for its first day, which is correct: sloth
 * has no basis for the claim yet.
 *
 * Computed at db_tick, not on demand. A new row can only appear at a
 * tick, so querying more often than that costs SQL for an answer that
 * cannot have changed — and the alert rule runs every poll. */
#define DB_AKM_SUSTAIN_S   (24 * 3600)
#define DB_MAX_AKM_REGRESSIONS 16

typedef struct {
    char     ssid[33];
    char     bssid[18];
    uint32_t was_akm;      /* the SAE-family set it advertised before */
    uint32_t now_akm;      /* the PSK-family set it advertises now    */
    time_t   was_first_seen;
    time_t   was_last_seen;
    time_t   now_first_seen;
} db_akm_regression_t;

/* Retention defaults. See db_set_retain_days / db_set_max_mb. */
#define DB_DEFAULT_INTERVAL_S   1
#define DB_DEFAULT_RETAIN_DAYS 30
#define DB_DEFAULT_MAX_MB     512

/* The RF side (#216, ADR 0010): the daemon that owns the receiver's and
 * the decoders' tables (gnss_fixes, gnss_sightings, adsb_*, aprs_*,
 * victron_*, vdl2_stations) registers this once at start (src/rf_side.c, sloth-rf).
 * A daemon that registers none - sloth-wifi - writes none of them,
 * whatever its state holds; device_positions and sensor_positions are
 * not among them and both daemons write those. The two functions are
 * src/adsb.c's, taken as data so that src/db.c names no decoder and
 * sloth-wifi links none. The DDL is one for both stores regardless. */
typedef struct {
    uint64_t    (*adsb_row_sig)(const adsb_aircraft_t *a);
    const char *(*adsb_emergency_name)(int e);
    /* vdl2_stations (#301 slice 2, schema v28): src/vdl2.c's change
     * signature and its five word lists, for the same reason. */
    uint64_t    (*vdl2_station_sig)(const vdl2_station_t *st);
    const char *(*vdl2_addr_type_name)(int type);
    const char *(*vdl2_status_name)(int status);
    const char *(*vdl2_cr_name)(int cr);
    const char *(*vdl2_frame_name)(int frame_type);
    const char *(*vdl2_cmd_name)(int cmd);
} db_rf_side_t;

#ifdef WITH_SQLITE

/* Open (creating if needed) the database at `path` and apply the
 * schema. Returns 1 on success, 0 on failure (message on stderr, and
 * in db_error()). A failure here is fatal to --db only; the caller
 * decides. */
int  db_open(const char *path);

/* Why the last db_open() refused — never NULL, "" when none has. The
 * counterpart of jsonl_error(), added for the same reason (#209): CI
 * refused a freshly created mkstemp path twice, once through each
 * function, and only jsonl_open() could say why. Set on every failing
 * path out of db_open() and cleared at its entry, so it describes the
 * most recent open attempt and nothing else. */
const char *db_error(void);

/* Flush and close. Safe when never opened. */
void db_close(void);

/* True iff a database is open and writes have not been disabled by a
 * prior error. */
int  db_is_open(void);

/* True iff the open connection has SQLITE_DBCONFIG_DEFENSIVE in force,
 * read back from sqlite (#137). 0 when closed. For the test. */
int  db_is_defensive(void);

/* Persist one tick of entity state. Called from the poll loop after
 * poll_data() has refreshed `s`. Wraps every upsert in a single
 * transaction; on any error the transaction is rolled back, the sink
 * is disabled, and the caller is never told (fail-open).
 *
 * `now` is passed rather than read so tests are deterministic. */
void db_tick(const sloth_state_t *s, time_t now);

void db_set_rf_side(const db_rf_side_t *rf);

/* Seconds between write ticks (--db-interval-secs). 0 restores the
 * default. db_tick() itself is unconditional; the poll loop uses this
 * to decide when to call it. */
void db_set_interval(int secs);
int  db_interval(void);

/* Retention (--db-retain-days). 0 restores the default.
 *
 * Tiered, because not all rows are worth the same on a disk that is
 * filling up. The configured window applies to observation and event
 * rows; entities keep 3x that, and alerts and credential exposures
 * keep 12x. The reasoning is what an investigator reaches for months
 * later: "which devices were here" outlives "which BGP keepalives were
 * counted", and "what fired, and when" outlives both. */
void db_set_retain_days(int days);
int  db_retain_days(void);

/* Size target in megabytes (--db-max-mb). 0 = unlimited.
 *
 * A pruning trigger, not a hard cap. On breach the oldest observation
 * rows go first, in batches and in a bounded number of rounds, until
 * the file is back under. Entity, alert and credential rows are NEVER
 * dropped by this guard — a sensor that fills its disk should lose
 * telemetry, not the findings the operator is keeping the disk for. If
 * pruning every eligible row still leaves the file over target, that is
 * reported once and the file is allowed to exceed it, because the
 * alternative is discarding evidence to satisfy a number. Measured
 * against the main file's page count only; -wal/-shm are not counted.
 * docs/wiki/retention.md is the operator-facing statement of all this. */
void db_set_max_mb(int mb);
int  db_max_mb(void);

/* Run the retention + ceiling pass. db_tick() calls this at most once
 * an hour; exposed so tests can drive it directly. No-op when closed. */
void db_maintain(time_t now);

/* One batch of the random-address purge pass (#239): the next
 * DB_RANDOM_PURGE_SCAN devices rows by rowid, the qualifying ones
 * counted into random_devices_daily and deleted in one transaction.
 * Returns the devices rows purged (0 when none qualified or no pass is
 * running), -1 on a database error (the sink is disabled, as any other
 * write failure). db_tick() calls it while a pass is pending; exposed
 * so tests can drive a pass to its end. */
int  db_purge_random_step(time_t now);
/* 1 while a pass started by db_maintain() has rows left to walk. */
int  db_purge_random_pending(void);

/* Database size in bytes (page_count * page_size), or -1 if closed. */
long long db_size_bytes(void);

/* ── survey sessions (#56) ────────────────────────────────
 *
 * A surveyor returning to a site asks "what is new since last time".
 * The data for that already exists — first_seen is MIN-ed across every
 * upsert, so an entity seen on a previous visit keeps its original
 * timestamp and only genuinely new ones fall inside this run. What was
 * missing is the boundary: a record of when the visits were. */

/* Record the start of a survey session. `site_label` may be NULL. The
 * session is stamped with the open site epoch; a file with none gets
 * its first here, with the session's label. */
void db_session_begin(const char *site_label, time_t now);

/* ── site epochs (#256) ────────────────────────────────────────
 *
 * A sensor moves, and a site epoch is one stay: a `sites` row, the open
 * one with `ended` NULL. Sessions, alerts and incidents are stamped with
 * the epoch open when they were first written, and device_sites keeps a
 * device's first and last seen at each site. The operator opens one
 * with --site-label or --site-epoch; the move detector (--site-move-km,
 * db_site_moved()) opens one when the sensor moved between sessions. */

/* --site-label, between sessions: when the open epoch has a label and
 * `label` is another, the open one ends at `now` and a new one starts
 * ('label'). A NULL label changes nothing; an open epoch with no label
 * takes it, unless it is the label of the epoch the open one followed
 * (a move, #256 step 2, keeps the old --site-label). Call before
 * db_session_begin(). */
void db_site_sync(const char *label, time_t now);

/* The open epoch's sites.id, 0 when the file has none (or no database
 * is open). */
long long db_site_current(void);

/* --site-epoch WHEN=LABEL, one shot on a file no daemon need stop for:
 * an epoch that starts at `when` ('operator'). The epoch `when` falls
 * in ends there, the new one ends where the next begins (open when
 * there is none), and every session, alert and incident is placed by
 * its start among the epochs the file then has (one that began before
 * the first epoch keeps NULL). device_sites is rebuilt for the rows it
 * can no longer vouch for: a device whose whole span lies in one epoch
 * gets that span, exact; one whose span crosses epochs gets its first
 * sighting at the epoch that holds it and its last at the epoch that
 * holds that, each a single instant marked exact 0, and nothing at an
 * epoch between, where the file cannot say. One BEGIN IMMEDIATE
 * transaction; a failure leaves the file as it was. 0, or -1 with the
 * reason in err. */
int  db_site_epoch(const char *path, time_t when, const char *label,
                   char *err, size_t errsz);

/* sloth#256 step 2 (owner ruling 2026-12-14, "each daemon, own file"):
 * the first sensor position a session writes is held against the last
 * one this file has from before the session. When they lie more than
 * site.move_m apart (--site-move-km; 0 turns it off), an epoch that
 * starts at the session's start ('move', with the new position) opens
 * in this file at the next tick. Judged once per session. Returns 1
 * once after that epoch opened, with the distance in km and its
 * sites.id; else 0. SENSOR_RELOCATED reads it. */
int  db_site_moved(double *km, long long *epoch);

/* Stamp the current session's end. Safe if none was begun. */
void db_session_end(time_t now);

/* End of the previous session at this site epoch (its start when it
 * recorded no end), or 0 if this is the first visit here. This is the
 * timestamp "new since last survey" compares against. Per site since
 * #256 step 3: a move or a new --site-label starts the count again; the
 * file's first epoch also counts the sessions from before epochs. */
time_t db_previous_session_end(void);

typedef enum {
    DB_NEW_DEVICE = 0,
    DB_NEW_PROBE_CLIENT,
    DB_NEW_BEACON_AP,
} db_new_kind_t;

typedef struct {
    char   ident[24];    /* MAC / BSSID as text */
    char   label[72];    /* vendor, SSID or hostname — whatever names it */
    time_t first_seen;
} db_new_entity_t;

/* Entities of `kind` first seen at or after `since`, newest first.
 * Returns the number written to `out`. */
int db_new_since(db_new_kind_t kind, time_t since,
                 db_new_entity_t *out, int max);

/* Count only — for a report that wants "14 new devices" without
 * listing them all. */
int db_count_new_since(db_new_kind_t kind, time_t since);

/* Regressions found at the most recent tick, newest transition first.
 * Returns the number written. */
int db_akm_regressions(db_akm_regression_t *out, int max);

/* ── eap_baseline: the operator's per-SSID EAP/802.1X reference
 * (#273 week 2, docs/wiki/eap-baseline.md) ──────────────────────────
 *
 * Primary data, same role as a site label: set by the operator (today
 * by hand with sqlite3, or by calling db_eap_baseline_write()
 * directly; `--preflight --learn-eap` is a later slice), never derived
 * from what a rule observed, so db_tick() never writes it and no
 * retention tier ages it out. Nothing calls the three functions below
 * yet outside tests — no rule reads a baseline, no CLI flag writes
 * one. */

#define EAP_BASELINE_NAME_LEN  64  /* subject/issuer CN, one SAN entry */
#define EAP_BASELINE_MAX_CERTS  4  /* leaf SHA-256 hashes kept per SSID,
                                    * across a cert rotation */
#define EAP_BASELINE_MAX_SAN    8  /* expected SAN dNSName entries kept
                                    * per SSID (matches X509_LEAF_MAX_SAN;
                                    * an independent constant — this store
                                    * does not link x509_leaf.c) */
#define EAP_BASELINE_MAX_ALLOW  8  /* optional BSSID allow-list entries
                                    * per SSID */

typedef enum {
    EAP_IDENTITY_FREE = 0,          /* no outer-identity policy enforced */
    EAP_IDENTITY_REALM_ONLY,        /* a bare @realm is accepted; a full
                                     * identity (user@realm) is not */
    EAP_IDENTITY_MUST_BE_ANONYMOUS, /* only "anonymous" or
                                     * "anonymous@realm" is accepted */
} eap_identity_policy_t;

typedef struct {
    char     ssid[33];
    char     subject_cn[EAP_BASELINE_NAME_LEN]; /* "" = not set */
    char     issuer_cn[EAP_BASELINE_NAME_LEN];  /* "" = not set */
    eap_identity_policy_t identity_policy;
    time_t   learned_at;

    uint8_t  certs[EAP_BASELINE_MAX_CERTS][32]; /* leaf SHA-256 digests */
    int      cert_n;

    char     san_dns[EAP_BASELINE_MAX_SAN][EAP_BASELINE_NAME_LEN];
    int      san_n;

    uint8_t  bssid_allow[EAP_BASELINE_MAX_ALLOW][6];
    int      allow_n;
} eap_baseline_t;

/* Insert or replace the baseline for b->ssid: the header row and all
 * three child tables, in one BEGIN IMMEDIATE transaction — a partial
 * write is never visible. Replaces the SSID's whole child-table
 * contents rather than merging, since the caller (today a test, later
 * --learn-eap) always supplies the complete, current baseline, the
 * same "whole row" contract db_site_epoch's label update uses. 0 ok,
 * -1 with the reason in err. Requires an open --db (db_is_open()). */
int db_eap_baseline_write(const eap_baseline_t *b, char *err, size_t errsz);

/* Read the baseline for `ssid` into *out. 1 found, 0 no such SSID,
 * -1 with the reason in err. Requires an open --db. */
int db_eap_baseline_read(const char *ssid, eap_baseline_t *out,
                         char *err, size_t errsz);

/* Forget the baseline for `ssid` (the operator re-learning it from
 * scratch): the header row and all three child tables' rows for it.
 * 0 whether or not one existed, -1 with the reason in err. Requires an
 * open --db. */
int db_eap_baseline_delete(const char *ssid, char *err, size_t errsz);

/* ── persisted association evidence (#183 item 3) ────────────────────
 *
 * When `sta` was last recorded as associated to a network the operator
 * designated as theirs, or 0 if never / no database open.
 *
 * The live `s->assocs[]` table is what sloth can see *now*; this is
 * what it saw. MY_NETWORK_RECON needs the second one because its
 * corroboration is measured over a window (recon.sustain_s) while its
 * exoneration was reading an instant: on the reference host the
 * association aged out of the live table 33 minutes before the
 * sustained-probing corroboration escalated the finding to WARN, so
 * the rule reported a card that had been on the network the whole time.
 *
 * Queried on demand rather than cached at db_tick, which is the
 * opposite of db_akm_regressions() and for the opposite reason: a
 * regression can only change at a tick, but this answer changes as rows
 * age, and the caller reaches it only for a client that already
 * survived every live exoneration — a handful of rows a poll, on
 * idx_assocs_sta. */
time_t db_sta_designated_assoc_last_seen(const uint8_t sta[6]);

/* True when `now` is far enough past the last write for another tick.
 * Kept here rather than in main.c so the cadence is testable. */
int  db_due(time_t now);

/* --db-compact-alerts SRC DST (#170): write a copy of SRC to DST with
 * the alerts table folded to one row per key (min first_seen, max
 * last_seen, summed count, peak sev and that peak's detail, reopens =
 * rows - 1), brought to this build's schema. SRC is opened immutable
 * and nothing is written beside it, not even a -shm; a non-empty
 * SRC-wal or SRC-journal (a sensor that was killed, not stopped)
 * refuses the command, because a copy without it would be missing
 * rows and a swap would have SQLite replay it onto the copy. DST, and
 * DST-wal / -shm / -journal, must not exist; a failure removes the DST
 * it created. Run as root, DST is handed to SRC's owner, which is the
 * account a privilege-dropped sensor opens it as. Offline: refused
 * while a --db is open. Returns 0 on success and prints the counts to
 * stdout; -1 with the reason on stderr. `out` may be NULL. */
typedef struct {
    long long rows_before;   /* alerts rows in SRC */
    long long rows_after;    /* alerts rows in DST */
    long long keys;          /* distinct keys in SRC */
    long long elapsed_ms;
} db_compact_stats_t;
int db_compact_alerts(const char *src, const char *dst,
                      db_compact_stats_t *out);

/* sloth --preflight (#247): the schema version of the file at `path`,
 * changing nothing. It is opened the way --db-compact-alerts reads its
 * source, `immutable=1` and read-only, so SQLite takes no lock and
 * creates no -wal or -shm beside it (a plain READONLY open of a
 * WAL-mode file creates both), and nothing is migrated. 0 with
 * *version the meta row's schema_version, read as db_open()'s version
 * check reads it (-1 when the table has no row, 0 when the row holds
 * no positive number, which db_open() refuses); -1 with the reason in err when it does not open or is not a
 * sloth database. The caller stats the path first and does not call
 * this for a missing file. Under immutable=1 a -wal that still holds
 * frames is not read: the version is the main file's. */
int db_probe_version(const char *path, int *version, char *err, size_t errsz);
/* The oldest schema version db_open() migrates forward. */
int db_migrates_from(void);

/* "file:" + `path` percent-encoded, read-only, for sqlite3_open_v2()
 * with SQLITE_OPEN_URI: "?mode=ro&immutable=1" when `immutable` (no
 * lock, no -wal or -shm read or created), else "?mode=ro" (a WAL
 * file's -wal is read, as any reader reads it). 1, or 0 when it does
 * not fit in `n`. The offline exports (src/site_db.h, #250) use both. */
int db_file_uri(const char *path, int immutable, char *uri, size_t n);

#else

static inline int db_probe_version(const char *p, int *v, char *err, size_t n) {
    (void)p;
    if (v) *v = -1;
    if (err && n) snprintf(err, n, "built without SQLite");
    return -1;
}
static inline int db_migrates_from(void) { return 0; }

typedef struct {
    long long rows_before, rows_after, keys, elapsed_ms;
} db_compact_stats_t;
static inline int db_compact_alerts(const char *s, const char *d,
                                    db_compact_stats_t *o)
       { (void)s; (void)d; (void)o; return -1; }

static inline int  db_open(const char *path) { (void)path; return 0; }
static inline const char *db_error(void)
       { return "built without SQLite"; }
static inline void db_close(void)            {}
static inline int  db_is_open(void)          { return 0; }
static inline int  db_is_defensive(void)     { return 0; }
static inline void db_tick(const sloth_state_t *s, time_t now)
                                             { (void)s; (void)now; }
static inline void db_set_rf_side(const db_rf_side_t *rf) { (void)rf; }
static inline void db_set_interval(int secs) { (void)secs; }
static inline int  db_interval(void)         { return 0; }
static inline void db_set_retain_days(int d) { (void)d; }
static inline int  db_retain_days(void)      { return 0; }
static inline void db_set_max_mb(int mb)     { (void)mb; }
static inline int  db_max_mb(void)           { return 0; }
static inline void db_maintain(time_t now)   { (void)now; }
static inline int  db_purge_random_step(time_t now) { (void)now; return 0; }
static inline int  db_purge_random_pending(void) { return 0; }
static inline long long db_size_bytes(void)  { return -1; }
static inline int db_akm_regressions(db_akm_regression_t *o, int m)
       { (void)o; (void)m; return 0; }
/* No file, no history: the freshness exoneration degrades to the live
 * assoc table it was added beside, which is this build's only evidence
 * either way. */
static inline time_t db_sta_designated_assoc_last_seen(const uint8_t s[6])
       { (void)s; return 0; }

typedef enum {
    DB_NEW_DEVICE = 0,
    DB_NEW_PROBE_CLIENT,
    DB_NEW_BEACON_AP,
} db_new_kind_t;

typedef struct {
    char   ident[24];
    char   label[72];
    time_t first_seen;
} db_new_entity_t;

static inline void db_session_begin(const char *l, time_t n) { (void)l; (void)n; }
static inline void db_session_end(time_t n)                  { (void)n; }
static inline void db_site_sync(const char *l, time_t n)     { (void)l; (void)n; }
static inline long long db_site_current(void)                { return 0; }
static inline int db_site_moved(double *k, long long *e)     { (void)k; (void)e; return 0; }
static inline time_t db_previous_session_end(void)           { return 0; }
static inline int db_new_since(db_new_kind_t k, time_t s,
                               db_new_entity_t *o, int m)
                               { (void)k; (void)s; (void)o; (void)m; return 0; }
static inline int db_count_new_since(db_new_kind_t k, time_t s)
                               { (void)k; (void)s; return 0; }
static inline int  db_due(time_t now)        { (void)now; return 0; }

#endif /* WITH_SQLITE */

/* The schema text, exposed unconditionally so the guardrail tests can
 * assert on it without linking SQLite: no password column, no key
 * material. Returns a NUL-terminated string of CREATE statements. */
const char *db_schema_sql(void);

/* Just the meta table. Applied before the version check so a
 * mismatched file gets the clear "use a separate file" message rather
 * than whatever SQL error the rest of the schema happens to hit
 * first. */
const char *db_schema_meta_sql(void);

/* DB_SCHEMA_VERSION as a function, for a reader that links this one
 * file and not db.h's callers (slothweb's suite holds its own newest
 * readable version to it). */
int db_schema_version(void);

/* Print the schema as one SQL script (#185 item 4, `--print-schema` in
 * both daemons, the contract artifact's schema.sql): a comment naming
 * DB_SCHEMA_VERSION, db_schema_sql(), and the INSERT of the meta row
 * check_version() stamps a new file with. 0, or -1 on a write error. */
int db_schema_print(FILE *out);

/* v1 -> v2 (#53 retroactive): ALTER TABLE ADD COLUMN only. Exposed for
 * the same guardrail tests as db_schema_sql(). */
const char *db_schema_migrate_v1_sql(void);
/* v2 -> v3 (#60 slice 5a): no ALTER — assoc_reqs is a new table and
 * rides the unconditional schema. Returns an empty statement list; the
 * step still advances the version stamp in db.c. */
const char *db_schema_migrate_v2_sql(void);
/* v3 -> v4 (#60/#62/#65, batched): ALTER TABLE ADD COLUMN only, across
 * pnl_clients, beacon_aps and rogue_radius. */
const char *db_schema_migrate_v3_sql(void);
/* v4 -> v5 (#90): ALTER TABLE ADD COLUMN only. */
const char *db_schema_migrate_v4_sql(void);
/* The v5 -> v6 step: ALTER TABLE ADD COLUMN statements only. Exposed
 * for the same guardrail tests as db_schema_sql(). */
const char *db_schema_migrate_v5_sql(void);
/* v6 -> v7 (#155): ALTER TABLE ... ADD COLUMN only, like v5 -> v6. */
const char *db_schema_migrate_v6_sql(void);
/* v7 -> v8 (#170): ALTER TABLE alerts ADD COLUMN only. */
const char *db_schema_migrate_v7_sql(void);
/* v8 -> v9 (2026-10-27): ALTER TABLE alerts ADD COLUMN only. */
const char *db_schema_migrate_v8_sql(void);
/* v9 -> v10 (2026-11-02): no ALTER — gnss_fixes and gnss_sightings are
 * new tables and ride the unconditional schema. An empty statement
 * list; the step still advances the stamp in db.c. */
const char *db_schema_migrate_v9_sql(void);
/* v10 -> v11 (#175): no ALTER — alert_incidents is a new table and
 * rides the unconditional schema. An empty statement list. */
const char *db_schema_migrate_v10_sql(void);
/* v11 -> v12 (#26): no ALTER — adsb_aircraft and adsb_sightings are new
 * tables and ride the unconditional schema. An empty statement list. */
const char *db_schema_migrate_v11_sql(void);
/* v12 -> v13 (APRS): no ALTER - aprs_stations and aprs_packets are new
 * tables and ride the unconditional schema. An empty statement list. */
const char *db_schema_migrate_v12_sql(void);
/* v13 -> v14 (#207 slice 1): ALTER TABLE beacon_aps ADD COLUMN only. */
const char *db_schema_migrate_v13_sql(void);
/* v14 -> v15 (Victron): no ALTER - victron_devices and
 * victron_readings are new tables and ride the unconditional schema. An
 * empty statement list. */
const char *db_schema_migrate_v14_sql(void);
/* v15 -> v16 (Victron inverter): ALTER TABLE victron_readings ADD
 * COLUMN only. */
const char *db_schema_migrate_v15_sql(void);
/* v16 -> v17 (#239): CREATE TABLE IF NOT EXISTS random_devices_daily,
 * the same DDL the unconditional schema carries. */
const char *db_schema_migrate_v16_sql(void);
/* v17 -> v18 (#242 item 2): CREATE TABLE IF NOT EXISTS
 * coverage_intervals and its index, the same DDL the unconditional
 * schema carries. */
const char *db_schema_migrate_v17_sql(void);
/* v18 -> v19 (#246): ALTER TABLE alert_incidents ADD COLUMN only, the
 * five quality columns, nullable. */
const char *db_schema_migrate_v18_sql(void);
/* v19 -> v20 (#228 step 5): CREATE TABLE IF NOT EXISTS
 * twin_evidence_snapshots and its index, the same DDL the unconditional
 * schema carries. */
const char *db_schema_migrate_v19_sql(void);
/* v20 -> v21 (#245): ALTER TABLE alert_incidents ADD COLUMN only, the
 * four lifecycle columns, nullable. */
const char *db_schema_migrate_v20_sql(void);
/* v21 -> v22 (#244): CREATE TABLE IF NOT EXISTS question_status and its
 * indexes. */
const char *db_schema_migrate_v21_sql(void);
/* v22 -> v23: CREATE TABLE IF NOT EXISTS probe_history and its
 * indexes. */
const char *db_schema_migrate_v22_sql(void);
/* v23 -> v24 (#254 slice 4): ALTER TABLE ADD COLUMN only, on
 * aprs_stations and aprs_packets - see the DB_SCHEMA_VERSION comment
 * above. */
const char *db_schema_migrate_v23_sql(void);
/* v24 -> v25 (#256): CREATE TABLE IF NOT EXISTS sites and device_sites,
 * and ALTER TABLE ADD COLUMN site_id on sessions, alerts and
 * alert_incidents. */
const char *db_schema_migrate_v24_sql(void);
/* v25 -> v26 (#265 slice 3): CREATE TABLE IF NOT EXISTS drones and
 * drone_track and their indexes. */
const char *db_schema_migrate_v25_sql(void);
/* v26 -> v27 (#273 week 2): CREATE TABLE IF NOT EXISTS eap_baseline and
 * its three child tables (eap_baseline_certs, eap_baseline_san,
 * eap_baseline_bssid_allow), the same DDL the unconditional schema
 * carries. */
const char *db_schema_migrate_v26_sql(void);
/* v27 -> v28 (#301 slice 2): CREATE TABLE IF NOT EXISTS vdl2_stations
 * and its index, the same DDL the unconditional schema carries. */
const char *db_schema_migrate_v27_sql(void);

/* victron_readings' value column `i` (0 from voltage_v, in the writer's
 * bind order), NULL past the last. From DB_VICTRON_FIRST_ENUM on, an enumeration
 * stored as an integer. */
#define DB_VICTRON_FIRST_ENUM 14
#define DB_VICTRON_NCOLS      19
const char *db_victron_col(int i);

#endif /* SLOTH_DB_H */
