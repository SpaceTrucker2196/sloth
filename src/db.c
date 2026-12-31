/* Embedded SQLite sink. Contract in db.h, schema in db_schema.c (#42). */

#include "db.h"
#include "adsb.h"
#include "aprs.h"
#include "aprs_ax25.h"   /* APRS_WX_* (#254 slice 4) */
#include "gps.h"
#include "position_track.h"
#include "beacon_snoop.h"   /* RSN_AKM_*_FAMILY */

#ifdef WITH_SQLITE

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sqlite3.h>

/* The side-file checks in db_prepare_private() are advisory — a
 * symlink can appear between the lstat and SQLite's own open — and are
 * acceptable only because SQLite itself refuses to follow one with
 * SQLITE_OPEN_NOFOLLOW. That flag arrived in 3.31.0; an #ifdef around
 * it compiled silently without it on older headers (#134). */
#if defined(SQLITE_VERSION_NUMBER) && SQLITE_VERSION_NUMBER < 3031000
#error "sloth needs sqlite3 >= 3.31.0 (SQLITE_OPEN_NOFOLLOW, SQLITE_DBCONFIG_TRUSTED_SCHEMA)"
#endif

#include "alerts.h"
#include "libver.h"
#include "ownership.h"
#include "presence.h"
#include "secure_file.h"
#include "sloth_clock.h"
#include "tune.h"
#include "cov_interval.h"
#include "alert_quality.h"
#include "alert_lifecycle.h"
#include "questions_live.h"
#include "probe_hist.h"
#include "drone.h"
#include "rule_coverage_live.h"

/* Maintenance is hourly: pruning is a scan over every table, and the
 * thing it defends against (a disk filling over days) does not move
 * fast enough to need checking at poll rate. */
#define DB_MAINT_INTERVAL_S  3600
#define DB_SECS_PER_DAY      86400

static sqlite3 *g_db;

/* Regressions found at the most recent tick (#74). Declared up here
 * rather than beside its query because db_close() must clear it. */
static db_akm_regression_t g_akm_reg[DB_MAX_AKM_REGRESSIONS];
static int                 g_akm_reg_n;
static int      g_disabled;      /* set once on error — fail-open */

/* Why the last db_open() refused, for db_error() — the same accessor
 * jsonl_open() got in ec8a9d06, for the same reason and after the same
 * failure (#209): CI refused a test's own freshly made mkstemp path,
 * twice, and `db_open() != 1` was all anyone could see. Cleared at
 * db_open()'s entry and set on every path out of it that returns 0,
 * with the same text as the stderr line beside it so there is one
 * wording rather than two to keep in step. */
static char     g_open_err[SFILE_ERR_MAX];

/* Record the reason and print it. Every "could not open db" line in the
 * open path goes through here. */
static int open_fail(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));
static int open_fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_open_err, sizeof(g_open_err), fmt, ap);
    va_end(ap);
    fprintf(stderr, "sloth: could not open db %s\n", g_open_err);
    return 0;
}
/* Cadence, retention and size target live in the --tune registry
 * (db.interval_secs / db.retain_days / db.max_mb, #120), so the
 * --db-* flags and --tune share one validation and a moved value
 * reaches sensor_health's `tuned`. The setters below are aliases. */
static time_t   g_last_tick;
static time_t   g_last_maint;
/* The random-address purge pass (#239): the rowid it has walked to,
 * and whether it has rows left to walk. */
static sqlite3_int64 g_rd_cursor;
static int           g_rd_pending;
static int      g_over_ceiling_reported;
static sqlite3_int64 g_session_id;        /* current survey session (#56) */
static time_t        g_prev_session_end;  /* when the last visit ended */
static void site_move_judge(time_t ts, double lat, double lon);
/* The move detector (#256 step 2): the sensor's last position before
 * this session, from sensor_positions, and the one judgement made on
 * this session's first position. */
static struct {
    int       have_prev, judged, pending;
    double    prev[2], now_pos[2], km;
    time_t    session_start;
    long long epoch;              /* the epoch a move opened, until taken */
    double    epoch_km;
} g_move;
static uint32_t      g_cov_written;       /* coverage interval last written (#242) */
static time_t        g_ph_drained;        /* probe counter last drained (v23) */
static time_t        g_drone_written;     /* drone rows written up to (v26) */
static void db_probe_hist_flush(void);
/* The last written answer of each site question (#244). */
static struct { char qid[Q_ID_LEN]; uint64_t sig; } g_qsig[Q_MAX];
static int           g_qsig_n;

/* ── retention tiers ─────────────────────────────────────
 *
 * Ordered by how long the row stays useful to an investigator, not by
 * how it was produced. Observation rows answer "what was happening",
 * entities answer "who was here", findings answer "what did we
 * conclude" — and that is the order they stop mattering in. */

/* 1x the configured window. Also the only tier the size ceiling may
 * touch: these are the rows a full disk should cost you. */
static const char *const TIER_OBSERVATION[] = {
    "bgp_sessions", "ssh_flows", "rdp_flows", "snmp_flows", "mqtt_flows",
    "ldap_events", "kerb_events", "smb_sessions",
    "deauth_events", "seqnum_correlations", "twin_episodes",
    "eapol_events", "scan_entries", "scan_entry_ports",
    /* --gps (2026-10-27): a moving sensor's samples, the bulkiest
     * thing it writes per hour of driving. */
    "device_positions", "sensor_positions",
    /* GNSS observation (2026-11-02): the receiver's own sky and clock. */
    "gnss_fixes", "gnss_sightings",
    /* ADS-B (#26, schema v12): an aircraft's track, change by change. */
    "adsb_sightings",
    /* APRS (schema v13): one row per packet. */
    "aprs_packets",
    /* Victron (schema v15): a device's values, one row a minute at most. */
    "victron_readings",
    /* Coverage (#242, schema v18): what the radios did, one row a
     * minute. A row says how a past minute was watched; it is worth as
     * much as the observations it qualifies and expires with them. */
    "coverage_intervals",
    /* Site questions (#244, schema v22): an answer each time it
     * changed. Derived from the findings and coverage rows beside it,
     * and expires with them. */
    "question_status",
    /* Directed-probe history (schema v23): a count per device, SSID and
     * ten minutes. The who-probed-for-what inventory is pnl_ssids, on
     * the entity tier; these are the observations between its first
     * and last, the bulkiest probe data the file holds, and the size
     * ceiling may take them. */
    "probe_history",
    /* Drones (#265 slice 3, schema v26): a Remote ID transmitter's
     * newest state, the operator's position on it, and its path. */
    "drones", "drone_track",
};

/* 3x — the inventory. "Which devices were on this network in March"
 * outlives the individual observations that established it. */
static const char *const TIER_ENTITY[] = {
    "devices", "pnl_clients", "pnl_ssids", "probe_clients",
    /* Site epochs (#256, schema v25): a device's span at each site,
     * kept as long as the devices row beside it. */
    "device_sites",
    "beacon_aps", "beacon_ap_ssids", "ssid_akm_history",
    "wifi_aps", "wifi_stas",
    "assocs", "assoc_reqs", "wifi_merged", "arp", "dhcp_leases", "top_hosts",
    "mdns_services", "nbns_names", "ssdp_devices",
    "ndp_ras", "ndp_ra_prefixes", "sensors",
    /* ADS-B (#26, schema v12): every aircraft address ever listed. */
    "adsb_aircraft",
    /* APRS (schema v13): every source callsign ever heard. */
    "aprs_stations",
    /* Victron (schema v15): every device address sloth-va wrote. */
    "victron_devices",
    /* VDL Mode 2 (#301 slice 2, schema v28): every (address, type)
     * --vdl2 heard, one row each, as the other decoders' inventories. */
    "vdl2_stations",
};

/* 12x — the findings. These are why the operator kept the file. */
static const char *const TIER_FINDING[] = {
    "alerts", "cleartext_creds",
    /* #175: a finding's incidents live as long as the finding does. */
    "alert_incidents",
    /* Detector evidence sits here, not in the entity tier, so it lives
     * exactly as long as the alert it justifies. At 3x the evidence
     * would expire while the CRIT it supports was still retained,
     * recreating the #30/#31 hole through retention instead of through
     * a missing emitter. 96 rows maximum, so the cost is nil. */
    "karma_candidates", "rogue_radius",
    /* Same reasoning: btm_requests is what justifies a BTM_ABUSE CRIT.
     * At 3x the evidence would expire while the finding it supports was
     * still retained. Bounded at MAX_BTM_PAIRS rows, so the cost is
     * nil — and the ordinary-steering rows kept alongside are the
     * baseline that makes the forcing ones legible. */
    "btm_requests",
    /* Same reasoning again: a twin_evidence_snapshots row is the
     * feature vector behind an EVIL_TWIN finding, so it lives exactly
     * as long as that finding does. Bounded at MAX_TWIN_EPISODES rows,
     * so the cost is nil (#228 step 5). */
    "twin_evidence_snapshots",
};

#define NELEMS(a) ((int)(sizeof(a) / sizeof((a)[0])))

/* Report the first error and stop writing. A database problem must
 * never take a capture down with it: the operator loses persistence,
 * not visibility. Subsequent failures are silent — one line in the
 * journal, not one per poll. */
static void db_fail(const char *what) {
    if (!g_disabled) {
        fprintf(stderr, "sloth: db %s failed: %s — persistence disabled\n",
                what, g_db ? sqlite3_errmsg(g_db) : "?");
        g_disabled = 1;
    }
}

/* ── prepared statements ─────────────────────────────────── */

enum {
    ST_DEVICE, ST_DEVICE_SITE, ST_PNL_CLIENT, ST_PNL_SSID, ST_PROBE_CLIENT,
    ST_BEACON_AP, ST_BEACON_SSID, ST_SSID_AKM,
    ST_WIFI_AP, ST_WIFI_STA, ST_ASSOC,
    ST_ASSOC_REQ, ST_BTM_REQ,
    ST_WIFI_MERGED, ST_ARP, ST_DHCP_LEASE, ST_TOP_HOST,
    ST_MDNS, ST_NBNS, ST_SSDP, ST_NDP_RA, ST_NDP_PREFIX, ST_SENSOR,
    ST_BGP, ST_SSH, ST_RDP, ST_SNMP, ST_MQTT, ST_LDAP, ST_KERB, ST_SMB,
    ST_ALERT, ST_ALERT_ROW, ST_INCIDENT, ST_INCIDENT_TRIM, ST_CRED, ST_EAPOL, ST_DEAUTH, ST_SEQCORR, ST_TWIN,
    ST_SCAN, ST_SCAN_PORT, ST_KARMA, ST_ROGUE_RADIUS, ST_TWIN_EVIDENCE,
    ST_DEV_POS, ST_SENSOR_POS,
    ST_GNSS_FIX, ST_GNSS_SIGHT,
    ST_ADSB_AC, ST_ADSB_SIGHT,
    ST_APRS_STN, ST_APRS_PKT,
    ST_VICTRON_DEV, ST_VICTRON_READ,
    ST_COV_IV,
    ST_QSTATUS,
    ST_PROBE_HIST,
    ST_DRONE, ST_DRONE_TRACK,
    ST_VDL2_STN,
    ST_COUNT
};

static sqlite3_stmt *g_st[ST_COUNT];

/* GNSS observation (2026-11-02): write_gnss()'s change memory, cleared
 * by db_open(). */
#define DB_GNSS_HEARTBEAT_S 300
#define DB_GNSS_SLOTS 64
static struct { uint64_t sig; time_t ts; } g_gnss_fix_mem;
static struct {
    int16_t gnssid, prn;
    uint64_t sig;
    time_t ts;
    int used;
} g_gnss_sat_mem[DB_GNSS_SLOTS];

/* ADS-B (#26, schema v12): write_adsb()'s change memory, one slot per
 * row sloth can hold, cleared by db_open(). */
#define DB_ADSB_HEARTBEAT_S 300
#define DB_ADSB_SLOTS ADSB_MAX_AIRCRAFT
static struct {
    uint32_t icao;
    uint8_t  non_icao, used;
    uint64_t sig;
    time_t   ts;
} g_adsb_mem[DB_ADSB_SLOTS];

/* APRS (schema v13): the newest packet seq write_aprs() has written
 * (src/aprs.c's ring), cleared by db_open(). */
static uint64_t g_aprs_seq;

/* Victron (schema v15): write_victron()'s memory, one slot per row
 * sloth can hold, cleared by db_open(). */
static struct {
    char     mac[18];
    int      used;
    uint64_t readings, sessions, facts;
    time_t   dev_ts, read_ts;
} g_victron_mem[VICTRON_MAX_DEVICES];

/* VDL Mode 2 (#301 slice 2, schema v28): write_vdl2()'s memory, one
 * slot per row sloth can hold, cleared by db_open(). */
#define DB_VDL2_MIN_S 60
static struct {
    uint32_t addr;
    uint8_t  type, used;
    uint32_t msgs;
    uint64_t sig;
    time_t   ts;
} g_vdl2_mem[VDL2_MAX_STATIONS];

/* The RF side (src/db.h): NULL in a daemon that owns none of the
 * receiver's and the decoders' tables. Apart from the handle, and not
 * cleared by db_open(): it is the binary's shape, not a run's state. */
static const db_rf_side_t *g_rf_side;

void db_set_rf_side(const db_rf_side_t *rf) { g_rf_side = rf; }

/* The ST_DEVICE upsert spells the MAC-keyed camera bits as literals. */
#if CAM_SIG_SETUP_SSID != 2 || CAM_SIG_SETUP_OUI != 16
#error "ST_DEVICE's cam_signals literals no longer match CAM_SIG_*"
#endif

/* The class the MAC-keyed beacon bits of a stored devices row imply:
 * CAM_SIG_SETUP_SSID (2) a camera, CAM_SIG_SETUP_OUI (16) a camera
 * vendor. */
#define DB_STICKY_CLASS \
    "(CASE WHEN devices.cam_signals&2 THEN 2" \
    " WHEN devices.cam_signals&16 THEN 1 ELSE 0 END)"

/* Upsert shape shared by every entity table.
 *
 * first_seen uses excluded-vs-existing MIN so a re-observation never
 * moves the start of the entity's history, and last_seen uses MAX so
 * an out-of-order tick cannot rewind it. Both matter because the whole
 * point of the sink is that the time range is trustworthy. */
/* The open site epoch (#256): the one row of `sites` with no end. A
 * subquery in each writer, not a cached id, so an epoch that
 * --site-epoch opens from another process is the next row's. */
#define SQL_OPEN_SITE \
    "(SELECT id FROM sites WHERE ended IS NULL" \
    " ORDER BY started DESC, id DESC LIMIT 1)"

static const char *const SQL[ST_COUNT] = {
/* A device's span at the open site (#256), beside its devices row. A
 * sighting older than the epoch (a device carried in memory across a
 * --site-epoch) writes nothing: it was not seen here. */
[ST_DEVICE_SITE] =
    "INSERT INTO device_sites (mac,site_id,first_seen,last_seen,exact)"
    " SELECT ?1, id, ?2, ?2, 1 FROM"
    "  (SELECT id, started FROM sites WHERE ended IS NULL"
    "   ORDER BY started DESC, id DESC LIMIT 1)"
    " WHERE ?2 >= started"
    " ON CONFLICT(mac,site_id) DO UPDATE SET"
    "  first_seen=MIN(device_sites.first_seen,excluded.first_seen),"
    "  last_seen=MAX(device_sites.last_seen,excluded.last_seen)",
[ST_DEVICE] =
    "INSERT INTO devices (mac,ip,hostname,vendor,last_ssid,is_ap,signal_dbm,"
    "probe_count,sources,risk_signals,risk_level,first_seen,last_seen,"
    "device_class,camera_vendor,camera_model,setup_mode,cam_signals,"
    "cam_score,cam_evidence,cam_vetoes,cam_conflict,dhcp_prl,dhcp_vci)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,"
    "?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)"
    " ON CONFLICT(mac) DO UPDATE SET"
    "  ip=excluded.ip, hostname=excluded.hostname, vendor=excluded.vendor,"
    "  last_ssid=excluded.last_ssid, is_ap=excluded.is_ap,"
    "  signal_dbm=excluded.signal_dbm, probe_count=excluded.probe_count,"
    "  sources=excluded.sources, risk_signals=excluded.risk_signals,"
    "  risk_level=excluded.risk_level,"
    /* Camera evidence (#106 round 2) is sticky only where it carries
     * its own identity. The beacon-side bits (CAM_SIG_SETUP_SSID 2,
     * CAM_SIG_SETUP_OUI 16) were keyed on this row's MAC itself, so a
     * signal seen once was seen: those bits OR, the class they imply
     * and the setup flag only rise, and the vendor is kept while one
     * of them stands. The LAN-side bits were joined by IP, and an IP
     * changes hands under a passive sensor's feet: they, the class
     * they alone gave, and the ONVIF model are the latest tick's, so a
     * lease reused by another host does not write a camera onto that
     * host's MAC for good. The alerts table keeps what each rule saw,
     * keyed by what it had. */
    /* #155: not-camera (3) is a verdict against, not a higher "for",
     * so it never MAX()es past a MAC-keyed camera class: that history
     * keeps its class, and the row says the two met (cam_conflict), the
     * way the live classifier does. For 0..2 this is the MAX it was. */
    "  device_class=CASE WHEN " DB_STICKY_CLASS " > 0 AND"
    " (excluded.device_class=3 OR excluded.device_class<" DB_STICKY_CLASS ")"
    " THEN " DB_STICKY_CLASS " ELSE excluded.device_class END,"
    "  cam_conflict=CASE WHEN " DB_STICKY_CLASS " > 0 AND"
    " excluded.device_class=3 THEN 1 ELSE excluded.cam_conflict END,"
    /* The rest of #155's output is derived each tick from IP-joined and
     * MAC-keyed rows alike and carries no history of its own: latest. */
    "  cam_score=excluded.cam_score, cam_evidence=excluded.cam_evidence,"
    "  cam_vetoes=excluded.cam_vetoes,"
    "  dhcp_prl=excluded.dhcp_prl, dhcp_vci=excluded.dhcp_vci,"
    "  camera_vendor=COALESCE(NULLIF(excluded.camera_vendor,''),"
    "CASE WHEN devices.cam_signals&18 THEN devices.camera_vendor END),"
    "  camera_model=excluded.camera_model,"
    "  setup_mode=MAX(devices.setup_mode,excluded.setup_mode),"
    "  cam_signals=((devices.cam_signals&18)|excluded.cam_signals),"
    "  first_seen=MIN(devices.first_seen,excluded.first_seen),"
    "  last_seen=MAX(devices.last_seen,excluded.last_seen)",
[ST_PNL_CLIENT] =
    "INSERT INTO pnl_clients (mac,mac_random,probe_count,os_fp,phy,"
    "phy_confirmed,first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
    " ON CONFLICT(mac) DO UPDATE SET"
    "  mac_random=excluded.mac_random, probe_count=excluded.probe_count,"
    "  os_fp=excluded.os_fp, phy=excluded.phy,"
    /* MAX, not overwrite: corroboration is a fact about the device that
     * a later probe-only observation does not retract (#60). */
    "  phy_confirmed=MAX(pnl_clients.phy_confirmed,excluded.phy_confirmed),"
    "  first_seen=MIN(pnl_clients.first_seen,excluded.first_seen),"
    "  last_seen=MAX(pnl_clients.last_seen,excluded.last_seen)",
[ST_PNL_SSID] =
    "INSERT INTO pnl_ssids (mac,ssid,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4)"
    " ON CONFLICT(mac,ssid) DO UPDATE SET"
    "  first_seen=MIN(pnl_ssids.first_seen,excluded.first_seen),"
    "  last_seen=MAX(pnl_ssids.last_seen,excluded.last_seen)",
[ST_PROBE_CLIENT] =
    "INSERT INTO probe_clients (mac,ssid,signal_dbm,channel,frame_count,"
    "presence,first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
    " ON CONFLICT(mac) DO UPDATE SET"
    "  ssid=excluded.ssid, signal_dbm=excluded.signal_dbm,"
    "  channel=excluded.channel, frame_count=excluded.frame_count,"
    /* Strongest verdict wins and is never walked back. The live ring
     * only holds 60 s, so a device that drove past would otherwise
     * revert to "unknown" the moment its trajectory aged out — losing
     * the one observation the operator was looking for (#53). */
    "  presence=MAX(probe_clients.presence,excluded.presence),"
    "  first_seen=MIN(probe_clients.first_seen,excluded.first_seen),"
    "  last_seen=MAX(probe_clients.last_seen,excluded.last_seen)",
[ST_BEACON_AP] =
    "INSERT INTO beacon_aps (bssid,ssid,signal_dbm,channel,enc,beacon_ms,"
    "pairwise,group_ciph,akm,mfp,vendor,has_wps,wps_state,wps_locked,phy,"
    "revealed,frame_count,has_qbss,qbss_stations,qbss_chan_util,"
    "downgrade_flags,akm_bits,operating_width,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,"
    "?18,?19,?20,?21,?22,?23,?24,?25)"
    " ON CONFLICT(bssid) DO UPDATE SET"
    "  ssid=excluded.ssid, signal_dbm=excluded.signal_dbm,"
    "  channel=excluded.channel, enc=excluded.enc,"
    "  beacon_ms=excluded.beacon_ms, pairwise=excluded.pairwise,"
    "  group_ciph=excluded.group_ciph, akm=excluded.akm, mfp=excluded.mfp,"
    "  vendor=excluded.vendor, has_wps=excluded.has_wps,"
    "  wps_state=excluded.wps_state, wps_locked=excluded.wps_locked,"
    "  phy=excluded.phy, revealed=excluded.revealed,"
    "  frame_count=excluded.frame_count, has_qbss=excluded.has_qbss,"
    "  qbss_stations=excluded.qbss_stations,"
    "  qbss_chan_util=excluded.qbss_chan_util,"
    /* OR, not overwrite: an AP that offered a downgrade lane and later
     * stopped still offered it, and that is what history is for. Same
     * reasoning as assoc_reqs.downgrade_flags. */
    "  downgrade_flags=(beacon_aps.downgrade_flags|excluded.downgrade_flags),"
    "  akm_bits=(beacon_aps.akm_bits|excluded.akm_bits),"
    /* Upgrade-only, matching beacon_snoop.c's in-memory merge: a beacon
     * that omits the operation IE it last carried does not erase a
     * width a fuller one already established. */
    "  operating_width=MAX(beacon_aps.operating_width,excluded.operating_width),"
    "  first_seen=MIN(beacon_aps.first_seen,excluded.first_seen),"
    "  last_seen=MAX(beacon_aps.last_seen,excluded.last_seen)",
[ST_BEACON_SSID] =
    "INSERT INTO beacon_ap_ssids (bssid,ssid,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4)"
    " ON CONFLICT(bssid,ssid) DO UPDATE SET"
    "  first_seen=MIN(beacon_ap_ssids.first_seen,excluded.first_seen),"
    "  last_seen=MAX(beacon_ap_ssids.last_seen,excluded.last_seen)",
[ST_SSID_AKM] =
    /* akm_bits is part of the primary key, which is the whole design.
     * beacon_aps ORs its akm_bits on conflict and therefore records
     * only that an AP has *ever* offered both families — transition
     * mode and a config regression are indistinguishable there. Keying
     * on the AKM set means each distinct posture gets its own row and
     * its own window, so "was SAE-only for a day, is PSK-only now" is
     * two rows that do not overlap, and transition mode is one row
     * carrying both families. ON CONFLICT can then only ever widen a
     * window, never merge two postures into one. */
    "INSERT INTO ssid_akm_history (ssid,bssid,akm_bits,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5)"
    " ON CONFLICT(ssid,bssid,akm_bits) DO UPDATE SET"
    "  first_seen=MIN(ssid_akm_history.first_seen,excluded.first_seen),"
    "  last_seen=MAX(ssid_akm_history.last_seen,excluded.last_seen)",
[ST_WIFI_AP] =
    "INSERT INTO wifi_aps (bssid,ssid,signal_dbm,channel,enc,status,"
    "first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
    " ON CONFLICT(bssid) DO UPDATE SET"
    "  ssid=excluded.ssid, signal_dbm=excluded.signal_dbm,"
    "  channel=excluded.channel, enc=excluded.enc, status=excluded.status,"
    "  first_seen=MIN(wifi_aps.first_seen,excluded.first_seen),"
    "  last_seen=MAX(wifi_aps.last_seen,excluded.last_seen)",
[ST_WIFI_STA] =
    "INSERT INTO wifi_stas (mac,signal_dbm,tx_rate_kbps,rx_rate_kbps,"
    "connected_secs,inactive_ms,tx_bytes,rx_bytes,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
    " ON CONFLICT(mac) DO UPDATE SET"
    "  signal_dbm=excluded.signal_dbm, tx_rate_kbps=excluded.tx_rate_kbps,"
    "  rx_rate_kbps=excluded.rx_rate_kbps,"
    "  connected_secs=excluded.connected_secs,"
    "  inactive_ms=excluded.inactive_ms, tx_bytes=excluded.tx_bytes,"
    "  rx_bytes=excluded.rx_bytes,"
    "  first_seen=MIN(wifi_stas.first_seen,excluded.first_seen),"
    "  last_seen=MAX(wifi_stas.last_seen,excluded.last_seen)",
[ST_ASSOC] =
    "INSERT INTO assocs (bssid,sta_mac,ssid,sta_random,source,channel,"
    "signal_dbm,frame_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
    " ON CONFLICT(bssid,sta_mac) DO UPDATE SET"
    "  ssid=excluded.ssid, sta_random=excluded.sta_random,"
    /* Evidence grade only ever strengthens: a later weaker observation
     * must not downgrade a confirmed EAPOL association.
     *
     * ASSOC_SRC_* is ordered strongest-FIRST (EAPOL=1, ASSOC=2,
     * REASSOC=3), so "stronger" is the *smaller* value — but 0 is
     * UNKNOWN, i.e. no evidence at all, and must never win. Hence the
     * non-zero guards rather than a bare MIN(). */
    "  source=CASE"
    "    WHEN excluded.source=0 THEN assocs.source"
    "    WHEN assocs.source=0   THEN excluded.source"
    "    ELSE MIN(assocs.source,excluded.source) END,"
    "  channel=excluded.channel, signal_dbm=excluded.signal_dbm,"
    "  frame_count=excluded.frame_count,"
    "  first_seen=MIN(assocs.first_seen,excluded.first_seen),"
    "  last_seen=MAX(assocs.last_seen,excluded.last_seen)",

[ST_ASSOC_REQ] =
    "INSERT INTO assoc_reqs (bssid,sta_mac,requested_ssid,is_reassoc,"
    "listen_interval,akm_bits,pairwise_bits,requested_mfp,supported_rates,"
    "phy,vendor_ie_hash,downgrade_flags,prev_akm_bits,prev_mfp,"
    "first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)"
    " ON CONFLICT(bssid,sta_mac) DO UPDATE SET"
    "  requested_ssid=excluded.requested_ssid,"
    "  is_reassoc=excluded.is_reassoc,"
    "  listen_interval=excluded.listen_interval,"
    "  akm_bits=excluded.akm_bits, pairwise_bits=excluded.pairwise_bits,"
    "  requested_mfp=excluded.requested_mfp,"
    "  supported_rates=excluded.supported_rates,"
    "  phy=excluded.phy, vendor_ie_hash=excluded.vendor_ie_hash,"
    /* A downgrade already recorded is not erased by a later clean
     * request: the client having been moved is the durable fact, and
     * an operator reading history needs it to survive the recovery. */
    "  downgrade_flags=assoc_reqs.downgrade_flags|excluded.downgrade_flags,"
    "  prev_akm_bits=excluded.prev_akm_bits, prev_mfp=excluded.prev_mfp,"
    "  first_seen=MIN(assoc_reqs.first_seen,excluded.first_seen),"
    "  last_seen=MAX(assoc_reqs.last_seen,excluded.last_seen)",

[ST_BTM_REQ] =
    "INSERT INTO btm_requests (bssid,sta_mac,req_count,imminent_count,"
    "last_request_mode,disassoc_timer,validity_interval,candidates,"
    "candidate_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"
    " ON CONFLICT(bssid,sta_mac) DO UPDATE SET"
    /* MAX, not excluded: the in-memory table is bounded and LRU-evicted,
     * so a pair that ages out and comes back restarts its counters. The
     * file is the longer memory and must not lose the earlier steering
     * — same reason the #42 flow counters upsert with MAX. */
    "  req_count=MAX(btm_requests.req_count,excluded.req_count),"
    "  imminent_count=MAX(btm_requests.imminent_count,"
    "                     excluded.imminent_count),"
    "  last_request_mode=excluded.last_request_mode,"
    "  disassoc_timer=excluded.disassoc_timer,"
    "  validity_interval=excluded.validity_interval,"
    "  candidates=excluded.candidates,"
    "  candidate_count=excluded.candidate_count,"
    "  first_seen=MIN(btm_requests.first_seen,excluded.first_seen),"
    "  last_seen=MAX(btm_requests.last_seen,excluded.last_seen)",

[ST_WIFI_MERGED] =
    "INSERT INTO wifi_merged (entity,sensor_mask,seen_by,best_rssi,"
    "best_sensor,channel,freq_mhz,observations,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
    " ON CONFLICT(entity) DO UPDATE SET"
    /* Coverage only accumulates — a radio that heard this entity once
     * still heard it, even if it is tuned elsewhere now. */
    "  sensor_mask=(wifi_merged.sensor_mask | excluded.sensor_mask),"
    "  seen_by=MAX(wifi_merged.seen_by,excluded.seen_by),"
    "  best_rssi=MAX(wifi_merged.best_rssi,excluded.best_rssi),"
    "  best_sensor=excluded.best_sensor, channel=excluded.channel,"
    "  freq_mhz=excluded.freq_mhz, observations=excluded.observations,"
    "  first_seen=MIN(wifi_merged.first_seen,excluded.first_seen),"
    "  last_seen=MAX(wifi_merged.last_seen,excluded.last_seen)",
[ST_ARP] =
    "INSERT INTO arp (ip,mac,iface,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5)"
    " ON CONFLICT(ip,mac) DO UPDATE SET iface=excluded.iface,"
    "  first_seen=MIN(arp.first_seen,excluded.first_seen),"
    "  last_seen=MAX(arp.last_seen,excluded.last_seen)",
[ST_DHCP_LEASE] =
    "INSERT INTO dhcp_leases (ip,hostname,expire,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5)"
    " ON CONFLICT(ip) DO UPDATE SET hostname=excluded.hostname,"
    "  expire=excluded.expire,"
    "  first_seen=MIN(dhcp_leases.first_seen,excluded.first_seen),"
    "  last_seen=MAX(dhcp_leases.last_seen,excluded.last_seen)",
[ST_TOP_HOST] =
    "INSERT INTO top_hosts (ip,hostname,owner,conn_count,rx_bytes,tx_bytes,"
    "first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
    " ON CONFLICT(ip) DO UPDATE SET hostname=excluded.hostname,"
    "  owner=excluded.owner, conn_count=excluded.conn_count,"
    /* Byte counters are cumulative-since-first_seen in state and reset
     * when a host ages out of the ring, so keep the high-water mark
     * rather than letting a fresh entry zero the history. */
    "  rx_bytes=MAX(top_hosts.rx_bytes,excluded.rx_bytes),"
    "  tx_bytes=MAX(top_hosts.tx_bytes,excluded.tx_bytes),"
    "  first_seen=MIN(top_hosts.first_seen,excluded.first_seen),"
    "  last_seen=MAX(top_hosts.last_seen,excluded.last_seen)",
[ST_MDNS] =
    "INSERT INTO mdns_services (instance,service,host,ip,port,first_seen,"
    "last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7)"
    " ON CONFLICT(instance) DO UPDATE SET service=excluded.service,"
    "  host=excluded.host, ip=excluded.ip, port=excluded.port,"
    "  first_seen=MIN(mdns_services.first_seen,excluded.first_seen),"
    "  last_seen=MAX(mdns_services.last_seen,excluded.last_seen)",
[ST_NBNS] =
    "INSERT INTO nbns_names (name,suffix,ip,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5)"
    " ON CONFLICT(name,suffix) DO UPDATE SET ip=excluded.ip,"
    "  first_seen=MIN(nbns_names.first_seen,excluded.first_seen),"
    "  last_seen=MAX(nbns_names.last_seen,excluded.last_seen)",
[ST_SSDP] =
    "INSERT INTO ssdp_devices (usn,ip,type,location,nts,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7)"
    " ON CONFLICT(usn) DO UPDATE SET ip=excluded.ip, type=excluded.type,"
    "  location=excluded.location, nts=excluded.nts,"
    "  first_seen=MIN(ssdp_devices.first_seen,excluded.first_seen),"
    "  last_seen=MAX(ssdp_devices.last_seen,excluded.last_seen)",
[ST_NDP_RA] =
    "INSERT INTO ndp_ras (src_ip,src_mac,cur_hop_limit,flags,"
    "router_lifetime,ra_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
    " ON CONFLICT(src_ip) DO UPDATE SET src_mac=excluded.src_mac,"
    "  cur_hop_limit=excluded.cur_hop_limit, flags=excluded.flags,"
    "  router_lifetime=excluded.router_lifetime,"
    "  ra_count=excluded.ra_count,"
    "  first_seen=MIN(ndp_ras.first_seen,excluded.first_seen),"
    "  last_seen=MAX(ndp_ras.last_seen,excluded.last_seen)",
[ST_NDP_PREFIX] =
    "INSERT INTO ndp_ra_prefixes (src_ip,prefix,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4)"
    " ON CONFLICT(src_ip,prefix) DO UPDATE SET"
    "  first_seen=MIN(ndp_ra_prefixes.first_seen,excluded.first_seen),"
    "  last_seen=MAX(ndp_ra_prefixes.last_seen,excluded.last_seen)",
[ST_SENSOR] =
    "INSERT INTO sensors (kind,iface,name,state,observed,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7)"
    " ON CONFLICT(kind,iface) DO UPDATE SET name=excluded.name,"
    "  state=excluded.state, observed=excluded.observed,"
    "  first_seen=MIN(sensors.first_seen,excluded.first_seen),"
    "  last_seen=MAX(sensors.last_seen,excluded.last_seen)",
[ST_BGP] =
    "INSERT INTO bgp_sessions (peer_a,peer_b,open_count,update_count,"
    "notification_count,keepalive_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
    " ON CONFLICT(peer_a,peer_b) DO UPDATE SET"
    /* Counters keep a high-water mark: the in-memory ring resets a
     * flow's counts when it is evicted, and the durable row means
     * "what has this pair done", not "since the last eviction". Every
     * protocol-flow table below follows the same rule. */
    "  open_count=MAX(bgp_sessions.open_count,excluded.open_count),"
    "  update_count=MAX(bgp_sessions.update_count,excluded.update_count),"
    "  notification_count=MAX(bgp_sessions.notification_count,excluded.notification_count),"
    "  keepalive_count=MAX(bgp_sessions.keepalive_count,excluded.keepalive_count),"
    "  first_seen=MIN(bgp_sessions.first_seen,excluded.first_seen),"
    "  last_seen=MAX(bgp_sessions.last_seen,excluded.last_seen)",
[ST_SSH] =
    "INSERT INTO ssh_flows (src_ip,dst_ip,banner_count,server_banner,"
    "first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6)"
    " ON CONFLICT(src_ip,dst_ip) DO UPDATE SET"
    "  banner_count=MAX(ssh_flows.banner_count,excluded.banner_count),"
    "  server_banner=excluded.server_banner,"
    "  first_seen=MIN(ssh_flows.first_seen,excluded.first_seen),"
    "  last_seen=MAX(ssh_flows.last_seen,excluded.last_seen)",
[ST_RDP] =
    "INSERT INTO rdp_flows (src_ip,dst_ip,connect_req_count,last_cookie,"
    "proto_mask,first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7)"
    " ON CONFLICT(src_ip,dst_ip) DO UPDATE SET"
    "  connect_req_count=MAX(rdp_flows.connect_req_count,excluded.connect_req_count),"
    "  last_cookie=excluded.last_cookie,"
    /* Requested-protocol bits accumulate — a client that once asked for
     * legacy RDP did ask for it, whatever it negotiates later. */
    "  proto_mask=(rdp_flows.proto_mask | excluded.proto_mask),"
    "  first_seen=MIN(rdp_flows.first_seen,excluded.first_seen),"
    "  last_seen=MAX(rdp_flows.last_seen,excluded.last_seen)",
[ST_SNMP] =
    "INSERT INTO snmp_flows (src_ip,dst_ip,get_count,getnext_count,"
    "getbulk_count,set_count,response_count,trap_count,version,"
    "community_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"
    " ON CONFLICT(src_ip,dst_ip) DO UPDATE SET"
    "  get_count=MAX(snmp_flows.get_count,excluded.get_count),"
    "  getnext_count=MAX(snmp_flows.getnext_count,excluded.getnext_count),"
    "  getbulk_count=MAX(snmp_flows.getbulk_count,excluded.getbulk_count),"
    "  set_count=MAX(snmp_flows.set_count,excluded.set_count),"
    "  response_count=MAX(snmp_flows.response_count,excluded.response_count),"
    "  trap_count=MAX(snmp_flows.trap_count,excluded.trap_count),"
    "  version=excluded.version,"
    "  community_count=MAX(snmp_flows.community_count,excluded.community_count),"
    "  first_seen=MIN(snmp_flows.first_seen,excluded.first_seen),"
    "  last_seen=MAX(snmp_flows.last_seen,excluded.last_seen)",
[ST_MQTT] =
    "INSERT INTO mqtt_flows (src_ip,dst_ip,connect_count,connack_fail_count,"
    "subscribe_count,publish_count,proto_level,last_username,"
    "first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
    " ON CONFLICT(src_ip,dst_ip) DO UPDATE SET"
    "  connect_count=MAX(mqtt_flows.connect_count,excluded.connect_count),"
    "  connack_fail_count=MAX(mqtt_flows.connack_fail_count,excluded.connack_fail_count),"
    "  subscribe_count=MAX(mqtt_flows.subscribe_count,excluded.subscribe_count),"
    "  publish_count=MAX(mqtt_flows.publish_count,excluded.publish_count),"
    "  proto_level=excluded.proto_level, last_username=excluded.last_username,"
    "  first_seen=MIN(mqtt_flows.first_seen,excluded.first_seen),"
    "  last_seen=MAX(mqtt_flows.last_seen,excluded.last_seen)",
[ST_LDAP] =
    "INSERT INTO ldap_events (src_ip,bind_count,bind_anon_count,"
    "search_count,search_ref_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7)"
    " ON CONFLICT(src_ip) DO UPDATE SET"
    "  bind_count=MAX(ldap_events.bind_count,excluded.bind_count),"
    "  bind_anon_count=MAX(ldap_events.bind_anon_count,excluded.bind_anon_count),"
    "  search_count=MAX(ldap_events.search_count,excluded.search_count),"
    "  search_ref_count=MAX(ldap_events.search_ref_count,excluded.search_ref_count),"
    "  first_seen=MIN(ldap_events.first_seen,excluded.first_seen),"
    "  last_seen=MAX(ldap_events.last_seen,excluded.last_seen)",
[ST_KERB] =
    "INSERT INTO kerb_events (src_ip,as_req_count,as_rep_count,tgs_req_count,"
    "tgs_rep_count,preauth_required_count,preauth_failed_count,"
    "principal_unknown_count,error_other_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"
    " ON CONFLICT(src_ip) DO UPDATE SET"
    "  as_req_count=MAX(kerb_events.as_req_count,excluded.as_req_count),"
    "  as_rep_count=MAX(kerb_events.as_rep_count,excluded.as_rep_count),"
    "  tgs_req_count=MAX(kerb_events.tgs_req_count,excluded.tgs_req_count),"
    "  tgs_rep_count=MAX(kerb_events.tgs_rep_count,excluded.tgs_rep_count),"
    "  preauth_required_count=MAX(kerb_events.preauth_required_count,excluded.preauth_required_count),"
    "  preauth_failed_count=MAX(kerb_events.preauth_failed_count,excluded.preauth_failed_count),"
    "  principal_unknown_count=MAX(kerb_events.principal_unknown_count,excluded.principal_unknown_count),"
    "  error_other_count=MAX(kerb_events.error_other_count,excluded.error_other_count),"
    "  first_seen=MIN(kerb_events.first_seen,excluded.first_seen),"
    "  last_seen=MAX(kerb_events.last_seen,excluded.last_seen)",
[ST_SMB] =
    "INSERT INTO smb_sessions (client_ip,server_ip,server_port,dialect,"
    "obs_count,first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7)"
    " ON CONFLICT(client_ip,server_ip,server_port) DO UPDATE SET"
    /* Dialect is sticky to SMB1, mirroring the in-memory rule: once a
     * flow has spoken SMB1 that is the finding, and a later SMB2
     * negotiation on the same pair must not erase it. */
    "  dialect=CASE WHEN smb_sessions.dialect='SMB1' OR excluded.dialect='SMB1'"
    "    THEN 'SMB1' ELSE excluded.dialect END,"
    "  obs_count=MAX(smb_sessions.obs_count,excluded.obs_count),"
    "  first_seen=MIN(smb_sessions.first_seen,excluded.first_seen),"
    "  last_seen=MAX(smb_sessions.last_seen,excluded.last_seen)",
[ST_ALERT] =
    "INSERT INTO alerts (key,first_seen,last_seen,type,sev,title,detail,"
    "technique,match_ip,match_port,count,incident_id,incident_count,"
    "incident_first_seen,lat,lon,alt_m,acc_m,loc_src,loc_ts,site_id)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?11,?13,"
    "?14,?15,?16,?17,?18,?19," SQL_OPEN_SITE ")"
    /* site_id (#256) is the insert's alone: the epoch the row was first
     * written in, never moved by a later write. */
    " ON CONFLICT(key,first_seen) DO UPDATE SET"
    "  last_seen=MAX(alerts.last_seen,excluded.last_seen),"
    /* The finding's peak severity, and the detail of the latest write
     * at that peak. Latest-wins was the engine's rule for one
     * incident; once a row holds every incident of a key (#170) it
     * let a LOW reopen erase the CRIT before it from the file, and
     * the compactor's MAX(sev) and the live row meant different
     * things. A tie takes the new detail, so a steady finding still
     * shows its current evidence. */
    "  sev=MAX(alerts.sev,excluded.sev),"
    "  detail=CASE WHEN excluded.sev>=alerts.sev"
    "    THEN excluded.detail ELSE alerts.detail END,"
    /* One row per finding (#170). The same incident written again moves
     * `count` by what its own count moved since the last write; a
     * different incident on the row (a reopen, or the first write after
     * a restart or a v7 migration, where the stored id is someone
     * else's or NULL) adds its whole count and is one more reopen.
     * Every SET expression reads the row as it was, so the CASEs agree
     * with each other. */
    "  count=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    THEN alerts.count+MAX(excluded.incident_count-alerts.incident_count,0)"
    "    ELSE alerts.count+excluded.incident_count END,"
    "  incident_count=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    THEN MAX(alerts.incident_count,excluded.incident_count)"
    "    ELSE excluded.incident_count END,"
    "  reopens=alerts.reopens+"
    "    (CASE WHEN alerts.incident_id IS excluded.incident_id THEN 0 ELSE 1 END),"
    "  incident_id=excluded.incident_id,"
    "  incident_first_seen=excluded.incident_first_seen,"
    /* Schema v9: the location stamp is the current incident's. Within
     * one incident a recorded stamp is never overwritten (the engine
     * stamps once, at open, so a later write carries the same one; a
     * restart re-writing the incident with no fix must not erase it);
     * a different incident brings its own, NULL included. The six move
     * together under one condition. */
    "  lat=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    AND alerts.loc_src IS NOT NULL THEN alerts.lat ELSE excluded.lat END,"
    "  lon=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    AND alerts.loc_src IS NOT NULL THEN alerts.lon ELSE excluded.lon END,"
    "  alt_m=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    AND alerts.loc_src IS NOT NULL THEN alerts.alt_m ELSE excluded.alt_m END,"
    "  acc_m=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    AND alerts.loc_src IS NOT NULL THEN alerts.acc_m ELSE excluded.acc_m END,"
    "  loc_ts=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    AND alerts.loc_src IS NOT NULL THEN alerts.loc_ts ELSE excluded.loc_ts END,"
    "  loc_src=CASE WHEN alerts.incident_id IS excluded.incident_id"
    "    AND alerts.loc_src IS NOT NULL THEN alerts.loc_src ELSE excluded.loc_src END",
[ST_DEV_POS] =
    "INSERT OR IGNORE INTO device_positions (mac,last_seen,lat,lon,acc_m,rssi)"
    " VALUES (?1,?2,?3,?4,?5,?6)",
/* #242 item 2: one row per closed coverage interval. */
[ST_COV_IV] =
    "INSERT INTO coverage_intervals (start,last_seen,dur_ms,radio_ms,"
    "ms_24,ms_5,ms_5dfs,ms_6,ms_unknown,"
    "f_beacon,f_probe,f_auth,f_assoc,f_deauth,f_action,f_ctrl,f_data,f_eapol,"
    "f_other,f_fcs_bad,cap_drop,cap_ifdrop,mon_drop,mon_ifdrop,chan_overflow,"
    "chans,sources) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,"
    "?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27)",
/* #244: one row per changed answer of a site question. */
[ST_QSTATUS] =
    "INSERT INTO question_status (last_seen,daemon,qid,priority,question,"
    "source,status,why,kinds,observable,partly,blind,n_alerts,found,ids)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
/* v23: a drain adds the probes counted since the last one to the
 * (mac, ssid, bucket) row, so a key drained several times in its bucket
 * stays one row whose count is the bucket's total. */
[ST_PROBE_HIST] =
    "INSERT INTO probe_history (mac,ssid,bucket,count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6)"
    " ON CONFLICT(mac,ssid,bucket) DO UPDATE SET"
    "  count=probe_history.count+excluded.count,"
    "  first_seen=MIN(probe_history.first_seen,excluded.first_seen),"
    "  last_seen=MAX(probe_history.last_seen,excluded.last_seen)",
/* v26 (#265 slice 3): the drone table's newest state per transmitter.
 * first_seen keeps the file's earliest; a NULL Basic ID, Location or
 * System column on the row being written keeps what the file holds, so
 * a transmitter that went quiet on one message type keeps its last. */
[ST_DRONE] =
    "INSERT INTO drones (mac,via,first_seen,last_seen,frames,rssi,id_type,"
    "ua_type,uas_id,status,lat,lon,alt_geo_m,alt_baro_m,height_m,height_ref,"
    "speed_mps,track_deg,vspeed_mps,loc_seen,op_loc_type,op_lat,op_lon,"
    "op_alt_m,op_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,"
    "?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)"
    " ON CONFLICT(mac) DO UPDATE SET"
    "  via=drones.via|excluded.via,"
    "  first_seen=MIN(drones.first_seen,excluded.first_seen),"
    "  last_seen=MAX(drones.last_seen,excluded.last_seen),"
    "  frames=excluded.frames,"
    "  rssi=coalesce(excluded.rssi,drones.rssi),"
    "  id_type=coalesce(excluded.id_type,drones.id_type),"
    "  ua_type=coalesce(excluded.ua_type,drones.ua_type),"
    "  uas_id=CASE WHEN excluded.id_type IS NULL THEN drones.uas_id"
    "         ELSE excluded.uas_id END,"
    "  status=CASE WHEN excluded.loc_seen IS NULL THEN drones.status ELSE excluded.status END,"
    "  lat=CASE WHEN excluded.loc_seen IS NULL THEN drones.lat ELSE excluded.lat END,"
    "  lon=CASE WHEN excluded.loc_seen IS NULL THEN drones.lon ELSE excluded.lon END,"
    "  alt_geo_m=CASE WHEN excluded.loc_seen IS NULL THEN drones.alt_geo_m ELSE excluded.alt_geo_m END,"
    "  alt_baro_m=CASE WHEN excluded.loc_seen IS NULL THEN drones.alt_baro_m ELSE excluded.alt_baro_m END,"
    "  height_m=CASE WHEN excluded.loc_seen IS NULL THEN drones.height_m ELSE excluded.height_m END,"
    "  height_ref=CASE WHEN excluded.loc_seen IS NULL THEN drones.height_ref ELSE excluded.height_ref END,"
    "  speed_mps=CASE WHEN excluded.loc_seen IS NULL THEN drones.speed_mps ELSE excluded.speed_mps END,"
    "  track_deg=CASE WHEN excluded.loc_seen IS NULL THEN drones.track_deg ELSE excluded.track_deg END,"
    "  vspeed_mps=CASE WHEN excluded.loc_seen IS NULL THEN drones.vspeed_mps ELSE excluded.vspeed_mps END,"
    "  loc_seen=coalesce(excluded.loc_seen,drones.loc_seen),"
    "  op_loc_type=CASE WHEN excluded.op_seen IS NULL THEN drones.op_loc_type ELSE excluded.op_loc_type END,"
    "  op_lat=CASE WHEN excluded.op_seen IS NULL THEN drones.op_lat ELSE excluded.op_lat END,"
    "  op_lon=CASE WHEN excluded.op_seen IS NULL THEN drones.op_lon ELSE excluded.op_lon END,"
    "  op_alt_m=CASE WHEN excluded.op_seen IS NULL THEN drones.op_alt_m ELSE excluded.op_alt_m END,"
    "  op_seen=coalesce(excluded.op_seen,drones.op_seen)",
/* v28 (#301 slice 2). The inventory keeps the earliest first_seen and
 * the latest last_seen; msgs and payloads are the newest the table
 * held (sloth's since the row was made, not a sum); a value the newest
 * frames did not carry keeps what the row had. */
[ST_VDL2_STN] =
    "INSERT INTO vdl2_stations (addr,addr_type,first_seen,last_seen,msgs,payloads,"
    "status,cr,frame_type,cmd,dst_addr,dst_type,freq_hz,sig_dbfs,noise_dbfs,"
    "skew_ppm,fec_octets,burst_octets) VALUES"
    " (?1,?2,?3,?4,?5,?6,NULLIF(?7,''),NULLIF(?8,''),NULLIF(?9,''),NULLIF(?10,''),"
    "NULLIF(?11,''),NULLIF(?12,''),?13,?14,?15,?16,?17,?18)"
    " ON CONFLICT(addr,addr_type) DO UPDATE SET"
    "  first_seen=MIN(vdl2_stations.first_seen, excluded.first_seen),"
    "  last_seen=MAX(vdl2_stations.last_seen, excluded.last_seen),"
    "  msgs=excluded.msgs, payloads=excluded.payloads,"
    "  status=COALESCE(excluded.status, vdl2_stations.status),"
    "  cr=COALESCE(excluded.cr, vdl2_stations.cr),"
    "  frame_type=COALESCE(excluded.frame_type, vdl2_stations.frame_type),"
    "  cmd=CASE WHEN excluded.frame_type IS NULL THEN vdl2_stations.cmd"
    "    ELSE excluded.cmd END,"
    "  dst_addr=COALESCE(excluded.dst_addr, vdl2_stations.dst_addr),"
    "  dst_type=CASE WHEN excluded.dst_addr IS NULL THEN vdl2_stations.dst_type"
    "    ELSE excluded.dst_type END,"
    "  freq_hz=COALESCE(excluded.freq_hz, vdl2_stations.freq_hz),"
    "  sig_dbfs=COALESCE(excluded.sig_dbfs, vdl2_stations.sig_dbfs),"
    "  noise_dbfs=COALESCE(excluded.noise_dbfs, vdl2_stations.noise_dbfs),"
    "  skew_ppm=COALESCE(excluded.skew_ppm, vdl2_stations.skew_ppm),"
    "  fec_octets=COALESCE(excluded.fec_octets, vdl2_stations.fec_octets),"
    "  burst_octets=COALESCE(excluded.burst_octets, vdl2_stations.burst_octets)",
/* v26: one point of a drone's path per transmitter and second. INSERT
 * OR IGNORE: the key is (mac, last_seen), and a second tick that sees
 * the same Location writes the same fact. */
[ST_DRONE_TRACK] =
    "INSERT OR IGNORE INTO drone_track (mac,last_seen,lat,lon,alt_geo_m,"
    "height_m,speed_mps,track_deg) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
[ST_SENSOR_POS] =
    "INSERT OR IGNORE INTO sensor_positions (last_seen,lat,lon,alt_m,acc_m,"
    "loc_src,sats,hdop) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
/* GNSS observation (2026-11-02). INSERT OR REPLACE: within one second
 * the newest state of the key is the one worth keeping. */
[ST_GNSS_FIX] =
    "INSERT OR REPLACE INTO gnss_fixes (last_seen,src,mode,status,nsat,usat,"
    "hdop,vdop,pdop,eph,epv,lat,lon,alt_m,speed_mps,track_deg,time_off_ms,jam,"
    "cn0_mean) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,"
    "?17,?18,?19)",
[ST_GNSS_SIGHT] =
    "INSERT OR REPLACE INTO gnss_sightings (last_seen,gnssid,prn,svid,el,az,"
    "cn0,used,health) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
/* ADS-B (#26, schema v12). The inventory row keeps the earliest
 * first_seen, the newest non-empty callsign / squawk / category, the
 * altitude, speed and RSSI extremes, and counts a visit each time
 * sloth's own first_seen for the address moves (the row expired and
 * the address came back). visit_first is that first_seen. */
[ST_ADSB_AC] =
    "INSERT INTO adsb_aircraft (hex,non_icao,first_seen,last_seen,visit_first,"
    "visits,sightings,flight,squawk,category,source_type,emergency_seen,"
    "alt_min,alt_max,gs_max,rssi_max,messages,pos_seen)"
    " VALUES (?1,?2,?3,?4,?3,1,1,NULLIF(?5,''),NULLIF(?6,''),NULLIF(?7,''),"
    "NULLIF(?8,''),?9,?10,?10,?11,?12,?13,?14)"
    " ON CONFLICT(hex) DO UPDATE SET"
    "  first_seen=MIN(adsb_aircraft.first_seen, excluded.first_seen),"
    "  last_seen=MAX(adsb_aircraft.last_seen, excluded.last_seen),"
    "  visits=adsb_aircraft.visits +"
    "    (excluded.visit_first <> adsb_aircraft.visit_first),"
    "  visit_first=excluded.visit_first,"
    "  sightings=adsb_aircraft.sightings + 1,"
    "  flight=COALESCE(excluded.flight, adsb_aircraft.flight),"
    "  squawk=COALESCE(excluded.squawk, adsb_aircraft.squawk),"
    "  category=COALESCE(excluded.category, adsb_aircraft.category),"
    "  source_type=COALESCE(excluded.source_type, adsb_aircraft.source_type),"
    "  emergency_seen=MAX(adsb_aircraft.emergency_seen, excluded.emergency_seen),"
    "  alt_min=COALESCE(MIN(adsb_aircraft.alt_min, excluded.alt_min),"
    "    adsb_aircraft.alt_min, excluded.alt_min),"
    "  alt_max=COALESCE(MAX(adsb_aircraft.alt_max, excluded.alt_max),"
    "    adsb_aircraft.alt_max, excluded.alt_max),"
    "  gs_max=COALESCE(MAX(adsb_aircraft.gs_max, excluded.gs_max),"
    "    adsb_aircraft.gs_max, excluded.gs_max),"
    "  rssi_max=COALESCE(MAX(adsb_aircraft.rssi_max, excluded.rssi_max),"
    "    adsb_aircraft.rssi_max, excluded.rssi_max),"
    "  messages=COALESCE(excluded.messages, adsb_aircraft.messages),"
    "  pos_seen=MAX(adsb_aircraft.pos_seen, excluded.pos_seen)",
[ST_ADSB_SIGHT] =
    "INSERT OR REPLACE INTO adsb_sightings (last_seen,hex,heard,flight,squawk,"
    "emergency,category,on_ground,alt_baro,alt_geom,alt_band,gs,track,"
    "baro_rate,lat,lon,rssi,messages,source_type) VALUES (?1,?2,?3,"
    "NULLIF(?4,''),NULLIF(?5,''),NULLIF(?6,''),NULLIF(?7,''),?8,?9,?10,?11,"
    "?12,?13,?14,?15,?16,?17,?18,NULLIF(?19,''))",
/* APRS (schema v13, is_igate/messages v24 #254 slice 4). One upsert
 * per packet: the inventory keeps the earliest first_seen and the
 * latest last_seen, counts the packet, counts a visit each time
 * sloth's own first_seen for the call moves (visit_first is that
 * first_seen), and keeps the newest non-empty via, dti, symbol,
 * position, comment, status and system, the best level, whether any
 * packet was heard direct, whether any packet was a third-party
 * header (is_igate, sticky like heard_direct) and a running count of
 * message/ack/rej/bulletin/announcement packets (messages). */
[ST_APRS_STN] =
    "INSERT INTO aprs_stations (call,first_seen,last_seen,visit_first,visits,"
    "packets,via,heard_direct,best_level,dti,symbol,lat,lon,pos_ts,comment,"
    "status,system,is_igate,messages) VALUES (?1,?2,?2,?3,1,1,NULLIF(?4,''),"
    "?5,?6,NULLIF(?7,''),NULLIF(?8,''),?9,?10,?11,NULLIF(?12,''),"
    "NULLIF(?13,''),NULLIF(?14,''),?15,?16)"
    " ON CONFLICT(call) DO UPDATE SET"
    "  first_seen=MIN(aprs_stations.first_seen, excluded.first_seen),"
    "  last_seen=MAX(aprs_stations.last_seen, excluded.last_seen),"
    "  visits=aprs_stations.visits +"
    "    (excluded.visit_first <> aprs_stations.visit_first),"
    "  visit_first=excluded.visit_first,"
    "  packets=aprs_stations.packets + 1,"
    "  via=COALESCE(excluded.via, aprs_stations.via),"
    "  heard_direct=MAX(aprs_stations.heard_direct, excluded.heard_direct),"
    "  best_level=COALESCE(MAX(aprs_stations.best_level, excluded.best_level),"
    "    aprs_stations.best_level, excluded.best_level),"
    "  dti=COALESCE(excluded.dti, aprs_stations.dti),"
    "  symbol=COALESCE(excluded.symbol, aprs_stations.symbol),"
    "  lat=COALESCE(excluded.lat, aprs_stations.lat),"
    "  lon=COALESCE(excluded.lon, aprs_stations.lon),"
    "  pos_ts=COALESCE(excluded.pos_ts, aprs_stations.pos_ts),"
    "  comment=COALESCE(excluded.comment, aprs_stations.comment),"
    "  status=COALESCE(excluded.status, aprs_stations.status),"
    "  system=COALESCE(excluded.system, aprs_stations.system),"
    "  is_igate=MAX(aprs_stations.is_igate, excluded.is_igate),"
    "  messages=aprs_stations.messages + excluded.messages",
/* Victron (schema v15). The inventory keeps the earliest first_seen
 * and the latest last_seen; every other column is the newest sloth's
 * table held (the counts are sloth's since it started, not a sum), and
 * services is the newest session's list, cleared by a session that
 * listed none. */
[ST_VICTRON_DEV] =
    "INSERT INTO victron_devices (mac,first_seen,last_seen,serial,model,record,"
    "session,services,last_readout,last_gatt,readings,sessions,rssi) VALUES"
    " (?1,?2,?3,NULLIF(?4,''),NULLIF(?5,''),NULLIF(?6,''),NULLIF(?7,''),"
    "NULLIF(?8,''),NULLIF(?9,0),NULLIF(?10,0),?11,?12,?13)"
    " ON CONFLICT(mac) DO UPDATE SET"
    "  first_seen=MIN(victron_devices.first_seen, excluded.first_seen),"
    "  last_seen=MAX(victron_devices.last_seen, excluded.last_seen),"
    "  serial=COALESCE(excluded.serial, victron_devices.serial),"
    "  model=COALESCE(excluded.model, victron_devices.model),"
    "  record=COALESCE(excluded.record, victron_devices.record),"
    "  session=COALESCE(excluded.session, victron_devices.session),"
    "  services=excluded.services,"
    "  last_readout=COALESCE(MAX(victron_devices.last_readout, excluded.last_readout),"
    "    victron_devices.last_readout, excluded.last_readout),"
    "  last_gatt=COALESCE(MAX(victron_devices.last_gatt, excluded.last_gatt),"
    "    victron_devices.last_gatt, excluded.last_gatt),"
    "  readings=excluded.readings, sessions=excluded.sessions,"
    "  rssi=COALESCE(excluded.rssi, victron_devices.rssi)",
[ST_VICTRON_READ] =
    "INSERT INTO victron_readings (last_seen,mac,src,rssi,voltage_v,aux_voltage_v,"
    "mid_voltage_v,input_v,output_v,current_a,power_w,consumed_ah,soc_pct,ttg_min,"
    "temperature_c,ac_voltage_v,ac_current_a,ac_apparent_va,alarm_reason,aux_input,"
    "device_state,charger_error,off_reason)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,"
    "?21,?22,?23)",
[ST_APRS_PKT] =
    "INSERT INTO aprs_packets (last_seen,source,heard,dti,name,symbol,lat,lon,"
    "speed_kt,course,alt_m,level,status,comment,"
    "tocall,path,is_igate,msg_kind,msg_addressee,"
    "wx_has,wx_wind_dir_deg,wx_wind_mph,wx_gust_mph,wx_temp_f,"
    "wx_rain_1h_cin,wx_rain_24h_cin,wx_rain_mid_cin,wx_humidity_pct,"
    "wx_pressure_dmbar,wx_luminosity_wm2) VALUES (?1,?2,NULLIF(?3,''),"
    "NULLIF(?4,''),NULLIF(?5,''),NULLIF(?6,''),?7,?8,?9,?10,?11,?12,"
    "NULLIF(?13,''),NULLIF(?14,''),"
    "NULLIF(?15,''),NULLIF(?16,''),?17,?18,NULLIF(?19,''),"
    "?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30)",
/* The key's newest row, which the write above continues instead of
 * starting one under the engine's first_seen (#170). The engine keeps
 * first_seen across a reopen in its side table, but that table is LRU
 * bounded and dies with the process; the file is what survives both. A
 * key prefix of the primary key, so an index seek. */
[ST_ALERT_ROW] =
    "SELECT first_seen FROM alerts WHERE key=?1"
    " ORDER BY first_seen DESC LIMIT 1",
/* One incident's own figures (#175, schema v11). Written from the
 * engine's hook and from the snapshot, in that order within a tick, so
 * every column is monotone or sticky and two writes of one incident in
 * either order leave the same row: the span widens, the peak and the
 * two counters only rise, and a close once recorded stays. `sev` is the
 * one latest-wins column, and the snapshot write (the newer of the two)
 * is the last to set it. */
[ST_INCIDENT] =
    "INSERT INTO alert_incidents (key,incident_id,type,first_seen,last_seen,"
    "sev,peak_sev,count,observations,closed_at,reason,"
    "complete,complete_why,latency_ms,corroboration,src_state,"
    "state,prelim_at,confirmed_at,withdraw_why,site_id)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,"
    "?17,?18,?19,?20," SQL_OPEN_SITE ")"
    " ON CONFLICT(key,incident_id) DO UPDATE SET"
    "  first_seen=MIN(alert_incidents.first_seen,excluded.first_seen),"
    "  last_seen=MAX(alert_incidents.last_seen,excluded.last_seen),"
    "  sev=excluded.sev,"
    "  peak_sev=MAX(alert_incidents.peak_sev,excluded.peak_sev),"
    "  count=MAX(alert_incidents.count,excluded.count),"
    "  observations=MAX(alert_incidents.observations,excluded.observations),"
    "  closed_at=COALESCE(alert_incidents.closed_at,excluded.closed_at),"
    "  reason=COALESCE(alert_incidents.reason,excluded.reason),"
    /* The quality fields (#246) keep the same order-free property: a
     * partial stays partial with the word it was first written with,
     * the latency is set once, the radios only rise, and src_state is
     * the latest known, like sev. A NULL never clears a value. */
    "  complete=CASE WHEN alert_incidents.complete='partial'"
    "    THEN alert_incidents.complete"
    "    ELSE COALESCE(excluded.complete,alert_incidents.complete) END,"
    "  complete_why=CASE WHEN alert_incidents.complete='partial'"
    "    THEN alert_incidents.complete_why"
    "    ELSE COALESCE(excluded.complete_why,alert_incidents.complete_why) END,"
    "  latency_ms=COALESCE(alert_incidents.latency_ms,excluded.latency_ms),"
    "  corroboration=COALESCE(MAX(alert_incidents.corroboration,"
    "    excluded.corroboration),alert_incidents.corroboration,"
    "    excluded.corroboration),"
    "  src_state=COALESCE(excluded.src_state,alert_incidents.src_state),"
    /* The lifecycle (#245), order-free the same way: `state` is the
     * latest, like sev, except that a withdrawn incident stays
     * withdrawn (it is closed); the two times and the why are set
     * once. */
    "  state=CASE WHEN alert_incidents.state='withdrawn'"
    "    THEN alert_incidents.state"
    "    ELSE COALESCE(excluded.state,alert_incidents.state) END,"
    "  prelim_at=COALESCE(alert_incidents.prelim_at,excluded.prelim_at),"
    "  confirmed_at=COALESCE(alert_incidents.confirmed_at,excluded.confirmed_at),"
    "  withdraw_why=COALESCE(alert_incidents.withdraw_why,excluded.withdraw_why)",
/* The per-key bound (DB_INCIDENTS_PER_KEY): every incident of the key
 * but its newest ?2, newest by start and then by insertion. Both walk
 * idx_alert_incidents_key, so the cost is the key's rows, never the
 * table's. */
[ST_INCIDENT_TRIM] =
    "DELETE FROM alert_incidents WHERE key=?1 AND rowid NOT IN"
    " (SELECT rowid FROM alert_incidents WHERE key=?1"
    "  ORDER BY first_seen DESC, rowid DESC LIMIT ?2)",
[ST_CRED] =
    "INSERT INTO cleartext_creds (ts,src,dst,dst_port,protocol,username,"
    "pw_observed,first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)"
    " ON CONFLICT(ts,src,dst,dst_port,protocol) DO UPDATE SET"
    "  username=excluded.username,"
    /* Once a password was observed on an exposure, that stays true. */
    "  pw_observed=MAX(cleartext_creds.pw_observed,excluded.pw_observed),"
    "  last_seen=MAX(cleartext_creds.last_seen,excluded.last_seen)",
[ST_EAPOL] =
    "INSERT INTO eapol_events (bssid,sta_mac,ts,msg_num,ssid,has_pmkid,"
    "handshake_complete,signal_dbm,channel,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"
    " ON CONFLICT(bssid,sta_mac,ts,msg_num) DO UPDATE SET"
    "  ssid=excluded.ssid,"
    /* Both flags are monotonic: an M2 that later completes its
     * handshake, or a frame re-parsed with its PMKID recognised, must
     * not be downgraded by a subsequent partial observation. */
    "  has_pmkid=MAX(eapol_events.has_pmkid,excluded.has_pmkid),"
    "  handshake_complete=MAX(eapol_events.handshake_complete,"
    "                         excluded.handshake_complete),"
    "  signal_dbm=excluded.signal_dbm, channel=excluded.channel,"
    "  last_seen=MAX(eapol_events.last_seen,excluded.last_seen)",
[ST_DEAUTH] =
    "INSERT INTO deauth_events (src,dst,bssid,first_seen,last_seen,reason,"
    "subtype,obs_count,flood) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)"
    " ON CONFLICT(src,dst,bssid,first_seen) DO UPDATE SET"
    "  last_seen=MAX(deauth_events.last_seen,excluded.last_seen),"
    "  obs_count=MAX(deauth_events.obs_count,excluded.obs_count),"
    /* Once a burst crossed the flood threshold the episode was a
     * flood, even if the rate later drops below it. */
    "  flood=MAX(deauth_events.flood,excluded.flood)",
[ST_SEQCORR] =
    "INSERT INTO seqnum_correlations (mac_a,mac_b,mac_a_random,mac_b_random,"
    "gap,dt_ms,a_count,b_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
    " ON CONFLICT(mac_a,mac_b) DO UPDATE SET"
    "  mac_a_random=excluded.mac_a_random, mac_b_random=excluded.mac_b_random,"
    "  gap=excluded.gap, dt_ms=excluded.dt_ms,"
    "  a_count=MAX(seqnum_correlations.a_count,excluded.a_count),"
    "  b_count=MAX(seqnum_correlations.b_count,excluded.b_count),"
    "  first_seen=MIN(seqnum_correlations.first_seen,excluded.first_seen),"
    "  last_seen=MAX(seqnum_correlations.last_seen,excluded.last_seen)",
[ST_TWIN] =
    "INSERT INTO twin_episodes (ssid,real_bssid,twin_bssid,enc,real_rssi,"
    "twin_rssi,rssi_swing_dbm,attack_in_progress,attacker_oui,hash_mismatch,"
    "first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"
    " ON CONFLICT(ssid,real_bssid,twin_bssid) DO UPDATE SET"
    "  enc=excluded.enc, real_rssi=excluded.real_rssi,"
    "  twin_rssi=excluded.twin_rssi,"
    "  rssi_swing_dbm=MAX(twin_episodes.rssi_swing_dbm,excluded.rssi_swing_dbm),"
    /* Evidence flags latch: a twin that was caught mid-attack once was
     * caught mid-attack, whatever the next poll sees. */
    "  attack_in_progress=MAX(twin_episodes.attack_in_progress,"
    "                         excluded.attack_in_progress),"
    "  attacker_oui=MAX(twin_episodes.attacker_oui,excluded.attacker_oui),"
    "  hash_mismatch=MAX(twin_episodes.hash_mismatch,excluded.hash_mismatch),"
    "  first_seen=MIN(twin_episodes.first_seen,excluded.first_seen),"
    "  last_seen=MAX(twin_episodes.last_seen,excluded.last_seen)",
[ST_SCAN] =
    "INSERT INTO scan_entries (ip,port_count,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4)"
    " ON CONFLICT(ip) DO UPDATE SET"
    "  port_count=MAX(scan_entries.port_count,excluded.port_count),"
    "  first_seen=MIN(scan_entries.first_seen,excluded.first_seen),"
    "  last_seen=MAX(scan_entries.last_seen,excluded.last_seen)",
[ST_SCAN_PORT] =
    "INSERT INTO scan_entry_ports (ip,port,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4)"
    " ON CONFLICT(ip,port) DO UPDATE SET"
    "  first_seen=MIN(scan_entry_ports.first_seen,excluded.first_seen),"
    "  last_seen=MAX(scan_entry_ports.last_seen,excluded.last_seen)",
[ST_KARMA] =
    "INSERT INTO karma_candidates (bssid,ssid_count,pnl_overlap,pnl_best,"
    "pnl_jaccard_ppm,ie_uniform,deauth_chain,score,top_ssid,"
    "first_seen,last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"
    " ON CONFLICT(bssid) DO UPDATE SET"
    /* Evidence is high-water: the table is rebuilt from scratch each
     * poll, so a radio that is briefly quiet would otherwise erase the
     * peak that justified the alert. */
    "  ssid_count=MAX(karma_candidates.ssid_count,excluded.ssid_count),"
    "  pnl_overlap=MAX(karma_candidates.pnl_overlap,excluded.pnl_overlap),"
    "  pnl_best=MAX(karma_candidates.pnl_best,excluded.pnl_best),"
    "  pnl_jaccard_ppm=MAX(karma_candidates.pnl_jaccard_ppm,"
    "                      excluded.pnl_jaccard_ppm),"
    "  ie_uniform=MAX(karma_candidates.ie_uniform,excluded.ie_uniform),"
    "  deauth_chain=MAX(karma_candidates.deauth_chain,excluded.deauth_chain),"
    "  score=MAX(karma_candidates.score,excluded.score),"
    "  top_ssid=excluded.top_ssid,"
    "  first_seen=MIN(karma_candidates.first_seen,excluded.first_seen),"
    "  last_seen=MAX(karma_candidates.last_seen,excluded.last_seen)",
[ST_ROGUE_RADIUS] =
    "INSERT INTO rogue_radius (bssid,eap_types_seen,weak_method,"
    "identity_leaks,last_identity,nocert_sessions,nocert_no_hello,"
    "last_nocert_sta,last_nocert_ts,first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"
    " ON CONFLICT(bssid) DO UPDATE SET"
    /* Offered EAP methods accumulate — an AP that once offered MD5
     * offered it, whatever it advertises on the next handshake. */
    "  eap_types_seen=(rogue_radius.eap_types_seen | excluded.eap_types_seen),"
    "  weak_method=MAX(rogue_radius.weak_method,excluded.weak_method),"
    "  identity_leaks=MAX(rogue_radius.identity_leaks,excluded.identity_leaks),"
    /* MAX for the same reason every other counter here uses it: the
     * in-memory table is bounded and LRU-evicted, so a re-created row
     * restarts at zero and taking `excluded` would erase the sessions
     * that justified an alert still in the alerts table (#65). */
    "  nocert_sessions=MAX(rogue_radius.nocert_sessions,"
    "                      excluded.nocert_sessions),"
    "  nocert_no_hello=MAX(rogue_radius.nocert_no_hello,"
    "                      excluded.nocert_no_hello),"
    "  last_nocert_sta=excluded.last_nocert_sta,"
    "  last_nocert_ts=MAX(rogue_radius.last_nocert_ts,"
    "                     excluded.last_nocert_ts),"
    "  last_identity=excluded.last_identity,"
    "  first_seen=MIN(rogue_radius.first_seen,excluded.first_seen),"
    "  last_seen=MAX(rogue_radius.last_seen,excluded.last_seen)",
[ST_TWIN_EVIDENCE] =
    "INSERT INTO twin_evidence_snapshots (ssid,real_bssid,twin_bssid,"
    "confidence,diff_oui,same_oui,hashes_differ,late_arrival,attacker_oui,"
    "steered,self_steer,sibling,nbr_claim,carrier_ssid,mesh_vap,faint,"
    "inv_mismatch,inv_approved,inv_consulted,positive,context,hard,"
    "first_seen,last_seen)"
    " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,"
    "?18,?19,?20,?21,?22,?23,?24)"
    " ON CONFLICT(ssid,real_bssid,twin_bssid) DO UPDATE SET"
    /* Last write wins, deliberately not MAX-latched like every other
     * table above — see twin_evidence_snap_t's comment (sloth.h): this
     * is a label store, and it needs the vector as most recently
     * observed, not the loudest it ever reached. */
    "  confidence=excluded.confidence, diff_oui=excluded.diff_oui,"
    "  same_oui=excluded.same_oui, hashes_differ=excluded.hashes_differ,"
    "  late_arrival=excluded.late_arrival,"
    "  attacker_oui=excluded.attacker_oui, steered=excluded.steered,"
    "  self_steer=excluded.self_steer, sibling=excluded.sibling,"
    "  nbr_claim=excluded.nbr_claim, carrier_ssid=excluded.carrier_ssid,"
    "  mesh_vap=excluded.mesh_vap, faint=excluded.faint,"
    "  inv_mismatch=excluded.inv_mismatch,"
    "  inv_approved=excluded.inv_approved,"
    "  inv_consulted=excluded.inv_consulted, positive=excluded.positive,"
    "  context=excluded.context, hard=excluded.hard,"
    "  first_seen=MIN(twin_evidence_snapshots.first_seen,excluded.first_seen),"
    "  last_seen=excluded.last_seen",
};

/* ── helpers ─────────────────────────────────────────────── */

static void mac_str(const uint8_t mac[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Bind a C string; SQLITE_TRANSIENT because the source is a stack
 * buffer or a state field that may be overwritten before step(). */
static void bind_txt(sqlite3_stmt *st, int i, const char *s) {
    sqlite3_bind_text(st, i, s ? s : "", -1, SQLITE_TRANSIENT);
}

/* Lowercase hex, same encoding alert_pcap.c / evidence_export.c use for
 * a capture's SHA-256 (#273 week 2, eap_baseline). */
static void hex32(const uint8_t in[32], char out[65]) {
    static const char d[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2]     = d[in[i] >> 4];
        out[i * 2 + 1] = d[in[i] & 0xf];
    }
    out[64] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* The inverse of hex32(). 1 ok, 0 on anything that is not exactly 64
 * lowercase hex characters -- a row this build never wrote, or a file
 * hand-edited with uppercase hex, is skipped rather than crashing. */
static int unhex32(const char *s, uint8_t out[32]) {
    if (!s || strlen(s) != 64) return 0;
    for (int i = 0; i < 32; i++) {
        int hi = hex_nibble(s[i * 2]), lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

/* Run one prepared upsert and reset it for the next row. Any error
 * disables the sink; the caller keeps going either way. */
static void step_reset(int which) {
    sqlite3_stmt *st = g_st[which];
    if (!st) return;
    if (sqlite3_step(st) != SQLITE_DONE) db_fail("write");
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
}

static int exec(const char *sql, const char *what) {
    char *err = NULL;
    if (sqlite3_exec(g_db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "sloth: db %s failed: %s\n", what,
                err ? err : sqlite3_errmsg(g_db));
        sqlite3_free(err);
        return 0;
    }
    return 1;
}

/* exec() inside db_open(): records which step refused, for db_error().
 * It does not print — exec() already did, and two lines for one failure
 * is how a log stops being read. */
static int open_exec(const char *sql, const char *what, const char *path) {
    if (exec(sql, what)) return 1;
    snprintf(g_open_err, sizeof(g_open_err), "%s: %s failed", path, what);
    return 0;
}

/* ── per-incident rows (#175) ────────────────────────────────
 *
 * alert_incidents is written two ways. Every tick writes each incident
 * the engine's snapshot holds, as the alerts row is written. And the
 * engine's lifecycle hook (src/alerts.h) queues an incident's figures as
 * it opens, moves severity and closes, which reaches what a tick cannot
 * see: the alert.resolve reason, a severity that rose and fell between
 * two ticks, and an incident evicted inside one alerts_update(), whose
 * slot is reused before any snapshot shows it closed. The queue is
 * coalesced per incident and drained at the start of the tick's write;
 * a queue that fills between ticks (an eviction storm under a long
 * --db-interval-secs) is written there and then in its own transaction
 * rather than dropping a close. */
#define DB_INC_PENDING 256

typedef struct {
    char      key[ALERT_KEY_LEN];
    char      id[ALERT_INCIDENT_ID_LEN];
    int       type, sev, peak;
    long long count, obs;
    time_t    first, last, closed;   /* closed 0: not closed yet */
    char      reason[24];
    alert_quality_t q;               /* #246, as of the newest hook call */
    int       state, why;            /* #245, alert_state_t / alert_withdraw_t */
    time_t    prelim_at, confirmed_at;
} db_inc_pend_t;

static db_inc_pend_t g_inc_pend[DB_INC_PENDING];
static int           g_inc_pend_n;

static void bind_incident(sqlite3_stmt *st, const char *key, const char *id,
                          int type, time_t first, time_t last, int sev,
                          int peak, long long count, long long obs,
                          time_t closed, const char *reason,
                          const alert_quality_t *q, int state,
                          time_t prelim_at, time_t confirmed_at, int why) {
    /* first_seen <= last_seen, as write_events() keeps it for alerts. */
    if (last < first) last = first;
    bind_txt(st, 1, key);
    bind_txt(st, 2, id);
    sqlite3_bind_int(st, 3, type);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)first);
    sqlite3_bind_int64(st, 5, (sqlite3_int64)last);
    sqlite3_bind_int(st, 6, sev);
    sqlite3_bind_int(st, 7, peak);
    sqlite3_bind_int64(st, 8, (sqlite3_int64)count);
    sqlite3_bind_int64(st, 9, (sqlite3_int64)obs);
    /* ?10 and ?11 stay NULL (clear_bindings) for an open incident. */
    if (closed) {
        sqlite3_bind_int64(st, 10, (sqlite3_int64)closed);
        if (reason && reason[0]) bind_txt(st, 11, reason);
    }
    /* ?12..?16 (#246) stay NULL for what is not known, as the stream
     * omits them. */
    if (q) {
        if (q->complete) {
            bind_txt(st, 12, aq_complete_name(q->complete));
            if (q->complete == AQ_COMPLETE_PARTIAL)
                bind_txt(st, 13, cov_reason_name((cov_reason_t)q->complete_why));
        }
        if (q->has_latency) sqlite3_bind_int64(st, 14, (sqlite3_int64)q->latency_ms);
        if (q->radio_mask)  sqlite3_bind_int(st, 15, aq_corroboration(q));
        if (q->src_state)   bind_txt(st, 16, aq_src_name(q->src_state));
    }
    /* ?17..?20 (#245) NULL while not known, as the stream omits them. */
    if (state) bind_txt(st, 17, alert_state_name(state));
    if (prelim_at) sqlite3_bind_int64(st, 18, (sqlite3_int64)prelim_at);
    if (confirmed_at) sqlite3_bind_int64(st, 19, (sqlite3_int64)confirmed_at);
    if (why) bind_txt(st, 20, alert_withdraw_name(why));
}

/* Write the queue, each incident then its key's bound. Inside the
 * caller's transaction. */
static void write_incident_queue(void) {
    for (int i = 0; i < g_inc_pend_n && !g_disabled; i++) {
        const db_inc_pend_t *p = &g_inc_pend[i];
        bind_incident(g_st[ST_INCIDENT], p->key, p->id, p->type, p->first,
                      p->last, p->sev, p->peak, p->count, p->obs, p->closed,
                      p->reason, &p->q, p->state, p->prelim_at,
                      p->confirmed_at, p->why);
        step_reset(ST_INCIDENT);
        /* Only an incident the hook saw can be one the file did not
         * have, so this is where a key can pass its bound. */
        bind_txt(g_st[ST_INCIDENT_TRIM], 1, p->key);
        sqlite3_bind_int(g_st[ST_INCIDENT_TRIM], 2, DB_INCIDENTS_PER_KEY);
        step_reset(ST_INCIDENT_TRIM);
    }
    g_inc_pend_n = 0;
}

/* The queue written now, in its own transaction: between ticks only,
 * which is where the hook runs (the poll loop calls alerts_update()
 * before db_tick(), never inside it). */
static void incident_queue_flush(void) {
    if (!db_is_open() || g_inc_pend_n == 0) return;
    if (!exec("BEGIN IMMEDIATE", "incident begin")) {
        db_fail("incident begin");
        g_inc_pend_n = 0;
        return;
    }
    write_incident_queue();
    if (g_disabled) { exec("ROLLBACK", "incident rollback"); return; }
    if (!exec("COMMIT", "incident commit")) {
        exec("ROLLBACK", "incident rollback");
        db_fail("incident commit");
    }
}

static void db_incident_hook(const alert_t *a, time_t now, const char *reason) {
    if (!db_is_open() || !a || !a->incident_id[0]) return;
    db_inc_pend_t *p = NULL;
    for (int i = 0; i < g_inc_pend_n && !p; i++)
        if (!strcmp(g_inc_pend[i].id, a->incident_id) &&
            !strcmp(g_inc_pend[i].key, a->key))
            p = &g_inc_pend[i];
    if (!p) {
        if (g_inc_pend_n == DB_INC_PENDING) incident_queue_flush();
        if (g_inc_pend_n == DB_INC_PENDING || !db_is_open()) return;
        p = &g_inc_pend[g_inc_pend_n++];
        memset(p, 0, sizeof(*p));
        snprintf(p->key, sizeof(p->key), "%s", a->key);
        snprintf(p->id, sizeof(p->id), "%s", a->incident_id);
        p->peak = (int)a->sev;
    }
    p->type  = (int)a->type;
    p->sev   = (int)a->sev;
    if ((int)a->sev > p->peak) p->peak = (int)a->sev;
    p->count = a->count;
    p->obs   = (long long)a->observations;
    p->first = a->first_detected ? a->first_detected
             : a->first_seen ? a->first_seen : now;
    p->last  = a->last_seen ? a->last_seen : now;
    p->q     = a->quality;
    p->state = a->state;
    p->why   = a->withdraw_why;
    p->prelim_at    = a->prelim_at;
    p->confirmed_at = a->confirmed_at;
    if (reason) {
        p->closed = now;
        snprintf(p->reason, sizeof(p->reason), "%s", reason);
    }
}

/* ── schema version ──────────────────────────────────────── */

/* The migration chain (db.h). Each step takes a file from `from` to
 * `from + 1`. `tables` names every table its statements alter — all of
 * them must already exist for the ALTER to apply, since a file that
 * never got as far as creating one of them has nothing to alter there
 * and the unconditional schema below creates it with every column
 * regardless. A step with no tables (v2 -> v3: a new table rides the
 * unconditional schema, so there is no ALTER at all) always runs its
 * (empty) SQL. One BEGIN IMMEDIATE transaction per step, with that
 * step's stamp, so a crash or a refused statement leaves the file at
 * the last version it fully reached, and the failing step's own
 * changes are not in it. */
typedef struct {
    int                from;
    const char        *(*sql)(void);
    const char *const *tables;   /* NULL-terminated; empty = stamp only */
    const char        *what;     /* for the one-line journal note */
} db_step_t;

static const char *const TABLES_PROBE_CLIENTS[] = { "probe_clients", NULL };
static const char *const TABLES_NONE[]          = { NULL };
static const char *const TABLES_V3_BATCH[]      =
    { "pnl_clients", "beacon_aps", "rogue_radius", NULL };
static const char *const TABLES_KARMA[]    = { "karma_candidates", NULL };
static const char *const TABLES_DEVICES[]  = { "devices", NULL };
static const char *const TABLES_ALERTS[]   = { "alerts", NULL };
static const char *const TABLES_BEACON_APS[] = { "beacon_aps", NULL };
static const char *const TABLES_VICTRON_READINGS[] = { "victron_readings", NULL };
static const char *const TABLES_ALERT_INCIDENTS[] = { "alert_incidents", NULL };
static const char *const TABLES_APRS[] = { "aprs_stations", "aprs_packets", NULL };
static const char *const TABLES_SITED[] =
    { "sessions", "alerts", "alert_incidents", NULL };

static const db_step_t g_steps[] = {
    { 1, db_schema_migrate_v1_sql, TABLES_PROBE_CLIENTS,
      "probe_clients gained presence" },
    { 2, db_schema_migrate_v2_sql, TABLES_NONE,
      "assoc_reqs rides the unconditional schema; stamp only" },
    { 3, db_schema_migrate_v3_sql, TABLES_V3_BATCH,
      "pnl_clients/beacon_aps/rogue_radius gained the #60/#62/#65 columns" },
    { 4, db_schema_migrate_v4_sql, TABLES_KARMA,
      "karma_candidates gained pnl_best" },
    { 5, db_schema_migrate_v5_sql, TABLES_DEVICES,
      "devices gained camera columns" },
    { 6, db_schema_migrate_v6_sql, TABLES_DEVICES,
      "devices gained camera classifier and DHCP option columns" },
    { 7, db_schema_migrate_v7_sql, TABLES_ALERTS,
      "alerts gained reopens, incident_id, incident_count and"
      " incident_first_seen" },
    { 8, db_schema_migrate_v8_sql, TABLES_ALERTS,
      "alerts gained the location stamp (lat, lon, alt_m, acc_m, loc_src,"
      " loc_ts)" },
    { 9, db_schema_migrate_v9_sql, TABLES_NONE,
      "gnss_fixes and gnss_sightings ride the unconditional schema; stamp"
      " only" },
    { 10, db_schema_migrate_v10_sql, TABLES_NONE,
      "alert_incidents rides the unconditional schema; stamp only" },
    { 11, db_schema_migrate_v11_sql, TABLES_NONE,
      "adsb_aircraft and adsb_sightings ride the unconditional schema;"
      " stamp only" },
    { 12, db_schema_migrate_v12_sql, TABLES_NONE,
      "aprs_stations and aprs_packets ride the unconditional schema;"
      " stamp only" },
    { 13, db_schema_migrate_v13_sql, TABLES_BEACON_APS,
      "beacon_aps gained operating_width" },
    { 14, db_schema_migrate_v14_sql, TABLES_NONE,
      "victron_devices and victron_readings ride the unconditional schema;"
      " stamp only" },
    { 15, db_schema_migrate_v15_sql, TABLES_VICTRON_READINGS,
      "victron_readings gained ac_voltage_v, ac_current_a and"
      " ac_apparent_va" },
    { 16, db_schema_migrate_v16_sql, TABLES_NONE,
      "random_devices_daily created (#239)" },
    { 17, db_schema_migrate_v17_sql, TABLES_NONE,
      "coverage_intervals created (#242)" },
    { 18, db_schema_migrate_v18_sql, TABLES_ALERT_INCIDENTS,
      "alert_incidents gained complete, complete_why, latency_ms,"
      " corroboration and src_state (#246)" },
    { 19, db_schema_migrate_v19_sql, TABLES_NONE,
      "twin_evidence_snapshots created (#228 step 5)" },
    { 20, db_schema_migrate_v20_sql, TABLES_ALERT_INCIDENTS,
      "alert_incidents gained state, prelim_at, confirmed_at and"
      " withdraw_why (#245)" },
    { 21, db_schema_migrate_v21_sql, TABLES_NONE,
      "question_status created (#244)" },
    { 22, db_schema_migrate_v22_sql, TABLES_NONE,
      "probe_history created" },
    { 23, db_schema_migrate_v23_sql, TABLES_APRS,
      "aprs_stations gained is_igate and messages; aprs_packets gained"
      " tocall, path, is_igate, msg_kind, msg_addressee and the wx_*"
      " weather fields (#254 slice 4)" },
    { 24, db_schema_migrate_v24_sql, TABLES_SITED,
      "sites and device_sites created; sessions, alerts and"
      " alert_incidents gained site_id (#256)" },
    { 25, db_schema_migrate_v25_sql, TABLES_NONE,
      "drones and drone_track created (#265)" },
    { 26, db_schema_migrate_v26_sql, TABLES_NONE,
      "eap_baseline and its three child tables created (#273 week 2)" },
    { 27, db_schema_migrate_v27_sql, TABLES_NONE,
      "vdl2_stations created (#301)" },
};
#define DB_STEP_N ((int)(sizeof(g_steps) / sizeof(g_steps[0])))
/* The oldest version db_open() upgrades from. */
#define DB_MIGRATES_FROM 1

/* The chain must end at the version this build writes, with no gap. */
typedef char db_steps_reach_current[
    (DB_MIGRATES_FROM + (int)(sizeof(g_steps) / sizeof(g_steps[0])) ==
     DB_SCHEMA_VERSION) ? 1 : -1];

static int have_table(const char *name, int *out) {
    sqlite3_stmt *st = NULL;
    *out = 0;
    if (sqlite3_prepare_v2(g_db,
            "SELECT COUNT(*) FROM sqlite_master"
            " WHERE type='table' AND name=?1", -1, &st, NULL)
            != SQLITE_OK) {
        fprintf(stderr, "sloth: db migration query failed: %s\n",
                sqlite3_errmsg(g_db));
        return 0;
    }
    sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) *out = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return 1;
}

/* v24 -> v25: site_id on each of TABLES_SITED the file has. Per table,
 * not all or nothing as the other steps are: a file from before v13 has
 * sessions and alerts and no alert_incidents, the unconditional schema
 * then makes alert_incidents with the column, and the two tables that
 * exist must still gain it or every later INSERT is refused. */
static int migrate_sited(void) {
    for (const char *const *t = TABLES_SITED; *t; t++) {
        int have = 0;
        char sql[96];
        if (!have_table(*t, &have)) return 0;
        if (!have) continue;
        snprintf(sql, sizeof(sql),
                 "ALTER TABLE %s ADD COLUMN site_id INTEGER", *t);
        if (!exec(sql, "schema migration")) return 0;
    }
    return 1;
}

static int migrate_step(const db_step_t *step) {
    int ready = 1;
    int sited = step->tables == TABLES_SITED;
    char stamp[96];
    for (const char *const *t = step->tables; *t && !sited; t++) {
        int have = 0;
        if (!have_table(*t, &have)) return 0;
        if (!have) { ready = 0; break; }
    }
    snprintf(stamp, sizeof(stamp),
             "UPDATE meta SET value='%d' WHERE key='schema_version'",
             step->from + 1);
    if (!exec("BEGIN IMMEDIATE", "migration begin")) return 0;
    if ((ready && !exec(step->sql(), "schema migration")) ||
        (sited && !migrate_sited()) ||
        !exec(stamp, "migration stamp") ||
        !exec("COMMIT", "migration commit")) {
        exec("ROLLBACK", "migration rollback");
        fprintf(stderr, "sloth: db schema v%d could not be migrated to v%d;"
                " the file is unchanged from v%d\n", step->from,
                step->from + 1, step->from);
        return 0;
    }
    fprintf(stderr, "sloth: db schema v%d migrated to v%d (%s; no existing"
            " value changed)\n", step->from, step->from + 1, step->what);
    return 1;
}

static int migrate_from(int have) {
    for (int i = 0; i < DB_STEP_N; i++) {
        if (g_steps[i].from < have) continue;
        if (!migrate_step(&g_steps[i])) return 0;
    }
    return 1;
}

/* Refuse a file written by a newer sloth rather than silently writing
 * rows the other version's readers will misinterpret. An older file is
 * brought forward through the migration chain when its version is on
 * it (DB_MIGRATES_FROM onward), and refused otherwise until its step is
 * written (db.h). */
static int check_version(void) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db,
            "SELECT value FROM meta WHERE key='schema_version'", -1,
            &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "sloth: db version query failed: %s\n",
                sqlite3_errmsg(g_db));
        return 0;
    }
    int row_found = 0, ok = 1, migrate_from_v = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *v = sqlite3_column_text(st, 0);
        row_found = 1;
        int have = v ? atoi((const char *)v) : -1;
        if (have >= DB_MIGRATES_FROM && have < DB_SCHEMA_VERSION) {
            migrate_from_v = have;
        } else if (have != DB_SCHEMA_VERSION) {
            fprintf(stderr,
                    "sloth: db schema v%d, this build writes v%d — "
                    "use a separate file\n", have, DB_SCHEMA_VERSION);
            ok = 0;
        }
    }
    sqlite3_finalize(st);
    if (!ok) return 0;
    /* `migrate_from_v` is -1 unless `have` was actually in the
     * migratable range above — kept separate from "a row exists" so a
     * file already at DB_SCHEMA_VERSION is never re-run through
     * migrate_from() on the strength of a reused flag. Seen to fail
     * (reopening a current-version file wrongly re-migrates it, and
     * db_open() refuses it on the second ALTER) when this collapses
     * back to the single `found` variable and DB_MIGRATES_FROM <= 1. */
    if (migrate_from_v >= 0) return migrate_from(migrate_from_v);
    if (!row_found) {
        char sql[128];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO meta (key,value) VALUES "
                 "('schema_version','%d')", DB_SCHEMA_VERSION);
        if (!exec(sql, "version stamp")) return 0;
    }
    return 1;
}

/* ── open / close ────────────────────────────────────────── */

/* SQLite creates a new database 0644 & ~umask, and gives -wal / -shm
 * the main file's mode. So the main file is created (or validated)
 * 0600 here first, by descriptor, and the side files SQLite may find
 * already on disk are checked too: a permissive or symlinked one is
 * refused, never repaired (#87). */
static int db_prepare_private(const char *path) {
    char err[SFILE_ERR_MAX];
    int fd = sfile_open(AT_FDCWD, path, SFILE_APPEND, err, sizeof(err));
    if (fd < 0) return open_fail("%s", err);
    close(fd);
    static const char *const side[] = { "-wal", "-shm", "-journal" };
    for (size_t i = 0; i < sizeof(side) / sizeof(side[0]); i++) {
        char p[4096];
        snprintf(p, sizeof(p), "%s%s", path, side[i]);
        if (sfile_check_existing(p, err, sizeof(err)) != 0)
            return open_fail("%s", err);
    }
    return 1;
}

int db_open(const char *path) {
    if (!path || !path[0]) {
        /* Recorded but not printed: an empty --db is caught in argv
         * parsing, so reaching here is a caller's bug, not an operator's
         * mistake, and db_error() is where a caller looks. */
        snprintf(g_open_err, sizeof(g_open_err), "empty database path");
        return 0;
    }
    g_open_err[0] = '\0';
    /* A new file starts with no GNSS change memory: its first tick
     * writes the current sky whole. */
    memset(&g_gnss_fix_mem, 0, sizeof(g_gnss_fix_mem));
    memset(g_gnss_sat_mem, 0, sizeof(g_gnss_sat_mem));
    /* A new file is written every interval the ring still holds. */
    g_cov_written = 0;
    g_qsig_n = 0;
    g_ph_drained = 0;
    g_drone_written = 0;
    memset(g_adsb_mem, 0, sizeof(g_adsb_mem));
    g_aprs_seq = 0;
    memset(g_victron_mem, 0, sizeof(g_victron_mem));
    memset(g_vdl2_mem, 0, sizeof(g_vdl2_mem));
    /* The #error above checks the headers; this checks the library the
     * dynamic linker actually loaded, which can be older on a host the
     * binary was copied to (#142). Before anything touches the path:
     * NOFOLLOW is the guard the side-file checks below lean on. */
    char floor_err[96];
    if (libver_sqlite_refuse(floor_err, sizeof(floor_err)) != 0)
        return open_fail("%s: %s", path, floor_err);
    if (!db_prepare_private(path)) return 0;
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                SQLITE_OPEN_NOFOLLOW;
    if (sqlite3_open_v2(path, &g_db, flags, NULL) != SQLITE_OK) {
        open_fail("%s: %s", path, g_db ? sqlite3_errmsg(g_db) : "?");
        sqlite3_close(g_db);
        g_db = NULL;
        return 0;
    }
    /* A clean close removes -wal and -shm, on every library: macOS's
     * system sqlite is built to keep them (persistent WAL), which
     * leaves side files beside a closed database and an empty -wal for
     * --db-compact-alerts and the side-file checks to reason about.
     * Stock sqlite has this off already; a library that does not know
     * the opcode says so and nothing depends on the answer. */
    int persist_wal = 0;
    (void)sqlite3_file_control(g_db, NULL, SQLITE_FCNTL_PERSIST_WAL,
                               &persist_wal);
    /* --db names an operator path, and the file at it may predate this
     * run or have been written by something else (#137). DEFENSIVE
     * shuts the schema-corruption doors (writable_schema, shadow-table
     * writes) that sloth never needs. Only DEFENSIVE here, not the
     * corpus's TRUSTED_SCHEMA=0: this is sloth's own read-write store
     * and its schema is the one db_schema.c writes. Read back, so a
     * library that ignores it fails the open rather than passing it. */
    int defensive = -1;
    if (sqlite3_db_config(g_db, SQLITE_DBCONFIG_DEFENSIVE, 1, &defensive)
            != SQLITE_OK || defensive != 1) {
        open_fail("%s: DEFENSIVE refused", path);
        sqlite3_close(g_db);
        g_db = NULL;
        return 0;
    }
    sqlite3_busy_timeout(g_db, DB_BUSY_MS);
    /* WAL so a reader (the operator's sqlite3 CLI) never blocks the
     * writer mid-capture. synchronous=NORMAL fsyncs at checkpoint
     * rather than per commit — at 1 Hz on an SD card the difference is
     * the card's lifetime, and the exposure is the last few seconds of
     * telemetry on a power cut, which is an acceptable trade for a
     * passive sensor. */
    /* auto_vacuum must be set before the first table exists, so this
     * only takes effect on a newly created file; an older one keeps
     * auto_vacuum=NONE and reuses freed pages instead of returning
     * them. Either way the file stops growing. */
    /* Version is checked BEFORE the rest of the schema. A file from an
     * incompatible build otherwise fails on whatever statement happens
     * to hit its missing column first, which tells the operator
     * nothing useful — the version message tells them exactly what to
     * do. Hence the meta table alone up front. */
    if (!open_exec("PRAGMA auto_vacuum=INCREMENTAL", "auto_vacuum", path) ||
        !open_exec("PRAGMA journal_mode=WAL", "WAL", path)            ||
        !open_exec("PRAGMA synchronous=NORMAL", "synchronous", path)  ||
        !open_exec("PRAGMA foreign_keys=ON", "foreign_keys", path)    ||
        !open_exec(db_schema_meta_sql(), "meta schema", path)         ||
        !check_version()                                              ||
        !open_exec(db_schema_sql(), "schema", path)) {
        /* check_version() is the one step that reports in its own words
         * (a version message tells the operator what to do); it leaves
         * the reason on stderr, so name the step here. */
        if (!g_open_err[0])
            snprintf(g_open_err, sizeof(g_open_err),
                     "%s: schema version refused (reason on stderr)", path);
        sqlite3_close(g_db);
        g_db = NULL;
        return 0;
    }
    for (int i = 0; i < ST_COUNT; i++) {
        if (!SQL[i]) continue;
        if (sqlite3_prepare_v2(g_db, SQL[i], -1, &g_st[i], NULL) != SQLITE_OK) {
            snprintf(g_open_err, sizeof(g_open_err),
                     "%s: prepare %d failed: %s", path, i,
                     sqlite3_errmsg(g_db));
            fprintf(stderr, "sloth: db prepare %d failed: %s\n", i,
                    sqlite3_errmsg(g_db));
            db_close();
            return 0;
        }
    }
    g_disabled   = 0;
    g_last_tick  = 0;
    g_last_maint = 0;
    g_rd_cursor  = 0;
    g_rd_pending = 0;
    g_session_id = 0;
    memset(&g_move, 0, sizeof(g_move));
    g_over_ceiling_reported = 0;
    g_inc_pend_n = 0;
    postrack_set_sink(1);   /* --gps samples now have somewhere to go */
    probe_hist_set_sink(1); /* directed probes are counted from here */
    alerts_set_incident_hook(db_incident_hook);   /* #175 */
    return 1;
}

void db_close(void) {
    /* The closes queued since the last tick are the run's last word on
     * those incidents (#175). */
    incident_queue_flush();
    g_inc_pend_n = 0;
    alerts_set_incident_hook(NULL);
    postrack_set_sink(0);
    /* The probes counted since the last drain, then nothing more. */
    db_probe_hist_flush();
    probe_hist_clear();
    for (int i = 0; i < ST_COUNT; i++) {
        if (g_st[i]) { sqlite3_finalize(g_st[i]); g_st[i] = NULL; }
    }
    if (g_db) { sqlite3_close(g_db); g_db = NULL; }
    g_disabled   = 0;
    g_last_tick  = 0;
    g_last_maint = 0;
    g_rd_cursor  = 0;
    g_rd_pending = 0;
    g_session_id = 0;
    g_prev_session_end = 0;
    g_over_ceiling_reported = 0;
    /* The regression cache is evidence from a file we no longer have
     * open. Left behind, sloth keeps reporting a finding it can no
     * longer substantiate — and after a --db swap it would attribute
     * the old file's history to the new one. */
    g_akm_reg_n = 0;
}

int db_is_open(void) { return g_db != NULL && !g_disabled; }

const char *db_error(void) { return g_open_err; }

int db_is_defensive(void) {
    int v = -1;
    if (!g_db) return 0;
    sqlite3_db_config(g_db, SQLITE_DBCONFIG_DEFENSIVE, -1, &v);
    return v == 1;
}

void db_set_interval(int secs) {
    (void)tune_set_id(TUNE_DB_INTERVAL_SECS,
                      secs > 0 ? secs : DB_DEFAULT_INTERVAL_S);
}
int db_interval(void) { return (int)tune_val(TUNE_DB_INTERVAL_SECS); }

int db_due(time_t now) {
    if (!db_is_open()) return 0;
    if (g_last_tick == 0) return 1;               /* first tick always */
    if (now < g_last_tick) return 1;              /* clock stepped back */
    return (now - g_last_tick) >= tune_val(TUNE_DB_INTERVAL_SECS);
}

/* ── per-table writers ───────────────────────────────────── */

static void write_devices(const sloth_state_t *s, time_t now) {
    static const uint8_t zmac[6] = {0};
    for (int i = 0; i < s->device_count; i++) {
        const device_t *d = &s->devices[i];
        /* An IP-only camera record (#106 round 2) has no MAC to key the
         * row on; its evidence is in the alerts, mdns_services and
         * ssdp_devices tables, keyed by what it does have. */
        if (memcmp(d->mac, zmac, 6) == 0) continue;
        char mac[18]; mac_str(d->mac, mac);
        sqlite3_stmt *st = g_st[ST_DEVICE];
        bind_txt(st, 1, mac);
        bind_txt(st, 2, d->ip);
        bind_txt(st, 3, d->hostname);
        bind_txt(st, 4, d->vendor);
        bind_txt(st, 5, d->last_ssid);
        sqlite3_bind_int  (st, 6,  d->is_ap ? 1 : 0);
        sqlite3_bind_int  (st, 7,  d->signal_dbm);
        sqlite3_bind_int  (st, 8,  d->probe_count);
        sqlite3_bind_int  (st, 9,  d->sources);
        sqlite3_bind_int  (st, 10, d->risk_signals);
        sqlite3_bind_int  (st, 11, (int)d->risk_level);
        /* device_t has no first_seen; the MIN() in the upsert pins the
         * true first observation from whichever tick saw it first. */
        sqlite3_bind_int64(st, 12, (sqlite3_int64)(d->last_seen ? d->last_seen : now));
        sqlite3_bind_int64(st, 13, (sqlite3_int64)(d->last_seen ? d->last_seen : now));
        sqlite3_bind_int  (st, 14, (int)d->device_class);
        bind_txt(st, 15, d->camera_vendor);
        bind_txt(st, 16, d->camera_model);
        sqlite3_bind_int  (st, 17, d->setup_mode ? 1 : 0);
        sqlite3_bind_int  (st, 18, d->cam_signal_mask);
        sqlite3_bind_int  (st, 19, d->cam_score);
        sqlite3_bind_int  (st, 20, d->cam_evidence);
        sqlite3_bind_int  (st, 21, d->cam_vetoes);
        sqlite3_bind_int  (st, 22, d->cam_conflict ? 1 : 0);
        bind_txt(st, 23, d->dhcp_prl);
        bind_txt(st, 24, d->dhcp_vci);
        step_reset(ST_DEVICE);
        sqlite3_stmt *ss = g_st[ST_DEVICE_SITE];
        bind_txt(ss, 1, mac);
        sqlite3_bind_int64(ss, 2, (sqlite3_int64)(d->last_seen ? d->last_seen : now));
        step_reset(ST_DEVICE_SITE);
    }
}

static void write_pnl(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->pnl_count; i++) {
        const pnl_client_t *p = &s->pnl_clients[i];
        char mac[18]; mac_str(p->mac, mac);
        time_t first = p->first_seen ? p->first_seen : now;
        time_t last  = p->last_seen  ? p->last_seen  : now;

        sqlite3_stmt *st = g_st[ST_PNL_CLIENT];
        bind_txt(st, 1, mac);
        sqlite3_bind_int  (st, 2, p->mac_random ? 1 : 0);
        sqlite3_bind_int  (st, 3, p->probe_count);
        bind_txt(st, 4, p->os_fp);
        bind_txt(st, 5, p->phy);
        sqlite3_bind_int  (st, 6, p->phy_confirmed ? 1 : 0);
        sqlite3_bind_int64(st, 7, (sqlite3_int64)first);
        sqlite3_bind_int64(st, 8, (sqlite3_int64)last);
        step_reset(ST_PNL_CLIENT);

        int n = p->ssid_count;
        if (n > MAX_PNL_SSIDS_PER_CLI) n = MAX_PNL_SSIDS_PER_CLI;
        for (int k = 0; k < n; k++) {
            if (!p->ssids[k][0]) continue;
            sqlite3_stmt *ss = g_st[ST_PNL_SSID];
            bind_txt(ss, 1, mac);
            bind_txt(ss, 2, p->ssids[k]);
            sqlite3_bind_int64(ss, 3, (sqlite3_int64)first);
            sqlite3_bind_int64(ss, 4, (sqlite3_int64)last);
            step_reset(ST_PNL_SSID);
        }
    }
}

static void write_probe_clients(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->probe_count; i++) {
        const probe_client_t *p = &s->probe_clients[i];
        char mac[18]; mac_str(p->mac, mac);
        sqlite3_stmt *st = g_st[ST_PROBE_CLIENT];
        bind_txt(st, 1, mac);
        bind_txt(st, 2, p->ssid);
        sqlite3_bind_int  (st, 3, p->signal_dbm);
        sqlite3_bind_int  (st, 4, p->channel);
        sqlite3_bind_int  (st, 5, p->frame_count);
        sqlite3_bind_int  (st, 6, (int)presence_classify(&p->rssi_ring,
                                                         p->first_seen,
                                                         p->last_seen, now));
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(p->first_seen ? p->first_seen : now));
        sqlite3_bind_int64(st, 8, (sqlite3_int64)(p->last_seen  ? p->last_seen  : now));
        step_reset(ST_PROBE_CLIENT);
    }
}

static void write_beacons(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->beacon_count; i++) {
        const beacon_ap_t *b = &s->beacon_aps[i];
        char bssid[18]; mac_str(b->bssid, bssid);
        time_t last = b->last_seen ? b->last_seen : now;

        sqlite3_stmt *st = g_st[ST_BEACON_AP];
        bind_txt(st, 1, bssid);
        bind_txt(st, 2, b->ssid);
        sqlite3_bind_int(st, 3,  b->signal_dbm);
        sqlite3_bind_int(st, 4,  b->channel);
        bind_txt(st, 5, b->enc);
        sqlite3_bind_int(st, 6,  b->beacon_ms);
        bind_txt(st, 7,  b->pairwise);
        bind_txt(st, 8,  b->group);
        bind_txt(st, 9,  b->akm);
        sqlite3_bind_int(st, 10, b->mfp);
        bind_txt(st, 11, b->vendor);
        sqlite3_bind_int(st, 12, b->has_wps ? 1 : 0);
        sqlite3_bind_int(st, 13, b->wps_state);
        sqlite3_bind_int(st, 14, b->wps_locked);
        bind_txt(st, 15, b->phy);
        sqlite3_bind_int(st, 16, b->revealed ? 1 : 0);
        sqlite3_bind_int(st, 17, b->frame_count);
        sqlite3_bind_int(st, 18, b->has_qbss ? 1 : 0);
        sqlite3_bind_int(st, 19, b->qbss_stations);
        sqlite3_bind_int(st, 20, b->qbss_chan_util);
        sqlite3_bind_int  (st, 21, b->downgrade_flags);
        sqlite3_bind_int64(st, 22, (sqlite3_int64)b->akm_bits);
        sqlite3_bind_int  (st, 23, b->operating_width);
        sqlite3_bind_int64(st, 24, (sqlite3_int64)last);
        sqlite3_bind_int64(st, 25, (sqlite3_int64)last);
        step_reset(ST_BEACON_AP);

        int n = b->ssid_history_n;
        if (n > MAX_AP_SSID_HISTORY) n = MAX_AP_SSID_HISTORY;
        for (int k = 0; k < n; k++) {
            if (!b->ssid_history[k][0]) continue;
            sqlite3_stmt *ss = g_st[ST_BEACON_SSID];
            bind_txt(ss, 1, bssid);
            bind_txt(ss, 2, b->ssid_history[k]);
            sqlite3_bind_int64(ss, 3, (sqlite3_int64)last);
            sqlite3_bind_int64(ss, 4, (sqlite3_int64)last);
            step_reset(ST_BEACON_SSID);
        }

        /* Posture history (#74). Hidden SSIDs are skipped: the
         * regression this feeds is per-SSID, and every hidden AP would
         * otherwise share the empty name and be compared against every
         * other one. APs with no RSN IE at all (akm_bits 0) carry no
         * posture to record. */
        if (b->ssid[0] && b->akm_bits) {
            sqlite3_stmt *as = g_st[ST_SSID_AKM];
            bind_txt(as, 1, b->ssid);
            bind_txt(as, 2, bssid);
            sqlite3_bind_int64(as, 3, (sqlite3_int64)b->akm_bits);
            sqlite3_bind_int64(as, 4, (sqlite3_int64)last);
            sqlite3_bind_int64(as, 5, (sqlite3_int64)last);
            step_reset(ST_SSID_AKM);
        }
    }
}

static void write_wifi_aps(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->ap_count; i++) {
        const wifi_ap_t *a = &s->aps[i];
        if (!a->bssid[0]) continue;
        sqlite3_stmt *st = g_st[ST_WIFI_AP];
        bind_txt(st, 1, a->bssid);
        bind_txt(st, 2, a->ssid);
        sqlite3_bind_int(st, 3, a->signal_dbm);
        sqlite3_bind_int(st, 4, a->channel);
        bind_txt(st, 5, a->enc);
        sqlite3_bind_int(st, 6, a->status);
        sqlite3_bind_int64(st, 7, (sqlite3_int64)now);
        sqlite3_bind_int64(st, 8, (sqlite3_int64)now);
        step_reset(ST_WIFI_AP);
    }
}

static void write_wifi_stas(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->wifi_sta_count; i++) {
        const wifi_sta_t *w = &s->wifi_stas[i];
        if (!w->mac[0]) continue;
        sqlite3_stmt *st = g_st[ST_WIFI_STA];
        bind_txt(st, 1, w->mac);
        sqlite3_bind_int  (st, 2, w->signal_dbm);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)w->tx_rate_kbps);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)w->rx_rate_kbps);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)w->connected_secs);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)w->inactive_ms);
        sqlite3_bind_int64(st, 7, (sqlite3_int64)w->tx_bytes);
        sqlite3_bind_int64(st, 8, (sqlite3_int64)w->rx_bytes);
        sqlite3_bind_int64(st, 9,  (sqlite3_int64)now);
        sqlite3_bind_int64(st, 10, (sqlite3_int64)now);
        step_reset(ST_WIFI_STA);
    }
}

static void write_assocs(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->assoc_count; i++) {
        const assoc_t *a = &s->assocs[i];
        char bssid[18], sta[18];
        mac_str(a->bssid, bssid);
        mac_str(a->sta_mac, sta);
        sqlite3_stmt *st = g_st[ST_ASSOC];
        bind_txt(st, 1, bssid);
        bind_txt(st, 2, sta);
        bind_txt(st, 3, a->ssid);
        sqlite3_bind_int  (st, 4, a->sta_random ? 1 : 0);
        sqlite3_bind_int  (st, 5, a->source);
        sqlite3_bind_int  (st, 6, a->channel);
        sqlite3_bind_int  (st, 7, a->signal_dbm);
        sqlite3_bind_int  (st, 8, a->frame_count);
        sqlite3_bind_int64(st, 9,  (sqlite3_int64)(a->first_seen ? a->first_seen : now));
        sqlite3_bind_int64(st, 10, (sqlite3_int64)(a->last_seen  ? a->last_seen  : now));
        step_reset(ST_ASSOC);
    }
}

static void write_assoc_reqs(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->assoc_req_count; i++) {
        const assoc_req_t *a = &s->assoc_reqs[i];
        char bssid[18], sta[18];
        mac_str(a->bssid, bssid);
        mac_str(a->sta,   sta);
        sqlite3_stmt *st = g_st[ST_ASSOC_REQ];
        bind_txt(st, 1, bssid);
        bind_txt(st, 2, sta);
        bind_txt(st, 3, a->requested_ssid);
        sqlite3_bind_int  (st,  4, a->is_reassoc ? 1 : 0);
        sqlite3_bind_int  (st,  5, a->listen_interval);
        sqlite3_bind_int64(st,  6, (sqlite3_int64)a->akm_bits);
        sqlite3_bind_int64(st,  7, (sqlite3_int64)a->pairwise_bits);
        sqlite3_bind_int  (st,  8, a->requested_mfp);
        sqlite3_bind_int64(st,  9, (sqlite3_int64)a->supported_rates);
        bind_txt(st, 10, a->phy);
        sqlite3_bind_int64(st, 11, (sqlite3_int64)a->vendor_ie_hash);
        sqlite3_bind_int  (st, 12, a->downgrade_flags);
        sqlite3_bind_int64(st, 13, (sqlite3_int64)a->prev_akm_bits);
        sqlite3_bind_int  (st, 14, a->prev_mfp);
        sqlite3_bind_int64(st, 15, (sqlite3_int64)(a->ts ? a->ts : now));
        sqlite3_bind_int64(st, 16, (sqlite3_int64)(a->ts ? a->ts : now));
        step_reset(ST_ASSOC_REQ);
    }
}

/* Join the candidate BSSIDs into one text column. Bounded by
 * construction: MAX_AP_NEIGHBORS entries at 18 chars each. */
static void btm_candidates_str(const btm_steer_t *b, char *out, size_t sz) {
    size_t off = 0;
    out[0] = '\0';
    for (int i = 0; i < b->candidate_count && i < MAX_AP_NEIGHBORS; i++) {
        char one[18];
        mac_str(b->candidates[i], one);
        int n = snprintf(out + off, sz - off, "%s%s", off ? "," : "", one);
        if (n < 0 || (size_t)n >= sz - off) break;
        off += (size_t)n;
    }
}

static void write_btm_requests(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->btm_steer_count; i++) {
        const btm_steer_t *b = &s->btm_steers[i];
        char bssid[18], sta[18], cand[MAX_AP_NEIGHBORS * 18 + 1];
        mac_str(b->bssid, bssid);
        mac_str(b->sta,   sta);
        btm_candidates_str(b, cand, sizeof(cand));
        sqlite3_stmt *st = g_st[ST_BTM_REQ];
        bind_txt(st, 1, bssid);
        bind_txt(st, 2, sta);
        sqlite3_bind_int(st, 3, b->req_count);
        sqlite3_bind_int(st, 4, b->imminent_count);
        sqlite3_bind_int(st, 5, b->last_request_mode);
        sqlite3_bind_int(st, 6, b->last_disassoc_timer);
        sqlite3_bind_int(st, 7, b->last_validity_interval);
        bind_txt(st, 8, cand);
        sqlite3_bind_int(st, 9, b->candidate_count);
        sqlite3_bind_int64(st, 10,
            (sqlite3_int64)(b->first_seen ? b->first_seen : now));
        sqlite3_bind_int64(st, 11,
            (sqlite3_int64)(b->last_seen ? b->last_seen : now));
        step_reset(ST_BTM_REQ);
    }
}

static void write_wifi_merged(const sloth_state_t *s, time_t now) {
    const wifi_merge_t *m = &s->wifi_merged;
    for (int i = 0; i < m->count; i++) {
        const wifi_merged_t *e = &m->ents[i];
        char key[18]; mac_str(e->key, key);
        sqlite3_stmt *st = g_st[ST_WIFI_MERGED];
        bind_txt(st, 1, key);
        sqlite3_bind_int  (st, 2, (int)e->sensor_mask);
        sqlite3_bind_int  (st, 3, e->seen_by);
        sqlite3_bind_int  (st, 4, e->best_rssi);
        sqlite3_bind_int  (st, 5, e->best_sensor);
        sqlite3_bind_int  (st, 6, e->channel);
        sqlite3_bind_int  (st, 7, e->freq_mhz);
        sqlite3_bind_int64(st, 8, (sqlite3_int64)e->observations);
        sqlite3_bind_int64(st, 9,  (sqlite3_int64)(e->first_seen ? e->first_seen : now));
        sqlite3_bind_int64(st, 10, (sqlite3_int64)(e->last_seen  ? e->last_seen  : now));
        step_reset(ST_WIFI_MERGED);
    }
}

static void write_ip_entities(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->arp_count; i++) {
        const arp_entry_t *a = &s->arp_entries[i];
        char mac[18]; mac_str(a->mac, mac);
        sqlite3_stmt *st = g_st[ST_ARP];
        bind_txt(st, 1, a->ip);
        bind_txt(st, 2, mac);
        bind_txt(st, 3, a->iface);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)now);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)now);
        step_reset(ST_ARP);
    }
    for (int i = 0; i < s->dhcp_count; i++) {
        const dhcp_lease_t *d = &s->dhcp_leases[i];
        sqlite3_stmt *st = g_st[ST_DHCP_LEASE];
        bind_txt(st, 1, d->ip);
        bind_txt(st, 2, d->hostname);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)d->expire);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)now);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)now);
        step_reset(ST_DHCP_LEASE);
    }
    for (int i = 0; i < s->top_host_count; i++) {
        const top_host_t *t = &s->top_hosts[i];
        sqlite3_stmt *st = g_st[ST_TOP_HOST];
        bind_txt(st, 1, t->ip);
        bind_txt(st, 2, t->hostname);
        bind_txt(st, 3, t->owner);
        sqlite3_bind_int  (st, 4, t->conn_count);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)t->rx_bytes);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)t->tx_bytes);
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(t->first_seen ? t->first_seen : now));
        sqlite3_bind_int64(st, 8, (sqlite3_int64)(t->last_seen  ? t->last_seen  : now));
        step_reset(ST_TOP_HOST);
    }
}

static void write_discovery(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->mdns_count; i++) {
        const mdns_service_t *m = &s->mdns_services[i];
        if (!m->instance[0]) continue;
        sqlite3_stmt *st = g_st[ST_MDNS];
        bind_txt(st, 1, m->instance);
        bind_txt(st, 2, m->service);
        bind_txt(st, 3, m->host);
        bind_txt(st, 4, m->ip);
        sqlite3_bind_int  (st, 5, m->port);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(m->last_seen ? m->last_seen : now));
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(m->last_seen ? m->last_seen : now));
        step_reset(ST_MDNS);
    }
    for (int i = 0; i < s->nbns_count; i++) {
        const nbns_name_t *n = &s->nbns_names[i];
        if (!n->name[0]) continue;
        sqlite3_stmt *st = g_st[ST_NBNS];
        bind_txt(st, 1, n->name);
        sqlite3_bind_int(st, 2, n->suffix);
        bind_txt(st, 3, n->ip);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)(n->last_seen ? n->last_seen : now));
        sqlite3_bind_int64(st, 5, (sqlite3_int64)(n->last_seen ? n->last_seen : now));
        step_reset(ST_NBNS);
    }
    for (int i = 0; i < s->ssdp_count; i++) {
        const ssdp_device_t *d = &s->ssdp_devices[i];
        if (!d->usn[0]) continue;
        sqlite3_stmt *st = g_st[ST_SSDP];
        bind_txt(st, 1, d->usn);
        bind_txt(st, 2, d->ip);
        bind_txt(st, 3, d->type);
        bind_txt(st, 4, d->location);
        bind_txt(st, 5, d->nts);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(d->last_seen ? d->last_seen : now));
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(d->last_seen ? d->last_seen : now));
        step_reset(ST_SSDP);
    }
}

static void write_ndp_and_sensors(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->ndp_ra_count; i++) {
        const ndp_ra_event_t *r = &s->ndp_ras[i];
        if (!r->src_ip[0]) continue;
        char mac[18] = "";
        if (r->has_src_mac) mac_str(r->src_mac, mac);
        time_t first = r->first_seen ? r->first_seen : now;
        time_t last  = r->last_seen  ? r->last_seen  : now;

        sqlite3_stmt *st = g_st[ST_NDP_RA];
        bind_txt(st, 1, r->src_ip);
        bind_txt(st, 2, mac);
        sqlite3_bind_int  (st, 3, r->cur_hop_limit);
        sqlite3_bind_int  (st, 4, r->flags);
        sqlite3_bind_int  (st, 5, r->router_lifetime);
        sqlite3_bind_int  (st, 6, r->count);
        sqlite3_bind_int64(st, 7, (sqlite3_int64)first);
        sqlite3_bind_int64(st, 8, (sqlite3_int64)last);
        step_reset(ST_NDP_RA);

        int n = r->prefix_count;
        if (n > NDP_RA_MAX_PREFIXES) n = NDP_RA_MAX_PREFIXES;
        for (int k = 0; k < n; k++) {
            if (!r->prefixes[k][0]) continue;
            sqlite3_stmt *ps = g_st[ST_NDP_PREFIX];
            bind_txt(ps, 1, r->src_ip);
            bind_txt(ps, 2, r->prefixes[k]);
            sqlite3_bind_int64(ps, 3, (sqlite3_int64)first);
            sqlite3_bind_int64(ps, 4, (sqlite3_int64)last);
            step_reset(ST_NDP_PREFIX);
        }
    }
    for (int i = 0; i < s->sensor_count; i++) {
        const sensor_t *sn = &s->sensors[i];
        sqlite3_stmt *st = g_st[ST_SENSOR];
        sqlite3_bind_int(st, 1, sn->kind);
        bind_txt(st, 2, sn->iface);
        bind_txt(st, 3, sn->name);
        sqlite3_bind_int  (st, 4, sn->state);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)sn->observed);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(sn->first_seen ? sn->first_seen : now));
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(sn->last_seen  ? sn->last_seen  : now));
        step_reset(ST_SENSOR);
    }
}

/* Protocol-flow aggregates. All eight follow the same shape: bind the
 * endpoint key, the counters, whatever "last seen" scalar the parser
 * keeps, then the timestamps. */
static void write_proto_flows(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->bgp_session_count; i++) {
        const bgp_session_t *b = &s->bgp_sessions[i];
        sqlite3_stmt *st = g_st[ST_BGP];
        bind_txt(st, 1, b->peer_a);
        bind_txt(st, 2, b->peer_b);
        sqlite3_bind_int(st, 3, b->open_count);
        sqlite3_bind_int(st, 4, b->update_count);
        sqlite3_bind_int(st, 5, b->notification_count);
        sqlite3_bind_int(st, 6, b->keepalive_count);
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(b->first_seen ? b->first_seen : now));
        sqlite3_bind_int64(st, 8, (sqlite3_int64)(b->last_seen  ? b->last_seen  : now));
        step_reset(ST_BGP);
    }
    for (int i = 0; i < s->ssh_flow_count; i++) {
        const ssh_flow_t *f = &s->ssh_flows[i];
        sqlite3_stmt *st = g_st[ST_SSH];
        bind_txt(st, 1, f->src_ip);
        bind_txt(st, 2, f->dst_ip);
        sqlite3_bind_int(st, 3, f->banner_count);
        bind_txt(st, 4, f->server_banner);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)(f->first_seen ? f->first_seen : now));
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(f->last_seen  ? f->last_seen  : now));
        step_reset(ST_SSH);
    }
    for (int i = 0; i < s->rdp_flow_count; i++) {
        const rdp_flow_t *f = &s->rdp_flows[i];
        sqlite3_stmt *st = g_st[ST_RDP];
        bind_txt(st, 1, f->src_ip);
        bind_txt(st, 2, f->dst_ip);
        sqlite3_bind_int(st, 3, f->connect_req_count);
        /* mstshash cookie is the username being guessed — an exposed
         * identifier, not a secret. Same call cleartext_cred makes. */
        bind_txt(st, 4, f->last_cookie);
        sqlite3_bind_int(st, 5, (int)f->proto_mask);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(f->first_seen ? f->first_seen : now));
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(f->last_seen  ? f->last_seen  : now));
        step_reset(ST_RDP);
    }
    for (int i = 0; i < s->snmp_flow_count; i++) {
        const snmp_flow_t *f = &s->snmp_flows[i];
        sqlite3_stmt *st = g_st[ST_SNMP];
        bind_txt(st, 1, f->src_ip);
        bind_txt(st, 2, f->dst_ip);
        sqlite3_bind_int(st, 3, f->get_count);
        sqlite3_bind_int(st, 4, f->getnext_count);
        sqlite3_bind_int(st, 5, f->getbulk_count);
        sqlite3_bind_int(st, 6, f->set_count);
        sqlite3_bind_int(st, 7, f->response_count);
        sqlite3_bind_int(st, 8, f->trap_count);
        sqlite3_bind_int(st, 9, f->version);
        /* Count only. The community strings themselves are shared
         * secrets in v1/v2c and never reach the file — see the MISSION
         * §2 note in db_schema.c. The count is what the brute-force
         * detector keys on. */
        sqlite3_bind_int(st, 10, f->community_count);
        sqlite3_bind_int64(st, 11, (sqlite3_int64)(f->first_seen ? f->first_seen : now));
        sqlite3_bind_int64(st, 12, (sqlite3_int64)(f->last_seen  ? f->last_seen  : now));
        step_reset(ST_SNMP);
    }
    for (int i = 0; i < s->mqtt_flow_count; i++) {
        const mqtt_flow_t *f = &s->mqtt_flows[i];
        sqlite3_stmt *st = g_st[ST_MQTT];
        bind_txt(st, 1, f->src_ip);
        bind_txt(st, 2, f->dst_ip);
        sqlite3_bind_int(st, 3, f->connect_count);
        sqlite3_bind_int(st, 4, f->connack_fail_count);
        sqlite3_bind_int(st, 5, f->subscribe_count);
        sqlite3_bind_int(st, 6, f->publish_count);
        sqlite3_bind_int(st, 7, f->proto_level);
        bind_txt(st, 8, f->last_username);
        sqlite3_bind_int64(st, 9,  (sqlite3_int64)(f->first_seen ? f->first_seen : now));
        sqlite3_bind_int64(st, 10, (sqlite3_int64)(f->last_seen  ? f->last_seen  : now));
        step_reset(ST_MQTT);
    }
    for (int i = 0; i < s->ldap_event_count; i++) {
        const ldap_event_t *e = &s->ldap_events[i];
        sqlite3_stmt *st = g_st[ST_LDAP];
        bind_txt(st, 1, e->src_ip);
        sqlite3_bind_int(st, 2, e->bind_count);
        sqlite3_bind_int(st, 3, e->bind_anon_count);
        sqlite3_bind_int(st, 4, e->search_count);
        sqlite3_bind_int(st, 5, e->search_ref_count);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(e->first_seen ? e->first_seen : now));
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(e->last_seen  ? e->last_seen  : now));
        step_reset(ST_LDAP);
    }
    for (int i = 0; i < s->kerb_event_count; i++) {
        const kerb_event_t *e = &s->kerb_events[i];
        sqlite3_stmt *st = g_st[ST_KERB];
        bind_txt(st, 1, e->src_ip);
        sqlite3_bind_int(st, 2, e->as_req_count);
        sqlite3_bind_int(st, 3, e->as_rep_count);
        sqlite3_bind_int(st, 4, e->tgs_req_count);
        sqlite3_bind_int(st, 5, e->tgs_rep_count);
        sqlite3_bind_int(st, 6, e->preauth_required_count);
        sqlite3_bind_int(st, 7, e->preauth_failed_count);
        sqlite3_bind_int(st, 8, e->principal_unknown_count);
        sqlite3_bind_int(st, 9, e->error_other_count);
        sqlite3_bind_int64(st, 10, (sqlite3_int64)(e->first_seen ? e->first_seen : now));
        sqlite3_bind_int64(st, 11, (sqlite3_int64)(e->last_seen  ? e->last_seen  : now));
        step_reset(ST_KERB);
    }
    for (int i = 0; i < s->smb_session_count; i++) {
        const smb_session_t *f = &s->smb_sessions[i];
        sqlite3_stmt *st = g_st[ST_SMB];
        bind_txt(st, 1, f->client_ip);
        bind_txt(st, 2, f->server_ip);
        sqlite3_bind_int(st, 3, (int)f->server_port);
        bind_txt(st, 4, f->dialect);
        sqlite3_bind_int(st, 5, f->count);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)(f->first_seen ? f->first_seen : now));
        sqlite3_bind_int64(st, 7, (sqlite3_int64)(f->last_seen  ? f->last_seen  : now));
        step_reset(ST_SMB);
    }
}

/* The first_seen of `key`'s newest alerts row, or `fallback` when it
 * has none. A lookup error disables the sink like a write error. */
static sqlite3_int64 alert_row_first_seen(const char *key,
                                          sqlite3_int64 fallback) {
    sqlite3_stmt *st = g_st[ST_ALERT_ROW];
    if (!st) return fallback;
    sqlite3_int64 v = fallback;
    bind_txt(st, 1, key);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    else if (rc != SQLITE_DONE) db_fail("alert row lookup");
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    return v;
}

/* Event episodes. Keyed by finding, so an alert that persists for an
 * hour is one row whose count and last_seen advance rather than 3600
 * rows, and a key that is evicted and re-fires, goes quiet and comes
 * back, or outlives a restart is still that one row (#170):
 * docs/wiki/sqlite-schema.md has the incident semantics. */
/* #242 item 2: every coverage interval closed since the last write that
 * the ring still holds (the ring outlasts the longest write interval an
 * operator is likely to set; one older than that is lost here and was
 * still written to the stream). A restarted interval count (a reset in
 * the tests) starts the memory again. */
static void write_coverage_intervals(void) {
    uint32_t seq = cov_iv_seq();
    if (seq < g_cov_written) g_cov_written = 0;
    uint32_t from = g_cov_written + 1;
    if (seq >= COV_IV_RING && from + COV_IV_RING <= seq) from = seq - COV_IV_RING + 1;
    for (uint32_t q = from; q <= seq; q++) {
        static cov_iv_t iv;
        static char chans[4096], srcs[1024];
        if (!cov_iv_get(q, &iv)) continue;
        sqlite3_stmt *st = g_st[ST_COV_IV];
        int k = 1;
        sqlite3_bind_int64(st, k++, (sqlite3_int64)iv.start);
        sqlite3_bind_int64(st, k++, (sqlite3_int64)iv.end);
        sqlite3_bind_int64(st, k++, (sqlite3_int64)iv.dur_ms);
        sqlite3_bind_int64(st, k++, (sqlite3_int64)iv.radio_ms);
        for (int b = 0; b < COV_IVB_N; b++)
            sqlite3_bind_int64(st, k++, (sqlite3_int64)iv.band_ms[b]);
        for (int c = 0; c < COV_FC_N; c++)
            sqlite3_bind_int64(st, k++, (sqlite3_int64)iv.frames[c]);
        if (iv.has_cap) {
            sqlite3_bind_int64(st, k, (sqlite3_int64)iv.cap_drop);
            sqlite3_bind_int64(st, k + 1, (sqlite3_int64)iv.cap_ifdrop);
        }
        k += 2;
        if (iv.has_mon) {
            sqlite3_bind_int64(st, k, (sqlite3_int64)iv.mon_drop);
            sqlite3_bind_int64(st, k + 1, (sqlite3_int64)iv.mon_ifdrop);
        }
        k += 2;
        sqlite3_bind_int(st, k++, iv.chan_overflow);
        cov_iv_chans_json(&iv, chans, (int)sizeof(chans));
        cov_iv_srcs_json(&iv, srcs, (int)sizeof(srcs));
        bind_txt(st, k++, chans);
        bind_txt(st, k++, srcs);
        step_reset(ST_COV_IV);
    }
    g_cov_written = seq;
}

/* #244: a row for each site question whose answer changed since the
 * last write (and for each, once, after the file opens). The answer's
 * signature is the record's (q_answer_sig()), held per question id in
 * g_qsig. */

static void write_question_status(const sloth_state_t *s, time_t now) {
    static q_answer_t ans[Q_MAX];
    int n = q_live_answers(s, ans);
    const q_set_t *set = q_live_questions();
    int assessed = cov_live_state() == COV_LIVE_VALID;
    const char *daemon = cov_live_daemon() == COV_DAEMON_RF ? "rf" : "wifi";
    static char kinds[1024], ids[Q_IDS_MAX * ALERT_INCIDENT_ID_LEN + 16];
    for (int i = 0; i < n; i++) {
        const q_question_t *q = &set->q[ans[i].qi];
        const q_result_t *r = &ans[i].r;
        uint64_t sig = q_answer_sig(r, assessed, q, kinds, sizeof(kinds), ids, sizeof(ids));
        int slot = -1;
        for (int k = 0; k < g_qsig_n; k++)
            if (strcmp(g_qsig[k].qid, q->id) == 0) { slot = k; break; }
        if (slot >= 0 && g_qsig[slot].sig == sig) continue;
        if (slot < 0) {
            if (g_qsig_n >= Q_MAX) continue;
            slot = g_qsig_n++;
            snprintf(g_qsig[slot].qid, sizeof(g_qsig[slot].qid), "%s", q->id);
        }
        g_qsig[slot].sig = sig;
        sqlite3_stmt *st = g_st[ST_QSTATUS];
        sqlite3_bind_int64(st, 1, (sqlite3_int64)now);
        bind_txt(st, 2, daemon);
        bind_txt(st, 3, q->id);
        sqlite3_bind_int(st, 4, q->priority);
        bind_txt(st, 5, q->text);
        bind_txt(st, 6, q_live_path()[0] ? "file" : "defaults");
        bind_txt(st, 7, q_status_name(r->st));
        bind_txt(st, 8, cov_reason_name(r->why));
        sqlite3_bind_int(st, 9, r->kinds);
        if (assessed) {
            sqlite3_bind_int(st, 10, r->observable);
            sqlite3_bind_int(st, 11, r->partly);
            sqlite3_bind_int(st, 12, r->blind);
        }
        sqlite3_bind_int(st, 13, r->n_alerts);
        bind_txt(st, 14, kinds);
        bind_txt(st, 15, ids);
        step_reset(ST_QSTATUS);
    }
}

/* v23: drain src/probe_hist.c's counter into probe_history. */
static void write_probe_history(void) {
    static probe_hist_row_t r[256];
    int n;
    while ((n = probe_hist_drain(r, (int)(sizeof(r) / sizeof(r[0])))) > 0) {
        for (int i = 0; i < n; i++) {
            char mac[18]; mac_str(r[i].mac, mac);
            sqlite3_stmt *st = g_st[ST_PROBE_HIST];
            bind_txt(st, 1, mac);
            bind_txt(st, 2, r[i].ssid);
            sqlite3_bind_int64(st, 3, (sqlite3_int64)r[i].bucket);
            sqlite3_bind_int64(st, 4, (sqlite3_int64)r[i].count);
            sqlite3_bind_int64(st, 5, (sqlite3_int64)r[i].first_seen);
            sqlite3_bind_int64(st, 6, (sqlite3_int64)r[i].last_seen);
            step_reset(ST_PROBE_HIST);
        }
    }
}

/* v26 (#265 slice 3): the drone table's rows heard since the last
 * write. A Location or System message heard before that is not bound
 * again, so the upsert keeps the file's values for it. sloth-wifi's
 * alone: sloth-rf's table is always empty, and this keeps it so. */
static void drone_real(sqlite3_stmt *st, int i, int have, double v) {
    if (have) sqlite3_bind_double(st, i, v);
    else sqlite3_bind_null(st, i);
}

static void drone_int(sqlite3_stmt *st, int i, int have, long long v) {
    if (have) sqlite3_bind_int64(st, i, (sqlite3_int64)v);
    else sqlite3_bind_null(st, i);
}

static void write_drones(time_t now) {
    static drone_t rows[DRONE_MAX];
    time_t since = g_drone_written;
    /* A wall clock that stepped back writes every row again; the upsert
     * and the track's key make that the same facts. */
    if (now < since) since = 0;
    int n = drone_snapshot(rows, DRONE_MAX);
    for (int i = 0; i < n; i++) {
        const drone_t *d = &rows[i];
        if (d->last_seen < since) continue;
        char mac[18]; mac_str(d->mac, mac);
        const remote_id_location_t *l = &d->loc;
        const remote_id_system_t *y = &d->sys;
        int loc = d->have_location && d->loc_seen >= since;
        int sys = d->have_system && d->sys_seen >= since;
        int id_text = d->have_basic && d->id[0];
        sqlite3_stmt *st = g_st[ST_DRONE];
        bind_txt(st, 1, mac);
        sqlite3_bind_int(st, 2, d->via);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)d->first_seen);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)d->last_seen);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)d->frames);
        drone_int(st, 6, d->rssi != 0, d->rssi);
        drone_int(st, 7, d->have_basic, d->id_type);
        drone_int(st, 8, d->have_basic, d->ua_type);
        if (id_text) bind_txt(st, 9, d->id);
        else sqlite3_bind_null(st, 9);
        drone_int(st, 10, loc, l->status);
        drone_real(st, 11, loc && l->have_pos, l->lat_e7 / 1e7);
        drone_real(st, 12, loc && l->have_pos, l->lon_e7 / 1e7);
        drone_real(st, 13, loc && l->have_alt_geo, l->alt_geo_dm / 10.0);
        drone_real(st, 14, loc && l->have_alt_baro, l->alt_baro_dm / 10.0);
        drone_real(st, 15, loc && l->have_height, l->height_dm / 10.0);
        drone_int(st, 16, loc && l->have_height, l->height_over_ground);
        drone_real(st, 17, loc && l->have_speed, l->speed_cms / 100.0);
        drone_int(st, 18, loc && l->have_track, l->track_deg);
        drone_real(st, 19, loc && l->have_vspeed, l->vspeed_cms / 100.0);
        drone_int(st, 20, loc, (long long)d->loc_seen);
        drone_int(st, 21, sys, y->op_loc_type);
        drone_real(st, 22, sys && y->have_op_pos, y->op_lat_e7 / 1e7);
        drone_real(st, 23, sys && y->have_op_pos, y->op_lon_e7 / 1e7);
        drone_real(st, 24, sys && y->have_op_alt, y->op_alt_dm / 10.0);
        drone_int(st, 25, sys, (long long)d->sys_seen);
        step_reset(ST_DRONE);
        if (!loc || !l->have_pos) continue;
        st = g_st[ST_DRONE_TRACK];
        bind_txt(st, 1, mac);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)d->loc_seen);
        sqlite3_bind_double(st, 3, l->lat_e7 / 1e7);
        sqlite3_bind_double(st, 4, l->lon_e7 / 1e7);
        drone_real(st, 5, l->have_alt_geo, l->alt_geo_dm / 10.0);
        drone_real(st, 6, l->have_height, l->height_dm / 10.0);
        drone_real(st, 7, l->have_speed, l->speed_cms / 100.0);
        drone_int(st, 8, l->have_track, l->track_deg);
        step_reset(ST_DRONE_TRACK);
    }
    g_drone_written = now;
}

/* db_close(): the probes counted since the last tick's drain, in a
 * transaction of their own, as incident_queue_flush() writes its
 * queue. */
static void db_probe_hist_flush(void) {
    if (!db_is_open() || !g_st[ST_PROBE_HIST]) return;
    if (!exec("BEGIN IMMEDIATE", "probe history begin")) {
        db_fail("probe history begin");
        return;
    }
    write_probe_history();
    if (g_disabled) { exec("ROLLBACK", "probe history rollback"); return; }
    if (!exec("COMMIT", "probe history commit")) {
        exec("ROLLBACK", "probe history rollback");
        db_fail("probe history commit");
    }
}

/* --gps (2026-10-27): drain src/position_track.c's queues. INSERT OR
 * IGNORE: the key is (mac, last_seen) / last_seen and a sample is one observation, so
 * a duplicate is the same fact. */
static void write_positions(void) {
    static postrack_sample_t dv[256];
    static postrack_sensor_t sv[64];
    int n;
    while ((n = postrack_drain_devices(dv, (int)(sizeof(dv) / sizeof(dv[0])))) > 0) {
        for (int i = 0; i < n; i++) {
            sqlite3_stmt *st = g_st[ST_DEV_POS];
            bind_txt(st, 1, dv[i].mac);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)dv[i].ts);
            sqlite3_bind_double(st, 3, dv[i].lat);
            sqlite3_bind_double(st, 4, dv[i].lon);
            if (dv[i].has_acc) sqlite3_bind_double(st, 5, dv[i].acc_m);
            if (dv[i].rssi)    sqlite3_bind_int(st, 6, dv[i].rssi);
            step_reset(ST_DEV_POS);
        }
    }
    while ((n = postrack_drain_sensor(sv, (int)(sizeof(sv) / sizeof(sv[0])))) > 0) {
        for (int i = 0; i < n; i++) {
            sqlite3_stmt *st = g_st[ST_SENSOR_POS];
            sqlite3_bind_int64(st, 1, (sqlite3_int64)sv[i].ts);
            sqlite3_bind_double(st, 2, sv[i].lat);
            sqlite3_bind_double(st, 3, sv[i].lon);
            if (sv[i].has_alt) sqlite3_bind_double(st, 4, sv[i].alt_m);
            if (sv[i].has_acc) sqlite3_bind_double(st, 5, sv[i].acc_m);
            bind_txt(st, 6, "gps");
            if (sv[i].sats > 0) sqlite3_bind_int(st, 7, sv[i].sats);
            if (sv[i].hdop > 0) sqlite3_bind_double(st, 8, sv[i].hdop);
            step_reset(ST_SENSOR_POS);
            site_move_judge(sv[i].ts, sv[i].lat, sv[i].lon);
        }
    }
}

/* GNSS observation (2026-11-02): one gnss_fixes row when the fix's
 * banded signature changes or DB_GNSS_HEARTBEAT_S passed since the last
 * row, one gnss_sightings row per satellite on the same rule — the
 * JSONL records' rule (src/gps.c gps_gnss_*_sig), kept here on this
 * writer's own memory so the two sinks never depend on each other's
 * cache. The per-satellite memory is a small table keyed by identity;
 * a satellite that leaves the sky frees its slot after a heartbeat. */

static void bind_opt_real(sqlite3_stmt *st, int i, int has, double v) {
    if (has) sqlite3_bind_double(st, i, v);
}

/* As bind_opt_real(), for a wx_* column (#254 slice 4): NULL unless
 * its APRS_WX_* bit is set in wx_has, matching aprs_wx_t's own
 * "a field is read only when its bit is set" rule (src/aprs_ax25.h). */
static void bind_opt_int(sqlite3_stmt *st, int i, int has, int v) {
    if (has) sqlite3_bind_int(st, i, v);
}

static void write_gnss(const sloth_state_t *s, time_t now) {
    if (!s->gps.has_gps) return;
    const gnss_fix_t *f = &s->gnss_fix;
    const gnss_sky_t *k = &s->gnss_sky;
    if (f->valid) {
        uint64_t sig = gps_gnss_fix_sig(f, k);
        if (sig != g_gnss_fix_mem.sig || g_gnss_fix_mem.ts == 0 ||
            now - g_gnss_fix_mem.ts >= DB_GNSS_HEARTBEAT_S) {
            sqlite3_stmt *st = g_st[ST_GNSS_FIX];
            sqlite3_bind_int64(st, 1, (sqlite3_int64)now);
            bind_txt(st, 2, s->gps.src);
            sqlite3_bind_int(st, 3, f->mode);
            if (f->status >= 0) sqlite3_bind_int(st, 4, f->status);
            if (k->valid && k->nsat >= 0) sqlite3_bind_int(st, 5, k->nsat);
            if (k->valid && k->usat >= 0) sqlite3_bind_int(st, 6, k->usat);
            bind_opt_real(st, 7, k->hdop > 0, k->hdop);
            bind_opt_real(st, 8, k->vdop > 0, k->vdop);
            bind_opt_real(st, 9, k->pdop > 0, k->pdop);
            bind_opt_real(st, 10, f->has_eph, f->eph);
            bind_opt_real(st, 11, f->has_epv, f->epv);
            bind_opt_real(st, 12, f->has_pos, f->lat);
            bind_opt_real(st, 13, f->has_pos, f->lon);
            bind_opt_real(st, 14, f->has_alt, f->alt_m);
            bind_opt_real(st, 15, f->has_speed, f->speed);
            bind_opt_real(st, 16, f->has_track, f->track);
            if (f->has_time_off) sqlite3_bind_int64(st, 17, (sqlite3_int64)f->time_off_ms);
            if (f->jam >= 0) sqlite3_bind_int(st, 18, f->jam);
            bind_opt_real(st, 19, k->valid && k->cn0_n > 0, k->cn0_mean);
            step_reset(ST_GNSS_FIX);
            g_gnss_fix_mem.sig = sig;
            g_gnss_fix_mem.ts = now;
        }
    }
    if (!k->valid) return;
    for (int i = 0; i < k->n && i < GNSS_MAX_SATS; i++) {
        const gnss_sat_t *a = &k->sats[i];
        uint64_t sig = gps_gnss_sat_sig(a);
        int slot = -1, free_slot = -1;
        for (int j = 0; j < DB_GNSS_SLOTS; j++) {
            if (g_gnss_sat_mem[j].used && g_gnss_sat_mem[j].gnssid == a->gnssid &&
                g_gnss_sat_mem[j].prn == a->prn) { slot = j; break; }
            if (free_slot < 0 && (!g_gnss_sat_mem[j].used ||
                now - g_gnss_sat_mem[j].ts > 2 * DB_GNSS_HEARTBEAT_S))
                free_slot = j;
        }
        if (slot >= 0 && g_gnss_sat_mem[slot].sig == sig &&
            now - g_gnss_sat_mem[slot].ts < DB_GNSS_HEARTBEAT_S)
            continue;
        sqlite3_stmt *st = g_st[ST_GNSS_SIGHT];
        sqlite3_bind_int64(st, 1, (sqlite3_int64)now);
        sqlite3_bind_int(st, 2, a->gnssid);
        sqlite3_bind_int(st, 3, a->prn);
        if (a->svid >= 0) sqlite3_bind_int(st, 4, a->svid);
        if (a->has_el)    sqlite3_bind_int(st, 5, a->el);   /* may be negative */
        if (a->has_az)    sqlite3_bind_int(st, 6, a->az);
        if (a->has_cn0)   sqlite3_bind_double(st, 7, a->cn0_x10 / 10.0);
        sqlite3_bind_int(st, 8, a->used);
        if (a->health >= 0) sqlite3_bind_int(st, 9, a->health);
        step_reset(ST_GNSS_SIGHT);
        if (slot < 0) slot = free_slot;
        if (slot >= 0) {
            g_gnss_sat_mem[slot].used = 1;
            g_gnss_sat_mem[slot].gnssid = (int16_t)a->gnssid;
            g_gnss_sat_mem[slot].prn = a->prn;
            g_gnss_sat_mem[slot].sig = sig;
            g_gnss_sat_mem[slot].ts = now;
        }
    }
}

/* ADS-B (#26, schema v12): one adsb_sightings row and an
 * adsb_aircraft upsert per aircraft when adsb_row_sig() changes or
 * DB_ADSB_HEARTBEAT_S passed - the adsb_aircraft JSONL record's rule,
 * on this writer's own memory so the two sinks never depend on each
 * other. Never once a second: the signature holds bands and cells, not
 * the raw figures. A slot quiet for two heartbeats is free again. */
static void write_adsb(const sloth_state_t *s, time_t now) {
    if (!g_rf_side || !s->adsb.configured || !s->adsb_rows) return;
    for (int i = 0; i < s->adsb_count; i++) {
        const adsb_aircraft_t *a = &s->adsb_rows[i];
        uint64_t sig = g_rf_side->adsb_row_sig(a);
        int slot = -1, free_slot = -1;
        for (int j = 0; j < DB_ADSB_SLOTS; j++) {
            if (g_adsb_mem[j].used && g_adsb_mem[j].icao == a->icao &&
                g_adsb_mem[j].non_icao == a->non_icao) { slot = j; break; }
            if (free_slot < 0 && (!g_adsb_mem[j].used ||
                now - g_adsb_mem[j].ts > 2 * DB_ADSB_HEARTBEAT_S))
                free_slot = j;
        }
        if (slot >= 0 && g_adsb_mem[slot].sig == sig &&
            now - g_adsb_mem[slot].ts < DB_ADSB_HEARTBEAT_S)
            continue;
        char hex[8];
        snprintf(hex, sizeof(hex), "%s%06x", a->non_icao ? "~" : "",
                 (unsigned)(a->icao & 0xffffffu));
        int has_alt = !a->on_ground && (a->has_alt_baro || a->has_alt_geom);
        int alt = a->has_alt_baro ? a->alt_baro : a->alt_geom;
        const char *em = g_rf_side->adsb_emergency_name(a->emergency);

        sqlite3_stmt *st = g_st[ST_ADSB_AC];
        bind_txt(st, 1, hex);
        sqlite3_bind_int(st, 2, a->non_icao);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)(a->first_seen ? a->first_seen : now));
        sqlite3_bind_int64(st, 4, (sqlite3_int64)now);
        bind_txt(st, 5, a->flight);
        bind_txt(st, 6, a->squawk);
        bind_txt(st, 7, a->category);
        bind_txt(st, 8, a->type);
        sqlite3_bind_int(st, 9, a->emergency > ADSB_EMERG_NONE);
        if (has_alt) sqlite3_bind_int(st, 10, alt);
        bind_opt_real(st, 11, a->has_gs, a->gs);
        bind_opt_real(st, 12, a->has_rssi, a->rssi);
        if (a->has_messages) sqlite3_bind_int64(st, 13, (sqlite3_int64)a->messages);
        sqlite3_bind_int(st, 14, a->has_pos);
        step_reset(ST_ADSB_AC);

        st = g_st[ST_ADSB_SIGHT];
        sqlite3_bind_int64(st, 1, (sqlite3_int64)now);
        bind_txt(st, 2, hex);
        if (a->last_seen) sqlite3_bind_int64(st, 3, (sqlite3_int64)a->last_seen);
        bind_txt(st, 4, a->flight);
        bind_txt(st, 5, a->squawk);
        bind_txt(st, 6, em);
        bind_txt(st, 7, a->category);
        sqlite3_bind_int(st, 8, a->on_ground);
        if (a->has_alt_baro) sqlite3_bind_int(st, 9, a->alt_baro);
        if (a->has_alt_geom) sqlite3_bind_int(st, 10, a->alt_geom);
        sqlite3_bind_int(st, 11, a->alt_band == INT16_MIN ? -1 : a->alt_band);
        bind_opt_real(st, 12, a->has_gs, a->gs);
        bind_opt_real(st, 13, a->has_track, a->track);
        if (a->has_baro_rate) sqlite3_bind_int(st, 14, a->baro_rate);
        else if (a->has_geom_rate) sqlite3_bind_int(st, 14, a->geom_rate);
        bind_opt_real(st, 15, a->has_pos, a->lat);
        bind_opt_real(st, 16, a->has_pos, a->lon);
        bind_opt_real(st, 17, a->has_rssi, a->rssi);
        if (a->has_messages) sqlite3_bind_int64(st, 18, (sqlite3_int64)a->messages);
        bind_txt(st, 19, a->type);
        step_reset(ST_ADSB_SIGHT);

        if (slot < 0) slot = free_slot;
        if (slot >= 0) {
            g_adsb_mem[slot].used = 1;
            g_adsb_mem[slot].icao = a->icao;
            g_adsb_mem[slot].non_icao = a->non_icao;
            g_adsb_mem[slot].sig = sig;
            g_adsb_mem[slot].ts = now;
        }
    }
}

/* The discrete facts of a row, hashed: a move writes the inventory row
 * without waiting out DB_VICTRON_MIN_S. */
static uint64_t victron_facts(const victron_device_t *d) {
    uint64_t h = 1469598103934665603ULL;
    const char *f[] = { d->serial, d->model, d->record, d->session, d->services };
    for (size_t k = 0; k < sizeof(f) / sizeof(f[0]); k++) {
        for (const char *p = f[k]; *p; p++) {
            h ^= (unsigned char)*p;
            h *= 1099511628211ULL;
        }
        h ^= 0xff;
        h *= 1099511628211ULL;
    }
    return h;
}

/* One victron_devices upsert when sloth's row took a record since the
 * last write and DB_VICTRON_MIN_S has passed or a discrete fact
 * (serial, model, record type, session outcome, services) moved; one
 * victron_readings row when it took a record WITH values and
 * DB_VICTRON_MIN_S has passed since the device's last one. Bounded by
 * construction: a reading row a minute per device at most, and
 * VICTRON_MAX_DEVICES devices. */
static void write_victron(const sloth_state_t *s, time_t now) {
    if (!s->victron.configured || !s->victron_rows) return;
    for (int i = 0; i < s->victron_count && i < VICTRON_MAX_DEVICES; i++) {
        const victron_device_t *d = &s->victron_rows[i];
        int slot = -1, free_slot = -1;
        for (int j = 0; j < VICTRON_MAX_DEVICES; j++) {
            if (g_victron_mem[j].used && !strcmp(g_victron_mem[j].mac, d->mac)) {
                slot = j;
                break;
            }
            if (free_slot < 0 && !g_victron_mem[j].used) free_slot = j;
        }
        if (slot < 0) {
            /* As many slots as sloth keeps rows, and sloth never
             * replaces a row, so a free one is always there. */
            if (free_slot < 0) continue;
            slot = free_slot;
            memset(&g_victron_mem[slot], 0, sizeof(g_victron_mem[slot]));
            g_victron_mem[slot].used = 1;
            snprintf(g_victron_mem[slot].mac, sizeof(g_victron_mem[slot].mac), "%s", d->mac);
        }
        uint64_t facts = victron_facts(d);
        int moved = d->readings != g_victron_mem[slot].readings ||
                    d->sessions != g_victron_mem[slot].sessions;
        int due = !g_victron_mem[slot].dev_ts ||
                  now - g_victron_mem[slot].dev_ts >= DB_VICTRON_MIN_S;
        if (moved && (due || facts != g_victron_mem[slot].facts)) {
            sqlite3_stmt *st = g_st[ST_VICTRON_DEV];
            bind_txt(st, 1, d->mac);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)(d->first_seen ? d->first_seen : now));
            sqlite3_bind_int64(st, 3, (sqlite3_int64)(d->last_seen ? d->last_seen : now));
            bind_txt(st, 4, d->serial);
            bind_txt(st, 5, d->model);
            bind_txt(st, 6, d->record);
            bind_txt(st, 7, d->session);
            bind_txt(st, 8, d->services);
            sqlite3_bind_int64(st, 9, (sqlite3_int64)d->last_readout);
            sqlite3_bind_int64(st, 10, (sqlite3_int64)d->last_gatt);
            sqlite3_bind_int64(st, 11, (sqlite3_int64)d->readings);
            sqlite3_bind_int64(st, 12, (sqlite3_int64)d->sessions);
            if (d->has_rssi) sqlite3_bind_int(st, 13, d->rssi);
            step_reset(ST_VICTRON_DEV);
            g_victron_mem[slot].dev_ts = now;
            g_victron_mem[slot].facts = facts;
            g_victron_mem[slot].sessions = d->sessions;
            /* readings advances below, with the row it gates. */
        }
        if (d->readings != g_victron_mem[slot].readings && d->nvals > 0 &&
            (!g_victron_mem[slot].read_ts ||
             now - g_victron_mem[slot].read_ts >= DB_VICTRON_MIN_S)) {
            sqlite3_stmt *st = g_st[ST_VICTRON_READ];
            sqlite3_bind_int64(st, 1, (sqlite3_int64)(d->last_seen ? d->last_seen : now));
            bind_txt(st, 2, d->mac);
            bind_txt(st, 3, d->vals_gatt ? "gatt" : "readout");
            if (d->has_rssi) sqlite3_bind_int(st, 4, d->rssi);
            for (int c = 0; db_victron_col(c); c++) {
                for (int v = 0; v < d->nvals && v < VICTRON_MAX_VALS; v++) {
                    if (strcmp(d->vals[v].name, db_victron_col(c))) continue;
                    if (c >= DB_VICTRON_FIRST_ENUM)
                        sqlite3_bind_int64(st, 5 + c, (sqlite3_int64)d->vals[v].v);
                    else
                        sqlite3_bind_double(st, 5 + c, d->vals[v].v);
                    break;
                }
            }
            step_reset(ST_VICTRON_READ);
            g_victron_mem[slot].read_ts = now;
            g_victron_mem[slot].readings = d->readings;
        }
    }
}

/* VDL Mode 2 (#301 slice 2, schema v28): one vdl2_stations upsert per
 * station when its change signature moved (vdl2_station_sig(): the
 * key, first_seen, the air/ground status, the held level band, the
 * channel - the vdl2_station record's rule, on this writer's own
 * memory), or when it took a frame since the last write and
 * DB_VDL2_MIN_S has passed. So last_seen, msgs and the newest frame's
 * fields are at most DB_VDL2_MIN_S behind a station that is being
 * heard, and a busy link costs a row write a minute, never one a
 * frame. One row per station: an upsert, no history. Bounded by
 * construction: VDL2_MAX_STATIONS rows a minute plus the changes.
 * A slot is the row's own, or else an unused one, or else the one
 * written longest ago (an evicted row's, or a quiet row's, which then
 * costs one more upsert when it is next seen): there are as many slots
 * as rows, so a row always has one. */
static void write_vdl2(const sloth_state_t *s, time_t now) {
    if (!g_rf_side || !g_rf_side->vdl2_station_sig ||
        !s->vdl2.configured || !s->vdl2_rows) return;
    for (int i = 0; i < s->vdl2_count && i < VDL2_MAX_STATIONS; i++) {
        const vdl2_station_t *v = &s->vdl2_rows[i];
        uint64_t sig = g_rf_side->vdl2_station_sig(v);
        int slot = -1, free_slot = -1, oldest = 0;
        for (int j = 0; j < VDL2_MAX_STATIONS; j++) {
            if (g_vdl2_mem[j].used && g_vdl2_mem[j].addr == v->addr &&
                g_vdl2_mem[j].type == v->type) { slot = j; break; }
            if (free_slot < 0 && !g_vdl2_mem[j].used) free_slot = j;
            if (g_vdl2_mem[j].ts < g_vdl2_mem[oldest].ts) oldest = j;
        }
        if (slot >= 0) {
            int moved = v->msgs != g_vdl2_mem[slot].msgs;
            int due = now - g_vdl2_mem[slot].ts >= DB_VDL2_MIN_S ||
                      now < g_vdl2_mem[slot].ts;
            if (sig == g_vdl2_mem[slot].sig && !(moved && due)) continue;
        }
        char addr[8], dst[8] = "";
        snprintf(addr, sizeof(addr), "%06x", (unsigned)(v->addr & 0xffffffu));
        if (v->has_dst)
            snprintf(dst, sizeof(dst), "%06x", (unsigned)(v->dst_addr & 0xffffffu));
        sqlite3_stmt *st = g_st[ST_VDL2_STN];
        bind_txt(st, 1, addr);
        bind_txt(st, 2, g_rf_side->vdl2_addr_type_name(v->type));
        sqlite3_bind_int64(st, 3, (sqlite3_int64)(v->first_seen ? v->first_seen : now));
        sqlite3_bind_int64(st, 4, (sqlite3_int64)(v->last_seen ? v->last_seen : now));
        sqlite3_bind_int64(st, 5, (sqlite3_int64)v->msgs);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)v->payloads);
        bind_txt(st, 7, g_rf_side->vdl2_status_name(v->status));
        bind_txt(st, 8, g_rf_side->vdl2_cr_name(v->cr));
        bind_txt(st, 9, g_rf_side->vdl2_frame_name(v->frame_type));
        bind_txt(st, 10, g_rf_side->vdl2_cmd_name(v->cmd));
        bind_txt(st, 11, dst);
        bind_txt(st, 12, v->has_dst ? g_rf_side->vdl2_addr_type_name(v->dst_type) : "");
        if (v->has_freq) sqlite3_bind_int64(st, 13, (sqlite3_int64)v->freq_hz);
        bind_opt_real(st, 14, v->has_sig, v->sig_dbfs);
        bind_opt_real(st, 15, v->has_noise, v->noise_dbfs);
        bind_opt_real(st, 16, v->has_skew, v->skew_ppm);
        if (v->has_fec)   sqlite3_bind_int64(st, 17, (sqlite3_int64)v->fec_octets);
        if (v->has_burst) sqlite3_bind_int64(st, 18, (sqlite3_int64)v->burst_octets);
        step_reset(ST_VDL2_STN);

        if (slot < 0) slot = free_slot >= 0 ? free_slot : oldest;
        g_vdl2_mem[slot].used = 1;
        g_vdl2_mem[slot].addr = v->addr;
        g_vdl2_mem[slot].type = v->type;
        g_vdl2_mem[slot].msgs = v->msgs;
        g_vdl2_mem[slot].sig = sig;
        g_vdl2_mem[slot].ts = now;
    }
}

/* APRS (schema v13; v24 #254 slice 4): one aprs_packets row and one
 * aprs_stations upsert per packet past this writer's own cursor, off
 * src/aprs.c's ring (APRS_PKT_RING, the newest kept), so a packet
 * reaches the file once however --db-interval-secs paces the writes; a
 * writer more than the ring behind loses the oldest. An object or item
 * (dti ';' or ')') names something else: its position, symbol and
 * comment go in the packet row, never on the sender's station row
 * (src/aprs.c merge()) - but is_igate and msg_kind describe the
 * sender's own transmission regardless, so both rows always carry
 * them. tocall, path and the wx_* columns are packet-only: "" / NULL on
 * any packet the CSV path fed (it never has them), never mirrored onto
 * the station row. */
static void write_aprs(const sloth_state_t *s) {
    if (!s->aprs.configured || !s->aprs_pkts) return;
    int n = s->aprs_pkt_count;
    if (n && s->aprs_pkts[n - 1].seq < g_aprs_seq) g_aprs_seq = 0;   /* ring restarted */
    for (int i = 0; i < n; i++) {
        const aprs_packet_t *p = &s->aprs_pkts[i];
        if (p->seq <= g_aprs_seq) continue;
        g_aprs_seq = p->seq;
        char dti[2] = { p->dti, '\0' };
        int other = p->dti == ';' || p->dti == ')';
        int direct = p->heard[0] && strcmp(p->heard, p->source) == 0;

        sqlite3_stmt *st = g_st[ST_APRS_STN];
        bind_txt(st, 1, p->source);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)p->utime);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)(p->stn_first_seen ? p->stn_first_seen
                                                                     : p->utime));
        bind_txt(st, 4, p->heard);
        sqlite3_bind_int(st, 5, direct);
        if (p->level >= 0) sqlite3_bind_int(st, 6, p->level);
        bind_txt(st, 7, dti);
        bind_txt(st, 8, other ? "" : p->symbol);
        if (p->has_pos && !other) {
            sqlite3_bind_double(st, 9, p->lat);
            sqlite3_bind_double(st, 10, p->lon);
            sqlite3_bind_int64(st, 11, (sqlite3_int64)p->utime);
        }
        bind_txt(st, 12, other ? "" : p->comment);
        bind_txt(st, 13, p->status);
        bind_txt(st, 14, p->system);
        sqlite3_bind_int(st, 15, p->is_igate);
        sqlite3_bind_int(st, 16, p->msg_kind != 0);
        step_reset(ST_APRS_STN);

        st = g_st[ST_APRS_PKT];
        sqlite3_bind_int64(st, 1, (sqlite3_int64)p->utime);
        bind_txt(st, 2, p->source);
        bind_txt(st, 3, p->heard);
        bind_txt(st, 4, dti);
        bind_txt(st, 5, p->name);
        bind_txt(st, 6, p->symbol);
        bind_opt_real(st, 7, p->has_pos, p->lat);
        bind_opt_real(st, 8, p->has_pos, p->lon);
        bind_opt_real(st, 9, p->has_speed, p->speed_kt);
        bind_opt_real(st, 10, p->has_course, p->course);
        bind_opt_real(st, 11, p->has_alt, p->alt_m);
        if (p->level >= 0) sqlite3_bind_int(st, 12, p->level);
        bind_txt(st, 13, p->status);
        bind_txt(st, 14, p->comment);
        bind_txt(st, 15, p->tocall);
        bind_txt(st, 16, p->path);
        sqlite3_bind_int(st, 17, p->is_igate);
        sqlite3_bind_int(st, 18, p->msg_kind);
        bind_txt(st, 19, p->msg_addressee);
        sqlite3_bind_int(st, 20, p->wx_has);
        bind_opt_int(st, 21, p->wx_has & APRS_WX_WIND_DIR, p->wx_wind_dir_deg);
        bind_opt_int(st, 22, p->wx_has & APRS_WX_WIND, p->wx_wind_mph);
        bind_opt_int(st, 23, p->wx_has & APRS_WX_GUST, p->wx_gust_mph);
        bind_opt_int(st, 24, p->wx_has & APRS_WX_TEMP, p->wx_temp_f);
        bind_opt_int(st, 25, p->wx_has & APRS_WX_RAIN_1H, p->wx_rain_1h_cin);
        bind_opt_int(st, 26, p->wx_has & APRS_WX_RAIN_24H, p->wx_rain_24h_cin);
        bind_opt_int(st, 27, p->wx_has & APRS_WX_RAIN_MID, p->wx_rain_mid_cin);
        bind_opt_int(st, 28, p->wx_has & APRS_WX_HUMIDITY, p->wx_humidity_pct);
        bind_opt_int(st, 29, p->wx_has & APRS_WX_PRESSURE, p->wx_pressure_dmbar);
        bind_opt_int(st, 30, p->wx_has & APRS_WX_LUMINOSITY, p->wx_luminosity_wm2);
        step_reset(ST_APRS_PKT);
    }
}

static void write_events(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->alert_count; i++) {
        const alert_t *a = &s->alerts[i];
        /* #245: first evidence is not a finding until it is confirmed,
         * and a withdrawn one never became one. */
        if (a->state == ALERT_STATE_PRELIMINARY ||
            a->state == ALERT_STATE_WITHDRAWN) continue;
        sqlite3_stmt *st = g_st[ST_ALERT];
        /* first_seen <= last_seen is what slothweb's History count
         * leans on (it finds an episode begun after a time by its
         * last_seen, sloth-mesh's src/web_slothdb.h). The engine stamps both
         * from the unclamped wall clock, so across a backward clock
         * step an episode can arrive with last_seen before the row's
         * first_seen; it is stored as having ended where it began. */
        sqlite3_int64 fs = alert_row_first_seen(a->key,
                (sqlite3_int64)(a->first_seen ? a->first_seen : now));
        sqlite3_int64 ls = (sqlite3_int64)(a->last_seen  ? a->last_seen  : now);
        if (ls < fs) ls = fs;
        bind_txt(st, 1, a->key);
        sqlite3_bind_int64(st, 2, fs);
        sqlite3_bind_int64(st, 3, ls);
        sqlite3_bind_int(st, 4, (int)a->type);
        sqlite3_bind_int(st, 5, (int)a->sev);
        bind_txt(st, 6, a->title);
        bind_txt(st, 7, a->detail);
        bind_txt(st, 8, a->technique);
        bind_txt(st, 9, a->match_ip);
        sqlite3_bind_int(st, 10, (int)a->match_port);
        sqlite3_bind_int(st, 11, a->count);
        /* NULL, not "", for an alert with no incident (only a state a
         * test built by hand): "no incident" then compares equal to
         * itself, and is never mistaken for one. */
        if (a->incident_id[0]) bind_txt(st, 12, a->incident_id);
        else                   sqlite3_bind_null(st, 12);
        /* The incident's own start; first_seen is the finding's. */
        sqlite3_bind_int64(st, 13, (sqlite3_int64)(a->first_detected
                ? a->first_detected : (a->first_seen ? a->first_seen : now)));
        /* ?14..?19 stay NULL (clear_bindings) for an unstamped alert. */
        if (a->loc.src == LOC_SRC_GPS || a->loc.src == LOC_SRC_FIXED) {
            sqlite3_bind_double(st, 14, a->loc.lat);
            sqlite3_bind_double(st, 15, a->loc.lon);
            if (a->loc.has_alt) sqlite3_bind_double(st, 16, a->loc.alt_m);
            if (a->loc.has_acc) sqlite3_bind_double(st, 17, a->loc.acc_m);
            bind_txt(st, 18, gps_loc_src_name(a->loc.src));
            sqlite3_bind_int64(st, 19, (sqlite3_int64)a->loc.ts);
        }
        step_reset(ST_ALERT);
    }

    /* #175: the hook's queue first, then the snapshot's incidents, the
     * newer of the two (db.c's per-incident section). A snapshot entry
     * never closes a row: the reason is the hook's to give. */
    write_incident_queue();
    for (int i = 0; i < s->alert_count && !g_disabled; i++) {
        const alert_t *a = &s->alerts[i];
        if (!a->incident_id[0]) continue;
        bind_incident(g_st[ST_INCIDENT], a->key, a->incident_id, (int)a->type,
                      a->first_detected ? a->first_detected
                          : a->first_seen ? a->first_seen : now,
                      a->last_seen ? a->last_seen : now, (int)a->sev,
                      (int)a->sev, a->count, (long long)a->observations, 0,
                      NULL, &a->quality, a->state, a->prelim_at,
                      a->confirmed_at, a->withdraw_why);
        step_reset(ST_INCIDENT);
    }

    for (int i = 0; i < s->cleartext_cred_count; i++) {
        const cleartext_cred_t *c = &s->cleartext_creds[i];
        sqlite3_stmt *st = g_st[ST_CRED];
        sqlite3_bind_int64(st, 1, (sqlite3_int64)(c->ts ? c->ts : now));
        bind_txt(st, 2, c->src);
        bind_txt(st, 3, c->dst);
        sqlite3_bind_int(st, 4, (int)c->dst_port);
        bind_txt(st, 5, c->protocol);
        /* Username is the exposure fact and is recorded deliberately.
         * There is no password field on cleartext_cred_t to bind even
         * if we wanted one — the parser never keeps it. */
        bind_txt(st, 6, c->username);
        sqlite3_bind_int(st, 7, c->password_observed ? 1 : 0);
        sqlite3_bind_int64(st, 8, (sqlite3_int64)(c->ts ? c->ts : now));
        sqlite3_bind_int64(st, 9, (sqlite3_int64)now);
        step_reset(ST_CRED);
    }

    for (int i = 0; i < s->eapol_count; i++) {
        const eapol_event_t *e = &s->eapol_events[i];
        char bssid[18], sta[18];
        mac_str(e->bssid, bssid);
        mac_str(e->sta_mac, sta);
        sqlite3_stmt *st = g_st[ST_EAPOL];
        bind_txt(st, 1, bssid);
        bind_txt(st, 2, sta);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)(e->ts ? e->ts : now));
        sqlite3_bind_int(st, 4, e->msg_num);
        bind_txt(st, 5, e->ssid);
        /* has_pmkid only. e->pmkid / anonce / snonce / mic are never
         * bound anywhere — see the MISSION §2 note in db_schema.c. */
        sqlite3_bind_int(st, 6, e->has_pmkid ? 1 : 0);
        sqlite3_bind_int(st, 7, e->handshake_complete ? 1 : 0);
        sqlite3_bind_int(st, 8, e->signal_dbm);
        sqlite3_bind_int(st, 9, e->channel);
        sqlite3_bind_int64(st, 10, (sqlite3_int64)(e->ts ? e->ts : now));
        sqlite3_bind_int64(st, 11, (sqlite3_int64)now);
        step_reset(ST_EAPOL);
    }

    for (int i = 0; i < s->deauth_count; i++) {
        const deauth_event_t *d = &s->deauth_events[i];
        char src[18], dst[18], bssid[18];
        mac_str(d->src, src);
        mac_str(d->dst, dst);
        mac_str(d->bssid, bssid);
        sqlite3_stmt *st = g_st[ST_DEAUTH];
        bind_txt(st, 1, src);
        bind_txt(st, 2, dst);
        bind_txt(st, 3, bssid);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)(d->first_seen ? d->first_seen : now));
        sqlite3_bind_int64(st, 5, (sqlite3_int64)(d->last_seen  ? d->last_seen  : now));
        /* No reason is stored when none was decoded — a PMF body is
         * ciphertext, a truncated one has no field (#88). The column
         * has always been nullable. */
        if (d->reason_valid) sqlite3_bind_int(st, 6, (int)d->reason);
        else                 sqlite3_bind_null(st, 6);
        sqlite3_bind_int(st, 7, (int)d->subtype);
        sqlite3_bind_int(st, 8, d->count);
        /* flood_last too: the threshold may have been met and decayed
         * between two ticks. */
        sqlite3_bind_int(st, 9, (d->flood || d->flood_last) ? 1 : 0);
        step_reset(ST_DEAUTH);
    }

    for (int i = 0; i < s->seqnum_correlation_count; i++) {
        const seqnum_correlation_t *c = &s->seqnum_correlations[i];
        char a[18], b[18];
        mac_str(c->mac_a, a);
        mac_str(c->mac_b, b);
        sqlite3_stmt *st = g_st[ST_SEQCORR];
        bind_txt(st, 1, a);
        bind_txt(st, 2, b);
        sqlite3_bind_int(st, 3, c->mac_a_random ? 1 : 0);
        sqlite3_bind_int(st, 4, c->mac_b_random ? 1 : 0);
        sqlite3_bind_int(st, 5, c->gap);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)c->dt_ms);
        sqlite3_bind_int(st, 7, c->a_count);
        sqlite3_bind_int(st, 8, c->b_count);
        sqlite3_bind_int64(st, 9,  (sqlite3_int64)now);
        sqlite3_bind_int64(st, 10, (sqlite3_int64)now);
        step_reset(ST_SEQCORR);
    }

    for (int i = 0; i < s->twin_episode_count; i++) {
        const twin_episode_t *t = &s->twin_episodes[i];
        char real[18], twin[18];
        mac_str(t->real_bssid, real);
        mac_str(t->twin_bssid, twin);
        sqlite3_stmt *st = g_st[ST_TWIN];
        bind_txt(st, 1, t->ssid);
        bind_txt(st, 2, real);
        bind_txt(st, 3, twin);
        bind_txt(st, 4, t->enc);
        sqlite3_bind_int(st, 5, t->real_rssi);
        sqlite3_bind_int(st, 6, t->twin_rssi);
        sqlite3_bind_int(st, 7, (int)t->rssi_swing_dbm);
        sqlite3_bind_int(st, 8, t->attack_in_progress ? 1 : 0);
        sqlite3_bind_int(st, 9, t->attacker_oui ? 1 : 0);
        sqlite3_bind_int(st, 10, t->hash_mismatch ? 1 : 0);
        sqlite3_bind_int64(st, 11, (sqlite3_int64)(t->last_seen ? t->last_seen : now));
        sqlite3_bind_int64(st, 12, (sqlite3_int64)(t->last_seen ? t->last_seen : now));
        step_reset(ST_TWIN);
    }

    for (int i = 0; i < s->scan_count; i++) {
        const scan_entry_t *e = &s->scan_entries[i];
        /* Flagged only (#41): an unflagged entry is one host touching a
         * couple of ports, i.e. ordinary traffic, and persisting it
         * would put the CDN false positives #41 removed back into the
         * durable record. */
        if (!e->flagged) continue;
        time_t first = e->first_seen ? e->first_seen : now;
        time_t last  = e->last_seen  ? e->last_seen  : now;
        sqlite3_stmt *st = g_st[ST_SCAN];
        bind_txt(st, 1, e->ip);
        sqlite3_bind_int(st, 2, e->port_count);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)first);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)last);
        step_reset(ST_SCAN);

        int n = e->port_count;
        if (n > MAX_SCAN_PORTS) n = MAX_SCAN_PORTS;
        for (int k = 0; k < n; k++) {
            sqlite3_stmt *ps = g_st[ST_SCAN_PORT];
            bind_txt(ps, 1, e->ip);
            sqlite3_bind_int(ps, 2, (int)e->ports[k]);
            sqlite3_bind_int64(ps, 3, (sqlite3_int64)first);
            sqlite3_bind_int64(ps, 4, (sqlite3_int64)last);
            step_reset(ST_SCAN_PORT);
        }
    }
}

/* Detector evidence (#30 / #31). These tables exist because the
 * detectors' supporting evidence had no durable home at all — the
 * alert survived, the reasoning behind it did not. */
static void write_detector_evidence(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->karma_count; i++) {
        const karma_ap_t *k = &s->karma_aps[i];
        char bssid[18]; mac_str(k->bssid, bssid);
        time_t last = k->last_seen ? k->last_seen : now;
        sqlite3_stmt *st = g_st[ST_KARMA];
        bind_txt(st, 1, bssid);
        sqlite3_bind_int(st, 2, k->ssid_count);
        sqlite3_bind_int(st, 3, k->pnl_overlap);
        sqlite3_bind_int(st, 4, k->pnl_best);
        sqlite3_bind_int(st, 5, k->pnl_jaccard_ppm);
        sqlite3_bind_int(st, 6, k->ie_uniform ? 1 : 0);
        sqlite3_bind_int(st, 7, k->deauth_chain ? 1 : 0);
        sqlite3_bind_int(st, 8, k->score);
        bind_txt(st, 9, k->top_ssid);
        sqlite3_bind_int64(st, 10, (sqlite3_int64)last);
        sqlite3_bind_int64(st, 11, (sqlite3_int64)last);
        step_reset(ST_KARMA);
    }
    for (int i = 0; i < s->rogue_radius_count; i++) {
        const rogue_radius_ap_t *r = &s->rogue_radius[i];
        char bssid[18]; mac_str(r->bssid, bssid);
        sqlite3_stmt *st = g_st[ST_ROGUE_RADIUS];
        bind_txt(st, 1, bssid);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)r->eap_types_seen);
        sqlite3_bind_int(st, 3, r->weak_method ? 1 : 0);
        sqlite3_bind_int(st, 4, r->identity_leaks);
        /* A leaked EAP identity is a username, not a credential. */
        bind_txt(st, 5, r->last_identity);
        sqlite3_bind_int(st, 6, r->nocert_sessions);
        sqlite3_bind_int(st, 7, r->nocert_no_hello);
        /* The client that accepted no server. A MAC, not key material —
         * the same class of identifier as last_identity above. */
        char nocert_sta[18];
        mac_str(r->last_nocert_sta, nocert_sta);
        bind_txt(st, 8, r->nocert_sessions > 0 ? nocert_sta : "");
        sqlite3_bind_int64(st, 9, (sqlite3_int64)r->last_nocert_ts);
        sqlite3_bind_int64(st, 10, (sqlite3_int64)(r->first_seen ? r->first_seen : now));
        sqlite3_bind_int64(st, 11, (sqlite3_int64)(r->last_seen  ? r->last_seen  : now));
        step_reset(ST_ROGUE_RADIUS);
    }
    for (int i = 0; i < s->twin_evidence_snap_count; i++) {
        const twin_evidence_snap_t *v = &s->twin_evidence_snaps[i];
        char real[18], twin[18];
        mac_str(v->real_bssid, real);
        mac_str(v->twin_bssid, twin);
        time_t last = v->last_seen ? v->last_seen : now;
        sqlite3_stmt *st = g_st[ST_TWIN_EVIDENCE];
        bind_txt(st, 1, v->ssid);
        bind_txt(st, 2, real);
        bind_txt(st, 3, twin);
        sqlite3_bind_int(st, 4,  v->confidence);
        sqlite3_bind_int(st, 5,  v->diff_oui);
        sqlite3_bind_int(st, 6,  v->same_oui);
        sqlite3_bind_int(st, 7,  v->hashes_differ);
        sqlite3_bind_int(st, 8,  v->late_arrival);
        sqlite3_bind_int(st, 9,  v->attacker_oui);
        sqlite3_bind_int(st, 10, v->steered);
        sqlite3_bind_int(st, 11, v->self_steer);
        sqlite3_bind_int(st, 12, v->sibling);
        sqlite3_bind_int(st, 13, v->nbr_claim);
        sqlite3_bind_int(st, 14, v->carrier_ssid);
        sqlite3_bind_int(st, 15, v->mesh_vap);
        sqlite3_bind_int(st, 16, v->faint);
        sqlite3_bind_int(st, 17, v->inv_mismatch);
        sqlite3_bind_int(st, 18, v->inv_approved);
        sqlite3_bind_int(st, 19, v->inv_consulted);
        sqlite3_bind_int(st, 20, v->positive);
        sqlite3_bind_int(st, 21, v->context);
        sqlite3_bind_int(st, 22, v->hard);
        sqlite3_bind_int64(st, 23, (sqlite3_int64)last);
        sqlite3_bind_int64(st, 24, (sqlite3_int64)last);
        step_reset(ST_TWIN_EVIDENCE);
    }
}

/* ── retention and the size ceiling ──────────────────────── */

void db_set_retain_days(int days) {
    (void)tune_set_id(TUNE_DB_RETAIN_DAYS,
                      days > 0 ? days : DB_DEFAULT_RETAIN_DAYS);
}
int db_retain_days(void) { return (int)tune_val(TUNE_DB_RETAIN_DAYS); }

void db_set_max_mb(int mb) {
    (void)tune_set_id(TUNE_DB_MAX_MB, mb >= 0 ? mb : DB_DEFAULT_MAX_MB);
}
int  db_max_mb(void)       { return (int)tune_val(TUNE_DB_MAX_MB); }

/* Scalar integer PRAGMA / SELECT. -1 on any failure, which callers
 * treat as "don't know" and skip the guard rather than guessing. */
static long long scalar(const char *sql) {
    if (!g_db) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    long long v = -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

long long db_size_bytes(void) {
    if (!g_db) return -1;
    long long pages = scalar("PRAGMA page_count");
    long long psize = scalar("PRAGMA page_size");
    if (pages < 0 || psize < 0) return -1;
    return pages * psize;
}

/* DELETE ... WHERE last_seen < cutoff across a tier. Errors disable the
 * sink like any other write failure. */
static void prune_tier(const char *const *tables, int n, time_t cutoff) {
    for (int i = 0; i < n; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "DELETE FROM %s WHERE last_seen < %lld",
                 tables[i], (long long)cutoff);
        if (!exec(sql, "prune")) { db_fail("prune"); return; }
    }
}

/* Delete the oldest `batch` observation rows across the whole tier.
 * Returns the number actually removed, so the caller can stop when
 * there is nothing left to give. */
static long long prune_oldest_observations(int batch) {
    long long removed = 0;
    for (int i = 0; i < NELEMS(TIER_OBSERVATION); i++) {
        char sql[240];
        snprintf(sql, sizeof(sql),
                 "DELETE FROM %s WHERE rowid IN ("
                 "SELECT rowid FROM %s ORDER BY last_seen ASC LIMIT %d)",
                 TIER_OBSERVATION[i], TIER_OBSERVATION[i], batch);
        if (!exec(sql, "ceiling prune")) { db_fail("ceiling prune"); return removed; }
        removed += sqlite3_changes(g_db);
    }
    return removed;
}


/* ── the random-address purge (#239) ────────────────────────
 *
 * Owner ruling 2026-11-20: a random address heard once and never again
 * is about 95% of `devices` on both reference sensors, and is kept as a
 * count instead of a row after a week. RD_SELECT_SQL is the whole test,
 * in one place: it writes the qualifying rows of a rowid range into the
 * connection's own temp.rd_batch (never the file), and the count and
 * every delete after it read that list, so all of them act on exactly
 * the rows the test chose, and the three list lookups below are built
 * once a batch rather than once a statement.
 *
 * ?1 the last_seen cutoff, ?2 retention.random_repeat_s, ?3 / ?4 the
 * rowid range (exclusive / inclusive).
 *
 * A row qualifies when:
 *  - its MAC is locally administered (the 0x02 bit of the first octet:
 *    the second hex digit is one of 2 3 6 7 a b e f; mac_str() writes
 *    lowercase, the uppercase forms cover a hand-written row);
 *  - it was last heard before the cutoff, and heard for no longer than
 *    the knob (last_seen - first_seen);
 *  - nothing groups it with an SSID. The ruling's list: a non-empty SSID
 *    in pnl_ssids (pnl_clients' SSID set; pnl_clients itself has no
 *    SSID column) or probe_clients, any assocs row, any
 *    seqnum_correlations row on either side. Added here, each a tie to
 *    a network that the ruling's list did not name: the row's own
 *    last_ssid; an AP (is_ap, or any `sources` bit beside DEV_SRC_PROBE:
 *    a beacon BSSID is an SSID's, and ARP / DHCP / mDNS / station /
 *    camera rows are the joined network's); any assoc_reqs,
 *    btm_requests or eapol_events row (a client that asked a BSS for an
 *    association); a wifi_stas or arp row; any probe_history row
 *    (v23: every one is a directed probe for an SSID).
 *
 * The three lookups with no index on the column (seqnum_correlations'
 * mac_b, eapol_events' sta_mac, arp's mac) are NOT IN over a list
 * SQLite builds once for the statement; as correlated NOT EXISTS they
 * were a scan per row, 2.5 s a batch on the reference sensor's file.
 * Each column is NOT NULL, so NOT IN means what NOT EXISTS would. */
typedef char rd_probe_bit_is_16[(DEV_SRC_PROBE == 16) ? 1 : -1];

static const char RD_TEMP_SQL[] =
    "CREATE TEMP TABLE IF NOT EXISTS rd_batch ("
    "  rid INTEGER PRIMARY KEY, mac TEXT NOT NULL)";

static const char RD_SELECT_SQL[] =
    "INSERT INTO temp.rd_batch (rid, mac)"
    " SELECT d.rowid, d.mac FROM devices d"
    " WHERE d.rowid > ?3 AND d.rowid <= ?4"
    " AND d.last_seen < ?1"
    " AND d.last_seen - d.first_seen <= ?2"
    " AND substr(d.mac,2,1) IN ('2','3','6','7','a','b','e','f',"
    "                           'A','B','E','F')"
    " AND d.is_ap = 0 AND (d.sources & ~16) = 0"
    " AND COALESCE(d.last_ssid,'') = ''"
    " AND NOT EXISTS (SELECT 1 FROM pnl_ssids x"
    "                 WHERE x.mac = d.mac AND x.ssid <> '')"
    " AND NOT EXISTS (SELECT 1 FROM probe_clients x"
    "                 WHERE x.mac = d.mac AND COALESCE(x.ssid,'') <> '')"
    " AND NOT EXISTS (SELECT 1 FROM probe_history x WHERE x.mac = d.mac)"
    " AND NOT EXISTS (SELECT 1 FROM assocs x WHERE x.sta_mac = d.mac)"
    " AND NOT EXISTS (SELECT 1 FROM seqnum_correlations x"
    "                 WHERE x.mac_a = d.mac)"
    " AND d.mac NOT IN (SELECT mac_b FROM seqnum_correlations)"
    " AND NOT EXISTS (SELECT 1 FROM assoc_reqs x WHERE x.sta_mac = d.mac)"
    " AND NOT EXISTS (SELECT 1 FROM btm_requests x WHERE x.sta_mac = d.mac)"
    " AND d.mac NOT IN (SELECT sta_mac FROM eapol_events)"
    " AND NOT EXISTS (SELECT 1 FROM wifi_stas x WHERE x.mac = d.mac)"
    " AND d.mac NOT IN (SELECT mac FROM arp)";

/* The count, first: day (UTC) of the row's first_seen and its sources. */
static const char RD_ROLLUP_SQL[] =
    "INSERT INTO random_devices_daily"
    " (day, sources, count, first_seen, last_seen)"
    " SELECT strftime('%Y-%m-%d', d.first_seen, 'unixepoch'), d.sources,"
    "        COUNT(*), MIN(d.first_seen), MAX(d.last_seen)"
    " FROM devices d WHERE d.rowid IN (SELECT rid FROM temp.rd_batch)"
    " GROUP BY 1, 2"
    " ON CONFLICT(day, sources) DO UPDATE SET"
    "  count      = count + excluded.count,"
    "  first_seen = MIN(first_seen, excluded.first_seen),"
    "  last_seen  = MAX(last_seen,  excluded.last_seen)";

/* The rows that exist only for the purged address, then the address.
 * Every table keyed by a station MAC was read (src/db_schema.c): these
 * five hold a row of the device's own and nothing that groups it; the
 * others either group it (and so kept it above), are another entity's
 * (beacon_aps, wifi_aps, ndp_ras: an AP or router), or are findings and
 * events that keep their own copy of the address and age out on their
 * own tier (alerts, alert_incidents, deauth_events). */
static const char *const RD_DELETE_SQL[] = {
    "DELETE FROM probe_clients WHERE mac IN (SELECT mac FROM temp.rd_batch)",
    "DELETE FROM pnl_ssids WHERE mac IN (SELECT mac FROM temp.rd_batch)",
    "DELETE FROM pnl_clients WHERE mac IN (SELECT mac FROM temp.rd_batch)",
    "DELETE FROM device_positions WHERE mac IN"
    " (SELECT mac FROM temp.rd_batch)",
    "DELETE FROM wifi_merged WHERE entity IN (SELECT mac FROM temp.rd_batch)",
    "DELETE FROM device_sites WHERE mac IN (SELECT mac FROM temp.rd_batch)",
    "DELETE FROM devices WHERE rowid IN (SELECT rid FROM temp.rd_batch)",
};

/* Run one statement, binding whichever of the four parameters it
 * names. 0 on error. */
static int rd_exec(const char *sql, sqlite3_int64 cutoff, long repeat,
                   sqlite3_int64 lo, sqlite3_int64 hi) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "sloth: db random purge prepare failed: %s\n",
                sqlite3_errmsg(g_db));
        return 0;
    }
    if (sqlite3_bind_parameter_count(st) == 4) {
        sqlite3_bind_int64(st, 1, cutoff);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)repeat);
        sqlite3_bind_int64(st, 3, lo);
        sqlite3_bind_int64(st, 4, hi);
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        fprintf(stderr, "sloth: db random purge failed: %s\n",
                sqlite3_errmsg(g_db));
        return 0;
    }
    return 1;
}

/* Count the qualifying rows of the rowid range and, with `del`, delete
 * them and their own rows. Inside the caller's transaction. Returns the
 * devices rows deleted (0 without `del`), -1 on error. */
static long long rd_apply(sqlite3_int64 cutoff, sqlite3_int64 lo,
                          sqlite3_int64 hi, int del) {
    long repeat = tune_val(TUNE_RETENTION_RANDOM_REPEAT_S);
    if (!rd_exec(RD_TEMP_SQL, 0, 0, 0, 0) ||
        !rd_exec("DELETE FROM temp.rd_batch", 0, 0, 0, 0) ||
        !rd_exec(RD_SELECT_SQL, cutoff, repeat, lo, hi) ||
        !rd_exec(RD_ROLLUP_SQL, 0, 0, 0, 0))
        return -1;
    long long n = 0;
    if (del) {
        for (int i = 0; i < NELEMS(RD_DELETE_SQL); i++) {
            if (!rd_exec(RD_DELETE_SQL[i], 0, 0, 0, 0)) return -1;
            n = sqlite3_changes(g_db);   /* the last statement's: devices */
        }
    }
    if (!rd_exec("DELETE FROM temp.rd_batch", 0, 0, 0, 0)) return -1;
    return n;
}

int db_purge_random_pending(void) { return db_is_open() && g_rd_pending; }

int db_purge_random_step(time_t now) {
    if (!db_is_open() || !g_rd_pending) return 0;

    /* The batch's end: the DB_RANDOM_PURGE_SCAN-th rowid past the
     * cursor, read from the rowid b-tree alone. None left ends the
     * pass. A row's rowid never moves (ST_DEVICE upserts in place), so
     * one pass reads each row once. */
    sqlite3_stmt *st = NULL;
    sqlite3_int64 hi = 0;
    int have = 0;
    if (sqlite3_prepare_v2(g_db,
            "SELECT MAX(r) FROM (SELECT rowid AS r FROM devices"
            " WHERE rowid > ?1 ORDER BY rowid LIMIT ?2)", -1, &st, NULL)
            != SQLITE_OK) {
        db_fail("random purge scan");
        return -1;
    }
    sqlite3_bind_int64(st, 1, g_rd_cursor);
    sqlite3_bind_int  (st, 2, DB_RANDOM_PURGE_SCAN);
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_type(st, 0) != SQLITE_NULL) {
        hi = sqlite3_column_int64(st, 0);
        have = 1;
    }
    sqlite3_finalize(st);
    if (!have) { g_rd_pending = 0; return 0; }

    sqlite3_int64 cutoff = (sqlite3_int64)now - DB_RANDOM_PURGE_AGE_S;
    if (!exec("BEGIN IMMEDIATE", "random purge begin")) {
        db_fail("random purge begin");
        return -1;
    }
    long long n = rd_apply(cutoff, g_rd_cursor, hi, 1);
    if (n < 0) {
        exec("ROLLBACK", "random purge rollback");
        db_fail("random purge");
        return -1;
    }
    if (!exec("COMMIT", "random purge commit")) {
        exec("ROLLBACK", "random purge rollback");
        db_fail("random purge commit");
        return -1;
    }
    g_rd_cursor = hi;
    return (int)n;
}

/* Planner statistics (#239 step 1). Outside any transaction, once per
 * db_maintain(). analysis_limit bounds the read per index and, with it
 * set, SQLite collects no sqlite_stat4 samples: sqlite_stat1 alone,
 * which holds table and index names and integer row-count estimates,
 * never a column value (docs/wiki/sqlite-schema.md). The 0x10000 bit
 * (SQLite 3.46 on) makes optimize consider every table, so a file that
 * has never been analysed gets its statistics; an older library ignores
 * the bit and only analyses what this connection's queries flagged, so
 * a file still without sqlite_stat1 afterwards gets one bounded
 * ANALYZE. A failure costs the statistics, never the sink: the planner
 * runs without them as it did before. */
static void db_optimize(void) {
    if (sqlite3_exec(g_db, "PRAGMA analysis_limit=400;"
                           " PRAGMA optimize=0x10002;",
                     NULL, NULL, NULL) != SQLITE_OK)
        return;
    if (scalar("SELECT COUNT(*) FROM sqlite_master"
               " WHERE name='sqlite_stat1'") == 0)
        (void)sqlite3_exec(g_db, "ANALYZE", NULL, NULL, NULL);
}

void db_maintain(time_t now) {
    if (!db_is_open()) return;

    long long day = DB_SECS_PER_DAY;
    const int retain_days = db_retain_days();
    time_t obs_cutoff  = (time_t)(now - (long long)retain_days * day);
    time_t ent_cutoff  = (time_t)(now - (long long)retain_days * day * 3);
    time_t find_cutoff = (time_t)(now - (long long)retain_days * day * 12);

    if (!exec("BEGIN IMMEDIATE", "maint begin")) { db_fail("maint begin"); return; }
    prune_tier(TIER_OBSERVATION, NELEMS(TIER_OBSERVATION), obs_cutoff);
    /* A random address the entity tier is about to drop is counted
     * first (#239), so random_devices_daily totals every one that would
     * have qualified, including those a short db.retain_days ages out
     * before the purge's week. Before the entity prune, which removes
     * the grouping rows the test reads in the same pass. One statement
     * over rows this prune deletes anyway, so it adds no unbounded
     * work of its own. */
    if (!g_disabled &&
        rd_apply((sqlite3_int64)ent_cutoff, 0, INT64_MAX, 0) < 0)
        db_fail("random rollup");
    if (!g_disabled)
        prune_tier(TIER_ENTITY, NELEMS(TIER_ENTITY), ent_cutoff);
    prune_tier(TIER_FINDING,     NELEMS(TIER_FINDING),     find_cutoff);
    if (g_disabled) { exec("ROLLBACK", "maint rollback"); return; }
    if (!exec("COMMIT", "maint commit")) {
        exec("ROLLBACK", "maint rollback");
        db_fail("maint commit");
        return;
    }

    /* The random-address purge (#239): a new pass from the first rowid,
     * one batch now and one per tick after (db_tick) until it has
     * walked the table. A row whose grouping aged out since the last
     * pass is read again, which is why each pass starts at the top.
     * A pass still walking when the next maintenance comes (more
     * batches than ticks in an hour: a long db.interval_secs over a
     * large table) continues from its cursor instead; restarting it
     * would re-read the head every hour and never reach the tail. */
    if (!g_rd_pending) {
        g_rd_cursor  = 0;
        g_rd_pending = 1;
    }
    if (db_purge_random_step(now) < 0) return;

    /* Size ceiling. Only observation rows are eligible: a sensor that
     * fills its disk should lose telemetry, not the findings the disk
     * was being kept for. */
    const int max_mb = db_max_mb();
    if (max_mb <= 0) { db_optimize(); g_last_maint = now; return; }
    long long ceiling = (long long)max_mb * 1024 * 1024;

    for (int round = 0; round < 64; round++) {
        long long size = db_size_bytes();
        if (size < 0 || size <= ceiling) { g_over_ceiling_reported = 0; break; }

        if (!exec("BEGIN IMMEDIATE", "ceiling begin")) { db_fail("ceiling begin"); return; }
        long long removed = prune_oldest_observations(512);
        if (g_disabled) { exec("ROLLBACK", "ceiling rollback"); return; }
        if (!exec("COMMIT", "ceiling commit")) {
            exec("ROLLBACK", "ceiling rollback");
            db_fail("ceiling commit");
            return;
        }
        /* Return freed pages to the filesystem where the file was
         * created with incremental auto-vacuum. On an older file this
         * is a no-op and the pages are simply reused, which still stops
         * the file growing — it just will not shrink. */
        exec("PRAGMA incremental_vacuum", "incremental_vacuum");

        if (removed == 0) {
            /* Nothing eligible left. Report once and stop: exceeding
             * the ceiling is better than deleting protected evidence to
             * satisfy a number, and silently looping forever is worse
             * than both. */
            if (!g_over_ceiling_reported) {
                fprintf(stderr,
                        "sloth: db over --db-max-mb (%lld MiB > %d MiB) with no "
                        "prunable telemetry left; findings are never dropped\n",
                        size / (1024 * 1024), max_mb);
                g_over_ceiling_reported = 1;
            }
            break;
        }
    }
    db_optimize();
    g_last_maint = now;
}

/* ── survey sessions and the "new since last visit" query (#56) ── */

/* ── site epochs (#256) ──────────────────────────────────── */

long long db_site_current(void) {
    if (!db_is_open()) return 0;
    long long id = scalar("SELECT COALESCE(" SQL_OPEN_SITE ", 0)");
    return id > 0 ? id : 0;
}

/* A new open epoch from `now`; whatever was open ends there. */
static void site_open(const char *label, time_t now, const char *how) {
    static const char *const sql[2] = {
        "UPDATE sites SET ended = ?1 WHERE ended IS NULL",
        "INSERT INTO sites (label, started, how) VALUES (?2, ?1, ?3)",
    };
    if (!exec("BEGIN IMMEDIATE", "site begin")) return;
    int ok = 1;
    for (int i = 0; i < 2 && ok; i++) {
        sqlite3_stmt *st = NULL;
        ok = sqlite3_prepare_v2(g_db, sql[i], -1, &st, NULL) == SQLITE_OK;
        if (ok) {
            sqlite3_bind_int64(st, 1, (sqlite3_int64)now);
            if (i == 1) {
                /* An unnamed epoch is NULL, not "": bind_txt() has no
                 * NULL, and "no name yet" must not read as a name. */
                if (label && *label) bind_txt(st, 2, label);
                else sqlite3_bind_null(st, 2);
                bind_txt(st, 3, how);
            }
            ok = sqlite3_step(st) == SQLITE_DONE;
        }
        sqlite3_finalize(st);
    }
    if (!ok || !exec("COMMIT", "site commit")) {
        db_fail("site epoch");
        sqlite3_exec(g_db, "ROLLBACK", NULL, NULL, NULL);
    }
}

void db_site_sync(const char *label, time_t now) {
    if (!db_is_open() || !label || !label[0]) return;
    sqlite3_stmt *q = NULL;
    long long id = 0;
    int has_label = 0, same = 0, as_before = 0;
    if (sqlite3_prepare_v2(g_db,
            "SELECT id, label, (SELECT p.label FROM sites p WHERE"
            " p.ended = sites.started AND p.id <> sites.id"
            " ORDER BY p.started DESC, p.id DESC LIMIT 1)"
            " FROM sites WHERE ended IS NULL"
            " ORDER BY started DESC, id DESC LIMIT 1", -1, &q, NULL)
            != SQLITE_OK) { db_fail("site read"); return; }
    if (sqlite3_step(q) == SQLITE_ROW) {
        id = sqlite3_column_int64(q, 0);
        const unsigned char *l = sqlite3_column_text(q, 1);
        const unsigned char *p = sqlite3_column_text(q, 2);
        has_label = l && l[0];
        same = has_label && !strcmp((const char *)l, label);
        as_before = !has_label && p && !strcmp((const char *)p, label);
    }
    sqlite3_finalize(q);
    /* No epoch yet: db_session_begin() opens the first. An unnamed
     * epoch the move detector opened (#256 step 2) does not take the
     * label of the epoch it ended: the same --site-label after a move
     * is the unit file's, not a name for the new place. */
    if (id == 0 || same || as_before) return;
    if (has_label) {
        site_open(label, now, "label");
        fprintf(stderr, "sloth: site epoch: --site-label changed; a new"
                " epoch starts at %ld\n", (long)now);
        return;
    }
    /* An epoch that never had a name takes this one: the same stay,
     * now named. */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, "UPDATE sites SET label = ?1 WHERE id = ?2",
                           -1, &st, NULL) != SQLITE_OK) {
        db_fail("site label");
        return;
    }
    bind_txt(st, 1, label);
    sqlite3_bind_int64(st, 2, id);
    if (sqlite3_step(st) != SQLITE_DONE) db_fail("site label");
    sqlite3_finalize(st);
}

/* --site-epoch: the statements after the epoch row is in, each a whole
 * placement by time among the epochs the file now has. ?1 the new
 * epoch's start, ?2 its id, ?3 the id of the epoch it was cut from (0
 * none). */
static const char *const SITE_EPOCH_SQL[] = {
    "UPDATE sessions SET site_id = (SELECT id FROM sites"
    "  WHERE sites.started <= sessions.started"
    "  ORDER BY sites.started DESC, sites.id DESC LIMIT 1)",
    "UPDATE alerts SET site_id = (SELECT id FROM sites"
    "  WHERE sites.started <= alerts.first_seen"
    "  ORDER BY sites.started DESC, sites.id DESC LIMIT 1)",
    "UPDATE alert_incidents SET site_id = (SELECT id FROM sites"
    "  WHERE sites.started <= alert_incidents.first_seen"
    "  ORDER BY sites.started DESC, sites.id DESC LIMIT 1)",
    /* The cut epoch's device rows. One that crosses the cut is known at
     * the old epoch by its first sighting alone and at the new by its
     * last; one wholly after it moves. */
    "INSERT INTO device_sites (mac, site_id, first_seen, last_seen, exact)"
    " SELECT mac, ?2, last_seen, last_seen, 0 FROM device_sites"
    "  WHERE site_id = ?3 AND first_seen < ?1 AND last_seen >= ?1",
    "UPDATE device_sites SET last_seen = first_seen, exact = 0"
    " WHERE site_id = ?3 AND first_seen < ?1 AND last_seen >= ?1",
    "UPDATE device_sites SET site_id = ?2"
    " WHERE site_id = ?3 AND first_seen >= ?1",
    /* A device with no row where its devices row says it was: the whole
     * span when it lies in one epoch, else the two ends. A row the
     * writer kept is never replaced. */
    "INSERT OR IGNORE INTO device_sites (mac, site_id, first_seen,"
    "  last_seen, exact)"
    " SELECT mac, s1, first_seen,"
    "  CASE WHEN s1 = s2 THEN last_seen ELSE first_seen END, s1 = s2"
    " FROM (SELECT mac, first_seen, last_seen,"
    "   (SELECT id FROM sites WHERE started <= devices.first_seen"
    "     ORDER BY started DESC, id DESC LIMIT 1) AS s1,"
    "   (SELECT id FROM sites WHERE started <= devices.last_seen"
    "     ORDER BY started DESC, id DESC LIMIT 1) AS s2 FROM devices)"
    " WHERE s1 IS NOT NULL",
    "INSERT OR IGNORE INTO device_sites (mac, site_id, first_seen,"
    "  last_seen, exact)"
    " SELECT mac, s2, last_seen, last_seen, 0"
    " FROM (SELECT mac, first_seen, last_seen,"
    "   (SELECT id FROM sites WHERE started <= devices.first_seen"
    "     ORDER BY started DESC, id DESC LIMIT 1) AS s1,"
    "   (SELECT id FROM sites WHERE started <= devices.last_seen"
    "     ORDER BY started DESC, id DESC LIMIT 1) AS s2 FROM devices)"
    " WHERE s2 IS NOT NULL AND (s1 IS NULL OR s1 <> s2)",
};

static int site_label_ok(const char *l) {
    size_t n = l ? strlen(l) : 0;
    if (n == 0 || n > 64) return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)l[i] < 0x20 || (unsigned char)l[i] == 0x7f) return 0;
    return 1;
}

/* One epoch from `when`, placed among the ones the file has, in one
 * BEGIN IMMEDIATE transaction on the open connection: --site-epoch's
 * offline run and the move detector's (#256 step 2) are the same
 * operation. `label` NULL is an unnamed epoch; `pos` the epoch's
 * position or NULL. 0, 1 when an epoch already starts at `when` (the
 * file unchanged), -1 with the reason in err. */
static int site_epoch_tx(time_t when, const char *label, const char *how,
                         const double *pos, long long *new_id,
                         char *err, size_t errsz) {
    long long cut = 0, id = 0;
    int rc = -1;
    sqlite3_stmt *st = NULL;
    if (!exec("BEGIN IMMEDIATE", "site epoch begin")) {
        snprintf(err, errsz, "the database is busy");
        return -1;
    }
#define SE_STEP(sql, bindings) do { \
        st = NULL; \
        if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) goto bad; \
        bindings; \
        int rc_ = sqlite3_step(st); \
        sqlite3_finalize(st); \
        st = NULL; \
        if (rc_ != SQLITE_DONE) goto bad; \
    } while (0)
    {
        sqlite3_stmt *q = NULL;
        if (sqlite3_prepare_v2(g_db, "SELECT COUNT(*), COALESCE((SELECT id"
                " FROM sites WHERE started < ?1 ORDER BY started DESC,"
                " id DESC LIMIT 1), 0) FROM sites WHERE started = ?1", -1, &q,
                NULL) != SQLITE_OK) goto bad;
        sqlite3_bind_int64(q, 1, (sqlite3_int64)when);
        long long dup = -1;
        if (sqlite3_step(q) == SQLITE_ROW) {
            dup = sqlite3_column_int64(q, 0);
            cut = sqlite3_column_int64(q, 1);
        }
        sqlite3_finalize(q);
        if (dup != 0) {
            snprintf(err, errsz, dup > 0 ? "an epoch already starts then"
                                         : "could not read the epochs");
            rc = dup > 0 ? 1 : -1;
            goto out;
        }
    }
    SE_STEP("UPDATE sites SET ended = ?1 WHERE id = ?2",
            (sqlite3_bind_int64(st, 1, (sqlite3_int64)when),
             sqlite3_bind_int64(st, 2, cut)));
    SE_STEP("INSERT INTO sites (label, started, ended, how, lat, lon)"
            " VALUES (?2, ?1, (SELECT MIN(started) FROM sites WHERE"
            " started > ?1), ?3, ?4, ?5)",
            (sqlite3_bind_int64(st, 1, (sqlite3_int64)when),
             label && *label ? bind_txt(st, 2, label)
                             : (void)sqlite3_bind_null(st, 2),
             bind_txt(st, 3, how),
             pos ? (void)sqlite3_bind_double(st, 4, pos[0])
                 : (void)sqlite3_bind_null(st, 4),
             pos ? (void)sqlite3_bind_double(st, 5, pos[1])
                 : (void)sqlite3_bind_null(st, 5)));
    id = sqlite3_last_insert_rowid(g_db);
    for (size_t i = 0; i < sizeof(SITE_EPOCH_SQL) / sizeof(SITE_EPOCH_SQL[0]); i++)
        SE_STEP(SITE_EPOCH_SQL[i],
                (sqlite3_bind_int64(st, 1, (sqlite3_int64)when),
                 sqlite3_bind_int64(st, 2, id),
                 sqlite3_bind_int64(st, 3, cut)));
    if (!exec("COMMIT", "site epoch commit")) goto bad;
    if (new_id) *new_id = id;
    return 0;
bad:
    sqlite3_finalize(st);
    snprintf(err, errsz, "%s", sqlite3_errmsg(g_db));
out:
    sqlite3_exec(g_db, "ROLLBACK", NULL, NULL, NULL);
    return rc;
#undef SE_STEP
}

int db_site_epoch(const char *path, time_t when, const char *label,
                  char *err, size_t errsz) {
#define SE_FAIL(...) do { snprintf(err, errsz, __VA_ARGS__); return -1; } while (0)
    if (!err || !errsz) return -1;
    err[0] = '\0';
    if (g_db) SE_FAIL("runs as its own command, not in a running sensor");
    if (!path || !path[0]) SE_FAIL("no database (--db)");
    if (!site_label_ok(label))
        SE_FAIL("the label is 1 to 64 printable characters");
    if (when <= 0 || when > sloth_wall())
        SE_FAIL("the start is a past time");
    if (!db_open(path)) SE_FAIL("could not open %s", path);
    int rc = site_epoch_tx(when, label, "operator", NULL, NULL, err, errsz);
    db_close();
    return rc == 0 ? 0 : -1;
#undef SE_FAIL
}

void db_session_begin(const char *site_label, time_t now) {
    if (!db_is_open()) return;

    /* Remember where the previous visit ended before inserting this
     * one, so "new since last survey" has something to compare to. A
     * session that never recorded an end (a crash, a kill -9) falls
     * back to its start, which is the honest approximation. */
    g_prev_session_end = 0;
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(g_db,
            "SELECT COALESCE(ended, started) FROM sessions"
            " ORDER BY started DESC LIMIT 1", -1, &q, NULL) == SQLITE_OK) {
        if (sqlite3_step(q) == SQLITE_ROW)
            g_prev_session_end = (time_t)sqlite3_column_int64(q, 0);
        sqlite3_finalize(q);
    }

    /* A file with no site epoch gets its first (#256). */
    if (db_site_current() == 0) site_open(site_label, now, "first");

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db,
            "INSERT INTO sessions (started, site_label, site_id)"
            " VALUES (?1, ?2, " SQL_OPEN_SITE ")",
            -1, &st, NULL) != SQLITE_OK) { db_fail("session begin"); return; }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)now);
    bind_txt(st, 2, site_label);
    if (sqlite3_step(st) != SQLITE_DONE) db_fail("session begin");
    sqlite3_finalize(st);
    g_session_id = sqlite3_last_insert_rowid(g_db);

    /* The last position of an earlier session: what this session's
     * first position is judged against (#256 step 2). */
    memset(&g_move, 0, sizeof(g_move));
    g_move.session_start = now;
    q = NULL;
    if (sqlite3_prepare_v2(g_db,
            "SELECT lat, lon FROM sensor_positions WHERE last_seen < ?1"
            " ORDER BY last_seen DESC LIMIT 1", -1, &q, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(q, 1, (sqlite3_int64)now);
        if (sqlite3_step(q) == SQLITE_ROW) {
            g_move.prev[0] = sqlite3_column_double(q, 0);
            g_move.prev[1] = sqlite3_column_double(q, 1);
            g_move.have_prev = 1;
        }
        sqlite3_finalize(q);
    }
}

/* The first sensor position this session (write_positions(), inside the
 * tick's transaction): judged once against the last one before it. A
 * move past site.move_m is left pending; the epoch is opened after the
 * tick commits, in a transaction of its own (db_site_move_flush()). */
static void site_move_judge(time_t ts, double lat, double lon) {
    if (g_move.judged || ts < g_move.session_start) return;
    g_move.judged = 1;
    long limit_m = tune_val(TUNE_SITE_MOVE_M);
    if (!g_move.have_prev || limit_m <= 0) return;
    double d = gps_distance_m(g_move.prev[0], g_move.prev[1], lat, lon);
    if (!(d > (double)limit_m)) return;
    g_move.pending = 1;
    g_move.now_pos[0] = lat;
    g_move.now_pos[1] = lon;
    g_move.km = d / 1000.0;
}

static void db_site_move_flush(void) {
    if (!g_move.pending || !db_is_open()) return;
    g_move.pending = 0;
    char err[160] = "";
    long long id = 0;
    /* The move happened between the sessions: the new epoch starts
     * where this session did, unnamed until a --site-label names it. */
    int rc = site_epoch_tx(g_move.session_start, NULL, "move", g_move.now_pos,
                           &id, err, sizeof(err));
    if (rc == 0) {
        g_move.epoch = id;
        g_move.epoch_km = g_move.km;
        fprintf(stderr, "sloth: site epoch: the sensor moved %.1f km since"
                " the last session; a new epoch starts at %ld\n",
                g_move.km, (long)g_move.session_start);
    } else if (rc < 0) {
        fprintf(stderr, "sloth: site epoch: a move of %.1f km was not"
                " recorded: %s\n", g_move.km, err);
    }
}

int db_site_moved(double *km, long long *epoch) {
    if (!g_move.epoch) return 0;
    if (km) *km = g_move.epoch_km;
    if (epoch) *epoch = g_move.epoch;
    g_move.epoch = 0;
    return 1;
}

void db_session_end(time_t now) {
    if (!db_is_open() || g_session_id == 0) return;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db,
            "UPDATE sessions SET ended = ?1 WHERE id = ?2",
            -1, &st, NULL) != SQLITE_OK) return;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)now);
    sqlite3_bind_int64(st, 2, g_session_id);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

/* sloth#256 step 3: "new since last survey" is per site. The boundary
 * is the newest other session of the open epoch; the file's first epoch
 * also holds the sessions from before site epochs (site_id NULL), which
 * ran at the site the first epoch names. An epoch with no earlier
 * session is a first visit: 0, so nothing is reported as new. Read at
 * the call, not cached at session start: the move detector opens its
 * epoch at the next tick, after db_session_begin(). A file with no
 * epoch keeps the value db_session_begin() read, as before #256. */
time_t db_previous_session_end(void) {
    if (!db_is_open()) return g_prev_session_end;
    long long site = db_site_current();
    if (site == 0) return g_prev_session_end;
    sqlite3_stmt *q = NULL;
    time_t v = 0;
    if (sqlite3_prepare_v2(g_db,
            "SELECT COALESCE(ended, started) FROM sessions"
            " WHERE id <> ?1 AND started <= COALESCE("
            "   (SELECT started FROM sessions WHERE id = ?1), started)"
            " AND (site_id = ?2 OR (site_id IS NULL AND"
            "      ?2 = (SELECT MIN(id) FROM sites)))"
            " ORDER BY started DESC, id DESC LIMIT 1", -1, &q, NULL) != SQLITE_OK) {
        sqlite3_finalize(q);
        return g_prev_session_end;
    }
    sqlite3_bind_int64(q, 1, g_session_id);
    sqlite3_bind_int64(q, 2, site);
    if (sqlite3_step(q) == SQLITE_ROW) v = (time_t)sqlite3_column_int64(q, 0);
    sqlite3_finalize(q);
    return v;
}

/* (table, identity column, label column) per kind. The label is
 * whatever names the entity to a human reading a report. */
static int new_since_sql(db_new_kind_t kind, char *out, int sz,
                         time_t since, int limit) {
    const char *tbl, *ident, *label;
    switch (kind) {
    case DB_NEW_DEVICE:       tbl = "devices";       ident = "mac";
                              label = "COALESCE(NULLIF(hostname,''),"
                                      " NULLIF(vendor,''), '')"; break;
    case DB_NEW_PROBE_CLIENT: tbl = "probe_clients"; ident = "mac";
                              label = "COALESCE(NULLIF(ssid,''), '')"; break;
    case DB_NEW_BEACON_AP:    tbl = "beacon_aps";    ident = "bssid";
                              label = "COALESCE(NULLIF(ssid,''), '')"; break;
    default: return 0;
    }
    /* A device is new at this site by its first sighting here
     * (device_sites, #256 step 3), not by the file's first_seen: one
     * heard at the last site is new at this one. */
    long long site = kind == DB_NEW_DEVICE ? db_site_current() : 0;
    if (site > 0) {
        snprintf(out, (size_t)sz,
                 "SELECT d.mac, COALESCE(NULLIF(d.hostname,''), NULLIF(d.vendor,''), ''),"
                 " x.first_seen FROM device_sites x JOIN devices d ON d.mac = x.mac"
                 " WHERE x.site_id = %lld AND x.first_seen >= %lld"
                 " ORDER BY x.first_seen DESC LIMIT %d",
                 site, (long long)since, limit);
        return 1;
    }
    snprintf(out, (size_t)sz,
             "SELECT %s, %s, first_seen FROM %s WHERE first_seen >= %lld"
             " ORDER BY first_seen DESC LIMIT %d",
             ident, label, tbl, (long long)since, limit);
    return 1;
}

int db_new_since(db_new_kind_t kind, time_t since,
                 db_new_entity_t *out, int max) {
    if (!db_is_open() || !out || max <= 0) return 0;
    char sql[512];
    if (!new_since_sql(kind, sql, (int)sizeof(sql), since, max)) return 0;

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) return 0;
    int n = 0;
    while (n < max && sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *id = sqlite3_column_text(st, 0);
        const unsigned char *lb = sqlite3_column_text(st, 1);
        snprintf(out[n].ident, sizeof(out[n].ident), "%s", id ? (const char *)id : "");
        snprintf(out[n].label, sizeof(out[n].label), "%s", lb ? (const char *)lb : "");
        out[n].first_seen = (time_t)sqlite3_column_int64(st, 2);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

int db_count_new_since(db_new_kind_t kind, time_t since) {
    if (!db_is_open()) return 0;
    const char *tbl;
    switch (kind) {
    case DB_NEW_DEVICE:       tbl = "devices";       break;
    case DB_NEW_PROBE_CLIENT: tbl = "probe_clients"; break;
    case DB_NEW_BEACON_AP:    tbl = "beacon_aps";    break;
    default: return 0;
    }
    char sql[192];
    long long site = kind == DB_NEW_DEVICE ? db_site_current() : 0;
    if (site > 0)    /* as new_since_sql(): this site's first sighting */
        snprintf(sql, sizeof(sql),
                 "SELECT COUNT(*) FROM device_sites WHERE site_id = %lld"
                 " AND first_seen >= %lld", site, (long long)since);
    else
        snprintf(sql, sizeof(sql),
                 "SELECT COUNT(*) FROM %s WHERE first_seen >= %lld",
                 tbl, (long long)since);
    long long v = scalar(sql);
    return v < 0 ? 0 : (int)v;
}

/* ── tick ────────────────────────────────────────────────── */


/* ── AKM regression (#74) ────────────────────────────────────────────
 *
 * Recomputed once per tick and cached: a new history row can only
 * appear at a tick, and the alert rule runs every poll. */
static void refresh_akm_regressions(void) {
    g_akm_reg_n = 0;
    if (!g_db) return;

    /* `was` is a SAE-family-only posture sustained across the window;
     * `now` is a PSK-family-only posture on the same (SSID, BSSID) that
     * is the *latest* one recorded there.
     *
     * "Latest" rather than "recent": the claim is that the AP is PSK-only
     * now, and a timestamp comparison against the clock would make the
     * same file answer differently depending on when it was asked. It
     * also stops a network that briefly went PSK a year ago and came
     * back to SAE from firing forever. */
    static const char *sql =
        "SELECT w.ssid, w.bssid, w.akm_bits, w.first_seen, w.last_seen,"
        "       n.akm_bits, n.first_seen"
        "  FROM ssid_akm_history w"
        "  JOIN ssid_akm_history n"
        "    ON n.ssid = w.ssid AND n.bssid = w.bssid"
        " WHERE (w.akm_bits & ?1) != 0 AND (w.akm_bits & ?2) = 0"
        "   AND (n.akm_bits & ?2) != 0 AND (n.akm_bits & ?1) = 0"
        "   AND (w.last_seen - w.first_seen) >= ?3"
        "   AND n.last_seen > w.last_seen"
        /* Keyed on n's own (ssid, bssid), not w's. They are equal by the
         * join, so it reads the same — but written against w it would
         * also be satisfied by a row belonging to a *different* SSID on
         * the same radio whose timestamp happened to match, which is
         * the one-BSSID-many-SSIDs shape KARMA produces. */
        "   AND n.last_seen = (SELECT MAX(m.last_seen) FROM ssid_akm_history m"
        "                       WHERE m.ssid = n.ssid AND m.bssid = n.bssid)"
        " ORDER BY n.first_seen DESC, w.ssid, w.bssid"
        " LIMIT ?4";

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) return;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)RSN_AKM_SAE_FAMILY);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)RSN_AKM_PSK_FAMILY);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)DB_AKM_SUSTAIN_S);
    sqlite3_bind_int  (st, 4, DB_MAX_AKM_REGRESSIONS);

    while (g_akm_reg_n < DB_MAX_AKM_REGRESSIONS &&
           sqlite3_step(st) == SQLITE_ROW) {
        db_akm_regression_t *r = &g_akm_reg[g_akm_reg_n++];
        memset(r, 0, sizeof(*r));
        const unsigned char *v;
        v = sqlite3_column_text(st, 0);
        snprintf(r->ssid,  sizeof(r->ssid),  "%s", v ? (const char *)v : "");
        v = sqlite3_column_text(st, 1);
        snprintf(r->bssid, sizeof(r->bssid), "%s", v ? (const char *)v : "");
        r->was_akm        = (uint32_t)sqlite3_column_int64(st, 2);
        r->was_first_seen = (time_t)  sqlite3_column_int64(st, 3);
        r->was_last_seen  = (time_t)  sqlite3_column_int64(st, 4);
        r->now_akm        = (uint32_t)sqlite3_column_int64(st, 5);
        r->now_first_seen = (time_t)  sqlite3_column_int64(st, 6);
    }
    sqlite3_finalize(st);
}

int db_akm_regressions(db_akm_regression_t *out, int max) {
    if (!out || max <= 0) return 0;
    int n = g_akm_reg_n < max ? g_akm_reg_n : max;
    for (int i = 0; i < n; i++) out[i] = g_akm_reg[i];
    return n;
}

/* ── persisted association evidence (#183) ───────────────────────────
 *
 * Designation is tested here rather than in SQL because it is operator
 * context, not a stored column: the BSSID and the SSID are both valid
 * answers (the operator may have designated either), and a LIKE over
 * an SSID the air supplied would be a pattern match on untrusted text.
 * Rows come back newest-first and the walk stops at the first
 * designated one, so the common case is one step. */
time_t db_sta_designated_assoc_last_seen(const uint8_t sta[6]) {
    if (!sta || !db_is_open()) return 0;
    char mac[18];
    mac_str(sta, mac);

    sqlite3_stmt *st = NULL;
    const char *sql = "SELECT bssid, ssid, last_seen FROM assocs"
                      " WHERE sta_mac = ?1 ORDER BY last_seen DESC";
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
    time_t found = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *bss  = sqlite3_column_text(st, 0);
        const unsigned char *ssid = sqlite3_column_text(st, 1);
        uint8_t bssid[6];
        int mine = 0;
        if (bss && ownership_parse_mac((const char *)bss, bssid))
            mine = ownership_is_my_bssid(bssid);
        if (!mine && ssid) mine = ownership_is_my_ssid((const char *)ssid);
        if (mine) { found = (time_t)sqlite3_column_int64(st, 2); break; }
    }
    sqlite3_finalize(st);
    return found;
}

/* ── eap_baseline (#273 week 2) ───────────────────────────────────────
 *
 * Primary data: the operator's own reference for one SSID, not an
 * observation db_tick() ever writes. Unlike db_site_epoch(), which
 * opens its own file because --site-epoch runs as its own offline
 * command, these three require an already-open --db — there is no CLI
 * flag yet that would need the open-write-close shape, and the tests
 * that call these open the file themselves the way every other db.c
 * test does. */

static int eap_baseline_valid(const eap_baseline_t *b, char *err,
                              size_t errsz) {
    if (!b || !b->ssid[0]) { snprintf(err, errsz, "empty SSID"); return 0; }
    if (b->cert_n < 0 || b->cert_n > EAP_BASELINE_MAX_CERTS) {
        snprintf(err, errsz, "cert_n out of range"); return 0;
    }
    if (b->san_n < 0 || b->san_n > EAP_BASELINE_MAX_SAN) {
        snprintf(err, errsz, "san_n out of range"); return 0;
    }
    if (b->allow_n < 0 || b->allow_n > EAP_BASELINE_MAX_ALLOW) {
        snprintf(err, errsz, "allow_n out of range"); return 0;
    }
    for (int i = 0; i < b->san_n; i++)
        if (!b->san_dns[i][0]) {
            snprintf(err, errsz, "empty SAN entry"); return 0;
        }
    switch (b->identity_policy) {
    case EAP_IDENTITY_FREE:
    case EAP_IDENTITY_REALM_ONLY:
    case EAP_IDENTITY_MUST_BE_ANONYMOUS:
        return 1;
    default:
        snprintf(err, errsz, "unknown identity_policy");
        return 0;
    }
}

static const char *eap_identity_policy_str(eap_identity_policy_t p) {
    switch (p) {
    case EAP_IDENTITY_REALM_ONLY:        return "realm_only";
    case EAP_IDENTITY_MUST_BE_ANONYMOUS: return "must_be_anonymous";
    case EAP_IDENTITY_FREE: default:     return "free";
    }
}

static int eap_identity_policy_parse(const char *s,
                                     eap_identity_policy_t *out) {
    if (s && !strcmp(s, "realm_only"))
        { *out = EAP_IDENTITY_REALM_ONLY; return 1; }
    if (s && !strcmp(s, "must_be_anonymous"))
        { *out = EAP_IDENTITY_MUST_BE_ANONYMOUS; return 1; }
    if (s && !strcmp(s, "free")) { *out = EAP_IDENTITY_FREE; return 1; }
    return 0;
}

int db_eap_baseline_write(const eap_baseline_t *b, char *err, size_t errsz) {
    if (!err || !errsz) return -1;
    err[0] = '\0';
    if (!db_is_open()) { snprintf(err, errsz, "no database (--db)"); return -1; }
    if (!eap_baseline_valid(b, err, errsz)) return -1;

    sqlite3_stmt *st = NULL;
    if (!exec("BEGIN IMMEDIATE", "eap baseline begin")) {
        snprintf(err, errsz, "the database is busy");
        return -1;
    }
#define EB_STEP(sql, bindings) do { \
        st = NULL; \
        if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) \
            goto bad; \
        bindings; \
        int rc_ = sqlite3_step(st); \
        sqlite3_finalize(st); st = NULL; \
        if (rc_ != SQLITE_DONE) goto bad; \
    } while (0)

    EB_STEP(
        "INSERT INTO eap_baseline (ssid,subject_cn,issuer_cn,"
        "identity_policy,learned_at) VALUES (?1,?2,?3,?4,?5)"
        " ON CONFLICT(ssid) DO UPDATE SET subject_cn=excluded.subject_cn,"
        " issuer_cn=excluded.issuer_cn,"
        " identity_policy=excluded.identity_policy,"
        " learned_at=excluded.learned_at",
        (bind_txt(st, 1, b->ssid),
         b->subject_cn[0] ? bind_txt(st, 2, b->subject_cn)
                          : (void)sqlite3_bind_null(st, 2),
         b->issuer_cn[0] ? bind_txt(st, 3, b->issuer_cn)
                        : (void)sqlite3_bind_null(st, 3),
         bind_txt(st, 4, eap_identity_policy_str(b->identity_policy)),
         sqlite3_bind_int64(st, 5, (sqlite3_int64)b->learned_at)));

    {
        char hex[EAP_BASELINE_MAX_CERTS][65];
        for (int i = 0; i < EAP_BASELINE_MAX_CERTS; i++) {
            if (i < b->cert_n) hex32(b->certs[i], hex[i]);
            else hex[i][0] = '\0';
        }
        EB_STEP(
            "DELETE FROM eap_baseline_certs WHERE ssid=?1 AND"
            " leaf_sha256 NOT IN (?2,?3,?4,?5)",
            (bind_txt(st, 1, b->ssid),
             bind_txt(st, 2, hex[0]), bind_txt(st, 3, hex[1]),
             bind_txt(st, 4, hex[2]), bind_txt(st, 5, hex[3])));
        for (int i = 0; i < b->cert_n; i++)
            EB_STEP(
                "INSERT INTO eap_baseline_certs (ssid,leaf_sha256,"
                "first_seen,last_seen) VALUES (?1,?2,?3,?3)"
                " ON CONFLICT(ssid,leaf_sha256) DO UPDATE SET"
                " last_seen=excluded.last_seen",
                (bind_txt(st, 1, b->ssid), bind_txt(st, 2, hex[i]),
                 sqlite3_bind_int64(st, 3, (sqlite3_int64)b->learned_at)));
    }

    {
        const char *san[EAP_BASELINE_MAX_SAN];
        for (int i = 0; i < EAP_BASELINE_MAX_SAN; i++)
            san[i] = i < b->san_n ? b->san_dns[i] : "";
        EB_STEP(
            "DELETE FROM eap_baseline_san WHERE ssid=?1 AND"
            " dns NOT IN (?2,?3,?4,?5,?6,?7,?8,?9)",
            (bind_txt(st, 1, b->ssid),
             bind_txt(st, 2, san[0]), bind_txt(st, 3, san[1]),
             bind_txt(st, 4, san[2]), bind_txt(st, 5, san[3]),
             bind_txt(st, 6, san[4]), bind_txt(st, 7, san[5]),
             bind_txt(st, 8, san[6]), bind_txt(st, 9, san[7])));
        for (int i = 0; i < b->san_n; i++)
            EB_STEP(
                "INSERT INTO eap_baseline_san (ssid,dns,first_seen,"
                "last_seen) VALUES (?1,?2,?3,?3)"
                " ON CONFLICT(ssid,dns) DO UPDATE SET"
                " last_seen=excluded.last_seen",
                (bind_txt(st, 1, b->ssid), bind_txt(st, 2, b->san_dns[i]),
                 sqlite3_bind_int64(st, 3, (sqlite3_int64)b->learned_at)));
    }

    {
        char mac[EAP_BASELINE_MAX_ALLOW][18];
        for (int i = 0; i < EAP_BASELINE_MAX_ALLOW; i++) {
            if (i < b->allow_n) mac_str(b->bssid_allow[i], mac[i]);
            else mac[i][0] = '\0';
        }
        EB_STEP(
            "DELETE FROM eap_baseline_bssid_allow WHERE ssid=?1 AND"
            " bssid NOT IN (?2,?3,?4,?5,?6,?7,?8,?9)",
            (bind_txt(st, 1, b->ssid),
             bind_txt(st, 2, mac[0]), bind_txt(st, 3, mac[1]),
             bind_txt(st, 4, mac[2]), bind_txt(st, 5, mac[3]),
             bind_txt(st, 6, mac[4]), bind_txt(st, 7, mac[5]),
             bind_txt(st, 8, mac[6]), bind_txt(st, 9, mac[7])));
        for (int i = 0; i < b->allow_n; i++)
            EB_STEP(
                "INSERT INTO eap_baseline_bssid_allow (ssid,bssid,"
                "first_seen,last_seen) VALUES (?1,?2,?3,?3)"
                " ON CONFLICT(ssid,bssid) DO UPDATE SET"
                " last_seen=excluded.last_seen",
                (bind_txt(st, 1, b->ssid), bind_txt(st, 2, mac[i]),
                 sqlite3_bind_int64(st, 3, (sqlite3_int64)b->learned_at)));
    }

    if (!exec("COMMIT", "eap baseline commit")) goto bad;
    return 0;
bad:
    sqlite3_finalize(st);
    if (!err[0]) snprintf(err, errsz, "%s", sqlite3_errmsg(g_db));
    sqlite3_exec(g_db, "ROLLBACK", NULL, NULL, NULL);
    return -1;
#undef EB_STEP
}

int db_eap_baseline_read(const char *ssid, eap_baseline_t *out,
                         char *err, size_t errsz) {
    if (!err || !errsz) return -1;
    err[0] = '\0';
    if (!out || !ssid || !ssid[0]) {
        snprintf(err, errsz, "empty SSID");
        return -1;
    }
    if (!db_is_open()) { snprintf(err, errsz, "no database (--db)"); return -1; }

    memset(out, 0, sizeof(*out));
    snprintf(out->ssid, sizeof(out->ssid), "%s", ssid);

    sqlite3_stmt *st = NULL;
    int found = 0;
    if (sqlite3_prepare_v2(g_db,
            "SELECT subject_cn,issuer_cn,identity_policy,learned_at"
            " FROM eap_baseline WHERE ssid=?1", -1, &st, NULL) != SQLITE_OK)
        goto bad;
    bind_txt(st, 1, ssid);
    if (sqlite3_step(st) == SQLITE_ROW) {
        found = 1;
        const unsigned char *cn  = sqlite3_column_text(st, 0);
        const unsigned char *iss = sqlite3_column_text(st, 1);
        const unsigned char *pol = sqlite3_column_text(st, 2);
        if (cn)  snprintf(out->subject_cn, sizeof(out->subject_cn),
                         "%s", cn);
        if (iss) snprintf(out->issuer_cn, sizeof(out->issuer_cn),
                         "%s", iss);
        if (!pol || !eap_identity_policy_parse((const char *)pol,
                                               &out->identity_policy))
            out->identity_policy = EAP_IDENTITY_FREE;
        out->learned_at = (time_t)sqlite3_column_int64(st, 3);
    }
    sqlite3_finalize(st); st = NULL;
    if (!found) return 0;

    if (sqlite3_prepare_v2(g_db,
            "SELECT leaf_sha256 FROM eap_baseline_certs WHERE ssid=?1"
            " ORDER BY first_seen", -1, &st, NULL) != SQLITE_OK) goto bad;
    bind_txt(st, 1, ssid);
    while (out->cert_n < EAP_BASELINE_MAX_CERTS &&
           sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *h = sqlite3_column_text(st, 0);
        if (h && unhex32((const char *)h, out->certs[out->cert_n]))
            out->cert_n++;
    }
    sqlite3_finalize(st); st = NULL;

    if (sqlite3_prepare_v2(g_db,
            "SELECT dns FROM eap_baseline_san WHERE ssid=?1"
            " ORDER BY first_seen", -1, &st, NULL) != SQLITE_OK) goto bad;
    bind_txt(st, 1, ssid);
    while (out->san_n < EAP_BASELINE_MAX_SAN &&
           sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *d = sqlite3_column_text(st, 0);
        if (d) snprintf(out->san_dns[out->san_n++], EAP_BASELINE_NAME_LEN,
                       "%s", d);
    }
    sqlite3_finalize(st); st = NULL;

    if (sqlite3_prepare_v2(g_db,
            "SELECT bssid FROM eap_baseline_bssid_allow WHERE ssid=?1"
            " ORDER BY first_seen", -1, &st, NULL) != SQLITE_OK) goto bad;
    bind_txt(st, 1, ssid);
    while (out->allow_n < EAP_BASELINE_MAX_ALLOW &&
           sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *m = sqlite3_column_text(st, 0);
        if (m && ownership_parse_mac((const char *)m,
                                     out->bssid_allow[out->allow_n]))
            out->allow_n++;
    }
    sqlite3_finalize(st); st = NULL;
    return 1;
bad:
    sqlite3_finalize(st);
    snprintf(err, errsz, "%s", sqlite3_errmsg(g_db));
    return -1;
}

int db_eap_baseline_delete(const char *ssid, char *err, size_t errsz) {
    if (!err || !errsz) return -1;
    err[0] = '\0';
    if (!ssid || !ssid[0]) { snprintf(err, errsz, "empty SSID"); return -1; }
    if (!db_is_open()) { snprintf(err, errsz, "no database (--db)"); return -1; }

    sqlite3_stmt *st = NULL;
    if (!exec("BEGIN IMMEDIATE", "eap baseline delete begin")) {
        snprintf(err, errsz, "the database is busy");
        return -1;
    }
#define EBD_STEP(sql) do { \
        st = NULL; \
        if (sqlite3_prepare_v2(g_db, sql, -1, &st, NULL) != SQLITE_OK) \
            goto bad; \
        bind_txt(st, 1, ssid); \
        int rc_ = sqlite3_step(st); \
        sqlite3_finalize(st); st = NULL; \
        if (rc_ != SQLITE_DONE) goto bad; \
    } while (0)
    EBD_STEP("DELETE FROM eap_baseline WHERE ssid=?1");
    EBD_STEP("DELETE FROM eap_baseline_certs WHERE ssid=?1");
    EBD_STEP("DELETE FROM eap_baseline_san WHERE ssid=?1");
    EBD_STEP("DELETE FROM eap_baseline_bssid_allow WHERE ssid=?1");
    if (!exec("COMMIT", "eap baseline delete commit")) goto bad;
    return 0;
bad:
    sqlite3_finalize(st);
    if (!err[0]) snprintf(err, errsz, "%s", sqlite3_errmsg(g_db));
    sqlite3_exec(g_db, "ROLLBACK", NULL, NULL, NULL);
    return -1;
#undef EBD_STEP
}

void db_tick(const sloth_state_t *s, time_t now) {
    if (!s || !db_is_open()) return;

    /* One transaction per tick. BEGIN IMMEDIATE takes the write lock up
     * front so we fail fast against a competing writer instead of
     * discovering it at COMMIT with a batch already staged. */
    if (!exec("BEGIN IMMEDIATE", "begin")) { db_fail("begin"); return; }

    write_devices        (s, now);
    write_pnl            (s, now);
    write_probe_clients  (s, now);
    write_beacons        (s, now);
    write_wifi_aps       (s, now);
    write_wifi_stas      (s, now);
    write_assocs         (s, now);
    write_assoc_reqs     (s, now);
    write_btm_requests   (s, now);
    write_wifi_merged    (s, now);
    write_ip_entities    (s, now);
    write_discovery      (s, now);
    write_ndp_and_sensors(s, now);
    write_proto_flows    (s, now);
    write_events         (s, now);
    write_detector_evidence(s, now);
    write_positions      ();
    write_coverage_intervals();
    write_question_status(s, now);
    /* Every DB_PROBE_HIST_FLUSH_S, or at once after the wall clock
     * stepped back past the last drain. */
    if (now - g_ph_drained >= DB_PROBE_HIST_FLUSH_S || now < g_ph_drained) {
        write_probe_history();
        g_ph_drained = now;
    }
    /* gnss_fixes / gnss_sightings and the decoders' tables are
     * sloth-rf's alone since the cutover (#216, ADR 0010). sloth-wifi
     * holds a receiver's fix and sky too (it links the same reader, for
     * the location stamp), so the state being empty is not what keeps
     * these rows out of sloth.db: this is. */
    if (!g_rf_side) write_drones(now);
    if (g_rf_side) {
        write_gnss       (s, now);
        write_adsb       (s, now);
        write_aprs       (s);
        write_victron    (s, now);
        write_vdl2       (s, now);
    }

    if (g_disabled) {
        exec("ROLLBACK", "rollback");
        return;
    }
    if (!exec("COMMIT", "commit")) {
        exec("ROLLBACK", "rollback");
        db_fail("commit");
        return;
    }
    g_last_tick = now;

    /* After COMMIT: the query must see this tick's rows. */
    refresh_akm_regressions();
    db_site_move_flush();

    /* Hourly, after the write so a maintenance stall never delays the
     * observation it was triggered by. A random-purge pass that
     * maintenance started takes one bounded batch a tick (#239). */
    if (g_last_maint == 0) g_last_maint = now;
    else if (now - g_last_maint >= DB_MAINT_INTERVAL_S) db_maintain(now);
    else if (g_rd_pending) (void)db_purge_random_step(now);
}


/* ── --db-compact-alerts (#170) ──────────────────────────────
 *
 * The offline half of #170. A pre-#170 build wrote one alerts row per
 * incident, and an evicted key re-fired as a new incident every few
 * seconds under pressure: 867,748 rows for 7,598 keys on the owner's
 * sensor. The v7 -> v8 step leaves those rows alone (it never rewrites
 * a recorded value), so folding them is this command, and it works on
 * a copy: SRC is opened immutable and nothing is written beside it,
 * DST must not exist, and swapping one for the other is the operator's
 * decision. */

/* SQL run on DST, after it has been brought to the current schema. One
 * row per key: the earliest first_seen, the latest last_seen, the summed
 * count, the peak severity with the detail of the most recent row at
 * that peak (the live writer's rule, ST_ALERT), and reopens = the rows
 * folded beyond the first plus any reopens a v8 row already carried.
 * Everything else that is one observation rather than a total (title,
 * type, technique, match_ip / match_port, the incident join and the
 * incident's start) is the key's most recent row's, as the live writer
 * would have left it. A v7 row's first_seen was its incident's start,
 * so it stands in for the incident_first_seen a v7 row lacks. */
static const char COMPACT_SQL[] =
    /* One streaming pass down the primary key for the totals, and for
     * each key the rowids of its most recent row and of its most
     * recent row at peak severity. A window-function form of the same
     * query sorted all 900,000 rows and took 10 s where this takes a
     * few (tests/test_db.c's timing line). */
    "CREATE TEMP TABLE compact_agg AS"
    " SELECT key, MIN(first_seen) AS fs, MAX(last_seen) AS ls,"
    "  SUM(count) AS cnt, MAX(sev) AS sv,"
    "  COUNT(*) - 1 + SUM(reopens) AS ro,"
    "  (SELECT b.rowid FROM alerts b WHERE b.key = a.key"
    "    ORDER BY b.last_seen DESC, b.first_seen DESC LIMIT 1) AS rid,"
    "  (SELECT b.rowid FROM alerts b WHERE b.key = a.key"
    "    ORDER BY b.sev DESC, b.last_seen DESC, b.first_seen DESC"
    "    LIMIT 1) AS pid"
    " FROM alerts a GROUP BY key;\n"
    "CREATE TEMP TABLE compact_alerts AS"
    " SELECT g.key, g.fs, g.ls, x.type, g.sv, x.title, p.detail,"
    "  x.technique, x.match_ip, x.match_port, g.cnt, g.ro, x.incident_id,"
    "  x.incident_count, COALESCE(x.incident_first_seen, x.first_seen) AS ifs,"
    "  x.lat, x.lon, x.alt_m, x.acc_m, x.loc_src, x.loc_ts,"
    /* The finding's site (#256) is its first row's, as the live row's
     * is the first write's. */
    "  (SELECT b.site_id FROM alerts b WHERE b.key = g.key"
    "    ORDER BY b.first_seen LIMIT 1) AS sid"
    " FROM compact_agg g JOIN alerts x ON x.rowid = g.rid"
    " JOIN alerts p ON p.rowid = g.pid;\n"
    "DELETE FROM alerts;\n"
    "INSERT INTO alerts (key,first_seen,last_seen,type,sev,title,detail,"
    " technique,match_ip,match_port,count,reopens,incident_id,incident_count,"
    " incident_first_seen,lat,lon,alt_m,acc_m,loc_src,loc_ts,site_id)"
    " SELECT key, fs, ls, type, sv, title, detail, technique, match_ip,"
    "  match_port, cnt, ro, incident_id, incident_count, ifs,"
    "  lat, lon, alt_m, acc_m, loc_src, loc_ts, sid"
    " FROM compact_alerts;\n"
    "DROP TABLE compact_alerts;\n"
    "DROP TABLE compact_agg;\n";

static long long scalar_on(sqlite3 *h, const char *sql) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_prepare_v2(h, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* DST and the side files SQLite would read beside it. A stale DST-wal
 * left from some other run would be replayed into the copy, so its
 * presence refuses the command as firmly as DST's own. */
static const char *const DB_SIDE[] = { "", "-wal", "-shm", "-journal" };

static void unlink_dst(const char *dst) {
    for (size_t i = 0; i < sizeof(DB_SIDE) / sizeof(DB_SIDE[0]); i++) {
        char p[4096];
        snprintf(p, sizeof(p), "%s%s", dst, DB_SIDE[i]);
        unlink(p);
    }
}

/* "file:" + `path` percent-encoded, with immutable=1: SQLite then
 * reads SRC as a plain file, taking no lock and creating no -shm or
 * -wal beside it (a READONLY open of a WAL-mode file creates both and
 * leaves them, and a stray -wal next to the original is what a swap
 * would later replay). Safe only because db_compact_alerts() has
 * already refused a SRC whose -wal or -journal holds anything, so the
 * main file is the whole database. An absolute path gets the empty
 * authority ("file:///..."), so a path that itself starts "//" is not
 * read as a host name. 1 on success, 0 if it does not fit. */
static int compact_src_uri(const char *path, char *uri, size_t n) {
    return db_file_uri(path, 1, uri, n);
}

int db_file_uri(const char *path, int immutable, char *uri, size_t n) {
    static const char hex[] = "0123456789ABCDEF";
    size_t o = (size_t)snprintf(uri, n, "file:%s", path[0] == '/' ? "//" : "");
    for (const unsigned char *c = (const unsigned char *)path; *c; c++) {
        int plain = (*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z') ||
                    (*c >= '0' && *c <= '9') || strchr("/._-~", *c);
        if (o + 4 >= n) return 0;
        if (plain) uri[o++] = (char)*c;
        else { uri[o++] = '%'; uri[o++] = hex[*c >> 4]; uri[o++] = hex[*c & 15]; }
    }
    int w = snprintf(uri + o, n - o, immutable ? "?mode=ro&immutable=1"
                                               : "?mode=ro");
    return w > 0 && (size_t)w < n - o;
}

/* Open SRC immutable, check it is a sloth file this build can migrate,
 * count what it holds, and copy it to the (just created, empty) DST
 * with VACUUM INTO. 1 on success. */
static int compact_copy(const char *src, const char *dst,
                        db_compact_stats_t *out) {
    sqlite3 *h = NULL;
    int ok = 0;
    char uri[8192];
    if (!compact_src_uri(src, uri, sizeof(uri))) {
        fprintf(stderr, "sloth: --db-compact-alerts: %s: path too long\n", src);
        return 0;
    }
    if (sqlite3_open_v2(uri, &h, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW |
                        SQLITE_OPEN_URI, NULL) != SQLITE_OK) {
        fprintf(stderr, "sloth: --db-compact-alerts: cannot open %s: %s\n",
                src, h ? sqlite3_errmsg(h) : "?");
        sqlite3_close(h);
        return 0;
    }
    int defensive = -1;
    sqlite3_db_config(h, SQLITE_DBCONFIG_DEFENSIVE, 1, &defensive);
    sqlite3_busy_timeout(h, DB_BUSY_MS);
    long long ver = scalar_on(h, "SELECT CAST(value AS INTEGER) FROM meta"
                              " WHERE key='schema_version'");
    long long has = scalar_on(h, "SELECT COUNT(*) FROM sqlite_master"
                              " WHERE type='table' AND name='alerts'");
    if (defensive != 1) {
        fprintf(stderr, "sloth: --db-compact-alerts: DEFENSIVE refused\n");
    } else if (ver < 1 || ver > DB_SCHEMA_VERSION || has != 1) {
        fprintf(stderr, "sloth: --db-compact-alerts: %s is not a sloth"
                " database this build reads (schema v%lld, alerts table"
                " %s)\n", src, ver, has == 1 ? "present" : "missing");
    } else {
        out->rows_before = scalar_on(h, "SELECT COUNT(*) FROM alerts");
        out->keys        = scalar_on(h, "SELECT COUNT(DISTINCT key) FROM alerts");
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(h, "VACUUM INTO ?1", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, dst, -1, SQLITE_STATIC);
            ok = sqlite3_step(st) == SQLITE_DONE;
        }
        if (!ok)
            fprintf(stderr, "sloth: --db-compact-alerts: copy to %s failed:"
                    " %s\n", dst, sqlite3_errmsg(h));
        sqlite3_finalize(st);
    }
    sqlite3_close(h);
    return ok && out->rows_before >= 0 && out->keys >= 0;
}

int db_compact_alerts(const char *src, const char *dst,
                      db_compact_stats_t *out) {
    db_compact_stats_t local;
    if (!out) out = &local;
    memset(out, 0, sizeof(*out));
    out->rows_before = out->rows_after = out->keys = -1;
    if (!src || !src[0] || !dst || !dst[0]) return -1;
#ifdef __APPLE__
    /* Left out on macOS (owner ruling 2026-12-06). The copy below is a
     * VACUUM INTO a DST this function has just created, exclusively and
     * 0600, and macOS's system sqlite refuses VACUUM INTO any file that
     * exists, empty or not. Said here, before anything is created,
     * rather than as that library's "output file already exists". */
    fprintf(stderr, "sloth: --db-compact-alerts is not available on macOS;"
            " run it on Linux, on a copy of the database\n");
    return -1;
#endif
    if (g_db) {
        fprintf(stderr, "sloth: --db-compact-alerts runs offline, without"
                " --db\n");
        return -1;
    }
    char floor_err[96];
    if (libver_sqlite_refuse(floor_err, sizeof(floor_err)) != 0) {
        fprintf(stderr, "sloth: --db-compact-alerts: %s\n", floor_err);
        return -1;
    }
    for (size_t i = 0; i < sizeof(DB_SIDE) / sizeof(DB_SIDE[0]); i++) {
        char p[4096];
        struct stat sb;
        snprintf(p, sizeof(p), "%s%s", dst, DB_SIDE[i]);
        if (lstat(p, &sb) == 0) {
            fprintf(stderr, "sloth: --db-compact-alerts: %s exists; refusing"
                    " to overwrite it (pick a new DST)\n", p);
            return -1;
        }
    }
    /* SRC's own owner, for DST below. lstat: compact_copy()'s open
     * refuses a symlink anyway (NOFOLLOW). */
    struct stat src_sb;
    if (lstat(src, &src_sb) != 0 || !S_ISREG(src_sb.st_mode)) {
        fprintf(stderr, "sloth: --db-compact-alerts: %s: not a regular"
                " file\n", src);
        return -1;
    }
    /* A sensor that was killed rather than stopped leaves its last
     * writes in SRC-wal (or, in rollback mode, a hot SRC-journal). The
     * copy below reads the main file alone (compact_src_uri()), so it
     * would be missing them - and the swap would put the compacted
     * file under that old -wal, which SQLite then replays onto pages
     * it never belonged to: a corrupt database, reproduced on #170's
     * review. An empty -wal is what a clean close may leave. */
    static const char *const SRC_LOG[] = { "-wal", "-journal" };
    for (size_t i = 0; i < sizeof(SRC_LOG) / sizeof(SRC_LOG[0]); i++) {
        char p[4096];
        struct stat sb;
        snprintf(p, sizeof(p), "%s%s", src, SRC_LOG[i]);
        if (lstat(p, &sb) == 0 && sb.st_size > 0) {
            fprintf(stderr, "sloth: --db-compact-alerts: %s holds %lld bytes"
                    " not yet in %s; checkpoint it first (start and stop the"
                    " sensor cleanly, or run sqlite3 %s"
                    " 'PRAGMA wal_checkpoint(TRUNCATE)')\n", p,
                    (long long)sb.st_size, src, src);
            return -1;
        }
    }
    uint64_t t0 = sloth_mono_ms();
    /* Created here, exclusively and 0600, before SQLite sees the path:
     * VACUUM INTO accepts an existing empty file, and creating it first
     * is what gives the copy db_open()'s private mode and closes the
     * window in which another process could plant the name. */
    char err[SFILE_ERR_MAX];
    int fd = sfile_open(AT_FDCWD, dst, SFILE_EXCL, err, sizeof(err));
    if (fd < 0) {
        fprintf(stderr, "sloth: --db-compact-alerts: %s\n", err);
        return -1;
    }
    /* From here DST is ours, and a failure removes it: a half-built
     * copy is not something an operator should find and swap in. fd
     * stays open to the end for the fchown below. */
    if (!compact_copy(src, dst, out) || !db_open(dst)) {
        close(fd);
        unlink_dst(dst);
        return -1;
    }
    int ok = exec("BEGIN IMMEDIATE", "compact begin");
    if (ok && (!exec(COMPACT_SQL, "compact") ||
               !exec("COMMIT", "compact commit"))) {
        exec("ROLLBACK", "compact rollback");
        ok = 0;
    }
    /* The DELETE freed every page the duplicates held; VACUUM returns
     * them, which is most of why the operator is running this. */
    if (ok) ok = exec("VACUUM", "compact vacuum");
    if (ok) out->rows_after = scalar("SELECT COUNT(*) FROM alerts");
    db_close();
    /* Reading a 0600 sloth-owned SRC usually means running this as
     * root, and DST is then root's. The sensor opens --db after it has
     * dropped to its --user account (main.c, privdrop_apply() before
     * db_open()), and db_open() refuses a file owned by anyone else, so
     * a swapped-in root-owned copy would stop the sensor starting. DST
     * goes to SRC's owner instead: the account that already opens SRC.
     * After db_close(), because db_open() above runs as root and holds
     * DST to the same rule. Untested: a test cannot chown without
     * root. */
    if (ok && geteuid() == 0 &&
        fchown(fd, src_sb.st_uid, src_sb.st_gid) != 0) {
        fprintf(stderr, "sloth: --db-compact-alerts: chown %s to %s's owner:"
                " %s\n", dst, src, strerror(errno));
        ok = 0;
    }
    close(fd);
    if (!ok || out->rows_after < 0) { unlink_dst(dst); return -1; }
    out->elapsed_ms = (long long)(sloth_mono_ms() - t0);
    printf("sloth: compacted alerts: %lld rows for %lld keys in %s"
            " -> %lld rows in %s (%lld folded, %.2f s); %s is unchanged\n",
            out->rows_before, out->keys, src, out->rows_after, dst,
            out->rows_before - out->rows_after,
            (double)out->elapsed_ms / 1000.0, src);
    return 0;
}

int db_migrates_from(void) { return DB_MIGRATES_FROM; }

int db_probe_version(const char *path, int *version, char *err, size_t errsz) {
    if (version) *version = -1;
    if (err && errsz) err[0] = '\0';
    if (!path || !path[0]) {
        if (err && errsz) snprintf(err, errsz, "empty path");
        return -1;
    }
    char floor_err[96];
    if (libver_sqlite_refuse(floor_err, sizeof(floor_err)) != 0) {
        if (err && errsz) snprintf(err, errsz, "%s", floor_err);
        return -1;
    }
    char uri[8192];
    if (!compact_src_uri(path, uri, sizeof(uri))) {
        if (err && errsz) snprintf(err, errsz, "path too long");
        return -1;
    }
    sqlite3 *h = NULL;
    if (sqlite3_open_v2(uri, &h, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW |
                        SQLITE_OPEN_URI, NULL) != SQLITE_OK) {
        if (err && errsz) snprintf(err, errsz, "%s", h ? sqlite3_errmsg(h) : "cannot open");
        sqlite3_close(h);
        return -1;
    }
    int defensive = -1, rc = -1;
    sqlite3_db_config(h, SQLITE_DBCONFIG_DEFENSIVE, 1, &defensive);
    long long has = scalar_on(h, "SELECT COUNT(*) FROM sqlite_master"
                              " WHERE type='table' AND name='meta'");
    if (has < 0) {
        if (err && errsz) snprintf(err, errsz, "%s", sqlite3_errmsg(h));
    } else if (has == 0) {
        if (err && errsz) snprintf(err, errsz, "no meta table: not a sloth database");
    } else {
        /* Read as check_version() reads it (the text, atoi), so a row
         * that check_version() refuses is told apart from no row: -1 no
         * row (stamped at start), 0 a row with no positive version in it
         * (refused at start), else the version. */
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(h, "SELECT value FROM meta WHERE key='schema_version'",
                               -1, &st, NULL) != SQLITE_OK) {
            if (err && errsz) snprintf(err, errsz, "%s", sqlite3_errmsg(h));
        } else {
            int s = sqlite3_step(st);
            if (s == SQLITE_ROW) {
                const unsigned char *v = sqlite3_column_text(st, 0);
                int have = v ? atoi((const char *)v) : -1;
                if (version) *version = have > 0 ? have : 0;
                rc = 0;
            } else if (s == SQLITE_DONE) {
                rc = 0;
            } else if (err && errsz) {
                snprintf(err, errsz, "%s", sqlite3_errmsg(h));
            }
            sqlite3_finalize(st);
        }
    }
    sqlite3_close(h);
    return rc;
}

#endif /* WITH_SQLITE */
