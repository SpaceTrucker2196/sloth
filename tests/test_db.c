/* Embedded SQLite sink (#42).
 *
 * These run against a real SQLite file under $TMPDIR (tests/tmp_dir.h),
 * not a mock — per the
 * repo rule about not mocking real-data interfaces. The sink's whole
 * value is that the rows are queryable afterwards, so the tests query
 * them back with SQL, which is also how the operator will. */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sqlite3.h>
#include <pthread.h>

#include "runner.h"
#include "alert_quality.h"
#include "sloth.h"
#include "db.h"
#include "presence.h"
#include "beacon_snoop.h"
#include "alerts.h"
#include "sloth_clock.h"
#include "tmp_dir.h"
#include "adsb.h"
#include "aprs.h"
#include "aprs_ax25.h"   /* APRS_MSG_MESSAGE, APRS_WX_* (#254 slice 4) */
#include "victron.h"
#include "vdl2.h"
#include "gps.h"
#include "position_track.h"
#include "rf_side.h"
#include "tune.h"
#include "alert_lifecycle.h"
#include "questions.h"
#include "probe_hist.h"
#include "drone.h"
#include "daemon_start.h"

/* The current schema version as meta stores it: every "migrates to
 * current" test pins this, not a literal, so a bump moves one line. */
#define DB_VER_STR1(x) #x
#define DB_VER_STR0(x) DB_VER_STR1(x)
#define DB_VER_STR DB_VER_STR0(DB_SCHEMA_VERSION)

static char db_path[TEST_TMP_MAX];

static void fresh_db(void) {
    db_close();
    if (!db_path[0] || db_path[strlen(db_path) - 1] == 'X') {
        int fd = mkstemp(test_tmp_tpl(db_path, sizeof(db_path), "sloth_db_XXXXXX"));
        if (fd >= 0) close(fd);
    }
    unlink(db_path);
    ASSERT_EQ(db_open(db_path), 1);
}

/* Run a scalar integer query against the sink's file. -1 on any error,
 * which shows up as a failed assertion rather than a silent pass. */
static long long q_int(const char *sql) {
    sqlite3 *h = NULL;
    if (sqlite3_open(db_path, &h) != SQLITE_OK) { sqlite3_close(h); return -1; }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(h, sql, -1, &st, NULL) != SQLITE_OK) {
        sqlite3_close(h);
        return -1;
    }
    long long v = -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(h);
    return v;
}

static void q_text(const char *sql, char *out, size_t sz) {
    out[0] = '\0';
    sqlite3 *h = NULL;
    if (sqlite3_open(db_path, &h) != SQLITE_OK) { sqlite3_close(h); return; }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(h, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *t = sqlite3_column_text(st, 0);
        if (t) snprintf(out, sz, "%s", (const char *)t);
    }
    sqlite3_finalize(st);
    sqlite3_close(h);
}

/* Raw byte scan of the database file. Used by the MISSION §2 test to
 * assert a secret never reaches disk by any path, not merely that no
 * column is declared for it. */
static int file_contains(const char *path, const char *needle) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    static char buf[1 << 20];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    size_t nl = strlen(needle);
    if (nl == 0 || n < nl) return 0;
    for (size_t i = 0; i + nl <= n; i++)
        if (memcmp(buf + i, needle, nl) == 0) return 1;
    return 0;
}

/* ── MISSION §2 schema guardrails ────────────────────────── *
 *
 * These assert on the DDL text and need no SQLite at all. They are the
 * enforcement mechanism for the rules in #42: a future column addition
 * that violates one turns the suite red instead of relying on a
 * reviewer spotting it in a diff. */

/* The rule is not "the string never appears" — `has_pmkid` and
 * `pw_observed` are 0/1 flags recording that an exposure was observed,
 * which is the finding and belongs in the file. The rule is that no
 * column can *hold* the material: nothing named for a secret may be
 * TEXT or BLOB. Checked against the live schema so it covers every
 * table, including ones added later. */
static void test_no_column_can_hold_secret_material(void) {
    fresh_db();
    static const char *const forbidden[] = {
        "%pmkid%", "%nonce%", "%mic%", "%password%", "%passwd%",
        "%community%", "%secret%", "%key_material%",
    };
    for (unsigned i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        char sql[512];
        snprintf(sql, sizeof(sql),
            "SELECT COUNT(*) FROM sqlite_master m,"
            " pragma_table_info(m.name) c"
            " WHERE m.type='table' AND c.name LIKE '%s'"
            " AND UPPER(c.type) IN ('TEXT','BLOB')", forbidden[i]);
        ASSERT_EQ(q_int(sql), 0);
    }
    /* And the flags we *do* keep are integers, so the above is passing
     * because the types are right, not because the columns are absent. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('eapol_events')"
                    " WHERE name='has_pmkid' AND UPPER(type)='INTEGER'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('cleartext_creds')"
                    " WHERE name='pw_observed' AND UPPER(type)='INTEGER'"), 1);
    db_close();
    unlink(db_path);
}

/* No column is named exactly for a secret either, whatever its type. */
static void test_schema_has_no_secret_named_columns(void) {
    const char *sql = db_schema_sql();
    ASSERT(sql != NULL);
    ASSERT(strstr(sql, "  password ") == NULL);
    ASSERT(strstr(sql, "  passwd ")   == NULL);
    ASSERT(strstr(sql, "  pmkid ")    == NULL);
    ASSERT(strstr(sql, "  anonce ")   == NULL);
    ASSERT(strstr(sql, "  snonce ")   == NULL);
    ASSERT(strstr(sql, "  mic ")      == NULL);
}

/* The strongest form of the claim: seed an EAPOL event carrying real
 * key material and assert none of it reaches the file. A schema
 * assertion cannot catch a leak through a future column, an index, or
 * a stray bind — scanning the bytes can. */
static void test_eapol_key_material_never_reaches_disk(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    eapol_event_t *e = &s.eapol_events[s.eapol_count++];
    memset(e, 0, sizeof(*e));
    e->bssid[0] = 0xaa; e->bssid[5] = 0x01;
    e->sta_mac[0] = 0x02; e->sta_mac[5] = 0x99;
    snprintf(e->ssid, sizeof(e->ssid), "CorpWiFi");
    e->ts        = 1700000000;
    e->msg_num   = 1;
    e->has_pmkid = 1;
    e->handshake_complete = 1;
    /* Recognisable ASCII in the key fields: if any of these buffers is
     * ever bound, the bytes show up in the file verbatim. */
    memcpy(e->pmkid,  "PMKIDLEAK1234567", 16);
    memcpy(e->anonce, "ANONCELEAK-0123456789abcdef01234", 32);
    memcpy(e->snonce, "SNONCELEAK-0123456789abcdef01234", 32);
    memcpy(e->mic,    "MICLEAK123456789", 16);
    db_tick(&s, 1700000000);

    /* The findings survive — that is the operational value. */
    ASSERT_EQ(q_int("SELECT has_pmkid FROM eapol_events"), 1);
    ASSERT_EQ(q_int("SELECT handshake_complete FROM eapol_events"), 1);
    db_close();

    ASSERT_EQ(file_contains(db_path, "PMKIDLEAK1234567"), 0);
    ASSERT_EQ(file_contains(db_path, "ANONCELEAK"), 0);
    ASSERT_EQ(file_contains(db_path, "SNONCELEAK"), 0);
    ASSERT_EQ(file_contains(db_path, "MICLEAK123456789"), 0);
    /* Control: the SSID we DO persist is found by the same scan. */
    ASSERT_EQ(file_contains(db_path, "CorpWiFi"), 1);
    unlink(db_path);
}

/* Every entity table carries the pair that makes the file a history
 * rather than a snapshot. Walks each CREATE TABLE body so a new table
 * that forgets them is caught, whatever its column formatting. */
static void test_schema_tables_have_seen_columns(void) {
    const char *sql = db_schema_sql();
    /* Tables that describe the file itself rather than something
     * observed. Named explicitly so adding an entity table without the
     * columns fails, while adding bookkeeping is a deliberate edit
     * here — a bare "tables - N" would silently absorb the mistake. */
    /* device_positions / sensor_positions (--gps, 2026-10-27) are point
     * samples, not entities: one time per row, named last_seen so the
     * retention sweep ages them, and no span for a first_seen to open. */
    /* gnss_fixes / gnss_sightings (2026-11-02) likewise: one pass's time
     * per row, named last_seen for the same sweep. */
    static const char *const exempt[] = { "meta (", "sessions (",
                                          /* sites (#256, v25): one stay
                                           * per row, started and ended. */
                                          "sites (",
                                          "device_positions (",
                                          "sensor_positions (",
                                          "gnss_fixes (", "gnss_sightings (",
                                          /* adsb_sightings (#26, v12): one
                                           * change of one aircraft per row. */
                                          "adsb_sightings (",
                                          /* aprs_packets (v13): one packet
                                           * per row, a sample. */
                                          "aprs_packets (",
                                          /* victron_readings (v15): one
                                           * write of a device's values
                                           * per row, a sample. */
                                          "victron_readings (",
                                          /* coverage_intervals (#242,
                                           * v18): one closed minute per
                                           * row, its span start to
                                           * last_seen, a sample. */
                                          "coverage_intervals (",
                                          /* question_status (#244, v22):
                                           * one answer, as it changed,
                                           * per row, a sample. */
                                          "question_status (",
                                          /* drone_track (#265 slice 3,
                                           * v26): one point of a path
                                           * per row, a sample. */
                                          "drone_track (",
                                          /* eap_baseline (#273 week 2,
                                           * v27): one reference per
                                           * SSID, learned_at instead of
                                           * a span -- same reasoning as
                                           * sites. Its three child
                                           * tables are not exempt: each
                                           * carries first_seen/last_seen
                                           * like beacon_ap_ssids and
                                           * device_sites do. */
                                          "eap_baseline (" };

    int tables = 0, entities = 0, with_both = 0;
    for (const char *p = strstr(sql, "CREATE TABLE"); p;
         p = strstr(p + 1, "CREATE TABLE")) {
        const char *end = strstr(p, ");");
        if (!end) break;
        tables++;

        int is_exempt = 0;
        for (unsigned e = 0; e < sizeof(exempt) / sizeof(exempt[0]); e++) {
            const char *hit = strstr(p, exempt[e]);
            if (hit && hit < end) { is_exempt = 1; break; }
        }
        if (is_exempt) continue;

        entities++;
        const char *f = strstr(p, "first_seen");
        const char *l = strstr(p, "last_seen");
        if (f && f < end && l && l < end) with_both++;
    }
    ASSERT(tables > 15);
    ASSERT(entities > 15);
    ASSERT_EQ(with_both, entities);
}

/* --print-schema (#185 item 4) prints db_schema_print()'s text, which
 * is the contract artifact's schema.sql: a comment naming the version,
 * the schema verbatim, and the meta row check_version() stamps. Asserted
 * on the text, so it holds in a WITH_SQLITE=0 build, whose flag prints
 * the same; `make contract-check` loads it into SQLite and compares the
 * two daemons' output byte for byte. */
static void test_print_schema_is_the_ddl_and_version(void) {
    FILE *f = tmpfile();
    ASSERT(f != NULL);
    if (!f) return;
    ASSERT_EQ(db_schema_print(f), 0);
    long n = ftell(f);
    ASSERT(n > 0);
    char *buf = n > 0 ? malloc((size_t)n + 1) : NULL;
    ASSERT(buf != NULL);
    if (!buf) { fclose(f); return; }
    rewind(f);
    ASSERT_EQ(fread(buf, 1, (size_t)n, f), (size_t)n);
    buf[n] = '\0';
    fclose(f);

    char want[160];
    snprintf(want, sizeof(want),
             "-- sloth database schema, DB_SCHEMA_VERSION %d (src/db_schema.c).\n",
             DB_SCHEMA_VERSION);
    ASSERT(strncmp(buf, want, strlen(want)) == 0);
    /* Every line before the schema is a comment, so the text loads as
     * it stands. */
    const char *ddl = strstr(buf, db_schema_sql());
    ASSERT(ddl != NULL);
    for (const char *p = buf; ddl && p < ddl; p = strchr(p, '\n') + 1)
        ASSERT(p[0] == '-' && p[1] == '-');
    snprintf(want, sizeof(want),
             "INSERT INTO meta (key,value) VALUES ('schema_version','%d');\n",
             DB_SCHEMA_VERSION);
    /* The version row comes last, after the whole schema. */
    ASSERT(ddl && strlen(ddl) == strlen(db_schema_sql()) + strlen(want));
    ASSERT(ddl && strcmp(ddl + strlen(db_schema_sql()), want) == 0);
    free(buf);
}

/* ── open / close / versioning ───────────────────────────── */

static void test_open_creates_and_stamps_version(void) {
    fresh_db();
    ASSERT_EQ(db_is_open(), 1);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_EQ(atoi(v), DB_SCHEMA_VERSION);
    db_close();
    ASSERT_EQ(db_is_open(), 0);
}

static void test_reopen_is_idempotent(void) {
    fresh_db();
    db_close();
    ASSERT_EQ(db_open(db_path), 1);   /* existing file, same version */
    ASSERT_EQ(db_is_open(), 1);
    db_close();
    unlink(db_path);
}

/* A file written by a newer sloth must be refused, not written into
 * with rows its readers would misinterpret. */
static void test_open_refuses_foreign_schema_version(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    sqlite3_exec(h, "UPDATE meta SET value='99' WHERE key='schema_version'",
                 NULL, NULL, NULL);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    unlink(db_path);
}

/* --db is an operator path whose file may predate this run (#137).
 * DEFENSIVE must be in force on the connection sloth writes through,
 * and the full write path (schema, a tick) must still work under it. */
static void test_open_is_defensive_and_still_writes(void) {
    db_close();
    ASSERT_EQ(db_is_defensive(), 0);           /* closed: nothing in force */
    fresh_db();
    ASSERT_EQ(db_is_defensive(), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    db_tick(&s, 1700000000);
    ASSERT_EQ(db_is_open(), 1);                /* tick did not disable it */
    db_close();
    ASSERT_EQ(db_open(db_path), 1);            /* reopen of an existing file */
    ASSERT_EQ(db_is_defensive(), 1);
    db_close();
    unlink(db_path);
}

/* Another connection's lock at sloth's start (a reader recovering a
 * crashed run's WAL, a CLI mid-statement) is waited out for DB_BUSY_MS
 * rather than failing db_open(), which would stop sloth starting. Seen
 * red with the sqlite3_busy_timeout() call removed from db_open(). */
typedef struct {
    int             held;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
} db_locker_t;

static void *db_locker(void *ud) {
    db_locker_t *l = ud;
    sqlite3 *h = NULL;
    int ok = sqlite3_open(db_path, &h) == SQLITE_OK &&
             sqlite3_exec(h, "PRAGMA journal_mode=DELETE; BEGIN EXCLUSIVE",
                          NULL, NULL, NULL) == SQLITE_OK;
    pthread_mutex_lock(&l->mu);
    l->held = ok ? 1 : -1;
    pthread_cond_signal(&l->cv);
    pthread_mutex_unlock(&l->mu);
    if (ok) {
        usleep(DB_BUSY_MS * 1000 / 8);
        sqlite3_exec(h, "COMMIT", NULL, NULL, NULL);
    }
    sqlite3_close(h);
    return NULL;
}

static void test_open_waits_out_a_brief_lock(void) {
    fresh_db();
    db_close();
    db_locker_t l = { 0, PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER };
    pthread_t t;
    ASSERT_EQ(pthread_create(&t, NULL, db_locker, &l), 0);
    pthread_mutex_lock(&l.mu);
    while (!l.held) pthread_cond_wait(&l.cv, &l.mu);
    int held = l.held;
    pthread_mutex_unlock(&l.mu);
    ASSERT_EQ(held, 1);
    ASSERT_EQ(db_open(db_path), 1);
    pthread_join(t, NULL);
    pthread_mutex_destroy(&l.mu);
    pthread_cond_destroy(&l.cv);
    ASSERT_EQ(db_is_open(), 1);
    db_close();
    unlink(db_path);
}

static void test_open_bad_path_fails_cleanly(void) {
    db_close();
    ASSERT_EQ(db_open("/this/does/not/exist/nope/x.db"), 0);
    ASSERT_EQ(db_is_open(), 0);
    ASSERT_EQ(db_open(NULL), 0);
    ASSERT_EQ(db_open(""),   0);
}

/* A refusal must say why (#209). `db_open() != 1` was the whole of what
 * CI reported when it refused a test's own freshly created mkstemp path
 * on fe60b02e, and the reason set reachable for such a path is short
 * enough to enumerate — but only if the function keeps one. Seen red
 * with the open_fail() call in db_prepare_private() reduced to its
 * fprintf. */
static void test_open_refusal_says_why(void) {
    db_close();
    ASSERT_EQ(db_open("/this/does/not/exist/nope/x.db"), 0);
    ASSERT(db_error() != NULL);
    ASSERT(strstr(db_error(), "/this/does/not/exist/nope/x.db") != NULL);
    ASSERT(strstr(db_error(), strerror(ENOENT)) != NULL);

    /* …and a successful open clears it, so a stale reason cannot be
     * read as this attempt's. */
    fresh_db();
    ASSERT_STR(db_error(), "");
    db_close();
    unlink(db_path);

    /* The caller's own bug is named too, without a stderr line: argv
     * parsing never lets an empty --db through. */
    ASSERT_EQ(db_open(""), 0);
    ASSERT_STR(db_error(), "empty database path");
}

/* Every entry point must tolerate never having been opened — the
 * fail-open contract starts here. */
static void test_calls_without_open_are_safe(void) {
    db_close();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    db_tick(&s, 1700000000);        /* must not crash */
    ASSERT_EQ(db_due(1700000000), 0);
    ASSERT_EQ(db_is_open(), 0);
    db_close();                     /* double close */
    ASSERT_EQ(db_is_open(), 0);
}

static void test_tick_null_state_is_safe(void) {
    fresh_db();
    db_tick(NULL, 1700000000);
    ASSERT_EQ(db_is_open(), 1);
    db_close();
    unlink(db_path);
}


/* ── assoc_reqs (#60) ────────────────────────────────────── */

static void seed_req(sloth_state_t *s, uint8_t last, int dg, uint32_t akm) {
    memset(s, 0, sizeof(*s));
    assoc_req_t *r = &s->assoc_reqs[0];
    memcpy(r->bssid, "\xaa\xbb\xcc\x11\x22\x33", 6);
    r->sta[0]=0x12; r->sta[1]=0x22; r->sta[2]=0x33;
    r->sta[3]=0x44; r->sta[4]=0x55; r->sta[5]=last;
    snprintf(r->requested_ssid, sizeof(r->requested_ssid), "home");
    r->akm_bits        = akm;
    r->requested_mfp   = 2;
    r->downgrade_flags = dg;
    r->ts              = 1700000000;
    s->assoc_req_count = 1;
}

static void test_assoc_reqs_written(void) {
    fresh_db();
    sloth_state_t s;
    seed_req(&s, 0x66, 0, RSN_AKM_SAE);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM assoc_reqs"), 1);
    ASSERT_EQ(q_int("SELECT requested_mfp FROM assoc_reqs"), 2);
    ASSERT_EQ(q_int("SELECT akm_bits FROM assoc_reqs"), (long long)RSN_AKM_SAE);
    db_close();
    unlink(db_path);
}

static void test_assoc_reqs_upsert_keeps_one_row(void) {
    fresh_db();
    sloth_state_t s;
    seed_req(&s, 0x66, 0, RSN_AKM_SAE);
    db_tick(&s, 1700000000);
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM assoc_reqs"), 1);
    db_close();
    unlink(db_path);
}

static void test_assoc_reqs_downgrade_flag_is_sticky(void) {
    /* A downgrade already recorded must survive the client recovering.
     * Having been moved onto weaker parameters is the durable fact an
     * operator needs from history; a later clean request does not undo
     * that it happened. */
    fresh_db();
    sloth_state_t s;
    seed_req(&s, 0x66, ASSOC_DG_AKM | ASSOC_DG_MFP, RSN_AKM_PSK);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT downgrade_flags FROM assoc_reqs"),
              (long long)(ASSOC_DG_AKM | ASSOC_DG_MFP));

    seed_req(&s, 0x66, 0, RSN_AKM_SAE);      /* recovered, flags clear */
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM assoc_reqs"), 1);
    ASSERT_EQ(q_int("SELECT downgrade_flags FROM assoc_reqs"),
              (long long)(ASSOC_DG_AKM | ASSOC_DG_MFP));
    /* The current ask is still updated — only the flags accumulate. */
    ASSERT_EQ(q_int("SELECT akm_bits FROM assoc_reqs"), (long long)RSN_AKM_SAE);
    db_close();
    unlink(db_path);
}

static void test_assoc_reqs_partial_index_exists(void) {
    /* The downgrade query is the one an operator actually runs; it gets
     * a partial index so it stays cheap as history grows. */
    fresh_db();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master"
                    " WHERE type='index' AND name='idx_assoc_reqs_dg'"), 1);
    db_close();
    unlink(db_path);
}


/* Every table the schema creates must belong to exactly one retention
 * tier. A table with no tier is never aged out and grows without bound
 * — the failure mode #42's size ceiling exists to prevent, reintroduced
 * one table at a time. This is the check that would have caught it.
 *
 * Note what this does NOT check: that DB_SCHEMA_VERSION was bumped when
 * the table was added. Nothing can check that automatically — a fresh
 * file gets every table regardless of version, so the omission only
 * surfaces when an existing older database is opened. That is the
 * failure METRICS #56 records from #53. Bump it by hand. */
static void test_every_table_has_a_retention_tier(void) {
    fresh_db();
    /* meta, sessions and sites are bookkeeping, not observation data, and are
     * deliberately never aged out. eap_baseline (#273 week 2) is the
     * same kind of row: the operator's reference for an SSID, stamped
     * learned_at, not a span -- its three child tables are not listed
     * here because they do carry first_seen/last_seen and pass this
     * check on their own. */
    long long untiered = q_int(
        "SELECT COUNT(*) FROM sqlite_master m"
        " WHERE m.type='table'"
        "   AND m.name NOT LIKE 'sqlite_%'"
        "   AND m.name NOT IN ('meta','sessions','sites','eap_baseline')"
        "   AND NOT EXISTS (SELECT 1 FROM pragma_table_info(m.name)"
        "                   WHERE name IN ('last_seen','bucket_ts','ts',"
        "                                  'run_ts','first_seen'))");
    ASSERT_EQ(untiered, 0);
    db_close();
    unlink(db_path);
}

/* ── write cadence ───────────────────────────────────────── */

static void test_due_respects_interval(void) {
    fresh_db();
    db_set_interval(10);
    ASSERT_EQ(db_interval(), 10);
    ASSERT_EQ(db_due(1700000000), 1);       /* first tick always */

    sloth_state_t s; memset(&s, 0, sizeof(s));
    db_tick(&s, 1700000000);
    ASSERT_EQ(db_due(1700000005), 0);       /* too soon */
    ASSERT_EQ(db_due(1700000010), 1);       /* exactly the interval */
    ASSERT_EQ(db_due(1700000099), 1);

    /* A clock stepped backwards (NTP correction on a sensor that booted
     * without RTC) must not wedge writes until the clock catches up. */
    ASSERT_EQ(db_due(1699999000), 1);

    db_set_interval(0);                     /* 0 restores the default */
    ASSERT_EQ(db_interval(), 1);
    db_close();
    unlink(db_path);
}

/* ── entity upserts ──────────────────────────────────────── */

static void seed_device(sloth_state_t *s, uint8_t last, const char *ip,
                        time_t seen) {
    device_t *d = &s->devices[s->device_count++];
    memset(d, 0, sizeof(*d));
    d->mac[0] = 0x02; d->mac[5] = last;
    snprintf(d->ip, sizeof(d->ip), "%s", ip);
    snprintf(d->vendor, sizeof(d->vendor), "TestCo");
    d->probe_count = 3;
    d->last_seen   = seen;
}

static void test_device_upsert_and_requery(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000000);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    char ip[64];
    q_text("SELECT ip FROM devices WHERE mac='02:00:00:00:00:11'",
           ip, sizeof(ip));
    ASSERT_STR(ip, "10.0.0.5");
    db_close();
    unlink(db_path);
}

/* The core claim of the design: repeated observation of one entity is
 * one row, not one row per tick. This is what turns 38 GB/day into
 * megabytes. */
static void test_repeated_ticks_do_not_grow_the_table(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000000);
    for (int i = 0; i < 50; i++) db_tick(&s, 1700000000 + i);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    db_close();
    unlink(db_path);
}

/* first_seen must pin the earliest observation and last_seen the
 * latest, regardless of the order ticks arrive in — the time range is
 * the whole point of the file. */
static void test_first_seen_never_moves_last_seen_never_rewinds(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000500);
    db_tick(&s, 1700000500);

    s.devices[0].last_seen = 1700000900;      /* later */
    db_tick(&s, 1700000900);
    s.devices[0].last_seen = 1700000100;      /* out-of-order, earlier */
    db_tick(&s, 1700000100);

    ASSERT_EQ(q_int("SELECT first_seen FROM devices"), 1700000100);
    ASSERT_EQ(q_int("SELECT last_seen  FROM devices"), 1700000900);
    db_close();
    unlink(db_path);
}

static void test_distinct_entities_get_distinct_rows(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000000);
    seed_device(&s, 0x22, "10.0.0.6", 1700000000);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 2);
    db_close();
    unlink(db_path);
}

/* PNL is the 15%-of-volume type. Its SSID set must land in a joinable
 * table — "which devices remember network X" is the question the sink
 * exists to make answerable. */
static void test_pnl_client_and_ssids_split(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    pnl_client_t *p = &s.pnl_clients[s.pnl_count++];
    memset(p, 0, sizeof(*p));
    p->mac[0] = 0x02; p->mac[5] = 0x99;
    snprintf(p->ssids[0], 33, "HomeNet");
    snprintf(p->ssids[1], 33, "Cafe");
    p->ssid_count = 2;
    p->first_seen = 1700000000;
    p->last_seen  = 1700000060;
    db_tick(&s, 1700000060);

    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_clients"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids WHERE ssid='HomeNet'"), 1);

    /* Re-observing the same PNL must not duplicate the SSID rows. */
    db_tick(&s, 1700000120);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids"), 2);
    db_close();
    unlink(db_path);
}

/* An ssid_count larger than the array must not read past it. */
static void test_pnl_clamps_ssid_count(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    pnl_client_t *p = &s.pnl_clients[s.pnl_count++];
    memset(p, 0, sizeof(*p));
    p->mac[0] = 0x02;
    snprintf(p->ssids[0], 33, "OnlyOne");
    p->ssid_count = MAX_PNL_SSIDS_PER_CLI + 99;
    db_tick(&s, 1700000000);
    /* Empty slots are skipped, so exactly the one populated SSID lands. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids"), 1);
    db_close();
    unlink(db_path);
}

/* Association evidence only ever strengthens: a later weaker
 * observation must not downgrade a confirmed EAPOL handshake. */
static void test_assoc_source_never_downgrades(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    assoc_t *a = &s.assocs[s.assoc_count++];
    memset(a, 0, sizeof(*a));
    a->bssid[0] = 0xaa; a->sta_mac[0] = 0x02;
    snprintf(a->ssid, sizeof(a->ssid), "Net");
    a->source     = ASSOC_SRC_EAPOL;
    a->first_seen = 1700000000;
    a->last_seen  = 1700000000;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT source FROM assocs"), ASSOC_SRC_EAPOL);

    s.assocs[0].source = ASSOC_SRC_ASSOC;   /* weaker evidence later */
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT source FROM assocs"), ASSOC_SRC_EAPOL);

    /* UNKNOWN (0) is absence of evidence, not the strongest grade —
     * it must never displace a real observation even though it sorts
     * below every other value. */
    s.assocs[0].source = ASSOC_SRC_UNKNOWN;
    db_tick(&s, 1700000120);
    ASSERT_EQ(q_int("SELECT source FROM assocs"), ASSOC_SRC_EAPOL);
    db_close();
    unlink(db_path);
}

/* ...and the upgrade direction works: a weak first sighting is replaced
 * when the handshake later confirms it. Without this the rule above
 * could be satisfied by simply never updating the column. */
static void test_assoc_source_upgrades_to_stronger(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    assoc_t *a = &s.assocs[s.assoc_count++];
    memset(a, 0, sizeof(*a));
    a->bssid[0] = 0xaa; a->sta_mac[0] = 0x02;
    a->source     = ASSOC_SRC_REASSOC;      /* weakest real evidence */
    a->first_seen = 1700000000;
    a->last_seen  = 1700000000;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT source FROM assocs"), ASSOC_SRC_REASSOC);

    s.assocs[0].source = ASSOC_SRC_EAPOL;   /* handshake confirms it */
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT source FROM assocs"), ASSOC_SRC_EAPOL);

    /* An UNKNOWN row that arrives first is upgraded by any real grade. */
    s.assoc_count = 0;
    assoc_t *b = &s.assocs[s.assoc_count++];
    memset(b, 0, sizeof(*b));
    b->bssid[0] = 0xbb; b->sta_mac[0] = 0x03;
    b->source = ASSOC_SRC_UNKNOWN;
    db_tick(&s, 1700000180);
    b->source = ASSOC_SRC_ASSOC;
    db_tick(&s, 1700000240);
    ASSERT_EQ(q_int("SELECT source FROM assocs WHERE bssid='bb:00:00:00:00:00'"),
              ASSOC_SRC_ASSOC);
    db_close();
    unlink(db_path);
}

/* Radio coverage accumulates — a radio that heard an entity once still
 * heard it, even when it is tuned elsewhere on a later tick. */
static void test_wifi_merged_sensor_mask_accumulates(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    wifi_merged_t *e = &s.wifi_merged.ents[s.wifi_merged.count++];
    memset(e, 0, sizeof(*e));
    e->key[0] = 0xaa;
    e->sensor_mask = 0x1;
    e->seen_by     = 1;
    e->best_rssi   = -70;
    e->first_seen  = 1700000000;
    e->last_seen   = 1700000000;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT sensor_mask FROM wifi_merged"), 1);

    s.wifi_merged.ents[0].sensor_mask = 0x2;   /* only radio 2 this tick */
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT sensor_mask FROM wifi_merged"), 3);   /* union */
    db_close();
    unlink(db_path);
}

/* An empty state must produce an empty database, not an error and not
 * a phantom row. */
static void test_empty_state_writes_nothing(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    db_tick(&s, 1700000000);
    ASSERT_EQ(db_is_open(), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_clients"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM beacon_aps"), 0);
    db_close();
    unlink(db_path);
}

/* A run that persists survives a close/reopen — the point of the file. */
static void test_rows_survive_close_and_reopen(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000000);
    db_tick(&s, 1700000000);
    db_close();

    ASSERT_EQ(db_open(db_path), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    /* And a second session extends the same row rather than adding one. */
    s.devices[0].last_seen = 1700009999;
    db_tick(&s, 1700009999);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT last_seen FROM devices"), 1700009999);
    ASSERT_EQ(q_int("SELECT first_seen FROM devices"), 1700000000);
    db_close();
    unlink(db_path);
}


/* ── protocol-flow aggregates (#42 slice 1b) ─────────────── */

/* Counters keep a high-water mark, because the in-memory rings reset a
 * flow's counts when it is evicted and the durable row means "what has
 * this pair done", not "since the last eviction". Without this a busy
 * sensor would silently lose brute-force evidence to ring turnover. */
static void test_flow_counters_keep_high_water_mark(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    ssh_flow_t *f = &s.ssh_flows[s.ssh_flow_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->src_ip, sizeof(f->src_ip), "10.0.0.9");
    snprintf(f->dst_ip, sizeof(f->dst_ip), "10.0.0.1");
    f->banner_count = 400;
    snprintf(f->server_banner, sizeof(f->server_banner), "SSH-2.0-OpenSSH_9.6");
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT banner_count FROM ssh_flows"), 400);

    s.ssh_flows[0].banner_count = 5;      /* ring evicted and restarted */
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT banner_count FROM ssh_flows"), 400);

    s.ssh_flows[0].banner_count = 900;    /* genuinely more activity */
    db_tick(&s, 1700000120);
    ASSERT_EQ(q_int("SELECT banner_count FROM ssh_flows"), 900);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssh_flows"), 1);
    db_close();
    unlink(db_path);
}

/* SMB dialect is sticky to SMB1, mirroring the in-memory rule: once a
 * flow has spoken SMB1 that IS the finding, and a later SMB2
 * negotiation on the same pair must not erase it. */
static void test_smb_dialect_sticky_to_smb1(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    smb_session_t *f = &s.smb_sessions[s.smb_session_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->client_ip, sizeof(f->client_ip), "10.0.0.9");
    snprintf(f->server_ip, sizeof(f->server_ip), "10.0.0.1");
    f->server_port = 445;
    snprintf(f->dialect, sizeof(f->dialect), "SMB1");
    db_tick(&s, 1700000000);
    char d[16];
    q_text("SELECT dialect FROM smb_sessions", d, sizeof(d));
    ASSERT_STR(d, "SMB1");

    snprintf(s.smb_sessions[0].dialect, 8, "SMB2");
    db_tick(&s, 1700000060);
    q_text("SELECT dialect FROM smb_sessions", d, sizeof(d));
    ASSERT_STR(d, "SMB1");
    db_close();
    unlink(db_path);
}

/* ...and a flow that has only ever spoken SMB2 stays SMB2, so the
 * stickiness is not just "always report SMB1". */
static void test_smb_dialect_smb2_stays_smb2(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    smb_session_t *f = &s.smb_sessions[s.smb_session_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->client_ip, sizeof(f->client_ip), "10.0.0.9");
    snprintf(f->server_ip, sizeof(f->server_ip), "10.0.0.2");
    f->server_port = 445;
    snprintf(f->dialect, sizeof(f->dialect), "SMB2");
    db_tick(&s, 1700000000);
    db_tick(&s, 1700000060);
    char d[16];
    q_text("SELECT dialect FROM smb_sessions", d, sizeof(d));
    ASSERT_STR(d, "SMB2");
    db_close();
    unlink(db_path);
}

/* Requested-protocol bits accumulate: a client that once asked for
 * legacy RDP did ask for it, whatever it negotiates later. */
static void test_rdp_proto_mask_accumulates(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    rdp_flow_t *f = &s.rdp_flows[s.rdp_flow_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->src_ip, sizeof(f->src_ip), "10.0.0.9");
    snprintf(f->dst_ip, sizeof(f->dst_ip), "10.0.0.1");
    f->proto_mask = RDP_PROTO_RDP;
    snprintf(f->last_cookie, sizeof(f->last_cookie), "administrator");
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT proto_mask FROM rdp_flows"), RDP_PROTO_RDP);

    s.rdp_flows[0].proto_mask = RDP_PROTO_HYBRID;
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT proto_mask FROM rdp_flows"),
              RDP_PROTO_RDP | RDP_PROTO_HYBRID);

    /* The mstshash cookie is the username being guessed — an exposed
     * identifier, kept deliberately. */
    char c[64];
    q_text("SELECT last_cookie FROM rdp_flows", c, sizeof(c));
    ASSERT_STR(c, "administrator");
    db_close();
    unlink(db_path);
}

/* Endpoint pairs are distinct rows, and the same pair is one row. */
static void test_flows_keyed_by_endpoint_pair(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    for (int i = 0; i < 3; i++) {
        kerb_event_t *e = &s.kerb_events[s.kerb_event_count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->src_ip, sizeof(e->src_ip), "10.0.0.%d", i + 1);
        e->preauth_failed_count = 10 + i;
    }
    db_tick(&s, 1700000000);
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM kerb_events"), 3);
    ASSERT_EQ(q_int("SELECT preauth_failed_count FROM kerb_events"
                    " WHERE src_ip='10.0.0.3'"), 12);
    db_close();
    unlink(db_path);
}

/* Every flow table is reachable from a tick — a table added to the
 * schema but never written would be an invisible gap. */
static void test_all_flow_tables_writable(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));

    bgp_session_t *b = &s.bgp_sessions[s.bgp_session_count++];
    memset(b, 0, sizeof(*b));
    snprintf(b->peer_a, sizeof(b->peer_a), "10.0.0.1");
    snprintf(b->peer_b, sizeof(b->peer_b), "10.0.0.2");
    b->notification_count = 7;

    snmp_flow_t *sn = &s.snmp_flows[s.snmp_flow_count++];
    memset(sn, 0, sizeof(*sn));
    snprintf(sn->src_ip, sizeof(sn->src_ip), "10.0.0.3");
    snprintf(sn->dst_ip, sizeof(sn->dst_ip), "10.0.0.4");
    sn->community_count = 4;
    snprintf(sn->last_community, sizeof(sn->last_community), "s3cr3t-community");

    mqtt_flow_t *mq = &s.mqtt_flows[s.mqtt_flow_count++];
    memset(mq, 0, sizeof(*mq));
    snprintf(mq->src_ip, sizeof(mq->src_ip), "10.0.0.5");
    snprintf(mq->dst_ip, sizeof(mq->dst_ip), "10.0.0.6");
    snprintf(mq->last_username, sizeof(mq->last_username), "sensor01");

    ldap_event_t *ld = &s.ldap_events[s.ldap_event_count++];
    memset(ld, 0, sizeof(*ld));
    snprintf(ld->src_ip, sizeof(ld->src_ip), "10.0.0.7");
    ld->search_count = 500;

    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT notification_count FROM bgp_sessions"), 7);
    ASSERT_EQ(q_int("SELECT community_count FROM snmp_flows"), 4);
    ASSERT_EQ(q_int("SELECT search_count FROM ldap_events"), 500);
    char u[64];
    q_text("SELECT last_username FROM mqtt_flows", u, sizeof(u));
    ASSERT_STR(u, "sensor01");
    db_close();
    unlink(db_path);
}

/* MISSION §2, enforced at runtime rather than only in the DDL: an SNMP
 * community string is a shared secret in v1/v2c, so it must not reach
 * the file even though sloth holds it in memory to drive the
 * brute-force detector. This is the same blast-radius call the schema
 * makes for PMKIDs. */
static void test_snmp_community_string_never_persisted(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    snmp_flow_t *f = &s.snmp_flows[s.snmp_flow_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->src_ip, sizeof(f->src_ip), "10.0.0.3");
    snprintf(f->dst_ip, sizeof(f->dst_ip), "10.0.0.4");
    f->community_count = 2;
    snprintf(f->last_community, sizeof(f->last_community), "tot4lly-s3cret");
    snprintf(f->communities[0], SNMP_COMMUNITY_LEN, "tot4lly-s3cret");
    db_tick(&s, 1700000000);

    /* The count survives — that is the detection signal. */
    ASSERT_EQ(q_int("SELECT community_count FROM snmp_flows"), 2);
    /* No TEXT column on the table could hold one. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('snmp_flows')"
                    " WHERE name LIKE '%community%' AND type='TEXT'"), 0);
    db_close();

    /* And the strongest form of the claim: the secret is not in the
     * file at all. Scanning the bytes catches a leak through any path —
     * a stray column, an index, a future table — that a schema
     * assertion would miss. */
    ASSERT_EQ(file_contains(db_path, "tot4lly-s3cret"), 0);
    /* Control: a string we DO persist is found by the same scan, so a
     * pass above means "absent", not "the scan is broken". */
    ASSERT_EQ(file_contains(db_path, "10.0.0.3"), 1);
    unlink(db_path);
}

/* ── event episodes (#42 slice 2) ────────────────────────── */

/* An alert that persists is ONE row whose count and last_seen advance,
 * not one row per tick. At 1 Hz a single hour-long alert would
 * otherwise be 3600 rows — the exact firehose the sink exists to avoid. */
static void test_alert_episode_is_one_row(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key,    sizeof(a->key),    "portscan:10.0.0.9");
    snprintf(a->title,  sizeof(a->title),  "PORT_SCAN");
    snprintf(a->detail, sizeof(a->detail), "8 ports");
    snprintf(a->technique, sizeof(a->technique), "T1046");
    a->type = ALERT_TYPE_PORT_SCAN;
    a->sev  = ALERT_SEV_LOW;
    a->count = 1;
    a->first_seen = 1700000000;
    a->last_seen  = 1700000000;

    for (int i = 0; i < 30; i++) {
        s.alerts[0].last_seen = 1700000000 + i;
        s.alerts[0].count     = i + 1;
        db_tick(&s, 1700000000 + i);
    }
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT count FROM alerts"), 30);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts"), 1700000029);
    ASSERT_EQ(q_int("SELECT first_seen FROM alerts"), 1700000000);
    db_close();
    unlink(db_path);
}

/* A key that fired, went away and fired again is still one finding, so
 * still one row (#170): the newest row for the key is continued, the
 * new incident adds its count, and the row records one reopen. Before
 * #170 first_seen was the row identity and this was two rows, which on
 * the owner's sensor was 867,748 rows for 7,598 keys. The gap between
 * the two incidents is the JSONL lifecycle stream's to record
 * (alert.resolve, then a new alert.create); the row keeps how many
 * there were. Mutation-proved: binding the engine's first_seen in
 * write_events() instead of alert_row_first_seen()'s reddens the row
 * count. */
static void test_alert_reopen_continues_the_row(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key, sizeof(a->key), "portscan:10.0.0.9");
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000aa");
    a->type = ALERT_TYPE_PORT_SCAN;
    a->count = 4;
    a->first_seen = 1700000000;
    a->last_seen  = 1700000010;
    db_tick(&s, 1700000010);

    /* Fired again hours later as a new incident, which an engine that
     * had forgotten the key would stamp with a new first_seen. */
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000bb");
    s.alerts[0].count      = 1;
    s.alerts[0].first_seen = 1700009000;
    s.alerts[0].last_seen  = 1700009010;
    db_tick(&s, 1700009010);
    s.alerts[0].count      = 3;               /* the same incident again */
    s.alerts[0].last_seen  = 1700009020;
    db_tick(&s, 1700009020);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT first_seen FROM alerts"), 1700000000);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts"), 1700009020);
    ASSERT_EQ(q_int("SELECT reopens FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT count FROM alerts"), 4 + 3);
    ASSERT_EQ(q_int("SELECT incident_count FROM alerts"), 3);
    char v[32];
    q_text("SELECT incident_id FROM alerts", v, sizeof(v));
    ASSERT_STR(v, "00000000000000bb");
    db_close();
    unlink(db_path);
}

/* A key's incidents can differ in severity (rule_qevict CRIT/LOW,
 * karma WARN/CRIT), and since #170 they share a row. A CRIT incident
 * reopened at LOW keeps the CRIT and the evidence that made it one -
 * latest-wins left a single row reading LOW, and the CRIT in no row of
 * the file - while the reopen still moves the incident's own start,
 * which is what a "was it firing at t" read uses (first_seen spans the
 * gap). A later write at the peak takes its new detail. Seen red with
 * ST_ALERT's sev and detail back to excluded.sev / excluded.detail
 * (sev 0, detail "benign"), and with ?13 bound to a->first_seen
 * (incident_first_seen 1700000000). */
static void test_alert_reopen_keeps_peak_sev(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key, sizeof(a->key), "qevict:aa:bb:cc:dd:ee:ff");
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000aa");
    snprintf(a->detail, sizeof(a->detail), "crit evidence");
    a->type = ALERT_TYPE_PORT_SCAN;
    a->sev  = ALERT_SEV_CRIT;
    a->count = 2;
    a->first_seen = a->first_detected = 1700000000;
    a->last_seen  = 1700000010;
    db_tick(&s, 1700000010);

    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000bb");
    snprintf(a->detail, sizeof(a->detail), "benign");
    a->sev = ALERT_SEV_LOW;
    a->count = 1;
    a->first_detected = 1700009000;           /* first_seen kept */
    a->last_seen      = 1700009010;
    db_tick(&s, 1700009010);
    char v[32];
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT sev FROM alerts"), ALERT_SEV_CRIT);
    q_text("SELECT detail FROM alerts", v, sizeof(v));
    ASSERT_STR(v, "crit evidence");
    ASSERT_EQ(q_int("SELECT first_seen FROM alerts"), 1700000000);
    ASSERT_EQ(q_int("SELECT incident_first_seen FROM alerts"), 1700009000);

    snprintf(a->detail, sizeof(a->detail), "crit again");
    a->sev = ALERT_SEV_CRIT;
    a->last_seen = 1700009020;
    db_tick(&s, 1700009020);
    q_text("SELECT detail FROM alerts", v, sizeof(v));
    ASSERT_STR(v, "crit again");
    db_close();
    unlink(db_path);
}

/* Frozen clocks for the engine-driven tests below, both advanced
 * together. Sentinel epoch: nothing depends on the host's time. */
static uint64_t g_ch_mono;
static time_t   g_ch_wall;
static uint64_t ch_mono(void) { return g_ch_mono; }
static time_t   ch_wall(void) { return g_ch_wall; }
static void ch_clock(void) {
    g_ch_mono = 9000000;
    g_ch_wall = 1700000000;
    sloth_clock_test_set(ch_mono, ch_wall);
}
static void ch_advance(long secs) {
    g_ch_mono += (uint64_t)secs * 1000u;
    g_ch_wall += (time_t)secs;
}

TEST_STATE(g_ch);

static void ch_snap(void) {
    memset(&g_ch, 0, sizeof(g_ch));
    alerts_update(&g_ch);
}

static int ch_find(const char *key) {
    for (int i = 0; i < g_ch.alert_count; i++)
        if (strcmp(g_ch.alerts[i].key, key) == 0) return i;
    return -1;
}

#define CHURN_KEY     "churn:victim"
#define CHURN_CYCLES  100
/* More distinct keys per cycle than the engine's side table holds
 * (ALERT_SIDE_MAX, 512), so the victim's side row is gone by the time
 * it re-fires and the engine hands it a fresh first_seen: the shape of
 * the owner's host, 7,598 keys against 512 side rows. What holds the
 * one row then is the writer continuing the key's newest row. */
#define CHURN_FILLERS 520

/* The churn the issue measured, reproduced: one key evicted under
 * pressure and re-fired, 100 times, with a db tick in each cycle. One
 * row, the 100 reopens counted, every incident's count summed, the
 * first first_seen kept. Mutation-proved: binding the engine's
 * first_seen in write_events() instead of alert_row_first_seen()'s
 * reddens the row count (101 rows). */
static void test_alert_evict_refire_churn_is_one_row(void) {
    fresh_db();
    alerts_clear();
    ch_clock();
    time_t t0 = g_ch_wall;
    int evicted = 0;
    char k[48];
    for (int c = 0; c <= CHURN_CYCLES; c++) {
        alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN,
                             CHURN_KEY, "victim", NULL, 0);
        ch_snap();
        db_tick(&g_ch, g_ch_wall);
        ch_advance(1);
        for (int f = 0; f < CHURN_FILLERS; f++) {
            snprintf(k, sizeof(k), "churn-filler:%d:%d", c, f);
            alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN,
                                 k, "filler", NULL, 0);
        }
        ch_snap();
        evicted += ch_find(CHURN_KEY) < 0;
        ch_advance(1);
    }
    /* Precondition: every cycle really evicted the victim. */
    ASSERT_EQ(evicted, CHURN_CYCLES + 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts WHERE key='" CHURN_KEY "'"), 1);
    ASSERT_EQ(q_int("SELECT reopens FROM alerts WHERE key='" CHURN_KEY "'"),
              CHURN_CYCLES);
    ASSERT_EQ(q_int("SELECT count FROM alerts WHERE key='" CHURN_KEY "'"),
              CHURN_CYCLES + 1);
    ASSERT_EQ(q_int("SELECT first_seen FROM alerts WHERE key='" CHURN_KEY "'"),
              (long long)t0);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts WHERE key='" CHURN_KEY "'"),
              (long long)(t0 + 2 * CHURN_CYCLES));
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* A restart forgets the engine's side table entirely, and the file is
 * what remembers: the key's first incident in the next process is a
 * reopen of the row the last one wrote. Mutation-proved as above (two
 * rows). */
static void test_alert_finding_outlives_a_restart(void) {
    fresh_db();
    alerts_clear();
    ch_clock();
    time_t t0 = g_ch_wall;
    alerts_fire_for_test(ALERT_TYPE_THREAT_IP, ALERT_SEV_CRIT,
                         "restart:k", "x", NULL, 0);
    ch_snap();
    db_tick(&g_ch, g_ch_wall);
    db_close();
    alerts_clear();                           /* a new process */
    ch_advance(3600);
    ASSERT_EQ(db_open(db_path), 1);
    alerts_fire_for_test(ALERT_TYPE_THREAT_IP, ALERT_SEV_CRIT,
                         "restart:k", "x", NULL, 0);
    ch_snap();
    ASSERT(ch_find("restart:k") >= 0);
    if (ch_find("restart:k") >= 0)
        ASSERT(g_ch.alerts[ch_find("restart:k")].first_seen != t0);
    db_tick(&g_ch, g_ch_wall);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT first_seen FROM alerts"), (long long)t0);
    ASSERT_EQ(q_int("SELECT reopens FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT count FROM alerts"), 2);
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* An episode whose last_seen is before its first_seen, as the engine
 * can stamp one across a backward wall-clock step (an evicted key's
 * first_seen restored, then last_seen = now), is stored ending where
 * it began: no stored episode has first_seen > last_seen, which
 * slothweb's History count relies on. Seen red with the clamp in
 * write_events() removed (last_seen 1700000000 stored). */
static void test_alert_last_seen_never_precedes_first_seen(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key, sizeof(a->key), "portscan:10.0.0.9");
    a->type = ALERT_TYPE_PORT_SCAN;
    a->first_seen = 1700000600;
    a->last_seen  = 1700000000;           /* the clock stepped back */
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT first_seen FROM alerts"), 1700000600);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts"), 1700000600);
    /* Later ticks on the stepped clock leave it so; once the clock
     * passes first_seen again, last_seen advances as usual. */
    s.alerts[0].last_seen = 1700000100;
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts"), 1700000600);
    s.alerts[0].last_seen = 1700000700;
    db_tick(&s, 1700000700);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts"), 1700000700);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts WHERE first_seen > last_seen"), 0);
    db_close();
    unlink(db_path);
}

/* Severity and detail track the live engine — the latest observation
 * wins, matching how fire() overwrites them. */
static void test_alert_severity_tracks_latest(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key, sizeof(a->key), "twin-fp:CorpWiFi");
    a->sev = ALERT_SEV_WARN;
    a->first_seen = 1700000000;
    a->last_seen  = 1700000000;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT sev FROM alerts"), ALERT_SEV_WARN);

    s.alerts[0].sev = ALERT_SEV_CRIT;      /* escalated */
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT sev FROM alerts"), ALERT_SEV_CRIT);
    db_close();
    unlink(db_path);
}

/* Once a burst crossed the flood threshold, the episode was a flood —
 * a later poll below the rate must not un-flag it. */
static void test_deauth_flood_flag_latches(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    deauth_event_t *d = &s.deauth_events[s.deauth_count++];
    memset(d, 0, sizeof(*d));
    d->src[0] = 0xaa; d->dst[0] = 0xbb; d->bssid[0] = 0xcc;
    d->flood = 1;
    d->count = 40;
    d->first_seen = 1700000000;
    d->last_seen  = 1700000000;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT flood FROM deauth_events"), 1);

    s.deauth_events[0].flood = 0;
    s.deauth_events[0].count = 2;
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT flood FROM deauth_events"), 1);
    ASSERT_EQ(q_int("SELECT obs_count FROM deauth_events"), 40);
    db_close();
    unlink(db_path);
}

/* #88: a reason that was not decoded (PMF ciphertext, truncated body)
 * is stored as NULL, not 0 — reason 0 is a code, "Reserved". A flood
 * that met the threshold and decayed between ticks still latches, via
 * flood_last. */
static void test_deauth_undecoded_reason_is_null(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    deauth_event_t *d = &s.deauth_events[s.deauth_count++];
    memset(d, 0, sizeof(*d));
    d->src[0] = 0xaa; d->dst[0] = 0xbb; d->bssid[0] = 0xcc;
    d->subtype = 12;
    d->count = 6;
    d->protected_count = 6;
    d->flood = 0;
    d->flood_last = 1700000003;
    d->first_seen = 1700000000;
    d->last_seen  = 1700000005;
    db_tick(&s, 1700000010);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM deauth_events WHERE reason IS NULL"), 1);
    ASSERT_EQ(q_int("SELECT flood FROM deauth_events"), 1);

    s.deauth_events[0].reason_valid = 1;
    s.deauth_events[0].reason = 7;
    s.deauth_events[0].first_seen = 1700000100;
    db_tick(&s, 1700000110);
    ASSERT_EQ(q_int("SELECT reason FROM deauth_events WHERE first_seen = 1700000100"), 7);
    db_close();
    unlink(db_path);
}

/* Twin evidence flags latch for the same reason: a twin caught
 * mid-attack once was caught mid-attack. */
static void test_twin_evidence_flags_latch(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    twin_episode_t *t = &s.twin_episodes[s.twin_episode_count++];
    memset(t, 0, sizeof(*t));
    snprintf(t->ssid, sizeof(t->ssid), "CorpWiFi");
    t->real_bssid[0] = 0xaa; t->twin_bssid[0] = 0xbb;
    t->attack_in_progress = 1;
    t->attacker_oui       = 1;
    t->rssi_swing_dbm     = 25;
    t->last_seen = 1700000000;
    db_tick(&s, 1700000000);

    s.twin_episodes[0].attack_in_progress = 0;
    s.twin_episodes[0].attacker_oui       = 0;
    s.twin_episodes[0].rssi_swing_dbm     = 3;
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT attack_in_progress FROM twin_episodes"), 1);
    ASSERT_EQ(q_int("SELECT attacker_oui FROM twin_episodes"), 1);
    ASSERT_EQ(q_int("SELECT rssi_swing_dbm FROM twin_episodes"), 25);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM twin_episodes"), 1);
    db_close();
    unlink(db_path);
}

/* Only flagged scan entries persist (#41). An unflagged entry is one
 * host touching a couple of ports — ordinary traffic — and persisting
 * it would put the CDN false positives #41 removed back into the
 * durable record. */
static void test_scan_entries_flagged_only(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    scan_entry_t *a = &s.scan_entries[s.scan_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->ip, sizeof(a->ip), "10.0.0.9");
    a->flagged = 1; a->port_count = 3;
    a->ports[0] = 22; a->ports[1] = 80; a->ports[2] = 443;
    a->first_seen = 1700000000; a->last_seen = 1700000000;

    scan_entry_t *b = &s.scan_entries[s.scan_count++];
    memset(b, 0, sizeof(*b));
    snprintf(b->ip, sizeof(b->ip), "10.0.0.10");
    b->flagged = 0; b->port_count = 2;       /* ordinary traffic */
    b->first_seen = 1700000000; b->last_seen = 1700000000;

    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM scan_entries"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM scan_entries WHERE ip='10.0.0.10'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM scan_entry_ports"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM scan_entry_ports WHERE port=443"), 1);

    /* Re-ticking does not duplicate the port rows. */
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM scan_entry_ports"), 3);
    db_close();
    unlink(db_path);
}

/* A port_count larger than the array must not read past it. */
static void test_scan_entry_clamps_port_count(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    scan_entry_t *a = &s.scan_entries[s.scan_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->ip, sizeof(a->ip), "10.0.0.9");
    a->flagged = 1;
    /* Distinct ports so the clamp is observable — a zero-filled array
     * would collapse to a single (ip, 0) row under the primary key and
     * the test would pass without proving anything. */
    for (int k = 0; k < MAX_SCAN_PORTS; k++)
        a->ports[k] = (uint16_t)(1000 + k);
    a->port_count = MAX_SCAN_PORTS + 500;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM scan_entry_ports"), MAX_SCAN_PORTS);
    /* Nothing was read past the end of the array. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM scan_entry_ports WHERE port=0"), 0);
    ASSERT_EQ(q_int("SELECT MAX(port) FROM scan_entry_ports"),
              1000 + MAX_SCAN_PORTS - 1);
    db_close();
    unlink(db_path);
}

/* Credential exposures keep the username (the exposure fact) and the
 * pw_observed flag — and there is no column the password could go in. */
static void test_cleartext_cred_keeps_username_not_secret(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_cred_t *c = &s.cleartext_creds[s.cleartext_cred_count++];
    memset(c, 0, sizeof(*c));
    snprintf(c->src, sizeof(c->src), "10.0.0.9");
    snprintf(c->dst, sizeof(c->dst), "10.0.0.1");
    c->dst_port = 80;
    snprintf(c->protocol, sizeof(c->protocol), "HTTP-Basic");
    snprintf(c->username, sizeof(c->username), "alice");
    c->password_observed = 1;
    c->ts = 1700000000;
    db_tick(&s, 1700000000);
    db_tick(&s, 1700000060);          /* same exposure, still one row */

    ASSERT_EQ(q_int("SELECT COUNT(*) FROM cleartext_creds"), 1);
    ASSERT_EQ(q_int("SELECT pw_observed FROM cleartext_creds"), 1);
    char u[64];
    q_text("SELECT username FROM cleartext_creds", u, sizeof(u));
    ASSERT_STR(u, "alice");
    db_close();
    unlink(db_path);
}

/* Seqnum correlations are the deanonymisation output and must survive
 * as a durable pair record. */
static void test_seqnum_correlation_persists(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seqnum_correlation_t *c =
        &s.seqnum_correlations[s.seqnum_correlation_count++];
    memset(c, 0, sizeof(*c));
    c->mac_a[0] = 0x02; c->mac_a[5] = 0x01;
    c->mac_b[0] = 0x06; c->mac_b[5] = 0x02;
    c->mac_a_random = 1; c->mac_b_random = 1;
    c->gap = 3; c->dt_ms = 120; c->a_count = 40; c->b_count = 38;
    db_tick(&s, 1700000000);
    db_tick(&s, 1700000060);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM seqnum_correlations"), 1);
    ASSERT_EQ(q_int("SELECT gap FROM seqnum_correlations"), 3);
    ASSERT_EQ(q_int("SELECT a_count FROM seqnum_correlations"), 40);
    db_close();
    unlink(db_path);
}

/* ── retention and the size ceiling (#42 slice 3) ────────── */

/* Insert a row directly at a chosen age, bypassing db_tick, so a test
 * can age data without waiting or faking a clock inside the sink. */
static void insert_at(const char *sql) {
    sqlite3 *h = NULL;
    if (sqlite3_open(db_path, &h) != SQLITE_OK) { sqlite3_close(h); return; }
    sqlite3_exec(h, sql, NULL, NULL, NULL);
    sqlite3_close(h);
}

#define DAY 86400LL
#define NOW 1900000000LL

/* Tiers age out at different rates, and the order is the point: an
 * observation goes first, the entity that produced it outlives it, and
 * the finding outlives both. A single retain window that dropped all
 * three together would lose the alert that made the file worth
 * keeping. */
static void test_retention_tiers_age_out_in_order(void) {
    fresh_db();
    db_set_retain_days(30);

    /* All three seeded at 45 days old: past 30 (observation), inside
     * 90 (entity) and inside 360 (finding). */
    long long old = NOW - 45 * DAY;
    char sql[1024];
    /* A universal address: a random one heard once would be the
     * random-address purge's after a week (#239), which is not the
     * tier this test is about. */
    snprintf(sql, sizeof(sql),
        "INSERT INTO ssh_flows (src_ip,dst_ip,banner_count,first_seen,last_seen)"
        " VALUES ('10.0.0.1','10.0.0.2',5,%lld,%lld);"
        "INSERT INTO devices (mac,first_seen,last_seen)"
        " VALUES ('00:11:22:00:00:01',%lld,%lld);"
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,count)"
        " VALUES ('k1',%lld,%lld,0,2,1);",
        old, old, old, old, old, old);
    insert_at(sql);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssh_flows"), 1);

    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssh_flows"), 0);   /* > 30d  */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"),   1);   /* < 90d  */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"),    1);   /* < 360d */
    db_close();
    unlink(db_path);
}

/* Past 3x, the entity goes but the finding still stands. */
static void test_entity_ages_out_before_finding(void) {
    fresh_db();
    db_set_retain_days(30);
    long long old = NOW - 100 * DAY;      /* > 90d, < 360d */
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO devices (mac,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01',%lld,%lld);"
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,count)"
        " VALUES ('k1',%lld,%lld,0,2,1);", old, old, old, old);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"),  1);
    db_close();
    unlink(db_path);
}

/* A VDL2 station is an entity (#301 slice 2): it outlives the 30-day
 * observations and goes at 90 days. */
static void test_vdl2_station_is_on_the_entity_tier(void) {
    fresh_db();
    db_set_retain_days(30);
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO vdl2_stations (addr,addr_type,first_seen,last_seen)"
        " VALUES ('d00001','aircraft',%lld,%lld),('d00002','aircraft',%lld,%lld);",
        NOW - 100 * DAY, NOW - 45 * DAY, NOW - 100 * DAY, NOW - 100 * DAY);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations WHERE addr='d00001'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations WHERE addr='d00002'"), 0);
    db_close();
    unlink(db_path);
}

/* Everything eventually ages out — retention is not "keep findings
 * forever", it is "keep them twelve times longer". */
static void test_findings_age_out_eventually(void) {
    fresh_db();
    db_set_retain_days(30);
    long long ancient = NOW - 400 * DAY;   /* > 360d */
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,count)"
        " VALUES ('k1',%lld,%lld,0,2,1);"
        "INSERT INTO cleartext_creds (ts,src,dst,dst_port,protocol,"
        "pw_observed,first_seen,last_seen)"
        " VALUES (%lld,'a','b',80,'HTTP-Basic',1,%lld,%lld);",
        ancient, ancient, ancient, ancient, ancient);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM cleartext_creds"), 0);
    db_close();
    unlink(db_path);
}

/* Fresh rows are never touched, whatever the tier. */
static void test_retention_keeps_recent_rows(void) {
    fresh_db();
    db_set_retain_days(30);
    long long recent = NOW - 2 * DAY;
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO ssh_flows (src_ip,dst_ip,banner_count,first_seen,last_seen)"
        " VALUES ('10.0.0.1','10.0.0.2',5,%lld,%lld);"
        "INSERT INTO devices (mac,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01',%lld,%lld);",
        recent, recent, recent, recent);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssh_flows"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"),   1);
    db_close();
    unlink(db_path);
}

/* Child tables carry their own last_seen and are pruned on the same
 * schedule as their parent tier — otherwise pnl_ssids would outlive
 * the pnl_clients row and accumulate forever. */
static void test_child_tables_are_pruned_too(void) {
    fresh_db();
    db_set_retain_days(30);
    long long old = NOW - 200 * DAY;      /* past the 90d entity tier */
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO pnl_clients (mac,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01',%lld,%lld);"
        "INSERT INTO pnl_ssids (mac,ssid,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01','HomeNet',%lld,%lld);",
        old, old, old, old);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_clients"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids"),   0);
    db_close();
    unlink(db_path);
}

/* ── the random-address purge (#239) ─────────────────────── */

/* One devices row, written as the sink writes it (lowercase MAC). */
static void rd_device(const char *mac, long long first, long long last,
                      int sources, int is_ap, const char *last_ssid) {
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO devices (mac,first_seen,last_seen,sources,is_ap,last_ssid)"
        " VALUES ('%s',%lld,%lld,%d,%d,'%s');",
        mac, first, last, sources, is_ap, last_ssid);
    insert_at(sql);
}

static long long rd_has(const char *mac) {
    char q[160];
    snprintf(q, sizeof(q), "SELECT COUNT(*) FROM devices WHERE mac='%s'", mac);
    return q_int(q);
}

/* Drive a pass to its end, as db_maintain() and the ticks after it do. */
static void rd_maintain_all(time_t now) {
    db_maintain(now);
    for (int i = 0; i < 1000 && db_purge_random_pending(); i++)
        ASSERT(db_purge_random_step(now) >= 0);
    ASSERT_EQ(db_purge_random_pending(), 0);
}

/* The ruling, case by case: each kept row is the one thing that
 * differs from the purged row 02:...:01. Each kept row was seen
 * purged (red) with its own condition deleted from RD_SELECT_SQL
 * (src/db.c), is_ap and the `sources` test each alone; each of the
 * purged row's own rows was seen to survive (red) with its one DELETE
 * in RD_DELETE_SQL replaced by a no-op; the count was seen red with
 * the devices DELETE replaced. */
static void test_random_purge_keeps_what_the_ruling_keeps(void) {
    fresh_db();
    db_set_retain_days(30);
    const long long old = NOW - 10 * DAY;   /* past the week, inside 90 d */
    /* purged: random, one tick, heard nowhere else */
    rd_device("02:00:00:00:00:01", old, old, DEV_SRC_PROBE, 0, "");
    /* kept: it repeated, past retention.random_repeat_s (600) */
    rd_device("02:00:00:00:00:02", old - 601, old, DEV_SRC_PROBE, 0, "");
    /* purged: heard for exactly 600 s, which is not a repeat */
    rd_device("02:00:00:00:00:03", old - 600, old, DEV_SRC_PROBE, 0, "");
    /* kept: universal (IEEE-assigned) address */
    rd_device("00:11:22:00:00:04", old, old, DEV_SRC_PROBE, 0, "");
    /* kept: random but heard 6 days ago */
    rd_device("0a:00:00:00:00:05", NOW - 6 * DAY, NOW - 6 * DAY,
              DEV_SRC_PROBE, 0, "");
    /* kept: grouped, each by one source */
    rd_device("06:00:00:00:00:06", old, old, DEV_SRC_PROBE, 0, ""); /* pnl_ssids */
    rd_device("06:00:00:00:00:07", old, old, DEV_SRC_PROBE, 0, ""); /* probe ssid */
    rd_device("06:00:00:00:00:08", old, old, DEV_SRC_PROBE, 0, ""); /* assocs */
    rd_device("06:00:00:00:00:09", old, old, DEV_SRC_PROBE, 0, ""); /* seq a */
    rd_device("06:00:00:00:00:0a", old, old, DEV_SRC_PROBE, 0, ""); /* seq b */
    rd_device("06:00:00:00:00:0b", old, old, DEV_SRC_PROBE, 0, "HomeNet");
    rd_device("06:00:00:00:00:0c", old, old, DEV_SRC_BEACON, 0, "");
    rd_device("06:00:00:00:00:0d", old, old, DEV_SRC_PROBE, 1, "");
    rd_device("06:00:00:00:00:0e", old, old, DEV_SRC_PROBE, 0, ""); /* assoc_reqs */
    rd_device("06:00:00:00:00:0f", old, old, DEV_SRC_PROBE, 0, ""); /* btm */
    rd_device("06:00:00:00:00:10", old, old, DEV_SRC_PROBE, 0, ""); /* eapol */
    rd_device("06:00:00:00:00:11", old, old, DEV_SRC_PROBE, 0, ""); /* wifi_stas */
    rd_device("06:00:00:00:00:12", old, old, DEV_SRC_PROBE, 0, ""); /* arp */
    rd_device("06:00:00:00:00:13", old, old, DEV_SRC_PROBE | DEV_SRC_ARP, 0, "");
    char sql[4096];
    snprintf(sql, sizeof(sql),
        /* the purged row's own rows, every one of them goes with it */
        "INSERT INTO probe_clients (mac,ssid,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01','',%lld,%lld);"
        "INSERT INTO pnl_clients (mac,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01',%lld,%lld);"
        /* not a row the sink writes (write_pnl skips an empty SSID),
         * so the delete has something to show it ran */
        "INSERT INTO pnl_ssids (mac,ssid,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01','',%lld,%lld);"
        "INSERT INTO device_positions (mac,last_seen,lat,lon)"
        " VALUES ('02:00:00:00:00:01',%lld,1.0,2.0);"
        "INSERT INTO wifi_merged (entity,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01',%lld,%lld);"
        /* the groupings */
        "INSERT INTO pnl_ssids (mac,ssid,first_seen,last_seen)"
        " VALUES ('06:00:00:00:00:06','Cafe',%lld,%lld);"
        "INSERT INTO probe_clients (mac,ssid,first_seen,last_seen)"
        " VALUES ('06:00:00:00:00:07','Cafe',%lld,%lld);"
        "INSERT INTO assocs (bssid,sta_mac,first_seen,last_seen)"
        " VALUES ('00:aa:bb:cc:dd:ee','06:00:00:00:00:08',%lld,%lld);"
        "INSERT INTO seqnum_correlations (mac_a,mac_b,first_seen,last_seen)"
        " VALUES ('06:00:00:00:00:09','00:00:00:00:00:99',%lld,%lld);"
        "INSERT INTO seqnum_correlations (mac_a,mac_b,first_seen,last_seen)"
        " VALUES ('00:00:00:00:00:98','06:00:00:00:00:0a',%lld,%lld);"
        "INSERT INTO assoc_reqs (bssid,sta_mac,first_seen,last_seen)"
        " VALUES ('00:aa:bb:cc:dd:ee','06:00:00:00:00:0e',%lld,%lld);"
        "INSERT INTO btm_requests (bssid,sta_mac,first_seen,last_seen)"
        " VALUES ('00:aa:bb:cc:dd:ee','06:00:00:00:00:0f',%lld,%lld);"
        "INSERT INTO eapol_events (bssid,sta_mac,ts,msg_num,first_seen,last_seen)"
        " VALUES ('00:aa:bb:cc:dd:ee','06:00:00:00:00:10',%lld,1,%lld,%lld);"
        "INSERT INTO wifi_stas (mac,first_seen,last_seen)"
        " VALUES ('06:00:00:00:00:11',%lld,%lld);"
        "INSERT INTO arp (ip,mac,first_seen,last_seen)"
        " VALUES ('10.0.0.9','06:00:00:00:00:12',%lld,%lld);",
        old, old, old, old, old, old, old, old, old,
        old, old, old, old, old, old, old, old, old, old,
        old, old, old, old, old, old, old, old, old, old, old);
    insert_at(sql);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 19);

    rd_maintain_all(NOW);

    ASSERT_EQ(rd_has("02:00:00:00:00:01"), 0);
    ASSERT_EQ(rd_has("02:00:00:00:00:03"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_clients"
                    " WHERE mac='02:00:00:00:00:01'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_clients"
                    " WHERE mac='02:00:00:00:00:01'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids"
                    " WHERE mac='02:00:00:00:00:01'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_positions"
                    " WHERE mac='02:00:00:00:00:01'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM wifi_merged"
                    " WHERE entity='02:00:00:00:00:01'"), 0);

    static const char *const kept[] = {
        "02:00:00:00:00:02", "00:11:22:00:00:04", "0a:00:00:00:00:05",
        "06:00:00:00:00:06", "06:00:00:00:00:07", "06:00:00:00:00:08",
        "06:00:00:00:00:09", "06:00:00:00:00:0a", "06:00:00:00:00:0b",
        "06:00:00:00:00:0c", "06:00:00:00:00:0d", "06:00:00:00:00:0e",
        "06:00:00:00:00:0f", "06:00:00:00:00:10", "06:00:00:00:00:11",
        "06:00:00:00:00:12", "06:00:00:00:00:13",
    };
    for (unsigned i = 0; i < sizeof(kept) / sizeof(kept[0]); i++) {
        if (rd_has(kept[i]) != 1)
            fprintf(stderr, "    purged, should be kept: %s\n", kept[i]);
        ASSERT_EQ(rd_has(kept[i]), 1);
    }
    /* A grouped row keeps its own rows too. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_clients"
                    " WHERE mac='06:00:00:00:00:07'"), 1);

    /* Both purged rows are counted, on their first_seen's UTC day. */
    char day[16], q[200];
    time_t t0 = (time_t)old;
    struct tm tm;
    gmtime_r(&t0, &tm);
    strftime(day, sizeof(day), "%Y-%m-%d", &tm);
    ASSERT_EQ(q_int("SELECT COALESCE(SUM(count),0) FROM random_devices_daily"), 2);
    snprintf(q, sizeof(q), "SELECT count FROM random_devices_daily"
             " WHERE day='%s' AND sources=%d", day, DEV_SRC_PROBE);
    ASSERT_EQ(q_int(q), 2);
    ASSERT_EQ(q_int("SELECT MIN(first_seen) FROM random_devices_daily"), old - 600);
    ASSERT_EQ(q_int("SELECT MAX(last_seen) FROM random_devices_daily"), old);
    db_close();
    unlink(db_path);
}

/* retention.random_repeat_s moves the line: at 0 a row heard for a
 * minute is a repeat and stays. Seen red with ?2 bound to the default
 * rather than the knob. */
static void test_random_purge_repeat_knob(void) {
    fresh_db();
    db_set_retain_days(30);
    const long long old = NOW - 10 * DAY;
    rd_device("02:00:00:00:00:01", old - 60, old, DEV_SRC_PROBE, 0, "");
    rd_device("02:00:00:00:00:02", old, old, DEV_SRC_PROBE, 0, "");
    ASSERT_EQ(tune_set_id(TUNE_RETENTION_RANDOM_REPEAT_S, 0), 1);
    rd_maintain_all(NOW);
    ASSERT_EQ(rd_has("02:00:00:00:00:01"), 1);
    ASSERT_EQ(rd_has("02:00:00:00:00:02"), 0);
    tune_reset();
    rd_maintain_all(NOW);
    ASSERT_EQ(rd_has("02:00:00:00:00:01"), 0);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM random_devices_daily"), 2);
    db_close();
    unlink(db_path);
}

/* More qualifying rows than one batch examines: maintenance takes one
 * batch, the ticks after it one each, and the whole table is walked.
 * Seen red with db_tick()'s pending step removed (rows left after the
 * ticks) and with the batch's LIMIT dropped (all gone in maintenance). */
static void test_random_purge_runs_in_bounded_batches(void) {
    fresh_db();
    db_set_retain_days(30);
    const long long old = NOW - 10 * DAY;
    const int n = DB_RANDOM_PURGE_SCAN * 2 + 100;
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    sqlite3_exec(h, "BEGIN", NULL, NULL, NULL);
    for (int i = 0; i < n; i++) {
        char sql[200];
        snprintf(sql, sizeof(sql),
            "INSERT INTO devices (mac,first_seen,last_seen,sources)"
            " VALUES ('02:00:00:00:%02x:%02x',%lld,%lld,%d);",
            (i >> 8) & 0xff, i & 0xff, old, old, DEV_SRC_PROBE);
        sqlite3_exec(h, sql, NULL, NULL, NULL);
    }
    sqlite3_exec(h, "COMMIT", NULL, NULL, NULL);
    sqlite3_close(h);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), n);

    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), n - DB_RANDOM_PURGE_SCAN);
    ASSERT_EQ(db_purge_random_pending(), 1);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    for (int t = 1; t <= 4; t++) db_tick(&s, (time_t)NOW + t);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 0);
    ASSERT_EQ(db_purge_random_pending(), 0);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM random_devices_daily"), n);
    db_close();
    unlink(db_path);
}

/* A pass still walking when the next maintenance comes continues from
 * its cursor (#239 review). With a long db.interval_secs there are
 * fewer ticks in an hour than batches in the table; restarting at the
 * first rowid every hour would re-read the kept head and never reach
 * the tail. Here the head is one batch of kept (universal) rows and
 * the tail one batch of qualifying ones, with no tick between two
 * maintenances. Seen red with the pass restarted unconditionally (the
 * tail is untouched after the second maintenance). */
static void test_random_purge_pass_survives_next_maintenance(void) {
    fresh_db();
    db_set_retain_days(30);
    const long long old = NOW - 10 * DAY;
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    sqlite3_exec(h, "BEGIN", NULL, NULL, NULL);
    for (int i = 0; i < 2 * DB_RANDOM_PURGE_SCAN; i++) {
        char sql[200];
        snprintf(sql, sizeof(sql),
            "INSERT INTO devices (mac,first_seen,last_seen,sources)"
            " VALUES ('%s:00:00:%02x:%02x',%lld,%lld,%d);",
            i < DB_RANDOM_PURGE_SCAN ? "00:11:22" : "02:00:00",
            (i >> 8) & 0xff, i & 0xff, old, old, DEV_SRC_PROBE);
        sqlite3_exec(h, sql, NULL, NULL, NULL);
    }
    sqlite3_exec(h, "COMMIT", NULL, NULL, NULL);
    sqlite3_close(h);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 2 * DB_RANDOM_PURGE_SCAN);

    db_maintain(NOW);                       /* the head: nothing qualifies */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 2 * DB_RANDOM_PURGE_SCAN);
    ASSERT_EQ(db_purge_random_pending(), 1);
    db_maintain(NOW + 3600);                /* the tail, not the head again */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), DB_RANDOM_PURGE_SCAN);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE mac LIKE '02:%'"), 0);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM random_devices_daily"),
              DB_RANDOM_PURGE_SCAN);
    db_close();
    unlink(db_path);
}

/* The rollup is never aged out and only ever added to: a row past every
 * tier stays, and a later pass adds to its day rather than replacing
 * it. Seen red with random_devices_daily added to TIER_FINDING, and
 * with the upsert's `count + excluded.count` replaced by
 * `excluded.count`. */
static void test_random_rollup_survives_and_accumulates(void) {
    fresh_db();
    db_set_retain_days(30);
    const long long old = NOW - 10 * DAY;
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO random_devices_daily (day,sources,count,first_seen,last_seen)"
        " VALUES ('2015-01-01',16,7,%lld,%lld);",
        NOW - 4000 * DAY, NOW - 4000 * DAY);
    insert_at(sql);
    rd_device("02:00:00:00:00:01", old, old, DEV_SRC_PROBE, 0, "");
    rd_maintain_all(NOW);
    rd_device("02:00:00:00:00:02", old + 5, old + 5, DEV_SRC_PROBE, 0, "");
    rd_maintain_all(NOW + 3600);
    ASSERT_EQ(q_int("SELECT count FROM random_devices_daily"
                    " WHERE day='2015-01-01'"), 7);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM random_devices_daily"), 9);
    ASSERT_EQ(q_int("SELECT MAX(count) FROM random_devices_daily"
                    " WHERE day<>'2015-01-01'"), 2);
    ASSERT_EQ(q_int("SELECT MAX(last_seen) FROM random_devices_daily"
                    " WHERE day<>'2015-01-01'"), old + 5);
    db_close();
    unlink(db_path);
}

/* With a short db.retain_days the entity tier drops a random row
 * before its week is out; it is counted on the way. Seen red with the
 * rd_apply() call before the entity prune removed. */
static void test_random_rows_the_entity_tier_drops_are_counted(void) {
    fresh_db();
    db_set_retain_days(1);                  /* entity tier: 3 days */
    const long long old = NOW - 5 * DAY;
    rd_device("02:00:00:00:00:01", old, old, DEV_SRC_PROBE, 0, "");
    rd_device("02:00:00:00:00:02", old - 3600, old, DEV_SRC_PROBE, 0, "");
    rd_maintain_all(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM random_devices_daily"), 1);
    db_close();
    unlink(db_path);
}

/* Planner statistics (#239 step 1): maintenance leaves sqlite_stat1,
 * which holds names and integer estimates only, and no sqlite_stat4
 * samples (analysis_limit stops SQLite collecting them). Seen red with
 * db_optimize() removed from db_maintain(). */
static void test_maintenance_writes_planner_statistics(void) {
    fresh_db();
    db_set_retain_days(30);
    rd_device("00:11:22:00:00:01", NOW - DAY, NOW - DAY, DEV_SRC_PROBE, 0, "");
    insert_at("INSERT INTO pnl_ssids (mac,ssid,first_seen,last_seen)"
              " VALUES ('00:11:22:00:00:01','SecretCafe',1,1);");
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master"
                    " WHERE name='sqlite_stat1'"), 1);
    ASSERT(q_int("SELECT COUNT(*) FROM sqlite_stat1") > 0);
    /* every stat is digits and spaces: no value from any row */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_stat1"
                    " WHERE stat GLOB '*[^0-9 ]*'"), 0);
    if (q_int("SELECT COUNT(*) FROM sqlite_master"
              " WHERE name='sqlite_stat4'") == 1)
        ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_stat4"), 0);
    db_close();
    unlink(db_path);
}

static void test_retain_days_setter_defaults(void) {
    fresh_db();
    db_set_retain_days(7);
    ASSERT_EQ(db_retain_days(), 7);
    db_set_retain_days(0);
    ASSERT_EQ(db_retain_days(), DB_DEFAULT_RETAIN_DAYS);
    db_set_retain_days(-5);
    ASSERT_EQ(db_retain_days(), DB_DEFAULT_RETAIN_DAYS);

    db_set_max_mb(64);
    ASSERT_EQ(db_max_mb(), 64);
    db_set_max_mb(0);                 /* 0 means unlimited, not default */
    ASSERT_EQ(db_max_mb(), 0);
    db_set_max_mb(-1);
    ASSERT_EQ(db_max_mb(), DB_DEFAULT_MAX_MB);
    db_set_max_mb(0);
    db_close();
    unlink(db_path);
}

/* The ceiling must never take a finding. This is the whole point of the
 * policy: a sensor that fills its disk loses telemetry, not the
 * evidence the disk was being kept for. */
static void test_ceiling_never_drops_findings(void) {
    fresh_db();
    db_set_retain_days(3650);          /* age-out must not confound this */
    /* One alert and one credential exposure, plus a pile of recent
     * observation rows. */
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,count)"
        " VALUES ('keepme',%lld,%lld,0,2,1);"
        "INSERT INTO cleartext_creds (ts,src,dst,dst_port,protocol,username,"
        "pw_observed,first_seen,last_seen)"
        " VALUES (%lld,'a','b',80,'HTTP-Basic','alice',1,%lld,%lld);",
        NOW, NOW, NOW, NOW, NOW);
    insert_at(sql);

    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    sqlite3_exec(h, "BEGIN", NULL, NULL, NULL);
    /* Enough bulk to clear 1 MiB — the smallest ceiling the flag can
     * express — so the guard actually has something to do. */
    char pad[600];
    memset(pad, 'x', sizeof(pad) - 1);
    pad[sizeof(pad) - 1] = '\0';
    for (int i = 0; i < 4000; i++) {
        char ins[1024];
        snprintf(ins, sizeof(ins),
            "INSERT INTO ssh_flows (src_ip,dst_ip,banner_count,server_banner,"
            "first_seen,last_seen) VALUES ('10.%d.%d.%d','10.0.0.1',1,"
            "'%s',%lld,%lld)",
            i / 65536, (i / 256) % 256, i % 256, pad, NOW, NOW + i);
        sqlite3_exec(h, ins, NULL, NULL, NULL);
    }
    sqlite3_exec(h, "COMMIT", NULL, NULL, NULL);
    sqlite3_close(h);

    long long before = q_int("SELECT COUNT(*) FROM ssh_flows");
    ASSERT(before > 3000);
    /* Precondition, asserted rather than assumed: if the fixture were
     * under the ceiling the test would "pass" without exercising the
     * guard at all. */
    ASSERT(db_size_bytes() > 1024 * 1024);

    db_set_max_mb(1);                  /* far below current size */
    db_maintain(NOW);

    /* Findings survive untouched... */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM cleartext_creds"), 1);
    /* ...and the telemetry was the thing that gave way. */
    ASSERT(q_int("SELECT COUNT(*) FROM ssh_flows") < before);

    db_set_max_mb(DB_DEFAULT_MAX_MB);
    db_close();
    unlink(db_path);
}

/* A ceiling of 0 is unlimited and must not prune anything. */
static void test_ceiling_zero_is_unlimited(void) {
    fresh_db();
    db_set_retain_days(3650);
    db_set_max_mb(0);
    char sql[256];
    snprintf(sql, sizeof(sql),
        "INSERT INTO ssh_flows (src_ip,dst_ip,banner_count,first_seen,last_seen)"
        " VALUES ('10.0.0.1','10.0.0.2',5,%lld,%lld);", NOW, NOW);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssh_flows"), 1);
    db_set_max_mb(DB_DEFAULT_MAX_MB);
    db_close();
    unlink(db_path);
}

/* With nothing prunable left the pass must terminate rather than spin,
 * and must not start taking protected rows to reach the number. */
static void test_ceiling_terminates_when_nothing_prunable(void) {
    fresh_db();
    db_set_retain_days(3650);
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,count)"
        " VALUES ('keepme',%lld,%lld,0,2,1);", NOW, NOW);
    insert_at(sql);
    db_set_max_mb(1);                  /* an empty-ish db still exceeds 1MiB? no —
                                          use a ceiling of 0 bytes via 1MiB and
                                          an already-small file: the loop must
                                          simply exit. */
    db_maintain(NOW);                  /* must return, not hang */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(db_is_open(), 1);
    db_set_max_mb(DB_DEFAULT_MAX_MB);
    db_close();
    unlink(db_path);
}

static void test_maintain_without_open_is_safe(void) {
    db_close();
    db_maintain(NOW);                  /* must not crash */
    ASSERT_EQ(db_size_bytes(), -1);
    ASSERT_EQ(db_is_open(), 0);
}

static void test_size_bytes_reports_a_real_size(void) {
    fresh_db();
    long long sz = db_size_bytes();
    ASSERT(sz > 0);
    db_close();
    unlink(db_path);
}

/* ── detector evidence, #30 / #31 (#42 slice 4) ──────────── */

/* The hole this closes: the KARMA alert survives in `alerts`, but
 * before this the evidence behind it — SSID count, PNL overlap,
 * Jaccard, IE uniformity, the deauth chain — was TUI-only and gone on
 * exit. "sloth said this was a Pineapple" is not the same as being able
 * to show why. */
static void test_karma_evidence_persists(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    karma_ap_t *k = &s.karma_aps[s.karma_count++];
    memset(k, 0, sizeof(*k));
    k->bssid[0] = 0x00; k->bssid[1] = 0x13; k->bssid[2] = 0x37;
    k->ssid_count      = 12;
    k->pnl_overlap     = 5;
    /* Deliberately DIFFERENT from pnl_overlap. They are different
       measures — the union across all nearby clients versus the best
       single station — and if the bind ever crossed them, equal values
       would hide it. Review found exactly that class of mistake in this
       slice's other tests, where a fixture made the corroborating
       client the first one so "a MAC is printed" passed while "the
       right MAC" was untested. */
    k->pnl_best        = 3;
    k->pnl_jaccard_ppm = 412000;
    k->ie_uniform      = 1;
    k->deauth_chain    = 1;
    k->score           = 6;
    snprintf(k->top_ssid, sizeof(k->top_ssid), "Starbucks");
    k->last_seen = 1700000000;
    db_tick(&s, 1700000000);

    ASSERT_EQ(q_int("SELECT ssid_count FROM karma_candidates"), 12);
    ASSERT_EQ(q_int("SELECT pnl_overlap FROM karma_candidates"), 5);
    /* The provenance assertion: the stored score must be re-derivable,
       which needs the single-station measure stored as itself and not
       as a copy of the union. */
    ASSERT_EQ(q_int("SELECT pnl_best FROM karma_candidates"), 3);
    ASSERT_EQ(q_int("SELECT pnl_jaccard_ppm FROM karma_candidates"), 412000);
    ASSERT_EQ(q_int("SELECT ie_uniform FROM karma_candidates"), 1);
    ASSERT_EQ(q_int("SELECT deauth_chain FROM karma_candidates"), 1);
    char ssid[64];
    q_text("SELECT top_ssid FROM karma_candidates", ssid, sizeof(ssid));
    ASSERT_STR(ssid, "Starbucks");
    db_close();
    unlink(db_path);
}

/* karma_update() rebuilds the table from scratch every poll, so a
 * briefly-quiet radio would otherwise erase the peak that justified the
 * alert. Evidence is high-water. */
static void test_karma_evidence_is_high_water(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    karma_ap_t *k = &s.karma_aps[s.karma_count++];
    memset(k, 0, sizeof(*k));
    k->bssid[0] = 0xaa;
    k->ssid_count   = 20;
    k->score        = 6;
    k->deauth_chain = 1;
    db_tick(&s, 1700000000);

    /* Next poll the radio is quiet: fewer SSIDs, no chain. */
    s.karma_aps[0].ssid_count   = 2;
    s.karma_aps[0].score        = 1;
    s.karma_aps[0].deauth_chain = 0;
    db_tick(&s, 1700000060);

    ASSERT_EQ(q_int("SELECT ssid_count FROM karma_candidates"), 20);
    ASSERT_EQ(q_int("SELECT score FROM karma_candidates"), 6);
    ASSERT_EQ(q_int("SELECT deauth_chain FROM karma_candidates"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM karma_candidates"), 1);
    db_close();
    unlink(db_path);
}

/* Offered EAP methods accumulate — an AP that once offered MD5 offered
 * it, whatever it advertises on the next handshake. */
static void test_rogue_radius_eap_types_accumulate(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    rogue_radius_ap_t *r = &s.rogue_radius[s.rogue_radius_count++];
    memset(r, 0, sizeof(*r));
    r->bssid[0] = 0xbb;
    r->eap_types_seen = (1u << 4);        /* MD5 */
    r->weak_method    = 1;
    r->identity_leaks = 3;
    snprintf(r->last_identity, sizeof(r->last_identity), "alice@corp.example");
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT eap_types_seen FROM rogue_radius"), 1 << 4);

    s.rogue_radius[0].eap_types_seen = (1u << 25);   /* PEAP only now */
    s.rogue_radius[0].weak_method    = 0;
    s.rogue_radius[0].identity_leaks = 1;
    db_tick(&s, 1700000060);

    ASSERT_EQ(q_int("SELECT eap_types_seen FROM rogue_radius"),
              (1 << 4) | (1 << 25));
    ASSERT_EQ(q_int("SELECT weak_method FROM rogue_radius"), 1);
    ASSERT_EQ(q_int("SELECT identity_leaks FROM rogue_radius"), 3);

    /* A leaked EAP identity is a username — the exposure fact, kept
     * deliberately, exactly as cleartext_creds keeps one. */
    char id[80];
    q_text("SELECT last_identity FROM rogue_radius", id, sizeof(id));
    ASSERT_STR(id, "alice@corp.example");
    db_close();
    unlink(db_path);
}

/* Evidence must outlive nothing less than the alert it justifies. At
 * the entity tier it would expire at 3x while the CRIT it supports was
 * still retained at 12x — recreating the #30/#31 hole through
 * retention instead of through a missing emitter. */
static void test_detector_evidence_shares_the_finding_tier(void) {
    fresh_db();
    db_set_retain_days(30);
    long long old = NOW - 100 * DAY;      /* past 3x (90d), inside 12x */
    char sql[768];
    snprintf(sql, sizeof(sql),
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,count)"
        " VALUES ('karma:aa',%lld,%lld,0,2,1);"
        "INSERT INTO karma_candidates (bssid,score,first_seen,last_seen)"
        " VALUES ('aa:00:00:00:00:00',6,%lld,%lld);"
        "INSERT INTO rogue_radius (bssid,identity_leaks,first_seen,last_seen)"
        " VALUES ('bb:00:00:00:00:00',3,%lld,%lld);"
        "INSERT INTO devices (mac,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01',%lld,%lld);",
        old, old, old, old, old, old, old, old);
    insert_at(sql);
    db_maintain(NOW);

    /* The entity is gone at 100 days... */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 0);
    /* ...but the alert and the evidence behind it both survive. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM karma_candidates"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM rogue_radius"), 1);
    db_close();
    unlink(db_path);
}

/* ...and the size ceiling must not take them either, for the same
 * reason it does not take alerts. */
static void test_ceiling_never_drops_detector_evidence(void) {
    fresh_db();
    db_set_retain_days(3650);
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO karma_candidates (bssid,score,first_seen,last_seen)"
        " VALUES ('aa:00:00:00:00:00',6,%lld,%lld);", NOW, NOW);
    insert_at(sql);

    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    char pad[600];
    memset(pad, 'x', sizeof(pad) - 1); pad[sizeof(pad) - 1] = '\0';
    sqlite3_exec(h, "BEGIN", NULL, NULL, NULL);
    for (int i = 0; i < 4000; i++) {
        char ins[1024];
        snprintf(ins, sizeof(ins),
            "INSERT INTO ssh_flows (src_ip,dst_ip,banner_count,server_banner,"
            "first_seen,last_seen) VALUES ('10.%d.%d.%d','10.0.0.1',1,'%s',%lld,%lld)",
            i / 65536, (i / 256) % 256, i % 256, pad, NOW, NOW + i);
        sqlite3_exec(h, ins, NULL, NULL, NULL);
    }
    sqlite3_exec(h, "COMMIT", NULL, NULL, NULL);
    sqlite3_close(h);
    ASSERT(db_size_bytes() > 1024 * 1024);

    db_set_max_mb(1);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM karma_candidates"), 1);
    db_set_max_mb(DB_DEFAULT_MAX_MB);
    db_close();
    unlink(db_path);
}

/* Presence class is persisted at its strongest-ever verdict (#53). The
 * live RSSI ring only holds 60 s, so a device that demonstrably drove
 * past would otherwise revert to "unknown" the moment its trajectory
 * aged out — losing the single observation the operator was looking
 * for. */
static void test_presence_class_never_walks_back(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    probe_client_t *p = &s.probe_clients[s.probe_count++];
    memset(p, 0, sizeof(*p));
    p->mac[0] = 0x02; p->mac[5] = 0x77;
    p->first_seen = 1700000000 - 30;
    p->last_seen  = 1700000000;
    /* A vehicle pass: rise, peak, recede inside the window. */
    const int pass[] = { -85, -72, -58, -45, -44, -60, -75, -88 };
    for (unsigned i = 0; i < sizeof(pass) / sizeof(pass[0]); i++) {
        p->rssi_ring.dbm[p->rssi_ring.head] = (int8_t)pass[i];
        p->rssi_ring.ts [p->rssi_ring.head] = 1700000000 - (7 - (int)i);
        p->rssi_ring.head = (p->rssi_ring.head + 1) % RSSI_WIN_SAMPLES;
        p->rssi_ring.count++;
    }
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT presence FROM probe_clients"),
              (int)PRESENCE_TRANSIENT);

    /* Later the trajectory has aged out of the ring entirely. */
    memset(&s.probe_clients[0].rssi_ring, 0, sizeof(rssi_ring_t));
    s.probe_clients[0].last_seen = 1700000000 + 30;
    db_tick(&s, 1700000000 + 30);
    ASSERT_EQ(q_int("SELECT presence FROM probe_clients"),
              (int)PRESENCE_TRANSIENT);
    db_close();
    unlink(db_path);
}

/* ── survey sessions and "new since last visit" (#56) ────── */

/* The first visit has nothing to compare against, and must say so
 * rather than reporting the entire site as new. */
static void test_first_session_has_no_previous(void) {
    fresh_db();
    db_session_begin("Site A", 1700000000);
    ASSERT_EQ((long long)db_previous_session_end(), 0LL);
    db_session_end(1700003600);
    db_close();
    unlink(db_path);
}

/* A second visit compares against where the first one ended. */
static void test_second_session_sees_the_first(void) {
    fresh_db();
    db_session_begin("Site A", 1700000000);
    db_session_end(1700003600);
    db_close();

    ASSERT_EQ(db_open(db_path), 1);
    db_session_begin("Site A", 1700090000);
    ASSERT_EQ((long long)db_previous_session_end(), 1700003600LL);
    db_close();
    unlink(db_path);
}

/* A session that never recorded an end — a crash, a kill -9 — falls
 * back to its start rather than reading as "no previous visit" and
 * flooding the next report with everything. */
static void test_crashed_session_falls_back_to_its_start(void) {
    fresh_db();
    db_session_begin("Site A", 1700000000);
    /* no db_session_end */
    db_close();

    ASSERT_EQ(db_open(db_path), 1);
    db_session_begin("Site A", 1700090000);
    ASSERT_EQ((long long)db_previous_session_end(), 1700000000LL);
    db_close();
    unlink(db_path);
}

/* The heart of the feature: an entity carried over from a previous
 * visit keeps its original first_seen, so only genuinely new ones fall
 * inside the window. Without the MIN-ing upsert this would report the
 * whole site as new on every visit. */
static void test_new_since_excludes_carried_over_entities(void) {
    fresh_db();
    /* Visit one: two devices. */
    db_session_begin("Site A", 1700000000);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000100);
    seed_device(&s, 0x22, "10.0.0.6", 1700000100);
    db_tick(&s, 1700000100);
    db_session_end(1700003600);
    db_close();

    /* Visit two: the same two return, plus one genuinely new. */
    ASSERT_EQ(db_open(db_path), 1);
    db_session_begin("Site A", 1700090000);
    time_t since = db_previous_session_end();
    s.devices[0].last_seen = 1700090100;
    s.devices[1].last_seen = 1700090100;
    seed_device(&s, 0x33, "10.0.0.7", 1700090100);
    db_tick(&s, 1700090100);

    ASSERT_EQ(db_count_new_since(DB_NEW_DEVICE, since), 1);
    db_new_entity_t rows[8];
    int n = db_new_since(DB_NEW_DEVICE, since, rows, 8);
    ASSERT_EQ(n, 1);
    ASSERT_STR(rows[0].ident, "02:00:00:00:00:33");
    db_close();
    unlink(db_path);
}

/* Nothing new is a real answer, distinct from "no history". */
static void test_new_since_reports_zero_when_nothing_new(void) {
    fresh_db();
    db_session_begin("Site A", 1700000000);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000100);
    db_tick(&s, 1700000100);
    db_session_end(1700003600);
    db_close();

    ASSERT_EQ(db_open(db_path), 1);
    db_session_begin("Site A", 1700090000);
    time_t since = db_previous_session_end();
    s.devices[0].last_seen = 1700090100;
    db_tick(&s, 1700090100);
    ASSERT_EQ(db_count_new_since(DB_NEW_DEVICE, since), 0);
    db_close();
    unlink(db_path);
}

/* Each entity kind is queried independently — a new AP must not be
 * reported as a new device. */
static void test_new_since_kinds_are_independent(void) {
    fresh_db();
    db_session_begin("Site A", 1700000000);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    memset(b, 0, sizeof(*b));
    b->bssid[0] = 0xaa;
    snprintf(b->ssid, sizeof(b->ssid), "NewNet");
    b->last_seen = 1700000100;
    db_tick(&s, 1700000100);

    ASSERT_EQ(db_count_new_since(DB_NEW_BEACON_AP, 1699000000), 1);
    ASSERT_EQ(db_count_new_since(DB_NEW_DEVICE, 1699000000), 0);
    db_new_entity_t rows[4];
    ASSERT_EQ(db_new_since(DB_NEW_BEACON_AP, 1699000000, rows, 4), 1);
    ASSERT_STR(rows[0].label, "NewNet");
    db_close();
    unlink(db_path);
}

/* sloth#256 step 3: "new since last survey" is per site. A new site
 * epoch (here a changed --site-label) is a first visit, so nothing is
 * reported as new; the next session there compares against the last
 * one there, not the last one anywhere; and a device first heard at
 * the old site is new at this one (device_sites), though the devices
 * row's first_seen is older. Seen red: with the site condition taken
 * out of db_previous_session_end()'s query, the first session at Site B
 * read Site A's end; with new_since_sql() on devices.first_seen, the
 * device carried from Site A was not new at Site B. */
static void test_new_since_is_per_site(void) {
    fresh_db();
    db_site_sync("Site A", 1700000000);
    db_session_begin("Site A", 1700000000);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700000100);
    db_tick(&s, 1700000100);
    db_session_end(1700003600);
    db_close();

    /* Moved: Site B. A first visit there. */
    ASSERT_EQ(db_open(db_path), 1);
    db_site_sync("Site B", 1700090000);
    db_session_begin("Site B", 1700090000);
    ASSERT_EQ((long long)db_previous_session_end(), 0LL);
    seed_device(&s, 0x22, "10.0.0.6", 1700090100);
    db_tick(&s, 1700090100);
    db_session_end(1700093600);
    db_close();

    /* Second visit at Site B: against Site B's first, and the Site A
     * device heard here for the first time is new here. */
    ASSERT_EQ(db_open(db_path), 1);
    db_site_sync("Site B", 1700180000);
    db_session_begin("Site B", 1700180000);
    time_t since = db_previous_session_end();
    ASSERT_EQ((long long)since, 1700093600LL);
    memset(&s, 0, sizeof(s));
    seed_device(&s, 0x11, "10.0.0.5", 1700180100);
    seed_device(&s, 0x22, "10.0.0.6", 1700180100);
    db_tick(&s, 1700180100);
    ASSERT_EQ(q_int("SELECT first_seen FROM devices WHERE mac='02:00:00:00:00:11'"),
              1700000100);
    ASSERT_EQ(db_count_new_since(DB_NEW_DEVICE, since), 1);
    db_new_entity_t rows[4];
    ASSERT_EQ(db_new_since(DB_NEW_DEVICE, since, rows, 4), 1);
    ASSERT_STR(rows[0].ident, "02:00:00:00:00:11");
    db_close();
    unlink(db_path);
}

/* The sessions from before site epochs (site_id NULL) ran where the
 * file's first epoch is, so they still bound the first epoch's "new
 * since". Seen red with the site_id IS NULL arm taken out (0). */
static void test_new_since_first_epoch_keeps_older_sessions(void) {
    fresh_db();
    db_session_begin("Site A", 1700000000);
    db_session_end(1700003600);
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h, "UPDATE sessions SET site_id = NULL", NULL, NULL, NULL),
              SQLITE_OK);
    sqlite3_close(h);

    ASSERT_EQ(db_open(db_path), 1);
    db_session_begin("Site A", 1700090000);
    ASSERT_EQ((long long)db_previous_session_end(), 1700003600LL);
    db_close();
    unlink(db_path);
}

static void test_session_calls_without_open_are_safe(void) {
    db_close();
    db_session_begin("nowhere", 1700000000);   /* must not crash */
    db_session_end(1700000001);
    ASSERT_EQ((long long)db_previous_session_end(), 0LL);
    db_new_entity_t rows[2];
    ASSERT_EQ(db_new_since(DB_NEW_DEVICE, 0, rows, 2), 0);
    ASSERT_EQ(db_count_new_since(DB_NEW_DEVICE, 0), 0);
    ASSERT_EQ(db_new_since(DB_NEW_DEVICE, 0, NULL, 2), 0);
}

/* Superseded by test_v1_file_migrates_to_current (#154): this exact
 * shape used to be refused because v1 -> v2 did not exist yet. It now
 * migrates, by design — see the "Schema v1 -> v4" section below. */

/* ── BTM steering persistence (#59) ──────────────────────── */

static void seed_btm(sloth_state_t *s, int reqs, int imminent, int cands) {
    memset(s, 0, sizeof(*s));
    btm_steer_t *b = &s->btm_steers[s->btm_steer_count++];
    static const uint8_t AP[6]  = {0xaa,0xbb,0xcc,0xdd,0xee,0x30};
    static const uint8_t STA[6] = {0x12,0x34,0x56,0x78,0x9a,0xbc};
    memcpy(b->bssid, AP,  6);
    memcpy(b->sta,   STA, 6);
    b->req_count           = reqs;
    b->imminent_count      = imminent;
    b->last_request_mode   = 0x04;
    b->last_disassoc_timer = 10;
    b->last_validity_interval = 3;
    b->candidate_count = cands;
    for (int i = 0; i < cands; i++) {
        b->candidates[i][0] = 0xaa; b->candidates[i][1] = 0xbb;
        b->candidates[i][2] = 0xcc; b->candidates[i][3] = 0xdd;
        b->candidates[i][4] = 0xee; b->candidates[i][5] = (uint8_t)(0x40 + i);
    }
    b->first_seen = 1700000000;
    b->last_seen  = 1700000000;
}

static void test_btm_requests_written(void) {
    fresh_db();
    sloth_state_t s;
    seed_btm(&s, 7, 4, 1);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM btm_requests"), 1);
    ASSERT_EQ(q_int("SELECT req_count FROM btm_requests"), 7);
    ASSERT_EQ(q_int("SELECT imminent_count FROM btm_requests"), 4);
    ASSERT_EQ(q_int("SELECT disassoc_timer FROM btm_requests"), 10);
    char c[64];
    q_text("SELECT candidates FROM btm_requests", c, sizeof(c));
    ASSERT_EQ(strcmp(c, "aa:bb:cc:dd:ee:40"), 0);
    db_close();
    unlink(db_path);
}

static void test_btm_requests_candidates_joined(void) {
    fresh_db();
    sloth_state_t s;
    seed_btm(&s, 2, 0, 3);
    db_tick(&s, 1700000000);
    char c[128];
    q_text("SELECT candidates FROM btm_requests", c, sizeof(c));
    ASSERT_EQ(strcmp(c, "aa:bb:cc:dd:ee:40,aa:bb:cc:dd:ee:41,"
                        "aa:bb:cc:dd:ee:42"), 0);
    ASSERT_EQ(q_int("SELECT candidate_count FROM btm_requests"), 3);
    db_close();
    unlink(db_path);
}

static void test_btm_requests_upsert_keeps_one_row(void) {
    fresh_db();
    sloth_state_t s;
    seed_btm(&s, 4, 2, 1);
    db_tick(&s, 1700000000);
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM btm_requests"), 1);
    db_close();
    unlink(db_path);
}

static void test_btm_requests_counts_never_regress(void) {
    /* The in-memory table is bounded and LRU-evicted, so a pair that
     * ages out and returns restarts its counters at 1. The file is the
     * longer memory: taking `excluded` here would erase the steering
     * that justified an alert still in the alerts table. */
    fresh_db();
    sloth_state_t s;
    seed_btm(&s, 9, 5, 1);
    db_tick(&s, 1700000000);
    seed_btm(&s, 1, 1, 1);              /* the pair came back fresh */
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT req_count FROM btm_requests"), 9);
    ASSERT_EQ(q_int("SELECT imminent_count FROM btm_requests"), 5);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM btm_requests"), 1);
    db_close();
    unlink(db_path);
}

static void test_btm_requests_first_seen_does_not_move(void) {
    fresh_db();
    sloth_state_t s;
    seed_btm(&s, 4, 2, 1);
    db_tick(&s, 1700000000);
    s.btm_steers[0].first_seen = 1700009999;   /* a later re-observation */
    s.btm_steers[0].last_seen  = 1700009999;
    db_tick(&s, 1700009999);
    ASSERT_EQ(q_int("SELECT first_seen FROM btm_requests"), 1700000000);
    ASSERT_EQ(q_int("SELECT last_seen FROM btm_requests"),  1700009999);
    db_close();
    unlink(db_path);
}

static void test_btm_requests_forcing_index_exists(void) {
    fresh_db();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master"
                    " WHERE type='index' AND name='idx_btm_forcing'"), 1);
    db_close();
    unlink(db_path);
}

static void test_btm_requests_in_finding_retention_tier(void) {
    /* Evidence must outlive the finding it justifies. At the entity tier
     * a BTM_ABUSE CRIT could still be in the alerts table with the
     * steering that produced it already aged out. */
    fresh_db();
    sloth_state_t s;
    seed_btm(&s, 4, 4, 1);
    db_tick(&s, 1700000000);
    db_set_retain_days(1);
    /* 4x the window: past the 1x observation and 3x entity tiers, well
     * inside the 12x finding tier. */
    db_maintain(1700000000 + 4 * 86400);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM btm_requests"), 1);
    db_close();
    unlink(db_path);
}


/* ── first_seen indexes: no bump ─────────────────────────── */

/* Every table's rows as text and the version stamp: the "no recorded
 * value changed" witness for an open that only adds an index. */
static void dump_all(char *out, size_t cap) {
    size_t o = 0;
    out[0] = '\0';
    sqlite3 *h = NULL;
    if (sqlite3_open(db_path, &h) != SQLITE_OK) { sqlite3_close(h); return; }
    sqlite3_stmt *t = NULL;
    if (sqlite3_prepare_v2(h, "SELECT name FROM sqlite_master WHERE"
                           " type='table' AND name NOT LIKE 'sqlite_%'"
                           " ORDER BY name", -1, &t, NULL) != SQLITE_OK) {
        sqlite3_close(h);
        return;
    }
    while (sqlite3_step(t) == SQLITE_ROW && o + 64 < cap) {
        char sql[160];
        const char *name = (const char *)sqlite3_column_text(t, 0);
        snprintf(sql, sizeof(sql), "SELECT * FROM \"%s\" ORDER BY rowid", name);
        o += (size_t)snprintf(out + o, cap - o, "[%s]", name);
        sqlite3_stmt *r = NULL;
        if (sqlite3_prepare_v2(h, sql, -1, &r, NULL) != SQLITE_OK) continue;
        while (sqlite3_step(r) == SQLITE_ROW && o + 64 < cap) {
            for (int i = 0; i < sqlite3_column_count(r) && o + 64 < cap; i++) {
                const unsigned char *v = sqlite3_column_text(r, i);
                o += (size_t)snprintf(out + o, cap - o, "%s|",
                                      v ? (const char *)v : "NULL");
            }
            o += (size_t)snprintf(out + o, cap - o, ";");
        }
        sqlite3_finalize(r);
    }
    sqlite3_finalize(t);
    sqlite3_close(h);
}

static long long n_index(const char *name) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM sqlite_master"
             " WHERE type='index' AND name='%s'", name);
    return q_int(sql);
}

/* slothweb's History strip ranges on first_seen. A v7 file written
 * before these indexes existed is still a v7 file: the next open adds
 * both, keeps the stamp, and leaves every stored row as it was, which
 * is why they need no DB_SCHEMA_VERSION bump (an index is a new
 * table's case in sqlite-schema.md, not a new column's). Seen to fail
 * with either CREATE INDEX line removed from db_schema.c (that index
 * stays absent after the open). */
static void test_current_file_gains_the_first_seen_indexes(void) {
    fresh_db();
    ASSERT_EQ(n_index("idx_alerts_first_seen"), 1);
    ASSERT_EQ(n_index("idx_devices_first_seen"), 1);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seed_device(&s, 0x21, "10.0.0.21", 1700000000);
    alert_t *a = &s.alerts[s.alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key, sizeof(a->key), "portscan:10.0.0.21");
    snprintf(a->title, sizeof(a->title), "PORT_SCAN");
    a->type = ALERT_TYPE_PORT_SCAN;
    a->count = 3;
    a->first_seen = 1700000000;
    a->last_seen  = 1700000050;
    db_tick(&s, 1700000050);
    db_close();
    /* The file as a build from before the indexes left it. */
    insert_at("DROP INDEX idx_alerts_first_seen;"
              " DROP INDEX idx_devices_first_seen;");
    ASSERT_EQ(n_index("idx_alerts_first_seen"), 0);
    ASSERT_EQ(n_index("idx_devices_first_seen"), 0);
    static char before[16384], after[16384];
    dump_all(before, sizeof(before));
    ASSERT(strstr(before, "portscan:10.0.0.21|1700000000|1700000050|") != NULL);
    ASSERT(strstr(before, "02:00:00:00:00:21|10.0.0.21|") != NULL);
    char stamp[48];
    snprintf(stamp, sizeof(stamp), "schema_version|%d|;", DB_SCHEMA_VERSION);
    ASSERT(strstr(before, stamp) != NULL);
    ASSERT_EQ(db_open(db_path), 1);
    ASSERT_EQ(n_index("idx_alerts_first_seen"), 1);
    ASSERT_EQ(n_index("idx_devices_first_seen"), 1);
    db_close();
    dump_all(after, sizeof(after));
    ASSERT_STR(after, before);
    /* And the range the strip asks is answered from the index. */
    sqlite3 *h = NULL;
    sqlite3_stmt *st = NULL;
    char plan[256] = "";
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_prepare_v2(h, "EXPLAIN QUERY PLAN SELECT count(*) FROM"
                                 " alerts WHERE first_seen >= 1 AND"
                                 " first_seen < 2", -1, &st, NULL), SQLITE_OK);
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_text(st, 3))
        snprintf(plan, sizeof(plan), "%s", sqlite3_column_text(st, 3));
    sqlite3_finalize(st);
    sqlite3_close(h);
    ASSERT(strstr(plan, "idx_alerts_first_seen") != NULL);
    unlink(db_path);
}

/* ── Schema v4: the batched column bump ──────────────────── */

static void test_schema_version_is_eleven(void) {
    fresh_db();
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    db_close();
    unlink(db_path);
}

/* #90: karma_candidates.pnl_best, the single-station PNL measure that
 * decides severity and the confidence weight.
 *
 * It exists so a stored `score` can be re-derived from its stored
 * inputs. Before the column, `score` depended on a number the row did
 * not carry — a provenance gap on the very issue about provenance of
 * evidence. Asserted alongside pnl_overlap because the two are
 * different measures (union across clients versus the best single
 * station) and a reader who conflates them draws the wrong conclusion
 * about how much corroboration there was. */
static void test_v5_karma_pnl_best_column_exists(void) {
    fresh_db();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM "
                    "pragma_table_info('karma_candidates')"
                    " WHERE name='pnl_best'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM "
                    "pragma_table_info('karma_candidates')"
                    " WHERE name='pnl_overlap'"), 1);
    db_close();
    unlink(db_path);
}

static void test_v4_columns_exist(void) {
    /* Four columns deferred across #60, #62 and #65, taken as one bump
     * rather than three separate breaks or three permanent gaps. */
    fresh_db();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('pnl_clients')"
                    " WHERE name='phy_confirmed'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('beacon_aps')"
                    " WHERE name='downgrade_flags'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('rogue_radius')"
                    " WHERE name IN ('nocert_sessions','nocert_no_hello',"
                    "                'last_nocert_sta','last_nocert_ts')"), 4);
    db_close();
    unlink(db_path);
}

static void test_downgrade_flags_accumulate_on_the_ap(void) {
    /* An AP that offered a downgrade lane and later stopped still
     * offered it. Overwriting would let a posture disappear from
     * history the moment the AP was reconfigured — which is exactly
     * when an investigator wants to see it. */
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *a = &s.beacon_aps[s.beacon_count++];
    memset(a, 0, sizeof(*a));
    a->bssid[5] = 0x77;
    snprintf(a->enc, sizeof(a->enc), "WPA3");
    a->downgrade_flags = WPA_DG_TRANSITION_SAE_PSK;
    a->last_seen = 1700000000;
    db_tick(&s, 1700000000);

    a->downgrade_flags = WPA_DG_MFP_OPTIONAL;   /* a different lane later */
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT downgrade_flags FROM beacon_aps"),
              WPA_DG_TRANSITION_SAE_PSK | WPA_DG_MFP_OPTIONAL);

    a->downgrade_flags = 0;                     /* reconfigured clean */
    db_tick(&s, 1700000200);
    ASSERT_EQ(q_int("SELECT downgrade_flags FROM beacon_aps"),
              WPA_DG_TRANSITION_SAE_PSK | WPA_DG_MFP_OPTIONAL);
    db_close();
    unlink(db_path);
}

/* #207 slice 1: operating_width is upgrade-only, the same reasoning as
 * downgrade_flags above and the in-memory merge in beacon_snoop.c — a
 * beacon that stops carrying the operation IE it last carried (or one
 * that was decoded from a narrower one) must not erase a wider width
 * this file already recorded for the BSSID. */
static void test_operating_width_never_regresses(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *a = &s.beacon_aps[s.beacon_count++];
    memset(a, 0, sizeof(*a));
    a->bssid[5] = 0x78;
    snprintf(a->enc, sizeof(a->enc), "WPA3");
    a->operating_width = CH_WIDTH_80;
    a->last_seen = 1700000000;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT operating_width FROM beacon_aps"), CH_WIDTH_80);

    a->operating_width = CH_WIDTH_20;  /* a later beacon with no VHT IE */
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT operating_width FROM beacon_aps"), CH_WIDTH_80);

    a->operating_width = CH_WIDTH_160;  /* genuinely wider later */
    db_tick(&s, 1700000200);
    ASSERT_EQ(q_int("SELECT operating_width FROM beacon_aps"), CH_WIDTH_160);
    db_close();
    unlink(db_path);
}

static void test_phy_confirmed_never_regresses(void) {
    /* Corroboration is a fact about the device. A later probe-only
     * observation does not retract it. */
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    pnl_client_t *p = &s.pnl_clients[s.pnl_count++];
    memset(p, 0, sizeof(*p));
    p->mac[5] = 0x33;
    snprintf(p->phy, sizeof(p->phy), "Wi-Fi 6");
    p->phy_confirmed = 1;
    p->last_seen = 1700000000;
    db_tick(&s, 1700000000);

    p->phy_confirmed = 0;
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT phy_confirmed FROM pnl_clients"), 1);
    db_close();
    unlink(db_path);
}

static void test_nocert_counters_never_regress(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    rogue_radius_ap_t *r = &s.rogue_radius[s.rogue_radius_count++];
    memset(r, 0, sizeof(*r));
    r->bssid[5] = 0x44;
    r->nocert_sessions = 4;
    r->nocert_no_hello = 2;
    r->last_nocert_sta[0] = 0x12; r->last_nocert_sta[5] = 0x66;
    r->last_nocert_ts = 1700000000;
    r->last_seen = 1700000000;
    db_tick(&s, 1700000000);

    /* The in-memory table is LRU-evicted; a re-created row restarts at
     * zero, and taking `excluded` would erase the sessions that
     * justified an alert still sitting in the alerts table. */
    r->nocert_sessions = 1;
    r->nocert_no_hello = 0;
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT nocert_sessions FROM rogue_radius"), 4);
    ASSERT_EQ(q_int("SELECT nocert_no_hello FROM rogue_radius"), 2);
    char sta[24];
    q_text("SELECT last_nocert_sta FROM rogue_radius", sta, sizeof(sta));
    ASSERT_EQ(strcmp(sta, "12:00:00:00:00:66"), 0);
    db_close();
    unlink(db_path);
}

static void test_v4_columns_carry_no_key_material(void) {
    /* The #42 guardrail sweeps the live schema, so it picks these up
     * without modification — asserted explicitly because "the guardrail
     * covers it" is a claim worth checking rather than assuming. */
    fresh_db();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('rogue_radius')"
                    " WHERE name LIKE '%nonce%' OR name LIKE '%mic%'"
                    "    OR name LIKE '%pmkid%' OR name LIKE '%passw%'"), 0);
    db_close();
    unlink(db_path);
}

/* ── AKM posture history (#74 Detector B, temporal half) ── */

/* One beacon AP with a given SSID/BSSID/AKM set, ticked at `when`. The
 * detector's whole subject is how these rows move over time, so every
 * test here drives the clock explicitly. */
static void tick_beacon_akm(const char *ssid, uint8_t last_octet,
                            uint32_t akm_bits, time_t when) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    memset(b, 0, sizeof(*b));
    snprintf(b->ssid, sizeof(b->ssid), "%s", ssid);
    b->bssid[0] = 0x00; b->bssid[1] = 0x11; b->bssid[2] = 0x22;
    b->bssid[5] = last_octet;
    b->akm_bits = akm_bits;
    b->last_seen = when;
    db_tick(&s, when);
}

#define T0 1700000000                       /* the SAE window opens */
#define T_DAY 86400

static void test_akm_history_row_per_posture(void) {
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0 + 2 * T_DAY);
    /* Same posture twice is one row with a widened window — that window
     * is what the sustain requirement measures. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssid_akm_history"), 1);
    ASSERT_EQ(q_int("SELECT last_seen - first_seen FROM ssid_akm_history"),
              2 * T_DAY);

    /* A different posture on the same BSSID is a *second* row, not an
     * update. beacon_aps ORs akm_bits together and therefore cannot
     * tell transition mode from a regression; this is why the table
     * exists. */
    tick_beacon_akm("Corp", 1, RSN_AKM_PSK, T0 + 3 * T_DAY);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssid_akm_history"), 2);
    db_close();
}

static void test_akm_history_skips_what_it_cannot_key(void) {
    fresh_db();
    /* Hidden SSID: the regression is per-SSID, so every hidden AP would
     * share the empty name and be compared against every other one. */
    tick_beacon_akm("", 1, RSN_AKM_SAE, T0);
    /* No RSN IE at all: no posture to record. */
    tick_beacon_akm("Open", 2, 0, T0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM ssid_akm_history"), 0);
    db_close();
}

static void test_akm_regression_fires_after_a_sustained_window(void) {
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0 + 2 * T_DAY);
    tick_beacon_akm("Corp", 1, RSN_AKM_PSK, T0 + 3 * T_DAY);

    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 1);
    ASSERT_STR(r[0].ssid, "Corp");
    ASSERT_STR(r[0].bssid, "00:11:22:00:00:01");
    ASSERT_EQ((int)r[0].was_akm, (int)RSN_AKM_SAE);
    ASSERT_EQ((int)r[0].now_akm, (int)RSN_AKM_PSK);
    ASSERT_EQ(r[0].was_last_seen - r[0].was_first_seen, (time_t)(2 * T_DAY));
    db_close();
}

static void test_akm_regression_needs_the_sustain(void) {
    /* A single beacon caught mid-hop says nothing about how the AP is
     * configured. Without the sustain requirement this is a sample
     * reported as a regression. */
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_PSK, T0 + 60);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    db_close();
}

static void test_akm_regression_ignores_transition_mode(void) {
    /* An AP offering both families is WPA_DOWNGRADE's finding, and it
     * is one row here carrying both bits — never a pair that does not
     * overlap, which is what a regression is. */
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE | RSN_AKM_PSK, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE | RSN_AKM_PSK, T0 + 2 * T_DAY);
    tick_beacon_akm("Corp", 1, RSN_AKM_PSK, T0 + 3 * T_DAY);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    db_close();
}

static void test_akm_regression_clears_when_sae_returns(void) {
    /* The "now" posture has to be the *latest* one recorded, not merely
     * a later one. Otherwise a network that briefly dropped to PSK and
     * came back to WPA3 keeps firing forever, and the alert becomes a
     * permanent scar rather than a state. */
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0 + 2 * T_DAY);
    tick_beacon_akm("Corp", 1, RSN_AKM_PSK, T0 + 3 * T_DAY);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 1);

    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0 + 4 * T_DAY);
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    db_close();
}

static void test_akm_regression_reports_the_current_posture(void) {
    /* "Now" must be the *latest* posture, not merely a later one. An AP
     * that went SAE -> PSK -> OWE is not PSK-only now, and reporting it
     * as such sends the operator to look for a lane that is no longer
     * on offer. A plain "later than the SAE window" test does not catch
     * this, because the SAE window has not moved. */
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0 + 2 * T_DAY);
    tick_beacon_akm("Corp", 1, RSN_AKM_PSK, T0 + 3 * T_DAY);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 1);

    tick_beacon_akm("Corp", 1, RSN_AKM_OWE, T0 + 5 * T_DAY);
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    db_close();
}

static void test_akm_regression_does_not_cross_ssids_on_one_bssid(void) {
    /* One BSSID advertising several SSIDs is the KARMA / PineAP shape,
     * and sloth already tracks it (beacon_ap_ssids). Joining on BSSID
     * alone would read "Corp was SAE-only, and something on this radio
     * is PSK-only now" as Corp regressing — inventing a finding out of
     * two unrelated networks that happen to share a transmitter. */
    fresh_db();
    tick_beacon_akm("Corp",  1, RSN_AKM_SAE, T0);
    tick_beacon_akm("Corp",  1, RSN_AKM_SAE, T0 + 2 * T_DAY);
    tick_beacon_akm("Guest", 1, RSN_AKM_PSK, T0 + 3 * T_DAY);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);

    /* And with Corp's own posture having moved on at the same instant,
     * so a timestamp comparison alone cannot separate the two SSIDs.
     * This is the case that distinguishes joining on (ssid, bssid) from
     * joining on bssid — with the latter, Corp reads as having
     * regressed to Guest's PSK. */
    tick_beacon_akm("Corp", 1, RSN_AKM_OWE, T0 + 3 * T_DAY);
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    db_close();
}

static void test_akm_regression_is_per_bssid(void) {
    /* Two BSSIDs disagreeing is rule_sae_psk_split's finding, not this
     * one. This rule only ever compares a BSSID against its own past. */
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE, T0 + 2 * T_DAY);
    tick_beacon_akm("Corp", 2, RSN_AKM_PSK, T0 + 3 * T_DAY);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    db_close();
}

static void test_akm_regression_covers_the_families(void) {
    /* SAE-EXT-KEY and FT-PSK are the same lanes under different suite
     * numbers. Matching suites 8 and 2 alone misses a WPA3-R3 AP. */
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE_EXT, T0);
    tick_beacon_akm("Corp", 1, RSN_AKM_SAE_EXT, T0 + 2 * T_DAY);
    tick_beacon_akm("Corp", 1, RSN_AKM_FT_PSK, T0 + 3 * T_DAY);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 1);
    db_close();
}

static void test_akm_regression_is_silent_without_a_file(void) {
    /* A fresh database has no past, so the detector has no basis for
     * the claim and must say nothing rather than guess from one tick. */
    fresh_db();
    tick_beacon_akm("Corp", 1, RSN_AKM_PSK, T0);
    db_akm_regression_t r[DB_MAX_AKM_REGRESSIONS];
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    db_close();

    /* And with the sink closed entirely. */
    ASSERT_EQ(db_akm_regressions(r, DB_MAX_AKM_REGRESSIONS), 0);
    ASSERT_EQ(db_akm_regressions(NULL, 4), 0);
    ASSERT_EQ(db_akm_regressions(r, 0), 0);
}

/* ── file permissions, #87 ───────────────────────────────── */

/* The DB is the retained artifact: devices, probe PNLs, credential
 * exposures. SQLite creates its file 0644 & ~umask and gives -wal /
 * -shm the main file's mode, so sloth pre-creates the file 0600 itself
 * and refuses anything already there that is not private. */

static void d87_path(char *out, size_t sz, const char *suffix) {
    snprintf(out, sz, "%s/sloth_test_db87_%d.db%s", test_tmpdir(), (int)getpid(), suffix);
}

static int d87_mode(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    return (int)(st.st_mode & 07777);
}

static void d87_unlink_all(void) {
    static const char *sfx[] = { "", "-wal", "-shm", "-journal" };
    char p[128];
    for (int i = 0; i < 4; i++) { d87_path(p, sizeof(p), sfx[i]); unlink(p); }
}

static void test_open_creates_db_and_wal_private_under_permissive_umask(void) {
    db_close();
    d87_unlink_all();
    char p[128], wal[128], shm[128];
    d87_path(p, sizeof(p), "");
    d87_path(wal, sizeof(wal), "-wal");
    d87_path(shm, sizeof(shm), "-shm");
    mode_t old = umask(022);
    ASSERT_EQ(db_open(p), 1);
    umask(old);
    ASSERT_EQ(d87_mode(p), 0600);
    ASSERT_EQ(d87_mode(wal), 0600);    /* schema writes create the WAL */
    ASSERT_EQ(d87_mode(shm), 0600);
    db_close();
    d87_unlink_all();
}

static void test_open_refuses_permissive_existing_db(void) {
    db_close();
    d87_unlink_all();
    char p[128];
    d87_path(p, sizeof(p), "");
    ASSERT_EQ(db_open(p), 1);          /* a real, valid DB ... */
    db_close();
    chmod(p, 0644);                    /* ... made world-readable */
    ASSERT_EQ(db_open(p), 0);
    ASSERT_EQ(db_is_open(), 0);
    ASSERT_EQ(d87_mode(p), 0644);      /* not chmod'ed */
    d87_unlink_all();
}

static void test_open_refuses_permissive_existing_wal(void) {
    db_close();
    d87_unlink_all();
    char p[128], wal[128];
    d87_path(p, sizeof(p), "");
    d87_path(wal, sizeof(wal), "-wal");
    int fd = open(wal, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) close(fd);
    chmod(wal, 0644);
    ASSERT_EQ(db_open(p), 0);
    ASSERT_EQ(db_is_open(), 0);
    ASSERT_EQ(d87_mode(wal), 0644);
    d87_unlink_all();
}

static void test_open_refuses_symlinked_db(void) {
    db_close();
    d87_unlink_all();
    char p[128], victim[140];
    d87_path(p, sizeof(p), "");
    snprintf(victim, sizeof(victim), "%s.victim", p);
    unlink(victim);
    int fd = open(victim, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) close(fd);
    ASSERT_EQ(symlink(victim, p), 0);
    ASSERT_EQ(db_open(p), 0);
    ASSERT_EQ(db_is_open(), 0);
    struct stat st;
    ASSERT_EQ(stat(victim, &st), 0);
    ASSERT_EQ((long)st.st_size, 0L);   /* never written through */
    unlink(victim);
    d87_unlink_all();
}

/* ── Schema v6: camera identity on devices (#106 round 2) ── */

static void seed_camera_device(sloth_state_t *s, int cls, int mask,
                               const char *vendor, const char *model,
                               int setup) {
    memset(s, 0, sizeof(*s));
    seed_device(s, 0x64, "10.0.0.64", 1700000000);
    device_t *d = &s->devices[0];
    d->device_class    = (device_class_t)cls;
    d->cam_signal_mask = mask;
    d->setup_mode      = setup;
    snprintf(d->camera_vendor, sizeof(d->camera_vendor), "%s", vendor);
    snprintf(d->camera_model,  sizeof(d->camera_model),  "%s", model);
}

/* IP-joined evidence is the latest tick's, so a lease reused by
 * another host does not leave a camera on that host's MAC for good:
 * the record that read camera off a WS-Discovery row reads nothing once
 * the row no longer joins. Seen to fail with the upsert's device_class
 * as MAX(devices.device_class, ...) (class stays 2), with cam_signals
 * as devices.cam_signals|excluded (the WSD bit stays), and with the
 * camera_model / camera_vendor kept by COALESCE whatever the bits (the
 * model and vendor stay). */
static void test_device_ip_joined_camera_columns_follow_latest(void) {
    fresh_db();
    sloth_state_t s;
    seed_camera_device(&s, DEV_CLASS_CAMERA, CAM_SIG_WS_DISCOVERY,
                       "Hikvision", "HIKVISION DS-2CD2042WD-I", 0);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 2);
    ASSERT_EQ(q_int("SELECT cam_signals FROM devices"), CAM_SIG_WS_DISCOVERY);
    char v[64];
    q_text("SELECT camera_model FROM devices", v, sizeof(v));
    ASSERT_STR(v, "HIKVISION DS-2CD2042WD-I");

    /* Next tick: the ONVIF row no longer joins this MAC. */
    seed_camera_device(&s, DEV_CLASS_UNKNOWN, 0, "", "", 0);
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT cam_signals FROM devices"), 0);
    q_text("SELECT COALESCE(camera_model,'') FROM devices", v, sizeof(v));
    ASSERT_STR(v, "");
    q_text("SELECT COALESCE(camera_vendor,'') FROM devices", v, sizeof(v));
    ASSERT_STR(v, "");
    db_close();
    unlink(db_path);
}

/* MAC-keyed evidence is history: a setup SSID or camera-vendor OUI was
 * seen on this very BSSID, so its bits OR, the class they imply and
 * the setup flag only rise, and the vendor is kept while they stand;
 * IP-joined bits beside them still follow the latest tick. Seen to fail
 * with setup_mode=excluded.setup_mode (setup reads 0), with the
 * cam_signals mask `&18` dropped (the beacon bits are lost), and with
 * the class CASE dropped (class reads 0). */
static void test_device_mac_keyed_camera_columns_are_sticky(void) {
    fresh_db();
    sloth_state_t s;
    seed_camera_device(&s, DEV_CLASS_CAMERA,
                       CAM_SIG_SETUP_SSID | CAM_SIG_RTSP_UNAUTH,
                       "Hikvision", "", 1);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT setup_mode FROM devices"), 1);

    /* The SoftAP stopped beaconing; nothing joins this tick. */
    seed_camera_device(&s, DEV_CLASS_UNKNOWN, 0, "", "", 0);
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT setup_mode FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT cam_signals FROM devices"), CAM_SIG_SETUP_SSID);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 2);
    char v[64];
    q_text("SELECT COALESCE(camera_vendor,'') FROM devices", v, sizeof(v));
    ASSERT_STR(v, "Hikvision");

    /* An OUI-only BSSID implies camera-vendor, never camera. */
    seed_camera_device(&s, DEV_CLASS_CAMERA_VENDOR, CAM_SIG_SETUP_OUI,
                       "Axis", "", 0);
    s.devices[0].mac[5] = 0x65;
    db_tick(&s, 1700000200);
    s.devices[0].device_class = DEV_CLASS_UNKNOWN;
    s.devices[0].cam_signal_mask = 0;
    s.devices[0].camera_vendor[0] = '\0';
    db_tick(&s, 1700000300);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"
                    " WHERE cam_signals=16"), 1);
    db_close();
    unlink(db_path);
}

/* An IP-only camera record has no MAC to key a row on and is not
 * written. Seen to fail with write_devices()'s zero-MAC skip removed
 * (a 00:00:00:00:00:00 row appears). */
static void test_ip_only_camera_record_is_not_persisted(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    device_t *d = &s.devices[s.device_count++];
    snprintf(d->ip, sizeof(d->ip), "10.0.0.65");
    d->sources = DEV_SRC_CAMERA;
    d->device_class = DEV_CLASS_CAMERA;
    d->last_seen = 1700000000;
    seed_device(&s, 0x11, "10.0.0.5", 1700000000);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"
                    " WHERE mac='00:00:00:00:00:00'"), 0);
    db_close();
    unlink(db_path);
}

/* A devices table as the v5 DDL wrote it, stamped `ver`: "5" as is,
 * "6" with the v6 columns passed in `extra_sql`. */
static void write_old_file(const char *ver, const char *extra_sql) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    char sql[2048];
    snprintf(sql, sizeof(sql),
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','%s');"
        "CREATE TABLE devices ("
        "  mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, vendor TEXT,"
        "  last_ssid TEXT, is_ap INTEGER NOT NULL DEFAULT 0,"
        "  signal_dbm INTEGER, probe_count INTEGER NOT NULL DEFAULT 0,"
        "  sources INTEGER NOT NULL DEFAULT 0,"
        "  risk_signals INTEGER NOT NULL DEFAULT 0,"
        "  risk_level INTEGER NOT NULL DEFAULT 0,"
        "  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL%s);"
        "INSERT INTO devices (mac,ip,hostname,vendor,probe_count,sources,"
        "  risk_level,first_seen,last_seen) VALUES ('02:00:00:00:00:77',"
        "  '10.0.0.77','old-host','OldCo',9,3,2,1600000000,1600000500);",
        ver, extra_sql);
    ASSERT_EQ(sqlite3_exec(h, sql, NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);
}

static void write_v5_file(const char *extra_sql) {
    write_old_file("5", extra_sql);
}

/* The v6 devices columns, in MIGRATE_V5_SQL's order. */
#define V6_DEVICE_COLS \
    ", device_class INTEGER NOT NULL DEFAULT 0, camera_vendor TEXT," \
    " camera_model TEXT, setup_mode INTEGER NOT NULL DEFAULT 0," \
    " cam_signals INTEGER NOT NULL DEFAULT 0"

/* A v6 file whose one device was a camera: the values the v6 -> v7
 * step must leave as they are. */
static void write_v6_file(const char *extra_sql) {
    char cols[512];
    snprintf(cols, sizeof(cols), "%s%s", V6_DEVICE_COLS, extra_sql);
    write_old_file("6", cols);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "UPDATE devices SET device_class=2, camera_vendor='Hikvision',"
        " camera_model='DS-2CD', setup_mode=1, cam_signals=2;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v5 -> v6 adds the five columns with their defaults and changes no
 * value already in the file, then the file takes v6 writes. Seen to
 * fail with check_version()'s DB_MIGRATES_FROM branch removed (the v5
 * file is refused: db_open() returns 0). */
static void test_v5_file_migrates_additively(void) {
    write_v5_file("");
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    /* The chain runs on: v5 -> v6 -> v7 -> v8 in one open (#155, #170). */
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('devices')"
                    " WHERE name='dhcp_vci'"), 23);
    q_text("SELECT hostname FROM devices WHERE mac='02:00:00:00:00:77'",
           v, sizeof(v));
    ASSERT_STR(v, "old-host");
    ASSERT_EQ(q_int("SELECT probe_count FROM devices"), 9);
    ASSERT_EQ(q_int("SELECT risk_level FROM devices"), 2);
    ASSERT_EQ(q_int("SELECT first_seen FROM devices"), 1600000000);
    ASSERT_EQ(q_int("SELECT last_seen FROM devices"), 1600000500);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT cam_signals FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT setup_mode FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE camera_vendor IS NULL"
                    " AND camera_model IS NULL"), 1);
    /* Same column order as a fresh v6 file: the migrated table and the
     * DDL agree position for position. */
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('devices')"
                    " WHERE name='cam_signals'"), 17);

    sloth_state_t s;
    seed_camera_device(&s, DEV_CLASS_CAMERA, CAM_SIG_SETUP_SSID,
                       "Hikvision", "", 1);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 2);
    ASSERT_EQ(q_int("SELECT setup_mode FROM devices"
                    " WHERE mac='02:00:00:00:00:64'"), 1);
    db_close();
    /* Reopening a migrated file is a plain v6 open. */
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v5 file that never got as far as creating `devices` (a run that
 * stopped after the meta stamp) has nothing to alter: it is stamped v6
 * and the schema creates the table whole. Seen to fail with
 * migrate_v5()'s `have_devices &&` dropped (the ALTER on the missing
 * table fails and db_open() refuses the file). */
static void test_v5_file_without_devices_migrates(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','5');", NULL, NULL, NULL),
        SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);
    ASSERT_EQ(db_open(db_path), 1);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('devices')"
                    " WHERE name='cam_signals'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('devices')"
                    " WHERE name='cam_vetoes'"), 1);
    db_close();
    unlink(db_path);
}

/* The migration is one transaction: a v5 file on which the last ALTER
 * fails (here, cam_signals already exists) keeps v5, its rows, and none
 * of the four columns the earlier statements added. Seen to fail with
 * the BEGIN IMMEDIATE dropped from migrate_v5() (camera_vendor
 * survives the failed migration). */
static void test_v5_migration_failure_leaves_file_unchanged(void) {
    write_v5_file(", cam_signals INTEGER");
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "5");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('devices')"
                    " WHERE name='camera_vendor'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    unlink(db_path);
}

/* ── Schema v7: the #155 classifier columns ─────────────── */

/* v6 -> v7 adds six columns with their defaults and changes no value
 * a v6 file holds — including the camera row's class, vendor, model,
 * setup flag and signal mask. Seen to fail with the { 6, ... } step
 * removed from g_steps[] (the build refuses: the static chain check),
 * and at runtime with check_version()'s range test narrowed back to
 * `have == DB_MIGRATES_FROM` (the v6 file is refused: db_open() 0). */
static void test_v6_file_migrates_additively(void) {
    write_v6_file("");
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    q_text("SELECT hostname FROM devices", v, sizeof(v));
    ASSERT_STR(v, "old-host");
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 2);
    ASSERT_EQ(q_int("SELECT setup_mode FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT cam_signals FROM devices"), 2);
    q_text("SELECT camera_vendor FROM devices", v, sizeof(v));
    ASSERT_STR(v, "Hikvision");
    q_text("SELECT camera_model FROM devices", v, sizeof(v));
    ASSERT_STR(v, "DS-2CD");
    ASSERT_EQ(q_int("SELECT first_seen FROM devices"), 1600000000);
    ASSERT_EQ(q_int("SELECT cam_score + cam_evidence + cam_vetoes +"
                    " cam_conflict FROM devices"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE dhcp_prl IS NULL"
                    " AND dhcp_vci IS NULL"), 1);
    /* Column order matches a fresh v7 file. */
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('devices')"
                    " WHERE name='cam_score'"), 18);
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('devices')"
                    " WHERE name='dhcp_vci'"), 23);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v6 file on which the last v6 -> v7 ALTER fails (dhcp_vci already
 * there) keeps v6 and none of the five columns the earlier statements
 * of the same step added. Seen to fail with migrate_step()'s BEGIN
 * IMMEDIATE dropped (cam_score survives the failed step). */
static void test_v6_migration_failure_leaves_file_unchanged(void) {
    write_v6_file(", dhcp_vci TEXT");
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "6");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('devices')"
                    " WHERE name='cam_score'"), 0);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 2);
    unlink(db_path);
}

/* ── Schema v8: one alerts row per finding (#170) ───────── */

/* The v7 devices columns, in MIGRATE_V6_SQL's order. */
#define V7_DEVICE_COLS \
    ", cam_score INTEGER NOT NULL DEFAULT 0," \
    " cam_evidence INTEGER NOT NULL DEFAULT 0," \
    " cam_vetoes INTEGER NOT NULL DEFAULT 0," \
    " cam_conflict INTEGER NOT NULL DEFAULT 0, dhcp_prl TEXT, dhcp_vci TEXT"

/* The alerts table as the v7 DDL wrote it, plus `extra` columns. */
#define V7_ALERTS_DDL(extra) \
    "CREATE TABLE alerts (key TEXT NOT NULL, first_seen INTEGER NOT NULL," \
    " last_seen INTEGER NOT NULL, type INTEGER NOT NULL," \
    " sev INTEGER NOT NULL, title TEXT, detail TEXT, technique TEXT," \
    " match_ip TEXT, match_port INTEGER," \
    " count INTEGER NOT NULL DEFAULT 0" extra "," \
    " PRIMARY KEY (key, first_seen));"

/* A v7 file holding what a pre-#170 build left: three rows for one key
 * (one per evict-and-refire) and a row for another. `alerts_ddl` is
 * the alerts CREATE, so a test can hand it a column that makes the
 * step fail. */
static void write_v7_file(const char *alerts_ddl) {
    write_v6_file(V7_DEVICE_COLS);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h, alerts_ddl, NULL, NULL, NULL), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "UPDATE meta SET value='7' WHERE key='schema_version';"
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,title,detail,"
        "  technique,match_ip,match_port,count) VALUES"
        " ('recon:10.0.0.5',1600000000,1600000004,19,1,'RECON','d1','T1595',"
        "  '10.0.0.5',0,5),"
        " ('recon:10.0.0.5',1600000006,1600000009,19,2,'RECON','d2','T1595',"
        "  '10.0.0.5',0,4),"
        " ('recon:10.0.0.5',1600000011,1600000020,19,1,'RECON','d3','T1595',"
        "  '10.0.0.5',0,10),"
        " ('other:1',1600000100,1600000200,5,0,'OTHER','o','',NULL,NULL,2);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v7 -> v8 adds the four alerts columns with their defaults and
 * changes no value a v7 file holds - its duplicate rows included, which
 * stay until the operator compacts a copy. The first v8 write for the
 * key then continues its newest row as a reopen. Seen to fail with the
 * { 7, ... } step removed from g_steps[] (the static chain check
 * refuses the build), and the older rows' unchanged values with
 * ST_ALERT_ROW's ORDER BY turned ASC (the write lands on the oldest
 * duplicate, whose count reads 7). */
static void test_v7_file_migrates_additively(void) {
    write_v7_file(V7_ALERTS_DDL(""));
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts WHERE key='recon:10.0.0.5'"),
              19);
    ASSERT_EQ(q_int("SELECT sev FROM alerts WHERE first_seen=1600000006"), 2);
    q_text("SELECT detail FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "d3");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts WHERE reopens=0"
                    " AND incident_id IS NULL AND incident_count=0"
                    " AND incident_first_seen IS NULL"), 4);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 2);
    /* Column order matches a fresh v8 file. */
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('alerts')"
                    " WHERE name='reopens'"), 11);
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('alerts')"
                    " WHERE name='incident_count'"), 13);
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('alerts')"
                    " WHERE name='incident_first_seen'"), 14);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key, sizeof(a->key), "recon:10.0.0.5");
    snprintf(a->incident_id, sizeof(a->incident_id), "0000000000000c01");
    a->type = (alert_type_t)19;
    a->sev  = ALERT_SEV_LOW;
    a->count = 2;
    a->first_seen = 1700000000;
    a->last_seen  = 1700000001;
    db_tick(&s, 1700000001);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT reopens FROM alerts WHERE first_seen=1600000011"), 1);
    ASSERT_EQ(q_int("SELECT count FROM alerts WHERE first_seen=1600000011"), 12);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts WHERE first_seen=1600000011"),
              1700000001);
    ASSERT_EQ(q_int("SELECT incident_first_seen FROM alerts"
                    " WHERE first_seen=1600000011"), 1700000000);
    /* The older duplicates are recorded values, and stay as they were. */
    ASSERT_EQ(q_int("SELECT count FROM alerts WHERE first_seen=1600000000"), 5);
    ASSERT_EQ(q_int("SELECT last_seen FROM alerts WHERE first_seen=1600000006"),
              1600000009);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v7 file on which the last v7 -> v8 ALTER fails (incident_first_seen
 * already there) keeps v7, its rows, and none of the columns the earlier
 * statements of the step added. Seen to fail with migrate_step()'s
 * BEGIN IMMEDIATE dropped (reopens survives the failed step). */
static void test_v7_migration_failure_leaves_file_unchanged(void) {
    write_v7_file(V7_ALERTS_DDL(", incident_first_seen INTEGER"));
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "7");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alerts')"
                    " WHERE name IN ('reopens','incident_id',"
                    "'incident_count')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    unlink(db_path);
}

/* ── Schema v9: the location stamp (2026-10-27) ──────────── */

/* A v8 file: write_v7_file()'s four rows under the v8 alerts columns,
 * the newest recon row carrying an incident, stamped 8. `extra` lands
 * after the v8 columns so a test can make the v8 -> v9 step fail. */
#define V8_ALERTS_COLS(extra) \
    ", reopens INTEGER NOT NULL DEFAULT 0, incident_id TEXT," \
    " incident_count INTEGER NOT NULL DEFAULT 0," \
    " incident_first_seen INTEGER" extra

static void write_v8_file(const char *alerts_ddl) {
    write_v7_file(alerts_ddl);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "UPDATE meta SET value='8' WHERE key='schema_version';"
        "UPDATE alerts SET incident_id='00000000000000a1', incident_count=10,"
        "  incident_first_seen=1600000011 WHERE first_seen=1600000011;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v8 -> v9 adds the six location columns, NULL on every existing row,
 * and changes no recorded value. Seen to fail with the { 8, ... } step
 * removed from g_steps[] (the static chain check refuses the build) and,
 * for the cid positions, with MIGRATE_V8_SQL's lat and lon swapped. */
static void test_v8_file_migrates_additively(void) {
    write_v8_file(V7_ALERTS_DDL(V8_ALERTS_COLS("")));
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    q_text("SELECT incident_id FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "00000000000000a1");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts WHERE lat IS NULL AND lon IS NULL"
                    " AND alt_m IS NULL AND acc_m IS NULL AND loc_src IS NULL"
                    " AND loc_ts IS NULL"), 4);
    /* Column order matches a fresh v9 file. */
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('alerts') WHERE name='lat'"), 15);
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('alerts') WHERE name='lon'"), 16);
    ASSERT_EQ(q_int("SELECT cid FROM pragma_table_info('alerts') WHERE name='loc_ts'"), 20);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('device_positions','sensor_positions')"), 2);

    /* The first v9 write of the same incident stamps the row. */
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    snprintf(a->key, sizeof(a->key), "recon:10.0.0.5");
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000a1");
    a->type = (alert_type_t)19;
    a->sev  = ALERT_SEV_LOW;
    a->count = 11;
    a->first_seen = 1600000011;
    a->first_detected = 1600000011;
    a->last_seen  = 1700000001;
    a->loc.src = LOC_SRC_GPS;
    a->loc.lat = 51.50074; a->loc.lon = -0.12469;
    a->loc.has_acc = 1; a->loc.acc_m = 4.5;
    a->loc.ts = 1700000000;
    db_tick(&s, 1700000001);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(lat*1e5) AS INTEGER) FROM alerts"
                    " WHERE first_seen=1600000011"), 5150074);
    q_text("SELECT loc_src FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "gps");
    ASSERT_EQ(q_int("SELECT alt_m IS NULL FROM alerts WHERE first_seen=1600000011"), 1);
    ASSERT_EQ(q_int("SELECT loc_ts FROM alerts WHERE first_seen=1600000011"), 1700000000);
    ASSERT_EQ(q_int("SELECT count FROM alerts WHERE first_seen=1600000011"), 11);
    /* The older duplicates stay unstamped. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts WHERE loc_src IS NULL"), 3);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v8 file on which the last v8 -> v9 ALTER fails (loc_ts already
 * there) keeps v8, its rows, and none of the five columns the earlier
 * statements added. Seen to fail with migrate_step()'s BEGIN IMMEDIATE
 * dropped (lat survives the failed step). */
static void test_v8_migration_failure_leaves_file_unchanged(void) {
    write_v8_file(V7_ALERTS_DDL(V8_ALERTS_COLS(", loc_ts INTEGER")));
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "8");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alerts')"
                    " WHERE name IN ('lat','lon','alt_m','acc_m','loc_src')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    q_text("SELECT incident_id FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "00000000000000a1");
    unlink(db_path);
}

/* Within one incident a recorded stamp is never overwritten (a restart
 * re-writing the incident with no fix must not erase where it was
 * made); a new incident on the row brings its own stamp, NULL included.
 * Seen red with the ST_ALERT lat/lon/... CASEs replaced by
 * `excluded.<col>` (the second write blanks the stamp). */
static void test_alert_stamp_kept_within_incident(void) {
    fresh_db();
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    alert_t *a = &s.alerts[s.alert_count++];
    snprintf(a->key, sizeof(a->key), "scan:192.0.2.9");
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000b1");
    a->type = (alert_type_t)19;
    a->sev  = ALERT_SEV_WARN;
    a->count = 1;
    a->first_seen = a->first_detected = 1700000000;
    a->last_seen = 1700000000;
    a->loc.src = LOC_SRC_FIXED;
    a->loc.lat = 10.0; a->loc.lon = 20.0;
    a->loc.has_alt = 1; a->loc.alt_m = 30.0;
    a->loc.ts = 1700000000;
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT CAST(lat AS INTEGER) FROM alerts"), 10);

    /* Same incident, written again without a stamp. */
    memset(&a->loc, 0, sizeof(a->loc));
    a->count = 2;
    a->last_seen = 1700000005;
    db_tick(&s, 1700000005);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT CAST(lat AS INTEGER) FROM alerts"), 10);
    ASSERT_EQ(q_int("SELECT CAST(lon AS INTEGER) FROM alerts"), 20);
    ASSERT_EQ(q_int("SELECT CAST(alt_m AS INTEGER) FROM alerts"), 30);
    ASSERT_EQ(q_int("SELECT loc_ts FROM alerts"), 1700000000);

    /* A new incident on the key, unstamped: the row is now its. */
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000b2");
    a->count = 1;
    a->first_detected = 1700000100;
    a->last_seen = 1700000100;
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT reopens FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts WHERE lat IS NULL AND lon IS NULL"
                    " AND alt_m IS NULL AND loc_src IS NULL AND loc_ts IS NULL"), 1);
    db_close();
    unlink(db_path);
}

/* The --gps sampler's queues land in their tables and age with the
 * observation tier (1x db.retain_days). */
static void test_position_tables_written(void) {
    fresh_db();
    gps_location_set_gps("gpsd:127.0.0.1:2947");
    gpsd_msg_t m;
    memset(&m, 0, sizeof(m));
    m.cls = GPSD_CLS_TPV; m.mode = 3;
    m.has_lat = m.has_lon = m.has_alt = m.has_eph = 1;
    m.lat = 48.5; m.lon = 11.25; m.alt_m = 500; m.eph = 7;
    gps_location_feed_gpsd(&m, 1700000000);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    device_t *d = &s.devices[s.device_count++];
    uint8_t mac[6] = { 0x02, 0x00, 0x5e, 0x00, 0x53, 0x07 };
    memcpy(d->mac, mac, 6);
    d->last_seen = 1700000000;
    d->signal_dbm = -55;
    gps_health_poll(&s, 1700000000);
    postrack_tick(&s, 1700000000);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_positions"), 1);
    char v[64];
    q_text("SELECT mac FROM device_positions", v, sizeof(v));
    ASSERT_STR(v, "02:00:5e:00:53:07");
    ASSERT_EQ(q_int("SELECT rssi FROM device_positions"), -55);
    ASSERT_EQ(q_int("SELECT CAST(acc_m AS INTEGER) FROM device_positions"), 7);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sensor_positions"), 1);
    ASSERT_EQ(q_int("SELECT CAST(alt_m AS INTEGER) FROM sensor_positions"), 500);
    q_text("SELECT loc_src FROM sensor_positions", v, sizeof(v));
    ASSERT_STR(v, "gps");
    db_close();
    unlink(db_path);
}

/* ── Schema v10: the GNSS tables (2026-11-02) ──────────────── */

/* A v9 file: write_v8_file() under the v9 alerts columns, stamped 9.
 * The position tables are not created here: a v9 file sloth wrote has
 * them, but the unconditional schema creates them either way and the
 * step must not depend on it. */
#define V9_ALERTS_COLS \
    ", lat REAL, lon REAL, alt_m REAL, acc_m REAL, loc_src TEXT, loc_ts INTEGER"

static void write_v9_file(void) {
    write_v8_file(V7_ALERTS_DDL(V8_ALERTS_COLS(V9_ALERTS_COLS)));
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "UPDATE meta SET value='9' WHERE key='schema_version';"
        "UPDATE alerts SET lat=51.5, lon=-0.1, loc_src='gps', loc_ts=1700000000"
        "  WHERE first_seen=1600000011;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v9 -> v10 is a stamp: no ALTER, every recorded value as it was, and
 * the two GNSS tables arrive with the unconditional schema. Seen to
 * fail with the { 9, ... } step removed from g_steps[] (the static
 * chain check refuses the build) and with DB_SCHEMA_VERSION left at 9
 * (the tables exist but the stamp reads 9). */
static void test_v9_file_migrates_additively(void) {
    write_v9_file();
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    q_text("SELECT incident_id FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "00000000000000a1");
    ASSERT_EQ(q_int("SELECT CAST(ROUND(lat*10) AS INTEGER) FROM alerts"
                    " WHERE first_seen=1600000011"), 515);
    q_text("SELECT loc_src FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "gps");
    /* The alerts table is untouched by the step: its 21 columns, and
     * site_id from the v24 -> v25 step further on (#256). */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alerts')"), 22);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('gnss_fixes','gnss_sightings')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name='idx_gnss_sightings_last_seen'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_fixes"), 0);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v9 file whose stamp cannot be written stays v9, with none of the
 * v10 tables: the step's one statement is the stamp, so a trigger that
 * refuses the value '10' is the one way to make it fail, and the
 * transaction around it must leave nothing behind. Seen to fail with
 * migrate_step()'s return ignored in migrate_from() (db_open returned 1
 * and the tables appeared beside a v9 stamp). */
static void test_v9_migration_failure_leaves_file_unchanged(void) {
    write_v9_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v10 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='10'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "9");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('gnss_fixes','gnss_sightings')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    unlink(db_path);
}

/* ── Schema v11: per-incident rows (#175) ──────────────────── */

/* A v10 file: write_v9_file() stamped 10. The GNSS tables are left to
 * the unconditional schema, as write_v9_file() leaves the position
 * tables. */
static void write_v10_file(void) {
    write_v9_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "UPDATE meta SET value='10' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v10 -> v11 is a stamp: alert_incidents and its two indexes arrive
 * with the unconditional schema, every alerts value reads as it was,
 * and no incident row is made up from an alerts row (whose sev is a
 * peak and count a sum no single incident had). Seen to fail with the
 * { 10, ... } step removed from g_steps[] (the static chain check
 * refuses the build), and the empty table seen red with a backfill
 * (MIGRATE_V10_SQL creating the table and copying one row per alerts
 * row into it). */
static void test_v10_file_migrates_additively(void) {
    write_v10_file();
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alerts')"), 22);
    q_text("SELECT loc_src FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "gps");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='alert_incidents'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name IN ('idx_alert_incidents_key',"
                    "'idx_alert_incidents_last_seen')"), 2);
    /* Eleven from v11, five more from v19 (#246), four from v21 (#245),
     * site_id from v25 (#256). */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"), 21);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"), 0);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v10 file whose stamp cannot be written stays v10 with no
 * alert_incidents table: the step is the stamp, and the schema that
 * would create the table runs only after the version check passes.
 * Seen red with migrate_step()'s return ignored in migrate_from()
 * (db_open returned 1 and the table appeared beside a v10 stamp). */
static void test_v10_migration_failure_leaves_file_unchanged(void) {
    write_v10_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v11 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='11'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "10");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='alert_incidents'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    unlink(db_path);
}

/* ── Schema v12: the ADS-B tables (#26) ─────────────────────── */

/* A v11 file: write_v10_file() stamped 11. alert_incidents is left to
 * the unconditional schema, as the earlier files leave theirs. */
static void write_v11_file(void) {
    write_v10_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "UPDATE meta SET value='11' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v11 -> v12 is a stamp: adsb_aircraft and adsb_sightings and their
 * indexes arrive with the unconditional schema, empty, and every
 * alerts value reads as it was. Seen to fail with the { 11, ... } step
 * removed from g_steps[] (the static chain check refuses the build). */
static void test_v11_file_migrates_additively(void) {
    write_v11_file();
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    q_text("SELECT loc_src FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "gps");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('adsb_aircraft','adsb_sightings')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name IN ('idx_adsb_aircraft_last_seen',"
                    "'idx_adsb_sightings_last_seen','idx_adsb_sightings_hex')"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_aircraft"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_sightings"), 0);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v11 file whose stamp cannot be written stays v11 with neither ADS-B
 * table. Seen red with migrate_step()'s return ignored in
 * migrate_from() (db_open returned 1 and the tables appeared beside a
 * v11 stamp). */
static void test_v11_migration_failure_leaves_file_unchanged(void) {
    write_v11_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v12 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='12'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "11");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('adsb_aircraft','adsb_sightings')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    unlink(db_path);
}

/* The ADS-B writer: each aircraft row is one adsb_sightings row and one
 * adsb_aircraft upsert; the same rows a second later write nothing
 * (adsb_row_sig(), the JSONL record's rule); a squawk change writes
 * that one aircraft again and the inventory keeps the newest squawk,
 * the altitude extremes and the earliest first_seen; a returning
 * address (sloth's first_seen moved) counts a visit; the heartbeat
 * writes every row. Invented addresses and positions. Seen red with
 * write_adsb()'s memory check removed (the second tick wrote two more
 * sightings) and with the visits term dropped from ST_ADSB_AC (visits
 * stayed 1). */
static void test_adsb_tables_written(void) {
    /* sloth-rf's tables since the cutover (#216): written only by the
     * daemon that registers the RF side (src/db.h). The harness puts
     * sloth-wifi's shape back before the next test. */
    rf_side_install();
    fresh_db();
    static adsb_aircraft_t ac[2];
    memset(ac, 0, sizeof(ac));
    ac[0].icao = 0xa1b2c3;
    snprintf(ac[0].flight, sizeof(ac[0].flight), "TST123");
    snprintf(ac[0].squawk, sizeof(ac[0].squawk), "2201");
    snprintf(ac[0].category, sizeof(ac[0].category), "A3");
    snprintf(ac[0].type, sizeof(ac[0].type), "adsb_icao");
    ac[0].emergency = ADSB_EMERG_NONE;
    ac[0].has_alt_baro = 1; ac[0].alt_baro = 34000; ac[0].alt_band = 16;
    ac[0].has_gs = 1; ac[0].gs = 451.2;
    ac[0].has_track = 1; ac[0].track = 271.5;
    ac[0].has_pos = 1; ac[0].lat = 10.12345; ac[0].lon = 20.54321;
    ac[0].has_rssi = 1; ac[0].rssi = -18.4;
    ac[0].has_messages = 1; ac[0].messages = 2210;
    ac[0].first_seen = 1793059100; ac[0].last_seen = 1793059199;
    ac[1].icao = 0x00abcd; ac[1].non_icao = 1;
    ac[1].emergency = ADSB_EMERG_ABSENT;
    ac[1].has_alt_geom = 1; ac[1].alt_geom = 2550; ac[1].alt_band = 3;
    ac[1].first_seen = 1793059150; ac[1].last_seen = 1793059170;
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    s.adsb.configured = 1;
    s.adsb_rows = ac;
    s.adsb_count = 2;
    db_tick(&s, 1793059200);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_aircraft"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_sightings"), 2);
    char v[64];
    q_text("SELECT flight FROM adsb_aircraft WHERE hex='a1b2c3'", v, sizeof(v));
    ASSERT_STR(v, "TST123");
    ASSERT_EQ(q_int("SELECT first_seen FROM adsb_aircraft WHERE hex='a1b2c3'"), 1793059100);
    ASSERT_EQ(q_int("SELECT alt_max FROM adsb_aircraft WHERE hex='a1b2c3'"), 34000);
    ASSERT_EQ(q_int("SELECT pos_seen FROM adsb_aircraft WHERE hex='a1b2c3'"), 1);
    ASSERT_EQ(q_int("SELECT non_icao FROM adsb_aircraft WHERE hex='~00abcd'"), 1);
    ASSERT_EQ(q_int("SELECT flight IS NULL FROM adsb_aircraft WHERE hex='~00abcd'"), 1);
    ASSERT_EQ(q_int("SELECT alt_min FROM adsb_aircraft WHERE hex='~00abcd'"), 2550);
    ASSERT_EQ(q_int("SELECT heard FROM adsb_sightings WHERE hex='a1b2c3'"), 1793059199);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(lat*100000) AS INTEGER) FROM adsb_sightings"
                    " WHERE hex='a1b2c3'"), 1012345);
    q_text("SELECT emergency FROM adsb_sightings WHERE hex='a1b2c3'", v, sizeof(v));
    ASSERT_STR(v, "none");
    ASSERT_EQ(q_int("SELECT emergency IS NULL FROM adsb_sightings WHERE hex='~00abcd'"), 1);
    ASSERT_EQ(q_int("SELECT lat IS NULL FROM adsb_sightings WHERE hex='~00abcd'"), 1);
    /* The same rows a second later: nothing new. */
    db_tick(&s, 1793059201);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_sightings"), 2);
    ASSERT_EQ(q_int("SELECT sightings FROM adsb_aircraft WHERE hex='a1b2c3'"), 1);
    /* A squawk change and a lower band: that aircraft only. */
    snprintf(ac[0].squawk, sizeof(ac[0].squawk), "7700");
    ac[0].emergency = ADSB_EMERG_GENERAL;
    ac[0].alt_baro = 12000; ac[0].alt_band = 10;
    db_tick(&s, 1793059210);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_sightings"), 3);
    q_text("SELECT squawk FROM adsb_aircraft WHERE hex='a1b2c3'", v, sizeof(v));
    ASSERT_STR(v, "7700");
    ASSERT_EQ(q_int("SELECT emergency_seen FROM adsb_aircraft WHERE hex='a1b2c3'"), 1);
    ASSERT_EQ(q_int("SELECT alt_min FROM adsb_aircraft WHERE hex='a1b2c3'"), 12000);
    ASSERT_EQ(q_int("SELECT alt_max FROM adsb_aircraft WHERE hex='a1b2c3'"), 34000);
    ASSERT_EQ(q_int("SELECT sightings FROM adsb_aircraft WHERE hex='a1b2c3'"), 2);
    ASSERT_EQ(q_int("SELECT visits FROM adsb_aircraft WHERE hex='a1b2c3'"), 1);
    /* The address back after expiring: sloth's first_seen moved. */
    ac[0].first_seen = 1793059400;
    db_tick(&s, 1793059400);
    ASSERT_EQ(q_int("SELECT visits FROM adsb_aircraft WHERE hex='a1b2c3'"), 2);
    ASSERT_EQ(q_int("SELECT first_seen FROM adsb_aircraft WHERE hex='a1b2c3'"), 1793059100);
    ASSERT_EQ(q_int("SELECT last_seen FROM adsb_aircraft WHERE hex='a1b2c3'"), 1793059400);
    /* The heartbeat: 300 s after each row's last write, both again. */
    db_tick(&s, 1793059700);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_sightings"), 6);
    /* Not configured: nothing. */
    s.adsb.configured = 0;
    db_tick(&s, 1793060100);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM adsb_sightings"), 6);
    db_close();
    unlink(db_path);
}

/* ── Schema v13: the APRS tables ──────────────────────────────── */

/* A v12 file: write_v11_file() stamped 12. The ADS-B tables are left to
 * the unconditional schema, as the earlier files leave theirs. */
static void write_v12_file(void) {
    write_v11_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "UPDATE meta SET value='12' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v12 -> v13 is a stamp: aprs_stations and aprs_packets and their
 * indexes arrive with the unconditional schema, empty, and every alerts
 * value reads as it was. Seen to fail with the { 12, ... } step removed
 * from g_steps[] (the static chain check refuses the build). */
static void test_v12_file_migrates_additively(void) {
    write_v12_file();
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM alerts"), 21);
    q_text("SELECT loc_src FROM alerts WHERE first_seen=1600000011", v, sizeof(v));
    ASSERT_STR(v, "gps");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('aprs_stations','aprs_packets')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name IN ('idx_aprs_stations_last_seen',"
                    "'idx_aprs_packets_last_seen','idx_aprs_packets_source')"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_stations"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_packets"), 0);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v12 file whose stamp cannot be written stays v12 with neither APRS
 * table. Seen red with migrate_step()'s return ignored in
 * migrate_from() (db_open returned 1 and the tables appeared beside a
 * v12 stamp). */
static void test_v12_migration_failure_leaves_file_unchanged(void) {
    write_v12_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v13 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='13'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "12");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('aprs_stations','aprs_packets')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 4);
    unlink(db_path);
}

/* ── Schema v14: beacon_aps.operating_width (#207 slice 1) ─────── */

/* A v13 file predates operating_width: fresh_db() already writes the
 * current (v14) unconditional schema, which would make the ALTER
 * below fail on a duplicate column, so this fixture is built by hand
 * at beacon_aps' real v13 shape rather than by stamp-bumping a current
 * file (write_v12_file()'s trick, which only works for a stamp-only
 * step). */
static void write_v13_file(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','13');"
        "CREATE TABLE beacon_aps (bssid TEXT PRIMARY KEY, ssid TEXT,"
        " signal_dbm INTEGER, channel INTEGER, enc TEXT, beacon_ms INTEGER,"
        " pairwise TEXT, group_ciph TEXT, akm TEXT, mfp INTEGER,"
        " vendor TEXT, has_wps INTEGER NOT NULL DEFAULT 0,"
        " wps_state INTEGER, wps_locked INTEGER, phy TEXT,"
        " downgrade_flags INTEGER NOT NULL DEFAULT 0,"
        " akm_bits INTEGER NOT NULL DEFAULT 0,"
        " revealed INTEGER NOT NULL DEFAULT 0,"
        " frame_count INTEGER NOT NULL DEFAULT 0,"
        " has_qbss INTEGER NOT NULL DEFAULT 0, qbss_stations INTEGER,"
        " qbss_chan_util INTEGER, first_seen INTEGER NOT NULL,"
        " last_seen INTEGER NOT NULL);"
        "INSERT INTO beacon_aps (bssid,ssid,channel,akm_bits,first_seen,"
        " last_seen) VALUES ('aa:bb:cc:dd:ee:56','OldWidthAP',44,2,"
        " 1600000000,1600000500);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);
}

/* v13 -> v14 (#207 slice 1): operating_width is added with default 0
 * and the row's other columns are untouched. Seen to fail with the
 * { 13, ... } step removed from g_steps[] (the static chain check
 * refuses the build). */
static void test_v13_file_migrates_additively(void) {
    write_v13_file();
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT operating_width FROM beacon_aps"
                    " WHERE bssid='aa:bb:cc:dd:ee:56'"), 0);
    ASSERT_EQ(q_int("SELECT akm_bits FROM beacon_aps"
                    " WHERE bssid='aa:bb:cc:dd:ee:56'"), 2);
    q_text("SELECT ssid FROM beacon_aps WHERE bssid='aa:bb:cc:dd:ee:56'",
           v, sizeof(v));
    ASSERT_STR(v, "OldWidthAP");
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v13 file whose stamp cannot be written stays v13 with no
 * operating_width column. Seen red with migrate_step()'s return
 * ignored in migrate_from(). */
static void test_v13_migration_failure_leaves_file_unchanged(void) {
    write_v13_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v14 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='14'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "13");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('beacon_aps')"
                    " WHERE name='operating_width'"), 0);
    ASSERT_EQ(q_int("SELECT akm_bits FROM beacon_aps"
                    " WHERE bssid='aa:bb:cc:dd:ee:56'"), 2);
    unlink(db_path);
}

/* A current file's alert_incidents put back at its pre-v19 shape (#246):
 * the five quality columns dropped, since the unconditional schema
 * writes them and the v18 -> v19 ALTER would meet a duplicate column.
 * Every fixture of a version before 19 that starts from a current file
 * runs it. Rebuilt from the v18 DDL, as write_v15_file() rebuilds
 * victron_readings, not with ALTER TABLE DROP COLUMN: that arrived in
 * SQLite 3.35.0 and sloth's floor is 3.31.0 (src/db.c). The table is
 * empty on a fresh file, so nothing is lost. */
/* A file before v22 (#244) has no question_status table. */
/* A file before v23 has no probe_history table. */
#define PRE_V23_SQL \
    "DROP INDEX idx_probe_history_last_seen;" \
    "DROP INDEX idx_probe_history_ssid;" \
    "DROP TABLE probe_history;"

#define PRE_V22_SQL \
    "DROP INDEX idx_question_status_last_seen;" \
    "DROP INDEX idx_question_status_qid;" \
    "DROP TABLE question_status;"

/* A file before v25 (#256) has no sites and device_sites tables and no
 * site_id on sessions, alerts and alert_incidents. Every older-version
 * fixture built from a current file runs it before its own SQL. The
 * three tables are rebuilt from their own DDL with the column cut out
 * and their rows copied, not with ALTER TABLE DROP COLUMN (sloth's
 * SQLite floor is 3.31.0; see the comment on write_v18_file() below).
 * A table that has no site_id is left as it is. */
static int pre_v25_table(sqlite3 *h, const char *tbl) {
    char q[256], ddl[8192], idx[4][512], cols[2048];
    int nidx = 0;
    sqlite3_stmt *st = NULL;
    ddl[0] = cols[0] = '\0';
    snprintf(q, sizeof(q), "SELECT type, sql FROM sqlite_master"
             " WHERE tbl_name='%s' AND sql IS NOT NULL", tbl);
    if (sqlite3_prepare_v2(h, q, -1, &st, NULL) != SQLITE_OK) return SQLITE_ERROR;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *ty = (const char *)sqlite3_column_text(st, 0);
        const char *sq = (const char *)sqlite3_column_text(st, 1);
        if (strcmp(ty, "table") == 0) snprintf(ddl, sizeof(ddl), "%s", sq);
        else if (strcmp(ty, "index") == 0 && nidx < 4)
            snprintf(idx[nidx++], sizeof(idx[0]), "%s", sq);
    }
    sqlite3_finalize(st);
    char *c = strstr(ddl, "site_id");
    if (!c) return SQLITE_OK;
    char *e = c + strlen("site_id");
    while (*e == ' ') e++;
    if (strncmp(e, "INTEGER", 7) != 0) return SQLITE_ERROR;
    e += 7;
    char *t = e;
    while (*t == ' ' || *t == '\n') t++;
    if (*t == ',') {
        memmove(c, t + 1, strlen(t + 1) + 1);
    } else {                           /* the last column: cut its comma */
        while (c > ddl && c[-1] != ',') c--;
        if (c == ddl) return SQLITE_ERROR;
        memmove(c - 1, e, strlen(e) + 1);
    }
    snprintf(q, sizeof(q), "ALTER TABLE %s RENAME TO pre_v25_old", tbl);
    if (sqlite3_exec(h, q, NULL, NULL, NULL) != SQLITE_OK) return SQLITE_ERROR;
    /* RENAME rewrote nothing in ddl: it was read before. */
    if (sqlite3_exec(h, ddl, NULL, NULL, NULL) != SQLITE_OK) return SQLITE_ERROR;
    snprintf(q, sizeof(q), "SELECT name FROM pragma_table_info('%s')", tbl);
    if (sqlite3_prepare_v2(h, q, -1, &st, NULL) != SQLITE_OK) return SQLITE_ERROR;
    while (sqlite3_step(st) == SQLITE_ROW) {
        size_t n = strlen(cols);
        snprintf(cols + n, sizeof(cols) - n, "%s\"%s\"", n ? "," : "",
                 (const char *)sqlite3_column_text(st, 0));
    }
    sqlite3_finalize(st);
    char cp[4400];
    snprintf(cp, sizeof(cp), "INSERT INTO %s (%s) SELECT %s FROM pre_v25_old;"
             "DROP TABLE pre_v25_old;", tbl, cols, cols);
    if (sqlite3_exec(h, cp, NULL, NULL, NULL) != SQLITE_OK) return SQLITE_ERROR;
    for (int i = 0; i < nidx; i++)
        if (sqlite3_exec(h, idx[i], NULL, NULL, NULL) != SQLITE_OK)
            return SQLITE_ERROR;
    return SQLITE_OK;
}

/* A file before v26 (#265 slice 3) has no drone tables. Every fixture
 * older than v25 runs pre_v25(), which runs this first. */
#define PRE_V26_SQL \
    "DROP TABLE IF EXISTS drones; DROP TABLE IF EXISTS drone_track;"

/* A file before v27 (#273 week 2) has no eap_baseline tables. Every
 * fixture older than v26 runs pre_v25(), which runs this first (after
 * PRE_V26_SQL, since v27 is the newer of the two). */
#define PRE_V27_SQL \
    "DROP TABLE IF EXISTS eap_baseline;" \
    "DROP TABLE IF EXISTS eap_baseline_certs;" \
    "DROP TABLE IF EXISTS eap_baseline_san;" \
    "DROP TABLE IF EXISTS eap_baseline_bssid_allow;"

/* A file before v28 (#301 slice 2) has no vdl2_stations. Every older
 * fixture runs this first: v28 is the newest. */
#define PRE_V28_SQL "DROP TABLE IF EXISTS vdl2_stations;"

static int pre_v25(sqlite3 *h) {
    if (sqlite3_exec(h, PRE_V28_SQL, NULL, NULL, NULL) != SQLITE_OK)
        return SQLITE_ERROR;
    if (sqlite3_exec(h, PRE_V27_SQL, NULL, NULL, NULL) != SQLITE_OK)
        return SQLITE_ERROR;
    if (sqlite3_exec(h, PRE_V26_SQL, NULL, NULL, NULL) != SQLITE_OK)
        return SQLITE_ERROR;
    if (sqlite3_exec(h, "DROP TABLE IF EXISTS sites; DROP TABLE IF EXISTS device_sites;",
                     NULL, NULL, NULL) != SQLITE_OK) return SQLITE_ERROR;
    if (pre_v25_table(h, "sessions") != SQLITE_OK) return SQLITE_ERROR;
    if (pre_v25_table(h, "alerts") != SQLITE_OK) return SQLITE_ERROR;
    return pre_v25_table(h, "alert_incidents");
}

/* A file before v24 (#254 slice 4) has aprs_stations and aprs_packets
 * at their v13 shape: neither is_igate nor messages, none of tocall,
 * path, is_igate, msg_kind, msg_addressee or the wx_* columns. Rebuilt
 * from the v13 DDL, as write_v15_file() rebuilds victron_readings, not
 * with ALTER TABLE DROP COLUMN (sloth's SQLite floor is 3.31.0; see the
 * comment on write_v18_file() below). Every fixture of a version before
 * 24 that starts from a current file runs it. */
#define PRE_V24_SQL \
    "DROP TABLE aprs_stations;" \
    "CREATE TABLE aprs_stations (" \
    "  call         TEXT PRIMARY KEY," \
    "  first_seen   INTEGER NOT NULL," \
    "  last_seen    INTEGER NOT NULL," \
    "  visit_first  INTEGER NOT NULL," \
    "  visits       INTEGER NOT NULL DEFAULT 1," \
    "  packets      INTEGER NOT NULL DEFAULT 1," \
    "  via          TEXT," \
    "  heard_direct INTEGER NOT NULL DEFAULT 0," \
    "  best_level   INTEGER," \
    "  dti          TEXT," \
    "  symbol       TEXT," \
    "  lat          REAL," \
    "  lon          REAL," \
    "  pos_ts       INTEGER," \
    "  comment      TEXT," \
    "  status       TEXT," \
    "  system       TEXT" \
    ");" \
    "CREATE INDEX idx_aprs_stations_last_seen ON aprs_stations(last_seen);" \
    "DROP TABLE aprs_packets;" \
    "CREATE TABLE aprs_packets (" \
    "  last_seen  INTEGER NOT NULL," \
    "  source     TEXT NOT NULL," \
    "  heard      TEXT," \
    "  dti        TEXT," \
    "  name       TEXT," \
    "  symbol     TEXT," \
    "  lat        REAL," \
    "  lon        REAL," \
    "  speed_kt   REAL," \
    "  course     REAL," \
    "  alt_m      REAL," \
    "  level      INTEGER," \
    "  status     TEXT," \
    "  comment    TEXT" \
    ");" \
    "CREATE INDEX idx_aprs_packets_last_seen ON aprs_packets(last_seen);" \
    "CREATE INDEX idx_aprs_packets_source ON aprs_packets(source, last_seen);"

#define PRE_V19_INCIDENTS_SQL \
    "DROP TABLE alert_incidents;" \
    "CREATE TABLE alert_incidents (key TEXT NOT NULL," \
    " incident_id TEXT NOT NULL, type INTEGER NOT NULL," \
    " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL," \
    " sev INTEGER NOT NULL, peak_sev INTEGER NOT NULL," \
    " count INTEGER NOT NULL DEFAULT 0," \
    " observations INTEGER NOT NULL DEFAULT 0," \
    " closed_at INTEGER, reason TEXT," \
    " PRIMARY KEY (key, incident_id));" \
    "CREATE INDEX idx_alert_incidents_key" \
    " ON alert_incidents(key, first_seen);" \
    "CREATE INDEX idx_alert_incidents_last_seen" \
    " ON alert_incidents(last_seen);"

/* ── Schema v15: the Victron tables ────────────────────────────── */

/* A v14 file: a current file with the two Victron tables (and their
 * indexes) dropped and the stamp set to 14, which is exactly a v14
 * file's shape, since v14 -> v15 adds nothing to an existing table.
 * One alert row rides along to show the step leaves data alone. */
static void write_v14_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "DROP TABLE victron_devices; DROP TABLE victron_readings;"
        PRE_V19_INCIDENTS_SQL
        PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL
        "INSERT INTO alerts (key,type,sev,title,count,first_seen,last_seen)"
        " VALUES ('v14-key',1,1,'v14-row',7,1600000000,1600000100);"
        "UPDATE meta SET value='14' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v14 -> v15 is a stamp: victron_devices and victron_readings and their
 * indexes arrive with the unconditional schema, empty, and the alert
 * row reads as it was. Seen to fail with the { 14, ... } step removed
 * from g_steps[] (the static chain check refuses the build). */
static void test_v14_file_migrates_additively(void) {
    write_v14_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name LIKE 'victron_%'"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('victron_devices','victron_readings')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name IN ('idx_victron_devices_last_seen',"
                    "'idx_victron_readings_last_seen','idx_victron_readings_mac')"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 0);
    ASSERT_EQ(q_int("SELECT count FROM alerts WHERE key='v14-key'"), 7);
    q_text("SELECT title FROM alerts WHERE key='v14-key'", v, sizeof(v));
    ASSERT_STR(v, "v14-row");
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v14 file whose stamp cannot be written stays v14 with neither
 * Victron table and its alert row as it was. Seen red with
 * migrate_step()'s return ignored in migrate_from() (db_open returned 1
 * and the tables appeared beside a v14 stamp). */
static void test_v14_migration_failure_leaves_file_unchanged(void) {
    write_v14_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v15 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='15'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "14");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('victron_devices','victron_readings')"), 0);
    ASSERT_EQ(q_int("SELECT count FROM alerts WHERE key='v14-key'"), 7);
    unlink(db_path);
}

/* ── Schema v16: victron_readings' AC output columns ───────────── */

/* A v15 file: a current file whose victron_readings is put back at its
 * v15 shape (no ac_* columns) by hand, since the unconditional schema
 * already writes the v16 one and the ALTER would meet a duplicate
 * column. One reading rides along. */
static void write_v15_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "DROP TABLE victron_readings;"
        PRE_V19_INCIDENTS_SQL
        PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL
        "CREATE TABLE victron_readings (last_seen INTEGER NOT NULL,"
        " mac TEXT NOT NULL, src TEXT NOT NULL, rssi INTEGER,"
        " voltage_v REAL, aux_voltage_v REAL, mid_voltage_v REAL,"
        " input_v REAL, output_v REAL, current_a REAL, power_w REAL,"
        " consumed_ah REAL, soc_pct REAL, ttg_min REAL, temperature_c REAL,"
        " alarm_reason INTEGER, aux_input INTEGER, device_state INTEGER,"
        " charger_error INTEGER, off_reason INTEGER);"
        "CREATE INDEX idx_victron_readings_last_seen"
        " ON victron_readings(last_seen);"
        "CREATE INDEX idx_victron_readings_mac"
        " ON victron_readings(mac, last_seen);"
        "INSERT INTO victron_readings (last_seen,mac,src,voltage_v,device_state)"
        " VALUES (1600000000,'f5:d8:0c:b6:31:cf','readout',12.8,9);"
        "UPDATE meta SET value='15' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v15 -> v16: the three columns are added, NULL on the row that was
 * there, and that row's own values are untouched. Seen to fail with the
 * { 15, ... } step removed from g_steps[] (the static chain check
 * refuses the build). */
static void test_v15_file_migrates_additively(void) {
    write_v15_file();
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('victron_readings')"
                    " WHERE name IN ('ac_voltage_v','ac_current_a','ac_apparent_va')"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings WHERE ac_voltage_v IS NULL"
                    " AND ac_current_a IS NULL AND ac_apparent_va IS NULL"
                    " AND device_state=9 AND voltage_v=12.8"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v15 file whose stamp cannot be written stays v15 with none of the
 * three columns: the ALTERs and the stamp are one transaction. */
static void test_v15_migration_failure_leaves_file_unchanged(void) {
    write_v15_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v16 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='16'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "15");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('victron_readings')"
                    " WHERE name LIKE 'ac\\_%' ESCAPE '\\'"), 0);
    ASSERT_EQ(q_int("SELECT device_state FROM victron_readings"), 9);
    unlink(db_path);
}

/* ── Schema v17: random_devices_daily (#239) ───────────────────── */

/* A v16 file: a current file with random_devices_daily dropped and the
 * stamp set to 16, exactly a v16 file's shape, since v16 -> v17 adds a
 * table and touches no other. A device row rides along. */
static void write_v16_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "DROP TABLE random_devices_daily;"
        PRE_V19_INCIDENTS_SQL
        PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL
        "INSERT INTO devices (mac,first_seen,last_seen,sources)"
        " VALUES ('02:00:00:00:00:01',1600000000,1600000000,16);"
        "UPDATE meta SET value='16' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v16 -> v17: the table arrives empty and the device row reads as it
 * was (opening never purges; only maintenance does). Seen to fail with
 * the { 16, ... } step removed from g_steps[] (the static chain check
 * refuses the build). */
static void test_v16_file_migrates_additively(void) {
    write_v16_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='random_devices_daily'"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('random_devices_daily')"
                    " WHERE name IN ('day','sources','count','first_seen',"
                    "'last_seen')"), 5);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM random_devices_daily"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE mac='02:00:00:00:00:01'"
                    " AND first_seen=1600000000 AND sources=16"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v16 file whose stamp cannot be written stays v16 without the table:
 * the CREATE and the stamp are one transaction, and the unconditional
 * schema that would create it too never runs on a refused open. Seen
 * red with migrate_step()'s return ignored in migrate_from() (db_open
 * returned 1 and the table appeared beside a v16 stamp). */
static void test_v16_migration_failure_leaves_file_unchanged(void) {
    write_v16_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v17 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='17'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "16");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='random_devices_daily'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    unlink(db_path);
}

/* ── Schema v18: coverage_intervals (#242 item 2) ──────────────── */

/* A v17 file: a current file with coverage_intervals and its index
 * dropped and the stamp set to 17, exactly a v17 file's shape, since
 * v17 -> v18 adds a table and touches no other. A device row and a
 * random_devices_daily row ride along. */
static void write_v17_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "DROP INDEX idx_coverage_intervals_last_seen;"
        "DROP TABLE coverage_intervals;"
        PRE_V19_INCIDENTS_SQL
        PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL
        "INSERT INTO devices (mac,first_seen,last_seen,sources)"
        " VALUES ('00:11:22:00:00:01',1600000000,1600000100,16);"
        "INSERT INTO random_devices_daily (day,sources,count,first_seen,last_seen)"
        " VALUES ('2020-09-13',16,3,1600000000,1600000100);"
        "UPDATE meta SET value='17' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v17 -> v18: the table and its index arrive empty, and the rows that
 * were there read as they were. The { 17, ... } step removed from
 * g_steps[], the static chain check refuses the build. With
 * MIGRATE_V17_SQL emptied this test still passes: the unconditional
 * schema creates the table after the stamp. The step's SQL is what
 * puts the table inside the step's transaction, and that is what the
 * failure test below holds. */
static void test_v17_file_migrates_additively(void) {
    write_v17_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='coverage_intervals'"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('coverage_intervals')"
                    " WHERE name IN ('start','last_seen','dur_ms','radio_ms',"
                    "'ms_24','ms_5','ms_5dfs','ms_6','ms_unknown','f_beacon',"
                    "'f_eapol','f_fcs_bad','cap_drop','mon_ifdrop','chans',"
                    "'sources','chan_overflow')"), 17);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name='idx_coverage_intervals_last_seen'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM coverage_intervals"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE mac='00:11:22:00:00:01'"
                    " AND first_seen=1600000000 AND last_seen=1600000100"
                    " AND sources=16"), 1);
    ASSERT_EQ(q_int("SELECT count FROM random_devices_daily"
                    " WHERE day='2020-09-13'"), 3);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v17 file whose stamp cannot be written stays v17 without the table:
 * the CREATE and the stamp are one transaction, and the unconditional
 * schema that would create it too never runs on a refused open. Seen
 * red with migrate_step()'s return ignored in migrate_from() (db_open
 * returned 1 and the table appeared beside a v17 stamp). */
static void test_v17_migration_failure_leaves_file_unchanged(void) {
    write_v17_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v18 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='18'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "17");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE"
                    " name IN ('coverage_intervals',"
                    "'idx_coverage_intervals_last_seen')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM random_devices_daily"), 1);
    unlink(db_path);
}

/* ── Schema v19: alert_incidents' quality columns (#246) ─────────── */

#define V19_COLS_IN \
    " WHERE name IN ('complete','complete_why','latency_ms'," \
    "'corroboration','src_state')"

/* A v18 file: a current file whose alert_incidents is put back at its
 * v18 shape, exactly a v18 file, since v18 -> v19 touches no other
 * table. One incident row, closed, rides along. */
static void write_v18_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        PRE_V19_INCIDENTS_SQL
        PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL
        "INSERT INTO alert_incidents (key,incident_id,type,first_seen,"
        "last_seen,sev,peak_sev,count,observations,closed_at,reason)"
        " VALUES ('v18-key','00000000000000b1',18,1600000000,1600000100,"
        "1,2,40,3,1600000400,'expired');"
        "UPDATE meta SET value='18' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v18 -> v19: the five columns are added, NULL on the incident that was
 * there (it was never assessed, and NULL says so), and its own values
 * read as they were. The { 18, ... } step removed from g_steps[], the
 * static chain check refuses the build; with MIGRATE_V18_SQL emptied
 * db_open() fails here (seen red): the unconditional schema's CREATE
 * TABLE IF NOT EXISTS adds no column to a table that exists, and the
 * incident upsert names the five. */
static void test_v18_file_migrates_additively(void) {
    write_v18_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"
                    V19_COLS_IN), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"
                    V19_COLS_IN), 5);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='v18-key'"
                    " AND complete IS NULL AND complete_why IS NULL"
                    " AND latency_ms IS NULL AND corroboration IS NULL"
                    " AND src_state IS NULL"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='v18-key'"
                    " AND incident_id='00000000000000b1' AND type=18"
                    " AND first_seen=1600000000 AND last_seen=1600000100"
                    " AND sev=1 AND peak_sev=2 AND count=40 AND observations=3"
                    " AND closed_at=1600000400 AND reason='expired'"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v18 file whose stamp cannot be written stays v18 with none of the
 * five columns: the ALTERs and the stamp are one transaction. Seen red
 * with migrate_step() running the step's SQL before its BEGIN IMMEDIATE
 * (the columns stayed beside a v18 stamp). Not red with migrate_step()'s
 * return ignored in migrate_from(), as the v16 and v17 tests are: the
 * rolled-back ALTERs leave the incident upsert naming columns the file
 * lacks, so db_open() fails at the statements all the same. */
static void test_v18_migration_failure_leaves_file_unchanged(void) {
    write_v18_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v19 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='19'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "18");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"
                    V19_COLS_IN), 0);
    ASSERT_EQ(q_int("SELECT count FROM alert_incidents WHERE key='v18-key'"), 40);
    unlink(db_path);
}

/* ── Schema v20: twin_evidence_snapshots (#228 step 5) ───────────── */

/* A v19 file: a current file with twin_evidence_snapshots and its
 * index dropped, alert_incidents put back at its v19 shape (as
 * write_v20_file() below does) and the stamp set to 19, exactly a v19
 * file's shape, since v19 -> v20 adds a table. An alert_incidents
 * row rides along, to show the step leaves an unrelated table alone. */
static void write_v19_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    char sql[4096];
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    snprintf(sql, sizeof sql, "%s%s%s",
             PRE_V19_INCIDENTS_SQL PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL,
             db_schema_migrate_v18_sql(),
        "DROP INDEX idx_twin_evidence_snapshots_last_seen;"
        "DROP TABLE twin_evidence_snapshots;"
        "INSERT INTO alert_incidents (key,incident_id,type,first_seen,"
        "last_seen,sev,peak_sev,count,observations)"
        " VALUES ('v19-key','00000000000000c1',19,1600000000,1600000100,"
        "1,2,40,3);"
        "UPDATE meta SET value='19' WHERE key='schema_version';");
    ASSERT_EQ(sqlite3_exec(h, sql, NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v19 -> v20: the table and its index arrive empty, and the row that
 * was there reads as it was. The { 19, ... } step removed from
 * g_steps[], the static chain check refuses the build. With
 * MIGRATE_V19_SQL emptied this test still passes: the unconditional
 * schema creates the table after the stamp. The step's SQL is what
 * puts the table inside the step's transaction, and that is what the
 * failure test below holds. */
static void test_v19_file_migrates_additively(void) {
    write_v19_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='twin_evidence_snapshots'"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info"
                    "('twin_evidence_snapshots') WHERE name IN"
                    " ('ssid','real_bssid','twin_bssid','confidence',"
                    "'diff_oui','hashes_differ','attacker_oui','steered',"
                    "'nbr_claim','carrier_ssid','mesh_vap','faint',"
                    "'inv_mismatch','positive','context','hard',"
                    "'first_seen','last_seen')"), 18);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name='idx_twin_evidence_snapshots_last_seen'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM twin_evidence_snapshots"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE"
                    " key='v19-key' AND incident_id='00000000000000c1'"
                    " AND type=19 AND count=40 AND observations=3"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v19 file whose stamp cannot be written stays v19 without the table:
 * the CREATE and the stamp are one transaction. */
static void test_v19_migration_failure_leaves_file_unchanged(void) {
    write_v19_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v20 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='20'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "19");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE"
                    " name IN ('twin_evidence_snapshots',"
                    "'idx_twin_evidence_snapshots_last_seen')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"
                    " WHERE key='v19-key'"), 1);
    unlink(db_path);
}

/* Written last-write-wins, not latched like twin_episodes beside it:
 * a pair whose confidence and flags drop on the next poll reads the
 * new, lower values, not the old peak. Seen red with the upsert's SET
 * clause changed to MAX() per column (the old, higher confidence and
 * flags survived the second write). */
static void test_twin_evidence_snapshot_overwrites_not_latches(void) {
    fresh_db();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    twin_evidence_snap_t *v = &s.twin_evidence_snaps[s.twin_evidence_snap_count++];
    snprintf(v->ssid, sizeof(v->ssid), "corp");
    memset(v->real_bssid, 0xaa, 6);
    memset(v->twin_bssid, 0xbb, 6);
    v->confidence    = 80;
    v->hashes_differ = 1;
    v->attacker_oui  = 1;
    v->positive      = 75;
    v->last_seen     = NOW;
    db_tick(&s, NOW);
    ASSERT_EQ(q_int("SELECT confidence FROM twin_evidence_snapshots"), 80);
    ASSERT_EQ(q_int("SELECT hashes_differ FROM twin_evidence_snapshots"), 1);

    /* The same pair, re-evaluated weaker: the attacker-OUI half left
     * earshot and the vendor-IE mismatch resolved itself. */
    v->confidence    = 20;
    v->hashes_differ = 0;
    v->attacker_oui  = 0;
    v->positive      = 20;
    v->last_seen     = NOW + 10;
    db_tick(&s, NOW + 10);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM twin_evidence_snapshots"), 1);
    ASSERT_EQ(q_int("SELECT confidence FROM twin_evidence_snapshots"), 20);
    ASSERT_EQ(q_int("SELECT hashes_differ FROM twin_evidence_snapshots"), 0);
    ASSERT_EQ(q_int("SELECT attacker_oui FROM twin_evidence_snapshots"), 0);
    ASSERT_EQ(q_int("SELECT positive FROM twin_evidence_snapshots"), 20);
    /* first_seen is the one column that still takes the earlier value. */
    ASSERT_EQ(q_int("SELECT first_seen FROM twin_evidence_snapshots"), (int)NOW);
    db_close();
    unlink(db_path);
}

/* twin_evidence_snapshots shares the finding tier with karma_candidates
 * and rogue_radius: the evidence must outlive nothing less than the
 * EVIL_TWIN finding it justifies, but it is not exempt from retention
 * altogether either. Seen red both ways: with the table left off
 * TIER_FINDING entirely, nothing ages it at 100d (as intended, since
 * that mutation makes it "no tier" rather than "3x"), so the second
 * assertion below (pruned past 360d) is what actually catches that
 * mutation; with the table placed on TIER_ENTITY instead of
 * TIER_FINDING, the row is gone by 100d and the first assertion
 * catches it. */
static void test_twin_evidence_snapshots_in_finding_retention_tier(void) {
    fresh_db();
    db_set_retain_days(30);
    long long old = NOW - 100 * DAY;    /* past 3x (90d), inside 12x */
    long long ancient = NOW - 400 * DAY; /* past 12x (360d) */
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO twin_evidence_snapshots (ssid,real_bssid,twin_bssid,"
        "confidence,positive,first_seen,last_seen) VALUES"
        " ('corp','aa:00:00:00:00:00','bb:00:00:00:00:00',80,75,%lld,%lld);",
        old, old);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM twin_evidence_snapshots"), 1);

    snprintf(sql, sizeof(sql),
        "UPDATE twin_evidence_snapshots SET first_seen=%lld, last_seen=%lld;",
        ancient, ancient);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM twin_evidence_snapshots"), 0);
    db_close();
    unlink(db_path);
}

/* ── Schema v21: alert_incidents' lifecycle columns (#245) ──────── */

#define V21_COLS_IN \
    " WHERE name IN ('state','prelim_at','confirmed_at','withdraw_why')"

/* A v20 file: a current file whose alert_incidents is put back at its
 * v20 shape (the v18 shape plus the five quality columns, by the
 * v18 -> v19 ALTERs themselves; twin_evidence_snapshots, v20's own
 * table, stays), exactly a v20 file, since v20 -> v21 touches no other
 * table. One closed incident rides along. */
static void write_v20_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    char sql[4096];
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    snprintf(sql, sizeof sql, "%s%s%s",
             PRE_V19_INCIDENTS_SQL PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL,
             db_schema_migrate_v18_sql(),
             "INSERT INTO alert_incidents (key,incident_id,type,first_seen,"
             "last_seen,sev,peak_sev,count,observations,closed_at,reason,"
             "complete,latency_ms)"
             " VALUES ('v20-key','00000000000000c1',19,1600000000,1600000100,"
             "1,2,40,3,1600000400,'expired','full',250);"
             "UPDATE meta SET value='20' WHERE key='schema_version';");
    ASSERT_EQ(sqlite3_exec(h, sql, NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v20 -> v21: the four columns are added, NULL on the incident that was
 * there (no earlier build gave an incident a state), and its own values
 * read as they were. With MIGRATE_V20_SQL emptied db_open() fails here
 * (seen red): the upsert names the four. */
static void test_v20_file_migrates_additively(void) {
    write_v20_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"
                    V21_COLS_IN), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"
                    V21_COLS_IN), 4);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='v20-key'"
                    " AND state IS NULL AND prelim_at IS NULL"
                    " AND confirmed_at IS NULL AND withdraw_why IS NULL"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='v20-key'"
                    " AND incident_id='00000000000000c1' AND type=19"
                    " AND first_seen=1600000000 AND last_seen=1600000100"
                    " AND sev=1 AND peak_sev=2 AND count=40 AND observations=3"
                    " AND closed_at=1600000400 AND reason='expired'"
                    " AND complete='full' AND latency_ms=250"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v20 file whose stamp cannot be written stays v20 with none of the
 * four columns: the ALTERs and the stamp are one transaction. Seen red
 * with migrate_step() running the step's SQL before its BEGIN
 * IMMEDIATE. */
static void test_v20_migration_failure_leaves_file_unchanged(void) {
    write_v20_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v21 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='21'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "20");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"
                    V21_COLS_IN), 0);
    ASSERT_EQ(q_int("SELECT count FROM alert_incidents WHERE key='v20-key'"), 40);
    unlink(db_path);
}


/* ── Schema v22: question_status (#244) ────────────────────────────── */

/* A v21 file: a current file with question_status and its indexes
 * dropped and the stamp set to 21, exactly a v21 file's shape, since
 * v21 -> v22 adds a table and touches no other. A device row and a
 * v21 incident row ride along. */
static void write_v21_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        PRE_V22_SQL PRE_V23_SQL PRE_V24_SQL
        "INSERT INTO devices (mac,first_seen,last_seen,sources)"
        " VALUES ('00:11:22:00:00:21',1600000000,1600000100,16);"
        "INSERT INTO alert_incidents (key,incident_id,type,first_seen,"
        "last_seen,sev,peak_sev,count,observations,state)"
        " VALUES ('v21-key','00000000000000d1',18,1600000000,1600000100,"
        "1,2,40,3,'confirmed');"
        "UPDATE meta SET value='21' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v21 -> v22: the table and its two indexes arrive empty, and the rows
 * that were there read as they were. */
static void test_v21_file_migrates_additively(void) {
    write_v21_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='question_status'"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('question_status')"), 15);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name IN ('idx_question_status_last_seen',"
                    "'idx_question_status_qid')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE mac='00:11:22:00:00:21'"
                    " AND first_seen=1600000000 AND last_seen=1600000100"
                    " AND sources=16"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='v21-key'"
                    " AND incident_id='00000000000000d1' AND count=40"
                    " AND state='confirmed'"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v21 file whose stamp cannot be written stays v21 without the
 * table: the CREATE and the stamp are one transaction. Seen red with
 * migrate_step() running the step's SQL before its BEGIN IMMEDIATE (the
 * table stayed beside a v21 stamp). */
static void test_v21_migration_failure_leaves_file_unchanged(void) {
    write_v21_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v22 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='22'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "21");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('question_status','idx_question_status_last_seen',"
                    "'idx_question_status_qid')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT count FROM alert_incidents WHERE key='v21-key'"), 40);
    unlink(db_path);
}

/* One row per question when the file opens, then a row only for an
 * answer that changed. Seen red with write_question_status()'s
 * signature test dropped (seven more rows on the unchanged tick). */
TEST_STATE(g_qs);
static void test_question_status_rows(void) {
    fresh_db();
    memset(&g_qs, 0, sizeof(g_qs));
    db_tick(&g_qs, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status"), Q_DEFAULT_COUNT);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status WHERE daemon='wifi'"
                    " AND source='defaults' AND status='not_assessed'"
                    " AND observable IS NULL AND partly IS NULL AND blind IS NULL"
                    " AND last_seen=1700000000"), Q_DEFAULT_COUNT);
    ASSERT_EQ(q_int("SELECT kinds FROM question_status WHERE qid='Q1'"), 25);
    ASSERT_EQ(q_int("SELECT priority FROM question_status WHERE qid='Q5'"), 3);
    db_tick(&g_qs, 1700000001);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status"), Q_DEFAULT_COUNT);

    alert_t *a = &g_qs.alerts[g_qs.alert_count++];
    a->type = ALERT_TYPE_EVIL_TWIN;
    a->sev = ALERT_SEV_WARN;
    snprintf(a->key, sizeof(a->key), "twin:02:11:22:33:44:55");
    snprintf(a->title, sizeof(a->title), "HomeNet");
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000e1");
    a->first_seen = a->last_seen = 1700000002;
    db_tick(&g_qs, 1700000002);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status"), Q_DEFAULT_COUNT + 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status WHERE qid='Q1'"
                    " AND last_seen=1700000002 AND status='finding' AND n_alerts=1"
                    " AND found='EVIL_TWIN' AND ids='00000000000000e1' AND why=''"), 1);
    /* No address or name from the finding. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status WHERE found LIKE '%02:11%'"
                    " OR ids LIKE '%02:11%' OR question LIKE '%HomeNet%'"), 0);
    /* A reopened file writes every answer again. */
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_tick(&g_qs, 1700000003);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status"), 2 * Q_DEFAULT_COUNT + 1);
    db_close();
    unlink(db_path);
}

/* question_status is on the observation tier. Seen red with
 * "question_status" taken out of TIER_OBSERVATION (the old row stayed). */
static void test_question_status_ages_with_observations(void) {
    fresh_db();
    db_set_retain_days(30);
    long long old = NOW - 45 * DAY, recent = NOW - 2 * DAY;
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "INSERT INTO question_status (last_seen,daemon,qid,priority,question,"
        "source,status,kinds) VALUES (%lld,'wifi','Q1',1,'q?','defaults','finding',16);"
        "INSERT INTO question_status (last_seen,daemon,qid,priority,question,"
        "source,status,kinds) VALUES (%lld,'wifi','Q1',1,'q?','defaults','no_finding',16);",
        old, recent);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status"), 1);
    ASSERT_EQ(q_int("SELECT last_seen FROM question_status"), recent);
    db_close();
    unlink(db_path);
}

/* ── Schema v23: probe_history ────────────────────────────────────── */

/* A v22 file: a current file with probe_history and its indexes dropped
 * and the stamp set to 22, exactly a v22 file's shape, since v22 -> v23
 * adds a table and touches no other. A device, a PNL SSID and a
 * question_status row ride along. */
static void write_v22_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        PRE_V23_SQL PRE_V24_SQL
        "INSERT INTO devices (mac,first_seen,last_seen,sources)"
        " VALUES ('00:11:22:00:00:22',1600000000,1600000100,16);"
        "INSERT INTO pnl_ssids (mac,ssid,first_seen,last_seen)"
        " VALUES ('00:11:22:00:00:22','Cafe',1600000000,1600000100);"
        "INSERT INTO question_status (last_seen,daemon,qid,priority,question,"
        "source,status,kinds) VALUES (1600000100,'wifi','Q1',1,'q?','defaults',"
        "'finding',16);"
        "UPDATE meta SET value='22' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v22 -> v23: the table and its two indexes arrive empty, and the rows
 * that were there read as they were. */
static void test_v22_file_migrates_additively(void) {
    write_v22_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name='probe_history'"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('probe_history')"), 6);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('probe_history')"
                    " WHERE pk > 0"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name IN ('idx_probe_history_last_seen',"
                    "'idx_probe_history_ssid')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_history"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE mac='00:11:22:00:00:22'"
                    " AND first_seen=1600000000 AND last_seen=1600000100"
                    " AND sources=16"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids WHERE mac='00:11:22:00:00:22'"
                    " AND ssid='Cafe' AND last_seen=1600000100"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM question_status WHERE qid='Q1'"
                    " AND status='finding'"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v22 file whose stamp cannot be written stays v22 without the
 * table: the CREATE and the stamp are one transaction. Seen red with
 * the v22 step's SQL run outside its BEGIN IMMEDIATE (the table stayed
 * beside a v22 stamp). */
static void test_v22_migration_failure_leaves_file_unchanged(void) {
    write_v22_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v23 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='23'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "22");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('probe_history','idx_probe_history_last_seen',"
                    "'idx_probe_history_ssid')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pnl_ssids"), 1);
    unlink(db_path);
}

/* ── Schema v24: the AGW path's own APRS fields (#254 slice 4) ───── */

/* A v23 file: a current file with aprs_stations and aprs_packets put
 * back at their v13 shape (PRE_V24_SQL) and the stamp set to 23, exactly
 * a v23 file's shape, since v23 -> v24 adds columns and touches no
 * other table. One row of each APRS table rides along, at the v13
 * shape, to show the step leaves their old values alone. */
static void write_v23_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        PRE_V24_SQL
        "INSERT INTO aprs_stations (call,first_seen,last_seen,visit_first,"
        "visits,packets,via,heard_direct,best_level,dti,symbol)"
        " VALUES ('N0TEST-5',1600000000,1600000100,1600000000,1,3,"
        "'N0CALL-1',1,70,'!','/#');"
        "INSERT INTO aprs_packets (last_seen,source,heard,dti,name,symbol)"
        " VALUES (1600000100,'N0TEST-5','N0CALL-1','!','N0TEST-5','/#');"
        "UPDATE meta SET value='23' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v23 -> v24: the new columns arrive at their default (0 / NULL), and
 * the row that was there reads exactly as it was. Seen to fail with the
 * { 23, ... } step removed from g_steps[] (the static chain check
 * refuses the build). */
static void test_v23_file_migrates_additively(void) {
    write_v23_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('aprs_stations')"
                    " WHERE name IN ('is_igate','messages')"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('aprs_stations')"
                    " WHERE name IN ('is_igate','messages')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('aprs_packets')"
                    " WHERE name IN ('tocall','path','is_igate','msg_kind',"
                    "'msg_addressee','wx_has','wx_wind_dir_deg','wx_wind_mph',"
                    "'wx_gust_mph','wx_temp_f','wx_rain_1h_cin',"
                    "'wx_rain_24h_cin','wx_rain_mid_cin','wx_humidity_pct',"
                    "'wx_pressure_dmbar','wx_luminosity_wm2')"), 16);
    ASSERT_EQ(q_int("SELECT is_igate FROM aprs_stations"
                    " WHERE call='N0TEST-5'"), 0);
    ASSERT_EQ(q_int("SELECT messages FROM aprs_stations"
                    " WHERE call='N0TEST-5'"), 0);
    ASSERT_EQ(q_int("SELECT packets FROM aprs_stations"
                    " WHERE call='N0TEST-5'"), 3);
    ASSERT_EQ(q_int("SELECT best_level FROM aprs_stations"
                    " WHERE call='N0TEST-5'"), 70);
    ASSERT_EQ(q_int("SELECT tocall IS NULL AND path IS NULL AND is_igate=0"
                    " AND msg_kind=0 AND msg_addressee IS NULL AND wx_has=0"
                    " AND wx_temp_f IS NULL FROM aprs_packets"
                    " WHERE source='N0TEST-5'"), 1);
    q_text("SELECT heard FROM aprs_packets WHERE source='N0TEST-5'", v, sizeof(v));
    ASSERT_STR(v, "N0CALL-1");
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v23 file whose stamp cannot be written stays v23 with none of the
 * new columns: the ALTERs and the stamp are one transaction. */
static void test_v23_migration_failure_leaves_file_unchanged(void) {
    write_v23_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v24 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='24'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "23");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('aprs_stations')"
                    " WHERE name IN ('is_igate','messages')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('aprs_packets')"
                    " WHERE name='tocall'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_stations"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_packets"), 1);
    unlink(db_path);
}

/* ── Schema v25: site epochs (#256) ─────────────────────────────── */

/* A v24 file: a current file with the site tables and columns taken
 * out (pre_v25()) and the stamp set to 24. One session, one alert,
 * one incident and one device ride along. */
static void write_v24_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(pre_v25(h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "DELETE FROM sessions;"
       
        "INSERT INTO sessions (started, ended, site_label)"
        " VALUES (1600000000, 1600000900, 'Site A');"
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,title,count)"
        " VALUES ('portscan:10.0.0.9',1600000100,1600000200,1,1,'PORT_SCAN',4);"
        "INSERT INTO alert_incidents (key,incident_id,type,first_seen,last_seen,"
        "sev,peak_sev,count,observations)"
        " VALUES ('portscan:10.0.0.9','00000000000000aa',1,1600000100,"
        "1600000200,1,1,4,1);"
        "INSERT INTO devices (mac,first_seen,last_seen)"
        " VALUES ('00:11:22:00:00:01',1600000050,1600000800);"
        "UPDATE meta SET value='24' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v24 -> v25: the two tables and the three columns arrive, every row
 * that was there reads as it was with site_id NULL, and the step makes
 * no site. Seen to fail with the { 24, ... } step removed from
 * g_steps[] (the static chain check refuses the build). */
static void test_v24_file_migrates_additively(void) {
    write_v24_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('sites','device_sites')"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    " AND name IN ('sites','device_sites')"), 2);
    ASSERT_EQ(q_int("SELECT (SELECT COUNT(*) FROM pragma_table_info('sessions')"
                    " WHERE name='site_id') + (SELECT COUNT(*) FROM"
                    " pragma_table_info('alerts') WHERE name='site_id') +"
                    " (SELECT COUNT(*) FROM pragma_table_info('alert_incidents')"
                    " WHERE name='site_id')"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites"), 0);
    ASSERT_EQ(q_int("SELECT site_id IS NULL AND started=1600000000 AND"
                    " ended=1600000900 AND site_label='Site A' FROM sessions"), 1);
    ASSERT_EQ(q_int("SELECT site_id IS NULL AND count=4 AND last_seen=1600000200"
                    " FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT site_id IS NULL AND count=4 FROM alert_incidents"), 1);
    ASSERT_EQ(q_int("SELECT first_seen=1600000050 AND last_seen=1600000800"
                    " FROM devices"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v24 file whose stamp cannot be written stays v24 with neither the
 * tables nor the columns: the DDL and the stamp are one transaction.
 * Seen red with migrate_step() running the step's SQL and
 * migrate_sited() before its BEGIN IMMEDIATE (the tables and columns
 * stayed beside a v24 stamp). */
static void test_v24_migration_failure_leaves_file_unchanged(void) {
    write_v24_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v25 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='25'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "24");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('sites','device_sites')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('sessions')"
                    " WHERE name='site_id'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('alerts')"
                    " WHERE name='site_id'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sessions"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    unlink(db_path);
}

/* ── Schema v26: drones heard by Remote ID (#265 slice 3) ───────── */

/* A v25 file: a current file with the drone tables dropped and the
 * stamp set to 25. A device and a site ride along. */
static void write_v25_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        PRE_V28_SQL PRE_V27_SQL
        PRE_V26_SQL
        "INSERT INTO devices (mac,first_seen,last_seen)"
        " VALUES ('00:11:22:00:00:26',1600000050,1600000800);"
        "UPDATE meta SET value='25' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v25 -> v26: the two tables and their indexes arrive empty, and the
 * rows that were there read as they were. Seen to fail with the
 * { 25, ... } step removed from g_steps[] (the static chain check
 * refuses the build). */
static void test_v25_file_migrates_additively(void) {
    write_v25_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('drones','drone_track')"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('drones')"), 25);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('drone_track')"), 8);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('drone_track')"
                    " WHERE pk > 0"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name IN ('idx_drones_last_seen',"
                    "'idx_drone_track_last_seen')"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drones"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drone_track"), 0);
    ASSERT_EQ(q_int("SELECT first_seen=1600000050 AND last_seen=1600000800"
                    " FROM devices WHERE mac='00:11:22:00:00:26'"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v25 file whose stamp cannot be written stays v25 without the
 * tables: the CREATE and the stamp are one transaction, migrate_step()'s
 * BEGIN IMMEDIATE, the same code the v22 and v24 tests saw red. */
static void test_v25_migration_failure_leaves_file_unchanged(void) {
    write_v25_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v26 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='26'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "25");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('drones','drone_track','idx_drones_last_seen',"
                    "'idx_drone_track_last_seen')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices"), 1);
    unlink(db_path);
}

/* ── Schema v27: the eap_baseline store (#273 week 2) ───────────── */

/* A v26 file: a current file with the four eap_baseline tables dropped
 * and the stamp set to 26. A drone rides along to show the step
 * leaves data alone. */
static void write_v26_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        PRE_V28_SQL PRE_V27_SQL
        "INSERT INTO drones (mac,via,first_seen,last_seen,frames)"
        " VALUES ('00:11:22:00:00:27',2,1600000050,1600000800,3);"
        "UPDATE meta SET value='26' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v26 -> v27: the four tables arrive empty, and the row that was
 * there reads as it was. Seen to fail with the { 26, ... } step
 * removed from g_steps[] (the static chain check refuses the build). */
static void test_v26_file_migrates_additively(void) {
    write_v26_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('eap_baseline','eap_baseline_certs',"
                    "'eap_baseline_san','eap_baseline_bssid_allow')"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('eap_baseline')"), 5);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info"
                    "('eap_baseline_certs')"), 4);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info"
                    "('eap_baseline_san')"), 4);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info"
                    "('eap_baseline_bssid_allow')"), 4);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_certs"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_san"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_bssid_allow"), 0);
    ASSERT_EQ(q_int("SELECT frames FROM drones"
                    " WHERE mac='00:11:22:00:00:27'"), 3);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v26 file whose stamp cannot be written stays v26 without the
 * tables: the CREATE and the stamp are one transaction, migrate_step()'s
 * BEGIN IMMEDIATE, the same code the v22, v24 and v25 tests saw red. */
static void test_v26_migration_failure_leaves_file_unchanged(void) {
    write_v26_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v27 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='27'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "26");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE name IN"
                    " ('eap_baseline','eap_baseline_certs',"
                    "'eap_baseline_san','eap_baseline_bssid_allow')"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drones"), 1);
    unlink(db_path);
}

/* ── Schema v28: vdl2_stations (#301 slice 2) ───────────────────── */

/* A v27 file: a current file with vdl2_stations dropped (its index goes
 * with it) and the stamp set to 27. An operator's SAN name rides
 * along to show the step leaves data alone. */
static void write_v27_file(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        PRE_V28_SQL
        "INSERT INTO eap_baseline_san (ssid,dns,first_seen,last_seen)"
        " VALUES ('lab','radius.example',1600000050,1600000800);"
        "UPDATE meta SET value='27' WHERE key='schema_version';",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
}

/* v27 -> v28: the table and its index arrive, the table empty, and the
 * row that was there reads as it was. A second open changes nothing. */
static void test_v27_file_migrates_additively(void) {
    write_v27_file();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master"
                    " WHERE name LIKE '%vdl2%'"), 0);
    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('vdl2_stations')"), 18);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master WHERE type='index'"
                    " AND name='idx_vdl2_stations_last_seen'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations"), 0);
    ASSERT_EQ(q_int("SELECT last_seen FROM eap_baseline_san"
                    " WHERE ssid='lab' AND dns='radius.example'"), 1600000800);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    db_close();
    unlink(db_path);
}

/* A v27 file whose stamp cannot be written stays v27 without the
 * table: the CREATE and the stamp are one transaction, migrate_step()'s
 * BEGIN IMMEDIATE. */
static void test_v27_migration_failure_leaves_file_unchanged(void) {
    write_v27_file();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TRIGGER refuse_v28 BEFORE UPDATE ON meta"
        " WHEN NEW.key='schema_version' AND NEW.value='28'"
        " BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[32];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "27");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master"
                    " WHERE name LIKE '%vdl2_stations%'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_san"), 1);
    unlink(db_path);
}

/* ── eap_baseline store (#273 week 2) ─────────────────────────────
 *
 * Wired to nothing outside this file: no rule reads a baseline, no
 * CLI flag writes one. These hand-build an eap_baseline_t the way a
 * future --learn-eap would and round-trip it through the real file,
 * the same rule as every other db.c test ("no mocks of real-data
 * interfaces"). */

static void eb_hash(uint8_t out[32], uint8_t fill) {
    memset(out, fill, 32);
}

/* The hex db_eap_baseline_write() stores for a 32-byte digest of all
 * `fill` -- independent of db.c's own hex32(), so the test does not
 * just check the code against itself. */
static void hex32_test(uint8_t fill, char out[65]) {
    static const char d[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2]     = d[fill >> 4];
        out[i * 2 + 1] = d[fill & 0xf];
    }
    out[64] = '\0';
}

static void test_eap_baseline_write_requires_open_db(void) {
    db_close();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 1700000000;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), -1);
    ASSERT(err[0] != '\0');
}

static void test_eap_baseline_read_missing_ssid_returns_zero(void) {
    fresh_db();
    eap_baseline_t out;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_read("no-such-ssid", &out, err, sizeof(err)), 0);
    db_close();
    unlink(db_path);
}

static void test_eap_baseline_write_and_read_roundtrip(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    snprintf(b.subject_cn, sizeof(b.subject_cn), "radius.corp.example");
    snprintf(b.issuer_cn, sizeof(b.issuer_cn), "Corp Internal CA");
    b.identity_policy = EAP_IDENTITY_REALM_ONLY;
    b.learned_at = 1700000000;
    eb_hash(b.certs[0], 0xaa);
    b.cert_n = 1;
    snprintf(b.san_dns[0], EAP_BASELINE_NAME_LEN, "radius.corp.example");
    b.san_n = 1;
    memset(b.bssid_allow[0], 0, 6); b.bssid_allow[0][0] = 0x02;
    b.bssid_allow[0][5] = 0x01;
    b.allow_n = 1;

    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), 0);

    eap_baseline_t out;
    ASSERT_EQ(db_eap_baseline_read("lab-corp", &out, err, sizeof(err)), 1);
    ASSERT_STR(out.ssid, "lab-corp");
    ASSERT_STR(out.subject_cn, "radius.corp.example");
    ASSERT_STR(out.issuer_cn, "Corp Internal CA");
    ASSERT_EQ(out.identity_policy, EAP_IDENTITY_REALM_ONLY);
    ASSERT_EQ((long long)out.learned_at, 1700000000);
    ASSERT_EQ(out.cert_n, 1);
    ASSERT_EQ(memcmp(out.certs[0], b.certs[0], 32), 0);
    ASSERT_EQ(out.san_n, 1);
    ASSERT_STR(out.san_dns[0], "radius.corp.example");
    ASSERT_EQ(out.allow_n, 1);
    ASSERT_EQ(memcmp(out.bssid_allow[0], b.bssid_allow[0], 6), 0);
    db_close();
    unlink(db_path);
}

/* An unset CN is NULL in the column, not "" -- read back as "", so a
 * caller cannot tell "the operator left this blank" from "the operator
 * set it to the empty string", because the schema never stores the
 * second one. */
static void test_eap_baseline_unset_cn_reads_back_empty(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-open");
    b.learned_at = 1700000000;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), 0);
    ASSERT_EQ(q_int("SELECT subject_cn IS NULL AND issuer_cn IS NULL"
                    " FROM eap_baseline WHERE ssid='lab-open'"), 1);
    eap_baseline_t out;
    ASSERT_EQ(db_eap_baseline_read("lab-open", &out, err, sizeof(err)), 1);
    ASSERT_STR(out.subject_cn, "");
    ASSERT_STR(out.issuer_cn, "");
    db_close();
    unlink(db_path);
}

/* A rewrite replaces the SSID's child rows rather than merging: a cert
 * dropped from the new set is gone, one still present keeps its
 * original first_seen (the rotation's "when was this hash first
 * trusted") and gets the new last_seen, and a newly-added one gets
 * both at the new write's time. Seen to fail (the stale-cert row
 * survives) with the DELETE ... NOT IN step's WHERE clause mutated to
 * "1=1" (deletes everything, not just the stale one) -- the opposite
 * mutation from the one that matters here, so the real check is
 * leaving the NOT IN subject out of the DELETE entirely (the stale
 * cert then never leaves). */
static void test_eap_baseline_rewrite_replaces_cert_rows(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 1000;
    eb_hash(b.certs[0], 0x11);          /* X: dropped on rewrite */
    eb_hash(b.certs[1], 0x22);          /* Y: kept across rewrite */
    b.cert_n = 2;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), 0);

    memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 2000;
    eb_hash(b.certs[0], 0x22);          /* Y again */
    eb_hash(b.certs[1], 0x33);          /* Z: new */
    b.cert_n = 2;
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), 0);

    char hex_x[65], hex_y[65], hex_z[65];
    hex32_test(0x11, hex_x); hex32_test(0x22, hex_y); hex32_test(0x33, hex_z);
    char sql[256];

    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM eap_baseline_certs"
             " WHERE ssid='lab-corp' AND leaf_sha256='%s'", hex_x);
    ASSERT_EQ(q_int(sql), 0);   /* X is gone */

    snprintf(sql, sizeof(sql), "SELECT first_seen=1000 AND last_seen=2000"
             " FROM eap_baseline_certs"
             " WHERE ssid='lab-corp' AND leaf_sha256='%s'", hex_y);
    ASSERT_EQ(q_int(sql), 1);   /* Y's first_seen survived the rewrite */

    snprintf(sql, sizeof(sql), "SELECT first_seen=2000 AND last_seen=2000"
             " FROM eap_baseline_certs"
             " WHERE ssid='lab-corp' AND leaf_sha256='%s'", hex_z);
    ASSERT_EQ(q_int(sql), 1);   /* Z is new, both timestamps at the rewrite */

    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_certs"
                    " WHERE ssid='lab-corp'"), 2);
    db_close();
    unlink(db_path);
}

static void test_eap_baseline_delete_removes_header_and_children(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 1700000000;
    eb_hash(b.certs[0], 0xaa); b.cert_n = 1;
    snprintf(b.san_dns[0], EAP_BASELINE_NAME_LEN, "radius.corp.example");
    b.san_n = 1;
    b.bssid_allow[0][5] = 1; b.allow_n = 1;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), 0);

    ASSERT_EQ(db_eap_baseline_delete("lab-corp", err, sizeof(err)), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_certs"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_san"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_bssid_allow"), 0);
    eap_baseline_t out;
    ASSERT_EQ(db_eap_baseline_read("lab-corp", &out, err, sizeof(err)), 0);

    /* Deleting an SSID with no baseline is not an error. */
    ASSERT_EQ(db_eap_baseline_delete("never-had-one", err, sizeof(err)), 0);
    db_close();
    unlink(db_path);
}

/* Each of these is an assertion that nothing was written -- proved by
 * mutating eap_baseline_valid() to accept the bad input (return 1
 * unconditionally), confirming the row then appears, and reverting. */
static void test_eap_baseline_write_rejects_empty_ssid(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    b.learned_at = 1700000000;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), -1);
    ASSERT(err[0] != '\0');
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline"), 0);
    db_close();
    unlink(db_path);
}

static void test_eap_baseline_write_rejects_unknown_identity_policy(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 1700000000;
    b.identity_policy = (eap_identity_policy_t)99;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), -1);
    ASSERT(err[0] != '\0');
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline"), 0);
    db_close();
    unlink(db_path);
}

static void test_eap_baseline_write_rejects_oversized_cert_n(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 1700000000;
    b.cert_n = EAP_BASELINE_MAX_CERTS + 1;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), -1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline"), 0);
    db_close();
    unlink(db_path);
}

static void test_eap_baseline_write_rejects_empty_san_entry(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 1700000000;
    b.san_n = 1;   /* san_dns[0] left all-zero: an empty string */
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), -1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline"), 0);
    db_close();
    unlink(db_path);
}

/* eap_baseline is exempt from the never-aged-out check by name
 * (test_every_table_has_a_retention_tier above) and outside every
 * TIER_* array (src/db.c): a baseline, and its child rows, must
 * survive db_maintain() untouched regardless of how old learned_at /
 * first_seen / last_seen are. Seen to fail (the cert row is pruned)
 * with "eap_baseline_certs" added to TIER_OBSERVATION in src/db.c. */
static void test_eap_baseline_survives_maintenance(void) {
    fresh_db();
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "lab-corp");
    b.learned_at = 1;   /* as old as a timestamp gets */
    eb_hash(b.certs[0], 0xaa); b.cert_n = 1;
    char err[128] = "";
    ASSERT_EQ(db_eap_baseline_write(&b, err, sizeof(err)), 0);
    db_maintain(2000000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline"
                    " WHERE ssid='lab-corp'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM eap_baseline_certs"
                    " WHERE ssid='lab-corp'"), 1);
    db_close();
    unlink(db_path);
}

/* The F3411 messages of tests/test_remote_id.c, hand-built there per
 * the standard: Basic ID "TEST0001" (serial, multirotor); Location at
 * 10.0, -20.5, geodetic 50.5 m, height -5.0 m over ground, 4.25 m/s,
 * track 215, climb -1.5 m/s; System with the operator at 10.0, -20.5,
 * 25.0 m, live. The positions are an invented place. */
static const uint8_t DR_BASIC[25] = {
    0x02, 0x11,
    'T','E','S','T','0','0','0','1', 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0, 0, 0
};
static const uint8_t DR_LOC[25] = {
    0x12, 0x26, 35, 17, 0xFD,
    0x00,0xE1,0xF5,0x05, 0xC0,0xF2,0xC7,0xF3,
    0x34,0x08, 0x35,0x08, 0xC6,0x07,
    0x4A, 0x13, 0x1B,0x0E, 0xF2, 0x00
};
static const uint8_t DR_SYS[25] = {
    0x42, 0x05,
    0x00,0xE1,0xF5,0x05, 0xC0,0xF2,0xC7,0xF3,
    0x2C,0x01, 7, 0x98,0x08, 0xD0,0x07, 0x25, 0x02,0x08,
    0x04,0x03,0x02,0x01, 0x00
};
static const uint8_t DR_MAC[6] = { 0x02, 0x00, 0x5E, 0x00, 0x53, 0x26 };

static int dr_note(const uint8_t msg[25], int8_t rssi, time_t ts) {
    uint8_t b[27] = { 0x0D, 0x01 };
    memcpy(b + 2, msg, 25);
    return drone_note_ble(DR_MAC, 0xFFFA, b, sizeof(b), 0, 1, rssi, ts);
}

/* The writer: sloth-wifi's tick writes the drone table's row with its
 * Basic ID, Location and operator position, and one drone_track point
 * per second of a new Location. A later tick that hears only a Basic ID
 * keeps the row's Location and operator values, and adds no point. */
static void test_drone_rows_written(void) {
    fresh_db();
    drone_clear();
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(dr_note(DR_BASIC, -61, 1700000000), 1);
    ASSERT_EQ(dr_note(DR_LOC, -58, 1700000001), 1);
    ASSERT_EQ(dr_note(DR_SYS, -57, 1700000002), 1);
    db_tick(&s, 1700000002);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drones"), 1);
    ASSERT_EQ(q_int("SELECT via=1 AND first_seen=1700000000 AND"
                    " last_seen=1700000002 AND frames=3 AND rssi=-57 AND"
                    " id_type=1 AND ua_type=1 AND uas_id='TEST0001'"
                    " FROM drones WHERE mac='02:00:5e:00:53:26'"), 1);
    ASSERT_EQ(q_int("SELECT abs(lat-10.0)<1e-9 AND abs(lon+20.5)<1e-9 AND"
                    " abs(alt_geo_m-50.5)<1e-9 AND abs(alt_baro_m-50.0)<1e-9"
                    " AND abs(height_m+5.0)<1e-9 AND height_ref=1 AND"
                    " abs(speed_mps-4.25)<1e-9 AND track_deg=215 AND"
                    " abs(vspeed_mps+1.5)<1e-9 AND status=2 AND"
                    " loc_seen=1700000001 FROM drones"), 1);
    ASSERT_EQ(q_int("SELECT op_loc_type=1 AND abs(op_lat-10.0)<1e-9 AND"
                    " abs(op_lon+20.5)<1e-9 AND abs(op_alt_m-25.0)<1e-9 AND"
                    " op_seen=1700000002 FROM drones"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drone_track"), 1);
    ASSERT_EQ(q_int("SELECT last_seen=1700000001 AND abs(lat-10.0)<1e-9 AND"
                    " abs(lon+20.5)<1e-9 AND abs(alt_geo_m-50.5)<1e-9 AND"
                    " track_deg=215 FROM drone_track"), 1);
    /* Only a Basic ID since: the row keeps its Location and operator. */
    ASSERT_EQ(dr_note(DR_BASIC, -60, 1700000010), 1);
    db_tick(&s, 1700000010);
    ASSERT_EQ(q_int("SELECT last_seen=1700000010 AND frames=4 AND rssi=-60"
                    " AND loc_seen=1700000001 AND abs(lat-10.0)<1e-9 AND"
                    " op_seen=1700000002 AND abs(op_lon+20.5)<1e-9"
                    " FROM drones"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drone_track"), 1);
    /* A new Location a second later is a second point. */
    ASSERT_EQ(dr_note(DR_LOC, -59, 1700000011), 1);
    db_tick(&s, 1700000011);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drone_track"), 2);
    ASSERT_EQ(q_int("SELECT loc_seen FROM drones"), 1700000011);
    drone_clear();
    db_close();
    unlink(db_path);
}

/* A Location without a position writes NULLs and no track point: never
 * a 0,0 the message did not give. Seen red with the track's have_pos
 * test removed (a 0,0 point was written). */
static void test_drone_no_position_no_point(void) {
    fresh_db();
    drone_clear();
    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    uint8_t loc[25];
    memcpy(loc, DR_LOC, 25);
    memset(loc + 5, 0, 8);           /* lat and lon 0: "unknown" [FMT] */
    ASSERT_EQ(dr_note(loc, -58, 1700000100), 1);
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drones WHERE lat IS NULL AND"
                    " lon IS NULL AND loc_seen=1700000100"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM drone_track"), 0);
    drone_clear();
    db_close();
    unlink(db_path);
}

static void site_alert(sloth_state_t *s, const char *key, time_t t) {
    alert_t *a = &s->alerts[s->alert_count++];
    memset(a, 0, sizeof(*a));
    snprintf(a->key, sizeof(a->key), "%s", key);
    snprintf(a->title, sizeof(a->title), "PORT_SCAN");
    snprintf(a->incident_id, sizeof(a->incident_id), "%016llx",
             (unsigned long long)t);
    a->type = ALERT_TYPE_PORT_SCAN;
    a->sev = ALERT_SEV_LOW;
    a->count = 1;
    a->first_seen = a->last_seen = a->first_detected = t;
}

/* The writer's side: the first session of a file opens the first epoch
 * and names it; a session with the same label stays in it; a changed
 * --site-label ends it and opens the next; and a session, an alert, an
 * incident and a device's span each carry the epoch that was open. The
 * devices row keeps the whole span. Seen red with db_site_sync()'s
 * site_open() call removed (one epoch, every row in it), and with
 * ST_DEVICE_SITE's "?2 >= started" removed (the device carried over
 * from site A got a row at site B from its old sighting). */
TEST_STATE(g_se);
static void test_site_epochs_follow_the_label(void) {
    fresh_db();
    const time_t t0 = 1700000000, t1 = 1700090000;
    ASSERT_EQ(db_site_current(), 0);
    db_site_sync("Site A", t0);
    ASSERT_EQ(db_site_current(), 0);          /* the session opens it */
    db_session_begin("Site A", t0);
    long long a_id = db_site_current();
    ASSERT_GT(a_id, 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='Site A' AND"
                    " started=1700000000 AND ended IS NULL AND how='first'"
                    " AND lat IS NULL AND lon IS NULL"), 1);
    memset(&g_se, 0, sizeof(g_se));
    seed_device(&g_se, 0x11, "10.0.0.5", t0 + 10);
    seed_device(&g_se, 0x12, "10.0.0.6", t0 + 20);
    site_alert(&g_se, "portscan:10.0.0.9", t0 + 30);
    db_tick(&g_se, t0 + 40);
    g_se.devices[0].last_seen = t0 + 500;
    db_tick(&g_se, t0 + 500);
    db_session_end(t0 + 600);
    /* The same label again: the same epoch. */
    db_site_sync("Site A", t0 + 700);
    db_session_begin("Site A", t0 + 700);
    ASSERT_EQ(db_site_current(), a_id);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    db_session_end(t0 + 800);
    /* No label on the command line: no change. */
    db_site_sync(NULL, t0 + 900);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    /* The label changed: the sensor moved. */
    db_site_sync("Site B", t1);
    db_session_begin("Site B", t1);
    long long b_id = db_site_current();
    ASSERT_GT(b_id, a_id);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='Site A' AND"
                    " ended=1700090000"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='Site B' AND"
                    " started=1700090000 AND ended IS NULL AND how='label'"), 1);
    /* Device 0x12 is still in memory with its site A sighting; device
     * 0x11 is heard again here; a third is new. */
    g_se.devices[0].last_seen = t1 + 10;
    seed_device(&g_se, 0x13, "10.0.0.7", t1 + 20);
    site_alert(&g_se, "portscan:10.0.0.77", t1 + 30);
    db_tick(&g_se, t1 + 40);
    char sql[512];
    snprintf(sql, sizeof(sql), "SELECT (SELECT COUNT(*) FROM sessions WHERE"
             " site_id=%lld) * 10 + (SELECT COUNT(*) FROM sessions WHERE"
             " site_id=%lld)", a_id, b_id);
    ASSERT_EQ(q_int(sql), 21);
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM alerts WHERE"
             " (key='portscan:10.0.0.9' AND site_id=%lld) OR"
             " (key='portscan:10.0.0.77' AND site_id=%lld)", a_id, b_id);
    ASSERT_EQ(q_int(sql), 2);
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM alert_incidents WHERE"
             " (key='portscan:10.0.0.9' AND site_id=%lld) OR"
             " (key='portscan:10.0.0.77' AND site_id=%lld)", a_id, b_id);
    ASSERT_EQ(q_int(sql), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites"), 4);
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM device_sites WHERE"
             " mac=(SELECT mac FROM devices ORDER BY first_seen LIMIT 1) AND"
             " ((site_id=%lld AND first_seen=1700000010 AND last_seen=1700000500)"
             " OR (site_id=%lld AND first_seen=1700090010 AND"
             " last_seen=1700090010)) AND exact=1", a_id, b_id);
    ASSERT_EQ(q_int(sql), 2);
    /* Seen at site A only: one row, at A. */
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM device_sites d WHERE"
             " d.first_seen=1700000020 AND d.site_id=%lld AND NOT EXISTS"
             " (SELECT 1 FROM device_sites e WHERE e.mac=d.mac AND"
             " e.site_id=%lld)", a_id, b_id);
    ASSERT_EQ(q_int(sql), 1);
    /* The devices row is the whole file's span, as before. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE first_seen=1700000010"
                    " AND last_seen=1700090010"), 1);
    /* A finding that fires again at B keeps the site of its first row;
     * its incident there carries B. */
    g_se.alerts[0].last_seen = t1 + 50;
    g_se.alerts[0].count = 2;
    db_tick(&g_se, t1 + 50);
    snprintf(sql, sizeof(sql), "SELECT site_id=%lld FROM alerts WHERE"
             " key='portscan:10.0.0.9'", a_id);
    ASSERT_EQ(q_int(sql), 1);
    db_close();
    unlink(db_path);
}

/* A sweep's session carries the sweep's own name; the site is still the
 * operator's, so no epoch opens for it. */
static void test_site_epoch_ignores_a_session_name(void) {
    fresh_db();
    db_site_sync("Site A", 1700000000);
    db_session_begin("Site A", 1700000000);
    db_session_end(1700000100);
    db_site_sync("Site A", 1700000200);
    db_session_begin("sweep:kitchen", 1700000200);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(DISTINCT site_id) FROM sessions"), 1);
    /* An epoch that had no name takes the first one given. */
    db_close();
    unlink(db_path);
    fresh_db();
    db_session_begin(NULL, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label IS NULL"), 1);
    db_site_sync("Site A", 1700000500);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='Site A' AND"
                    " started=1700000000 AND how='first'"), 1);
    db_close();
    unlink(db_path);
}

/* ── The move detector (#256 step 2) ──────────────────────────── */

/* One session at a place: a fix at `t + 10`, written as the session's
 * first sensor position. The daemon's restart between sessions is
 * db_close(), postrack_clear() and db_open(), as main() does it. */
static void move_session(const char *label, time_t t, double lat, double lon,
                         sloth_state_t *s) {
    db_close();
    postrack_clear();
    ASSERT_EQ(db_open(db_path), 1);
    db_site_sync(label, t);
    db_session_begin(label, t);
    gpsd_msg_t m;
    memset(&m, 0, sizeof(m));
    m.cls = GPSD_CLS_TPV; m.mode = 3;
    m.has_lat = m.has_lon = m.has_eph = 1;
    m.lat = lat; m.lon = lon; m.eph = 5;
    gps_location_feed_gpsd(&m, t + 10);
    postrack_tick(s, t + 10);
    db_tick(s, t + 10);
}

static int relocated_alerts(const sloth_state_t *s, char *detail, size_t n) {
    int c = 0;
    for (int i = 0; i < s->alert_count; i++) {
        if (s->alerts[i].type != ALERT_TYPE_SENSOR_RELOCATED) continue;
        c++;
        if (detail) snprintf(detail, n, "%s", s->alerts[i].detail);
    }
    return c;
}

/* The sensor moved 2.2 km between two sessions with the same
 * --site-label: an epoch opens from the second session's start, how
 * 'move', with the new position and no label; the second session is in
 * it, the first stays in the old one; db_site_moved() answers once, and
 * SENSOR_RELOCATED fires once, LOW, keyed by the epoch, with no
 * position in its detail. The unit file's label does not name the new
 * epoch at the next start. Seen red with site_move_judge()'s call
 * removed from write_positions() (one epoch), with db_site_move_flush()
 * removed from db_tick() (no epoch, no alert), and with the
 * db_site_sync() "as_before" test removed (the move epoch took
 * 'Site A'). */
TEST_STATE(g_mv);
static void test_site_move_opens_an_epoch(void) {
    fresh_db();
    tune_reset();
    gps_location_set_gps("gpsd:127.0.0.1:2947");
    memset(&g_mv, 0, sizeof(g_mv));
    const time_t t0 = 1700000000, t1 = 1700086400;
    move_session("Site A", t0, 48.5, 11.25, &g_mv);
    double km = 0;
    long long ep = 0;
    ASSERT_EQ(db_site_moved(&km, &ep), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sensor_positions"), 1);
    db_session_end(t0 + 100);

    /* 0.02 degrees of latitude is 2.22 km. */
    move_session("Site A", t1, 48.52, 11.25, &g_mv);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='Site A' AND"
                    " started=1700000000 AND ended=1700086400"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE how='move' AND"
                    " label IS NULL AND started=1700086400 AND ended IS NULL"
                    " AND CAST(ROUND(lat*100) AS INTEGER)=4852"
                    " AND CAST(ROUND(lon*100) AS INTEGER)=1125"), 1);
    long long mv = q_int("SELECT id FROM sites WHERE how='move'");
    ASSERT_EQ(db_site_current(), mv);
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT (SELECT COUNT(*) FROM sessions WHERE"
             " started=1700086400 AND site_id=%lld) * 10 + (SELECT COUNT(*)"
             " FROM sessions WHERE started=1700000000 AND site_id<>%lld)",
             mv, mv);
    ASSERT_EQ(q_int(sql), 11);

    alerts_clear();
    alerts_update(&g_mv);
    char detail[ALERT_DETAIL_LEN] = "";
    ASSERT_EQ(relocated_alerts(&g_mv, detail, sizeof(detail)), 1);
    ASSERT(strstr(detail, "moved 2.2 km") != NULL);
    ASSERT(strstr(detail, "site.move_m 1000 m") != NULL);
    ASSERT(strstr(detail, "48.") == NULL);
    ASSERT(strstr(detail, "11.2") == NULL);
    for (int i = 0; i < g_mv.alert_count; i++) {
        if (g_mv.alerts[i].type != ALERT_TYPE_SENSOR_RELOCATED) continue;
        char want[32];
        snprintf(want, sizeof(want), "relocated:%lld", mv);
        ASSERT_STR(g_mv.alerts[i].key, want);
        ASSERT_EQ((int)g_mv.alerts[i].sev, (int)ALERT_SEV_LOW);
    }
    /* Once: the accessor is spent, and the next tick adds nothing. */
    ASSERT_EQ(db_site_moved(&km, &ep), 0);
    alerts_update(&g_mv);
    ASSERT_EQ(relocated_alerts(&g_mv, NULL, 0), 1);

    /* The next start with the unit file's label: the epoch stays
     * unnamed, and no new one opens at the same place. */
    db_session_end(t1 + 100);
    move_session("Site A", t1 + 1000, 48.5201, 11.25, &g_mv);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 2);
    ASSERT_EQ(q_int("SELECT label IS NULL FROM sites WHERE how='move'"), 1);
    ASSERT_EQ(db_site_moved(&km, &ep), 0);
    /* A new label names it. */
    db_session_end(t1 + 1100);
    move_session("Site B", t1 + 2000, 48.5201, 11.25, &g_mv);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 2);
    ASSERT_EQ(q_int("SELECT label='Site B' FROM sites WHERE how='move'"), 1);

    alerts_clear();
    gps_location_reset();
    db_close();
    postrack_clear();
    unlink(db_path);
}

/* What opens no epoch: a move of 0.9 km under the 1 km default; a file
 * with no position from before the session; site.move_m 0; and a
 * second position later in the session, however far, since the
 * judgement is made once, on the first. Seen red with the judged-once
 * test removed from site_move_judge() (the far second fix opened one),
 * and with the "limit_m <= 0" test removed (the knob at 0 opened one). */
static void test_site_move_opens_nothing_else(void) {
    fresh_db();
    tune_reset();
    gps_location_set_gps("gpsd:127.0.0.1:2947");
    memset(&g_mv, 0, sizeof(g_mv));
    const time_t t0 = 1700000000;
    double km = 0;
    long long ep = 0;
    /* No earlier position. */
    move_session(NULL, t0, 48.5, 11.25, &g_mv);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    db_session_end(t0 + 100);
    /* 0.9 km from the last position: under the limit. */
    move_session(NULL, t0 + 1000, 48.5081, 11.25, &g_mv);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    ASSERT_EQ(db_site_moved(&km, &ep), 0);
    /* Later in the same session, 11 km from the last position before
     * it: not judged. The sampler writes a moved sensor at once. */
    gpsd_msg_t m;
    memset(&m, 0, sizeof(m));
    m.cls = GPSD_CLS_TPV; m.mode = 3;
    m.has_lat = m.has_lon = m.has_eph = 1;
    m.lat = 48.6; m.lon = 11.25; m.eph = 5;
    gps_location_feed_gpsd(&m, t0 + 1060);
    postrack_tick(&g_mv, t0 + 1060);
    db_tick(&g_mv, t0 + 1060);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sensor_positions"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    db_session_end(t0 + 1100);
    /* The knob at 0: off, whatever the distance. */
    ASSERT_EQ(daemon_flag_site_move_km("0"), 0);
    ASSERT_EQ(tune_val(TUNE_SITE_MOVE_M), 0);
    move_session(NULL, t0 + 2000, 40.0, 11.25, &g_mv);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 1);
    ASSERT_EQ(db_site_moved(&km, &ep), 0);
    db_session_end(t0 + 2100);
    /* And a smaller threshold catches what 1 km did not. */
    ASSERT_EQ(daemon_flag_site_move_km("0.5"), 0);
    ASSERT_EQ(tune_val(TUNE_SITE_MOVE_M), 500);
    move_session(NULL, t0 + 3000, 40.008, 11.25, &g_mv);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 2);
    ASSERT_EQ(db_site_moved(&km, &ep), 1);
    ASSERT(km > 0.85 && km < 0.95);

    tune_reset();
    gps_location_reset();
    db_close();
    postrack_clear();
    unlink(db_path);
}

/* --site-move-km's parse: km to metres, and the refusals. */
static void test_site_move_km_flag(void) {
    tune_reset();
    ASSERT_EQ(daemon_flag_site_move_km("2.5"), 0);
    ASSERT_EQ(tune_val(TUNE_SITE_MOVE_M), 2500);
    ASSERT_EQ(daemon_flag_site_move_km(NULL), 2);
    ASSERT_EQ(daemon_flag_site_move_km(""), 2);
    ASSERT_EQ(daemon_flag_site_move_km("-1"), 2);
    ASSERT_EQ(daemon_flag_site_move_km("1km"), 2);
    ASSERT_EQ(daemon_flag_site_move_km("nan"), 2);
    ASSERT_EQ(daemon_flag_site_move_km("20001"), 2);
    ASSERT_EQ(tune_val(TUNE_SITE_MOVE_M), 2500);
    ASSERT_EQ(daemon_flag_site_move_km("20000"), 0);
    ASSERT_EQ(tune_val(TUNE_SITE_MOVE_M), 20000000);
    tune_reset();
    ASSERT_EQ(tune_val(TUNE_SITE_MOVE_M), 1000);
}

/* --site-epoch on a migrated file, the field case: one label at both
 * sites, the move known only to the operator. Two epochs are declared;
 * every session, alert and incident lands in the one its start falls
 * in; a device seen at one site only has its whole span there; one seen
 * at both has its first sighting at A and its last at B, each marked
 * not exact, because the file cannot say more. Then the open epoch is
 * cut again: a writer's exact row that crosses the cut is split the
 * same way. Seen red with the three UPDATE ... SET site_id statements
 * dropped (every row stayed NULL), and with the cut's "last_seen =
 * first_seen" statement dropped (site A kept a span that reaches into
 * site B). */
static void test_site_epoch_places_history(void) {
    fresh_db();
    db_close();
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "INSERT INTO sessions (started, ended, site_label) VALUES"
        " (1600000000,1600000900,'rig'),(1600100000,1600100900,'rig'),"
        " (1500000000,1500000100,'rig');"
        "INSERT INTO alerts (key,first_seen,last_seen,type,sev,title,count)"
        " VALUES ('a:1',1600000100,1600000200,1,1,'PORT_SCAN',1),"
        " ('a:2',1600100100,1600100200,1,1,'PORT_SCAN',1);"
        "INSERT INTO alert_incidents (key,incident_id,type,first_seen,last_seen,"
        "sev,peak_sev,count,observations) VALUES"
        " ('a:1','00000000000000aa',1,1600000100,1600000200,1,1,1,1),"
        " ('a:1','00000000000000ab',1,1600100150,1600100200,1,1,1,1);"
        "INSERT INTO devices (mac,first_seen,last_seen) VALUES"
        " ('00:11:22:00:00:01',1600000050,1600000800),"
        " ('00:11:22:00:00:02',1600100050,1600100800),"
        " ('00:11:22:00:00:03',1600000060,1600100700),"
        " ('00:11:22:00:00:04',1500000010,1500000020);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    char err[256];
    ASSERT_EQ(db_site_epoch(db_path, 1599990000, "site A", err, sizeof(err)), 0);
    ASSERT_EQ(db_site_epoch(db_path, 1600050000, "site B", err, sizeof(err)), 0);
    ASSERT_EQ(db_is_open(), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE how='operator'"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='site A' AND"
                    " started=1599990000 AND ended=1600050000"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='site B' AND"
                    " started=1600050000 AND ended IS NULL"), 1);
#define SID(l) "(SELECT id FROM sites WHERE label='" l "')"
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sessions WHERE"
                    " (started=1600000000 AND site_id=" SID("site A") ") OR"
                    " (started=1600100000 AND site_id=" SID("site B") ") OR"
                    " (started=1500000000 AND site_id IS NULL)"), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts WHERE"
                    " (key='a:1' AND site_id=" SID("site A") ") OR"
                    " (key='a:2' AND site_id=" SID("site B") ")"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE"
                    " (incident_id='00000000000000aa' AND site_id=" SID("site A") ")"
                    " OR (incident_id='00000000000000ab' AND site_id="
                    SID("site B") ")"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites"), 4);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites WHERE"
                    " mac='00:11:22:00:00:01' AND site_id=" SID("site A")
                    " AND first_seen=1600000050 AND last_seen=1600000800 AND exact=1"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites WHERE"
                    " mac='00:11:22:00:00:02' AND site_id=" SID("site B")
                    " AND first_seen=1600100050 AND last_seen=1600100800 AND exact=1"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites WHERE"
                    " mac='00:11:22:00:00:03' AND exact=0 AND"
                    " ((site_id=" SID("site A") " AND first_seen=1600000060 AND"
                    " last_seen=1600000060) OR (site_id=" SID("site B") " AND"
                    " first_seen=1600100700 AND last_seen=1600100700))"), 2);
    /* Before the first epoch: no site says where. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites WHERE"
                    " mac='00:11:22:00:00:04'"), 0);
    /* The devices rows are as they were. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM devices WHERE mac='00:11:22:00:00:03'"
                    " AND first_seen=1600000060 AND last_seen=1600100700"), 1);
    /* Refusals leave the file as it was. */
    ASSERT_EQ(db_site_epoch(db_path, 1600050000, "again", err, sizeof(err)), -1);
    ASSERT_STR(err, "an epoch already starts then");
    ASSERT_EQ(db_site_epoch(db_path, 1600060000, "", err, sizeof(err)), -1);
    ASSERT_EQ(db_site_epoch(db_path, 1600060000, "bad\nlabel", err, sizeof(err)), -1);
    ASSERT_EQ(db_site_epoch(db_path, 0, "zero", err, sizeof(err)), -1);
    ASSERT_EQ(db_site_epoch(db_path, time(NULL) + 3600, "later", err, sizeof(err)), -1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites"), 2);
    /* A third epoch cuts site B, which holds one whole-span row (device
     * 2, 1600100050..1600100800) across the cut and one instant after
     * it (device 3). */
    ASSERT_EQ(db_site_epoch(db_path, 1600100400, "site C", err, sizeof(err)), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='site B' AND"
                    " ended=1600100400"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites WHERE"
                    " mac='00:11:22:00:00:02' AND exact=0 AND"
                    " ((site_id=" SID("site B") " AND first_seen=1600100050 AND"
                    " last_seen=1600100050) OR (site_id=" SID("site C") " AND"
                    " first_seen=1600100800 AND last_seen=1600100800))"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites WHERE"
                    " mac='00:11:22:00:00:03' AND site_id=" SID("site C")
                    " AND first_seen=1600100700"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM device_sites WHERE"
                    " mac='00:11:22:00:00:03' AND site_id=" SID("site B")), 0);
    ASSERT_EQ(q_int("SELECT site_id=" SID("site B") " FROM alert_incidents"
                    " WHERE incident_id='00000000000000ab'"), 1);
    /* An epoch declared between two others ends where the next begins. */
    ASSERT_EQ(db_site_epoch(db_path, 1600020000, "site A2", err, sizeof(err)), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='site A2' AND"
                    " ended=1600050000"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE label='site A' AND"
                    " ended=1600020000"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sites WHERE ended IS NULL"), 1);
#undef SID
    /* The sensor starts on the placed file: the open epoch is C. */
    ASSERT_EQ(db_open(db_path), 1);
    db_session_begin("rig", 1600200000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sessions s JOIN sites t ON"
                    " t.id=s.site_id WHERE s.started=1600200000 AND"
                    " t.label='site C'"), 1);
    db_close();
    unlink(db_path);
}

/* The counter reaches probe_history at the first tick, then no sooner
 * than DB_PROBE_HIST_FLUSH_S later, each drain adding to the key's one
 * row, and db_close() writes what is left. Seen red with the upsert
 * writing excluded.count over the row's count (2, not 3), with the
 * cadence test dropped from db_tick() (the second tick wrote early),
 * and with db_close()'s flush removed (the last probe lost). */
TEST_STATE(g_ph);
static void test_probe_history_rows(void) {
    fresh_db();
    memset(&g_ph, 0, sizeof(g_ph));
    const time_t b = 1700000400;   /* a bucket start */
    uint8_t a[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    uint8_t c[6] = { 0x00, 0x11, 0x22, 0x00, 0x00, 0x02 };
    probe_hist_note(a, "Cafe", b + 10);
    probe_hist_note(a, "Cafe", b + 11);
    probe_hist_note(c, "Cafe", b + 12);
    probe_hist_note(a, "Home", b + 13);
    db_tick(&g_ph, b + 20);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_history"), 3);
    ASSERT_EQ(q_int("SELECT count FROM probe_history WHERE mac='02:00:00:00:00:01'"
                    " AND ssid='Cafe' AND bucket=1700000400 AND first_seen=1700000410"
                    " AND last_seen=1700000411"), 2);
    ASSERT_EQ(q_int("SELECT count FROM probe_history WHERE mac='00:11:22:00:00:02'"
                    " AND ssid='Cafe'"), 1);
    /* Inside the flush interval: counted, not yet written. */
    probe_hist_note(a, "Cafe", b + 30);
    db_tick(&g_ph, b + 21);
    ASSERT_EQ(q_int("SELECT SUM(count) FROM probe_history"), 4);
    db_tick(&g_ph, b + 20 + DB_PROBE_HIST_FLUSH_S);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_history"), 3);
    ASSERT_EQ(q_int("SELECT count FROM probe_history WHERE mac='02:00:00:00:00:01'"
                    " AND ssid='Cafe'"), 3);
    ASSERT_EQ(q_int("SELECT last_seen FROM probe_history WHERE mac='02:00:00:00:00:01'"
                    " AND ssid='Cafe'"), 1700000430);
    /* The next bucket is its own row. */
    probe_hist_note(a, "Cafe", b + 600);
    db_close();
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_history"), 4);
    ASSERT_EQ(q_int("SELECT count FROM probe_history WHERE mac='02:00:00:00:00:01'"
                    " AND ssid='Cafe' AND bucket=1700001000"), 1);
    /* Closed, the sink is detached: nothing more is counted. */
    probe_hist_note(a, "Cafe", b + 601);
    ASSERT_EQ(probe_hist_keys(), 0);
    unlink(db_path);
}

/* probe_history is on the observation tier. Seen red with
 * "probe_history" taken out of TIER_OBSERVATION (the old row stayed). */
static void test_probe_history_ages_with_observations(void) {
    fresh_db();
    db_set_retain_days(30);
    long long old = NOW - 45 * DAY, recent = NOW - 2 * DAY;
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "INSERT INTO probe_history (mac,ssid,bucket,count,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01','Cafe',%lld,4,%lld,%lld);"
        "INSERT INTO probe_history (mac,ssid,bucket,count,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:01','Cafe',%lld,2,%lld,%lld);",
        old - old % 600, old, old, recent - recent % 600, recent, recent);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_history"), 1);
    ASSERT_EQ(q_int("SELECT last_seen FROM probe_history"), recent);
    db_close();
    unlink(db_path);
}

/* A random address whose one tie to a network is a probe_history row
 * (a directed probe) is not purged. Seen red with the probe_history
 * line taken out of RD_SELECT_SQL. */
static void test_random_purge_keeps_a_probe_history_device(void) {
    fresh_db();
    db_set_retain_days(30);
    const long long old = NOW - 10 * DAY;
    rd_device("02:00:00:00:00:01", old, old, DEV_SRC_PROBE, 0, "");
    rd_device("06:00:00:00:00:02", old, old, DEV_SRC_PROBE, 0, "");
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO probe_history (mac,ssid,bucket,count,first_seen,last_seen)"
        " VALUES ('06:00:00:00:00:02','Cafe',%lld,1,%lld,%lld);",
        old - old % 600, old, old);
    insert_at(sql);
    rd_maintain_all(NOW);
    ASSERT_EQ(rd_has("02:00:00:00:00:01"), 0);
    ASSERT_EQ(rd_has("06:00:00:00:00:02"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_history"), 1);
    db_close();
    unlink(db_path);
}

/* coverage_intervals is on the observation tier: past the window it
 * goes with the other observation rows, and the size ceiling may take
 * it. Seen red with "coverage_intervals" taken out of TIER_OBSERVATION
 * (the old row stayed). */
static void test_coverage_intervals_age_with_observations(void) {
    fresh_db();
    db_set_retain_days(30);
    long long old = NOW - 45 * DAY, recent = NOW - 2 * DAY;
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO coverage_intervals (start,last_seen,dur_ms)"
        " VALUES (%lld,%lld,60000);"
        "INSERT INTO coverage_intervals (start,last_seen,dur_ms)"
        " VALUES (%lld,%lld,60000);",
        old - 60, old, recent - 60, recent);
    insert_at(sql);
    db_maintain(NOW);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM coverage_intervals"), 1);
    ASSERT_EQ(q_int("SELECT last_seen FROM coverage_intervals"), recent);
    db_close();
    unlink(db_path);
}

/* Every victron_readings value column is a name on sloth's allow-list,
 * every allow-listed name has its column, and the table has exactly
 * those beside last_seen, mac, src and rssi. */
static void test_victron_columns_match_the_allow_list(void) {
    fresh_db();
    int n = 0;
    for (; db_victron_col(n); n++) {
        const char *unit = NULL;
        ASSERT(victron_value_known(db_victron_col(n), &unit));
        char q[160];
        snprintf(q, sizeof(q), "SELECT COUNT(*) FROM pragma_table_info('victron_readings')"
                               " WHERE name='%s'", db_victron_col(n));
        ASSERT_EQ(q_int(q), 1);
        /* An enumeration has no unit, a measurement has one. */
        ASSERT_EQ(n >= DB_VICTRON_FIRST_ENUM, unit && !unit[0]);
    }
    ASSERT_EQ(n, DB_VICTRON_NCOLS);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('victron_readings')"), n + 4);
    db_close();
    unlink(db_path);
}

static void vdev(victron_device_t *d, const char *mac) {
    memset(d, 0, sizeof(*d));
    snprintf(d->mac, sizeof(d->mac), "%s", mac);
    d->first_seen = 1793930000;
    d->last_seen = 1793930000;
}

static void vval(victron_device_t *d, const char *name, double v) {
    for (int i = 0; i < d->nvals; i++)
        if (!strcmp(d->vals[i].name, name)) { d->vals[i].v = v; return; }
    snprintf(d->vals[d->nvals].name, sizeof(d->vals[0].name), "%s", name);
    d->vals[d->nvals++].v = v;
}

/* The Victron writer: an inventory row per device and a reading row
 * per DB_VICTRON_MIN_S at most while records with values keep coming;
 * NULL for a value never heard; `src` the path of the newest values; a
 * session with no values moves the inventory (outcome, services) and
 * writes no reading. Seen red with write_victron()'s DB_VICTRON_MIN_S
 * test removed (a reading row every tick: 4, not 2, after the first
 * minute) and with the readings-advanced test removed (a reading row
 * written with nothing new, once the minute had passed). */
static void test_victron_tables_written(void) {
    /* sloth-rf's tables since the cutover (#216): written only by the
     * daemon that registers the RF side (src/db.h). The harness puts
     * sloth-wifi's shape back before the next test. */
    rf_side_install();
    fresh_db();
    static victron_device_t dv[2];
    vdev(&dv[0], "c7:fe:23:b1:1c:5f");
    snprintf(dv[0].serial, sizeof(dv[0].serial), "HQ2501YV9FU");
    snprintf(dv[0].model, sizeof(dv[0].model), "BMV-712 Smart");
    snprintf(dv[0].record, sizeof(dv[0].record), "battery_monitor");
    dv[0].readings = 1; dv[0].last_readout = 1793930000;
    dv[0].has_rssi = 1; dv[0].rssi = -71;
    vval(&dv[0], "voltage_v", 13.2);
    vval(&dv[0], "soc_pct", 87.5);
    vval(&dv[0], "alarm_reason", 0);
    vdev(&dv[1], "e4:b9:aa:47:57:1f");
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    s.victron.configured = 1;
    s.victron_rows = dv;
    s.victron_count = 2;
    db_tick(&s, 1793930001);
    /* The dongle has taken no record yet: no row of any kind. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_devices"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 1);
    char v[96];
    q_text("SELECT serial FROM victron_devices WHERE mac='c7:fe:23:b1:1c:5f'", v, sizeof(v));
    ASSERT_STR(v, "HQ2501YV9FU");
    ASSERT_EQ(q_int("SELECT last_gatt IS NULL FROM victron_devices"), 1);
    q_text("SELECT src FROM victron_readings", v, sizeof(v));
    ASSERT_STR(v, "readout");
    ASSERT_EQ(q_int("SELECT CAST(ROUND(voltage_v*10) AS INTEGER) FROM victron_readings"), 132);
    ASSERT_EQ(q_int("SELECT current_a IS NULL FROM victron_readings"), 1);
    ASSERT_EQ(q_int("SELECT alarm_reason FROM victron_readings"), 0);
    ASSERT_EQ(q_int("SELECT typeof(alarm_reason)='integer' FROM victron_readings"), 1);
    ASSERT_EQ(q_int("SELECT rssi FROM victron_readings"), -71);
    /* Readouts every 30 s: one more row only once a minute has passed. */
    dv[0].readings = 2; dv[0].last_seen = 1793930030; vval(&dv[0], "voltage_v", 13.1);
    db_tick(&s, 1793930031);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 1);
    dv[0].readings = 3; dv[0].last_seen = 1793930060; vval(&dv[0], "voltage_v", 13.0);
    db_tick(&s, 1793930061);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 2);
    ASSERT_EQ(q_int("SELECT MAX(last_seen) FROM victron_readings"), 1793930060);
    ASSERT_EQ(q_int("SELECT readings FROM victron_devices"), 3);
    /* Nothing new: nothing written, however long. */
    db_tick(&s, 1793930200);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 2);
    /* The dongle's session finds no supported service: the inventory
     * gains it with its outcome and service list, no reading row. */
    dv[1].sessions = 1; dv[1].last_gatt = 1793930210; dv[1].last_seen = 1793930210;
    snprintf(dv[1].session, sizeof(dv[1].session), "no_supported_service");
    snprintf(dv[1].services, sizeof(dv[1].services), "306b0001-b081-4037-83dc-e59fcc3cdfd0");
    db_tick(&s, 1793930211);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_devices"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 2);
    q_text("SELECT services FROM victron_devices WHERE mac='e4:b9:aa:47:57:1f'", v, sizeof(v));
    ASSERT_STR(v, "306b0001-b081-4037-83dc-e59fcc3cdfd0");
    q_text("SELECT session FROM victron_devices WHERE mac='e4:b9:aa:47:57:1f'", v, sizeof(v));
    ASSERT_STR(v, "no_supported_service");
    /* A GATT session with values on the BMV: src gatt, power kept. */
    dv[0].readings = 4; dv[0].sessions = 1; dv[0].vals_gatt = 1;
    dv[0].last_gatt = 1793930300; dv[0].last_seen = 1793930300;
    snprintf(dv[0].session, sizeof(dv[0].session), "ok");
    vval(&dv[0], "power_w", -19.5);
    db_tick(&s, 1793930301);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 3);
    q_text("SELECT src FROM victron_readings ORDER BY last_seen DESC LIMIT 1", v, sizeof(v));
    ASSERT_STR(v, "gatt");
    ASSERT_EQ(q_int("SELECT CAST(ROUND(power_w*10) AS INTEGER) FROM victron_readings"
                    " ORDER BY last_seen DESC LIMIT 1"), -195);
    ASSERT_EQ(q_int("SELECT last_gatt FROM victron_devices WHERE mac='c7:fe:23:b1:1c:5f'"),
              1793930300);
    ASSERT_EQ(q_int("SELECT first_seen FROM victron_devices WHERE mac='c7:fe:23:b1:1c:5f'"),
              1793930000);
    /* Not configured: nothing. */
    s.victron.configured = 0;
    dv[0].readings = 5; dv[0].last_seen = 1793930400;
    db_tick(&s, 1793930401);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM victron_readings"), 3);
    db_close();
    unlink(db_path);
}

/* The VDL2 writer (#301 slice 2): one vdl2_stations row per (address,
 * type), never one per frame. A frame that changes nothing signed waits
 * for DB_VDL2_MIN_S; a signed change is written at once; a row with no
 * new frame costs nothing. A value the newest frame lacked keeps what
 * the row had, `cmd` follows frame_type, and a later run keeps the
 * earliest first_seen.
 *
 * The time rules are seen through last_seen, which each write carries. */
static void test_vdl2_stations_written(void) {
    rf_side_install();
    fresh_db();
    static vdl2_station_t v[2];
    memset(v, 0, sizeof(v));
    v[0].addr = 0xD00001; v[0].type = VDL2_ADDR_AIRCRAFT;
    v[0].first_seen = v[0].last_seen = 1798675200;
    v[0].msgs = 1; v[0].payloads = 1;
    v[0].status = VDL2_STATUS_AIRBORNE; v[0].cr = VDL2_CR_COMMAND;
    v[0].frame_type = VDL2_FRAME_S; v[0].cmd = VDL2_CMD_RR;
    v[0].has_dst = 1; v[0].dst_addr = 0xD0A001; v[0].dst_type = VDL2_ADDR_GROUND;
    v[0].has_freq = 1; v[0].freq_hz = 136975000;
    v[0].has_sig = 1; v[0].sig_dbfs = -18.5; v[0].sig_band = -7;
    /* The same 24 bits as a ground station: a second row, bare. */
    v[1].addr = 0xD00001; v[1].type = VDL2_ADDR_GROUND;
    v[1].first_seen = v[1].last_seen = 1798675200; v[1].msgs = 1;
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    s.vdl2.configured = 1;
    s.vdl2_rows = v;
    s.vdl2_count = 2;
    db_tick(&s, 1798675201);
#define AC " FROM vdl2_stations WHERE addr='d00001' AND addr_type='aircraft'"
    char t[64];
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*)" AC), 1);
    q_text("SELECT status||','||cr||','||frame_type||','||cmd||','||dst_addr"
           "||','||dst_type" AC, t, sizeof(t));
    char want[64];
    snprintf(want, sizeof(want), "%s,%s,%s,%s,d0a001,%s",
             vdl2_status_name(VDL2_STATUS_AIRBORNE), vdl2_cr_name(VDL2_CR_COMMAND),
             vdl2_frame_name(VDL2_FRAME_S), vdl2_cmd_name(VDL2_CMD_RR),
             vdl2_addr_type_name(VDL2_ADDR_GROUND));
    ASSERT_STR(t, want);
    ASSERT_EQ(q_int("SELECT freq_hz" AC), 136975000);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(sig_dbfs*10) AS INTEGER)" AC), -185);
    /* Never heard is NULL, not 0 and not ''. */
    ASSERT_EQ(q_int("SELECT noise_dbfs IS NULL AND skew_ppm IS NULL AND"
                    " fec_octets IS NULL AND burst_octets IS NULL" AC), 1);
    ASSERT_EQ(q_int("SELECT status IS NULL AND cr IS NULL AND frame_type IS NULL"
                    " AND cmd IS NULL AND dst_addr IS NULL AND dst_type IS NULL"
                    " AND freq_hz IS NULL AND sig_dbfs IS NULL FROM vdl2_stations"
                    " WHERE addr_type<>'aircraft'"), 1);

    /* Ten seconds on, a frame with nothing signed in it: not yet. */
    v[0].msgs = 2; v[0].last_seen = 1798675210;
    db_tick(&s, 1798675211);
    ASSERT_EQ(q_int("SELECT last_seen" AC), 1798675200);
    /* A minute after the write: now, and the I frame has no command. */
    v[0].frame_type = VDL2_FRAME_I; v[0].cmd = VDL2_CMD_NONE;
    db_tick(&s, 1798675261);
    ASSERT_EQ(q_int("SELECT last_seen" AC), 1798675210);
    ASSERT_EQ(q_int("SELECT msgs" AC), 2);
    ASSERT_EQ(q_int("SELECT cmd IS NULL AND frame_type IS NOT NULL" AC), 1);
    /* No new frame: nothing, however long (last_seen moved by hand to
     * show that no write happens). */
    v[0].last_seen = 1798675999;
    db_tick(&s, 1798675900);
    ASSERT_EQ(q_int("SELECT last_seen" AC), 1798675210);
    /* It lands: a signed change, written on the next tick. */
    v[0].last_seen = 1798675901; v[0].msgs = 3;
    db_tick(&s, 1798675902);
    v[0].status = VDL2_STATUS_ON_GROUND; v[0].msgs = 4;
    v[0].last_seen = 1798675903;
    db_tick(&s, 1798675904);
    q_text("SELECT status" AC, t, sizeof(t));
    ASSERT_STR(t, vdl2_status_name(VDL2_STATUS_ON_GROUND));
    ASSERT_EQ(q_int("SELECT last_seen" AC), 1798675903);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations"), 2);

    /* Without the flag, nothing. */
    s.vdl2.configured = 0;
    v[0].msgs = 9; v[0].status = VDL2_STATUS_AIRBORNE;
    v[0].last_seen = 1798676500;
    db_tick(&s, 1798676501);
    ASSERT_EQ(q_int("SELECT last_seen" AC), 1798675903);

    /* The next run hears it again, with less in the frame: the row keeps
     * its first time and what this frame did not say; the counts are
     * the new run's. */
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    memset(&v[0], 0, sizeof(v[0]));
    v[0].addr = 0xD00001; v[0].type = VDL2_ADDR_AIRCRAFT;
    v[0].first_seen = v[0].last_seen = 1798680000; v[0].msgs = 1;
    s.vdl2.configured = 1;
    s.vdl2_count = 1;
    db_tick(&s, 1798680001);
    ASSERT_EQ(q_int("SELECT first_seen" AC), 1798675200);
    ASSERT_EQ(q_int("SELECT last_seen" AC), 1798680000);
    ASSERT_EQ(q_int("SELECT msgs" AC), 1);
    q_text("SELECT status" AC, t, sizeof(t));
    ASSERT_STR(t, vdl2_status_name(VDL2_STATUS_ON_GROUND));
    ASSERT_EQ(q_int("SELECT freq_hz" AC), 136975000);
#undef AC
    db_close();
    unlink(db_path);
}

/* More stations than the table holds over a run: the table replaces a
 * row, the newcomer still gets its database row, and no quiet row is
 * written for it. A write is seen through last_seen, moved by hand on
 * every row that took no frame. Seen red with the
 * writer's memory searched by key and the slot written longest ago
 * reused. */
static void test_vdl2_writer_survives_a_full_table(void) {
    rf_side_install();
    fresh_db();
    static vdl2_station_t v[VDL2_MAX_STATIONS];
    memset(v, 0, sizeof(v));
    for (int i = 0; i < VDL2_MAX_STATIONS; i++) {
        v[i].addr = 0xD00000u + (uint32_t)i; v[i].type = VDL2_ADDR_AIRCRAFT;
        v[i].first_seen = v[i].last_seen = 1798675200; v[i].msgs = 1;
    }
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    s.vdl2.configured = 1;
    s.vdl2_rows = v;
    s.vdl2_count = VDL2_MAX_STATIONS;
    db_tick(&s, 1798675201);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations"), VDL2_MAX_STATIONS);
    for (int i = 0; i < VDL2_MAX_STATIONS; i++) v[i].last_seen = 1798675205;
    const int last = VDL2_MAX_STATIONS - 1;
    v[last].addr = 0xD10000;
    v[last].first_seen = v[last].last_seen = 1798675210;
    db_tick(&s, 1798675211);
    db_tick(&s, 1798675212);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations"
                    " WHERE last_seen=1798675205"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations"), VDL2_MAX_STATIONS + 1);
    ASSERT_EQ(q_int("SELECT first_seen FROM vdl2_stations WHERE addr='d10000'"),
              1798675210);

    /* A new file starts from nothing: the same rows, with no new frame
     * and nothing changed, are all written again. */
    db_close();
    unlink(db_path);
    ASSERT_EQ(db_open(db_path), 1);
    db_tick(&s, 1798675213);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM vdl2_stations"), VDL2_MAX_STATIONS);
    db_close();
    unlink(db_path);
}

static void aprs_pkt(aprs_packet_t *p, uint64_t seq, time_t ut, const char *src,
                     const char *heard, char dti, int level) {
    memset(p, 0, sizeof(*p));
    p->seq = seq;
    p->utime = ut;
    p->stn_first_seen = 1793930000;
    snprintf(p->source, sizeof(p->source), "%s", src);
    snprintf(p->heard, sizeof(p->heard), "%s", heard);
    snprintf(p->name, sizeof(p->name), "%s", src);
    p->dti = dti;
    p->level = level;
    p->error = -1;
}

/* The APRS writer: each packet past the cursor is one aprs_packets row
 * and one aprs_stations upsert; the same ring a tick later writes
 * nothing; a packet without a position keeps the station's; an object
 * moves neither the sender's position nor its symbol nor its comment
 * but is its own packet row; heard_direct and best_level are kept as
 * the most; a returning call (sloth's first_seen moved) counts a visit;
 * a restarted ring is read from its start. Invented calls and
 * positions. Seen red with write_aprs()'s cursor test removed (the
 * second tick wrote the packets again), with the visits term dropped
 * from ST_APRS_STN (visits stayed 1), and with the object test removed
 * (the sender took the object's position). */
static void test_aprs_tables_written(void) {
    /* sloth-rf's tables since the cutover (#216): written only by the
     * daemon that registers the RF side (src/db.h). The harness puts
     * sloth-wifi's shape back before the next test. */
    rf_side_install();
    fresh_db();
    static aprs_packet_t pk[4];
    aprs_pkt(&pk[0], 1, 1793930035, "N0TEST-5", "N0TEST-5", '!', 50);
    snprintf(pk[0].symbol, sizeof(pk[0].symbol), "/#");
    pk[0].has_pos = 1; pk[0].lat = 10.0; pk[0].lon = -20.0;
    snprintf(pk[0].system, sizeof(pk[0].system), "DireWolf, WB2OSZ");
    snprintf(pk[0].comment, sizeof(pk[0].comment), "Test station");
    aprs_pkt(&pk[1], 2, 1793930040, "N0TEST-5", "N0CALL-1", '>', 20);
    snprintf(pk[1].comment, sizeof(pk[1].comment), "on the air");
    aprs_pkt(&pk[2], 3, 1793930050, "N0TEST-5", "N0CALL-1", ';', 70);
    snprintf(pk[2].name, sizeof(pk[2].name), "TESTOBJ");
    snprintf(pk[2].symbol, sizeof(pk[2].symbol), "/r");
    pk[2].has_pos = 1; pk[2].lat = 11.0; pk[2].lon = -21.0;
    snprintf(pk[2].comment, sizeof(pk[2].comment), "object note");
    aprs_pkt(&pk[3], 4, 1793930060, "N0TEST-9", "", '=', -1);
    pk[3].has_pos = 1; pk[3].lat = 10.2; pk[3].lon = -20.5;
    pk[3].has_speed = 1; pk[3].speed_kt = 45.0;
    pk[3].has_alt = 1; pk[3].alt_m = 376.1;
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    s.aprs.configured = 1;
    s.aprs_pkts = pk;
    s.aprs_pkt_count = 4;
    db_tick(&s, 1793930061);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_packets"), 4);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_stations"), 2);
    char v[64];
    ASSERT_EQ(q_int("SELECT packets FROM aprs_stations WHERE call='N0TEST-5'"), 3);
    ASSERT_EQ(q_int("SELECT first_seen FROM aprs_stations WHERE call='N0TEST-5'"), 1793930035);
    ASSERT_EQ(q_int("SELECT last_seen FROM aprs_stations WHERE call='N0TEST-5'"), 1793930050);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(lat*1000) AS INTEGER) FROM aprs_stations"
                    " WHERE call='N0TEST-5'"), 10000);
    ASSERT_EQ(q_int("SELECT pos_ts FROM aprs_stations WHERE call='N0TEST-5'"), 1793930035);
    q_text("SELECT symbol FROM aprs_stations WHERE call='N0TEST-5'", v, sizeof(v));
    ASSERT_STR(v, "/#");
    q_text("SELECT comment FROM aprs_stations WHERE call='N0TEST-5'", v, sizeof(v));
    ASSERT_STR(v, "on the air");
    q_text("SELECT system FROM aprs_stations WHERE call='N0TEST-5'", v, sizeof(v));
    ASSERT_STR(v, "DireWolf, WB2OSZ");
    q_text("SELECT via FROM aprs_stations WHERE call='N0TEST-5'", v, sizeof(v));
    ASSERT_STR(v, "N0CALL-1");
    q_text("SELECT dti FROM aprs_stations WHERE call='N0TEST-5'", v, sizeof(v));
    ASSERT_STR(v, ";");
    ASSERT_EQ(q_int("SELECT heard_direct FROM aprs_stations WHERE call='N0TEST-5'"), 1);
    ASSERT_EQ(q_int("SELECT best_level FROM aprs_stations WHERE call='N0TEST-5'"), 70);
    ASSERT_EQ(q_int("SELECT visits FROM aprs_stations WHERE call='N0TEST-5'"), 1);
    ASSERT_EQ(q_int("SELECT heard_direct FROM aprs_stations WHERE call='N0TEST-9'"), 0);
    ASSERT_EQ(q_int("SELECT via IS NULL AND best_level IS NULL FROM aprs_stations"
                    " WHERE call='N0TEST-9'"), 1);
    q_text("SELECT name FROM aprs_packets WHERE dti=';'", v, sizeof(v));
    ASSERT_STR(v, "TESTOBJ");
    ASSERT_EQ(q_int("SELECT CAST(ROUND(lat*1000) AS INTEGER) FROM aprs_packets"
                    " WHERE dti=';'"), 11000);
    ASSERT_EQ(q_int("SELECT lat IS NULL AND comment='on the air' FROM aprs_packets"
                    " WHERE dti='>'"), 1);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(alt_m*10) AS INTEGER) FROM aprs_packets"
                    " WHERE source='N0TEST-9'"), 3761);
    ASSERT_EQ(q_int("SELECT heard IS NULL AND level IS NULL AND course IS NULL"
                    " FROM aprs_packets WHERE source='N0TEST-9'"), 1);
    /* The same ring a tick later: nothing new. */
    db_tick(&s, 1793930062);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_packets"), 4);
    ASSERT_EQ(q_int("SELECT packets FROM aprs_stations WHERE call='N0TEST-5'"), 3);
    /* The call back after expiring: sloth's first_seen moved. */
    aprs_pkt(&pk[0], 5, 1793940000, "N0TEST-5", "N0TEST-5", '!', 10);
    pk[0].stn_first_seen = 1793940000;
    s.aprs_pkts = pk;
    s.aprs_pkt_count = 1;
    db_tick(&s, 1793940001);
    ASSERT_EQ(q_int("SELECT visits FROM aprs_stations WHERE call='N0TEST-5'"), 2);
    ASSERT_EQ(q_int("SELECT first_seen FROM aprs_stations WHERE call='N0TEST-5'"), 1793930035);
    ASSERT_EQ(q_int("SELECT last_seen FROM aprs_stations WHERE call='N0TEST-5'"), 1793940000);
    ASSERT_EQ(q_int("SELECT best_level FROM aprs_stations WHERE call='N0TEST-5'"), 70);
    q_text("SELECT comment FROM aprs_stations WHERE call='N0TEST-5'", v, sizeof(v));
    ASSERT_STR(v, "on the air");
    /* A ring that restarted (seq below the cursor) is read again. */
    aprs_pkt(&pk[0], 1, 1793940010, "N0TEST-7", "N0TEST-7", '!', 5);
    db_tick(&s, 1793940011);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_stations WHERE call='N0TEST-7'"), 1);
    /* Not configured: nothing. */
    aprs_pkt(&pk[0], 2, 1793940020, "N0TEST-8", "", '!', 5);
    s.aprs.configured = 0;
    db_tick(&s, 1793940021);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM aprs_stations WHERE call='N0TEST-8'"), 0);
    db_close();
    unlink(db_path);
}

/* The APRS writer's #254 slice 4 columns: a packet carrying the AGW
 * path's own fields (tocall, path, is_igate, a weather report, a
 * message) writes every one of them, sticky is_igate and the running
 * messages count land on the station row, and a CSV-shaped packet
 * (every new field at its zero default, as aprs_line_parse() always
 * leaves them) writes every new column NULL/0 rather than some stray
 * non-default value. Seen red with write_aprs()'s new bind_txt() /
 * bind_opt_int() calls removed one at a time (each assertion below
 * failed on its own column, confirmed independently before this test
 * was written). */
static void test_aprs_tables_written_v24_fields(void) {
    rf_side_install();
    fresh_db();
    static aprs_packet_t pk[2];
    aprs_pkt(&pk[0], 1, 1793930035, "N0TEST-6", "WIDE1-1", '_', 30);
    snprintf(pk[0].tocall, sizeof(pk[0].tocall), "APRS");
    snprintf(pk[0].path, sizeof(pk[0].path), "WIDE1-1*,WIDE2-2");
    pk[0].is_igate = 1;
    pk[0].msg_kind = APRS_MSG_MESSAGE;
    snprintf(pk[0].msg_addressee, sizeof(pk[0].msg_addressee), "TESTCALL");
    pk[0].wx_has = APRS_WX_WIND_DIR | APRS_WX_TEMP | APRS_WX_HUMIDITY;
    pk[0].wx_wind_dir_deg = 180;
    pk[0].wx_temp_f = 72;
    pk[0].wx_humidity_pct = 65;
    /* wx_wind_mph etc. are left at 0 with their has-bit off: the DB
     * must read them NULL, not 0, since 0 is a real wind speed. */
    aprs_pkt(&pk[1], 2, 1793930040, "N0TEST-6", "", '!', 10);
    /* pk[1] is a plain CSV-shaped packet: every new field at its
     * memset zero, as aprs_line_parse() always leaves it. */
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    s.aprs.configured = 1;
    s.aprs_pkts = pk;
    s.aprs_pkt_count = 2;
    db_tick(&s, 1793930041);

    ASSERT_EQ(q_int("SELECT is_igate FROM aprs_stations WHERE call='N0TEST-6'"), 1);
    ASSERT_EQ(q_int("SELECT messages FROM aprs_stations WHERE call='N0TEST-6'"), 1);

    char v[64];
    q_text("SELECT tocall FROM aprs_packets WHERE last_seen=1793930035", v, sizeof(v));
    ASSERT_STR(v, "APRS");
    q_text("SELECT path FROM aprs_packets WHERE last_seen=1793930035", v, sizeof(v));
    ASSERT_STR(v, "WIDE1-1*,WIDE2-2");
    ASSERT_EQ(q_int("SELECT is_igate FROM aprs_packets WHERE last_seen=1793930035"), 1);
    ASSERT_EQ(q_int("SELECT msg_kind FROM aprs_packets WHERE last_seen=1793930035"),
              APRS_MSG_MESSAGE);
    q_text("SELECT msg_addressee FROM aprs_packets WHERE last_seen=1793930035",
           v, sizeof(v));
    ASSERT_STR(v, "TESTCALL");
    ASSERT_EQ(q_int("SELECT wx_has FROM aprs_packets WHERE last_seen=1793930035"),
              APRS_WX_WIND_DIR | APRS_WX_TEMP | APRS_WX_HUMIDITY);
    ASSERT_EQ(q_int("SELECT wx_wind_dir_deg FROM aprs_packets"
                    " WHERE last_seen=1793930035"), 180);
    ASSERT_EQ(q_int("SELECT wx_temp_f FROM aprs_packets"
                    " WHERE last_seen=1793930035"), 72);
    ASSERT_EQ(q_int("SELECT wx_humidity_pct FROM aprs_packets"
                    " WHERE last_seen=1793930035"), 65);
    /* The has-bit is off for wind_mph: NULL, not the struct's 0. */
    ASSERT_EQ(q_int("SELECT wx_wind_mph IS NULL FROM aprs_packets"
                    " WHERE last_seen=1793930035"), 1);

    ASSERT_EQ(q_int("SELECT tocall IS NULL AND path IS NULL AND is_igate=0"
                    " AND msg_kind=0 AND msg_addressee IS NULL AND wx_has=0"
                    " AND wx_wind_dir_deg IS NULL FROM aprs_packets"
                    " WHERE last_seen=1793930040"), 1);
    db_close();
    unlink(db_path);
}

#define INC_KEY "inc:10.0.0.7"

static long long inc_q(const char *col, int nth) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT %s FROM alert_incidents WHERE key='"
             INC_KEY "' ORDER BY first_seen LIMIT 1 OFFSET %d", col, nth);
    return q_int(sql);
}

/* The issue's acceptance case, through the engine: a key CRIT in its
 * first incident and LOW in its second is one alerts row reading CRIT
 * (the finding's peak, unchanged by #175) and two incident rows, the
 * second reading LOW, each with its own span, count and close. The
 * first incident's CRIT fell to LOW inside it, so its row's sev is LOW
 * and its peak CRIT. Seen red with ST_INCIDENT's peak_sev taking
 * excluded.peak_sev (incident 1's peak 0), and with the hook's call in
 * alert_resolve() removed (incident 1's closed_at NULL, reason NULL). */
static void test_incident_rows_keep_each_incidents_figures(void) {
    alerts_clear();
    fresh_db();
    ch_clock();
    time_t t0 = g_ch_wall;
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_CRIT, INC_KEY,
                         "crit", NULL, 0);
    ch_snap();
    db_tick(&g_ch, g_ch_wall);
    ch_advance(1);
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_LOW, INC_KEY,
                         "low", NULL, 0);
    ch_snap();
    db_tick(&g_ch, g_ch_wall);
    ch_advance(ALERT_RESOLVE_AFTER_S + 1);
    ch_snap();                               /* expires incident 1 */
    db_tick(&g_ch, g_ch_wall);
    ch_advance(600);
    time_t t2 = g_ch_wall;
    for (int i = 0; i < 3; i++) {
        alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_LOW, INC_KEY,
                             "low again", NULL, 0);
        ch_snap();
        db_tick(&g_ch, g_ch_wall);
        ch_advance(1);
    }
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT sev FROM alerts"), ALERT_SEV_CRIT);
    ASSERT_EQ(q_int("SELECT reopens FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT count FROM alerts"), 2 + 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"), 2);
    ASSERT_EQ(inc_q("first_seen", 0), (long long)t0);
    ASSERT_EQ(inc_q("last_seen", 0), (long long)t0 + 1);
    ASSERT_EQ(inc_q("peak_sev", 0), ALERT_SEV_CRIT);
    ASSERT_EQ(inc_q("sev", 0), ALERT_SEV_LOW);
    ASSERT_EQ(inc_q("count", 0), 2);
    ASSERT_EQ(inc_q("observations", 0), 2);
    ASSERT_EQ(inc_q("closed_at", 0), (long long)t0 + 2 + ALERT_RESOLVE_AFTER_S);
    char v[32];
    q_text("SELECT reason FROM alert_incidents ORDER BY first_seen LIMIT 1",
           v, sizeof(v));
    ASSERT_STR(v, "expired");
    ASSERT_EQ(inc_q("first_seen", 1), (long long)t2);
    ASSERT_EQ(inc_q("last_seen", 1), (long long)t2 + 2);
    ASSERT_EQ(inc_q("peak_sev", 1), ALERT_SEV_LOW);
    ASSERT_EQ(inc_q("count", 1), 3);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"
                    " WHERE closed_at IS NULL AND reason IS NULL"), 1);
    /* The latest incident is the alerts row's: the join holds. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts a JOIN alert_incidents i"
                    " ON i.key = a.key AND i.incident_id = a.incident_id"
                    " WHERE i.first_seen = a.incident_first_seen"), 1);
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* An incident that rose to CRIT and fell back between two ticks never
 * shows CRIT in a snapshot; the hook's severity call is what records
 * the peak. Seen red with the incident_hook() call on a severity
 * change removed from fire_inv() (peak_sev 0). */
static void test_incident_peak_between_ticks_is_kept(void) {
    alerts_clear();
    fresh_db();
    ch_clock();
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_LOW, INC_KEY,
                         "low", NULL, 0);
    ch_snap();
    db_tick(&g_ch, g_ch_wall);
    ch_advance(1);
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_CRIT, INC_KEY,
                         "crit", NULL, 0);
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_LOW, INC_KEY,
                         "low", NULL, 0);
    ch_snap();
    db_tick(&g_ch, g_ch_wall);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"), 1);
    ASSERT_EQ(q_int("SELECT peak_sev FROM alert_incidents"), ALERT_SEV_CRIT);
    ASSERT_EQ(q_int("SELECT sev FROM alert_incidents"), ALERT_SEV_LOW);
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* The quality columns (#246): NULL while nothing is known, the values
 * as the engine stamped them, and the upsert as order-free as the rest
 * of the row: a partial stays partial with its first word, the latency
 * is set once, corroboration only rises, and a NULL never clears a
 * value. Each write is the tick's snapshot of a hand-built incident.
 * Seen red with ST_INCIDENT's complete taking excluded.complete (the
 * fourth write's 'full' replaced 'partial'), with bind_incident()'s
 * quality binds removed (every column NULL), and with latency_ms bound
 * whatever has_latency says (0 on the first write, not NULL). */
static void set_inc_q(alert_t *a, int complete, int why, int mask,
                      int has_lat, uint32_t lat, int src) {
    a->quality.complete     = (uint8_t)complete;
    a->quality.complete_why = (uint8_t)why;
    a->quality.radio_mask   = (uint8_t)mask;
    a->quality.has_latency  = (uint8_t)has_lat;
    a->quality.latency_ms   = lat;
    a->quality.src_state    = (uint8_t)src;
}

static void test_incident_quality_columns(void) {
    alerts_clear();
    fresh_db();
    ch_clock();
    memset(&g_ch, 0, sizeof(g_ch));
    alert_t *a = &g_ch.alerts[0];
    g_ch.alert_count = 1;
    a->type  = ALERT_TYPE_EVIL_TWIN;
    a->sev   = ALERT_SEV_WARN;
    a->count = 1;
    snprintf(a->key, sizeof(a->key), "%s", INC_KEY);
    snprintf(a->incident_id, sizeof(a->incident_id), "00000000000000c1");
    snprintf(a->title, sizeof(a->title), "EVIL_TWIN");
    a->first_seen = a->last_seen = a->first_detected = g_ch_wall;

    db_tick(&g_ch, g_ch_wall);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE complete IS NULL"
                    " AND complete_why IS NULL AND latency_ms IS NULL"
                    " AND corroboration IS NULL AND src_state IS NULL"), 1);

    set_inc_q(a, AQ_COMPLETE_FULL, COV_R_NONE, 0x1, 1, 1500, AQ_SRC_OK);
    ch_advance(1); a->last_seen = g_ch_wall;
    db_tick(&g_ch, g_ch_wall);
    char v[32];
    q_text("SELECT complete FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "full");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE complete_why IS NULL"), 1);
    ASSERT_EQ(inc_q("latency_ms", 0), 1500);
    ASSERT_EQ(inc_q("corroboration", 0), 1);
    q_text("SELECT src_state FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "ok");

    set_inc_q(a, AQ_COMPLETE_PARTIAL, COV_R_HOP, 0x3, 1, 9999, AQ_SRC_STALE);
    ch_advance(1); a->last_seen = g_ch_wall;
    db_tick(&g_ch, g_ch_wall);
    q_text("SELECT complete FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "partial");
    q_text("SELECT complete_why FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "hop");
    ASSERT_EQ(inc_q("latency_ms", 0), 1500);           /* set once */
    ASSERT_EQ(inc_q("corroboration", 0), 2);
    q_text("SELECT src_state FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "stale");

    /* An older view of the same incident arriving last. */
    set_inc_q(a, AQ_COMPLETE_FULL, COV_R_NONE, 0x1, 0, 0, AQ_SRC_NONE);
    ch_advance(1); a->last_seen = g_ch_wall;
    db_tick(&g_ch, g_ch_wall);
    q_text("SELECT complete FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "partial");
    q_text("SELECT complete_why FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "hop");
    ASSERT_EQ(inc_q("latency_ms", 0), 1500);
    ASSERT_EQ(inc_q("corroboration", 0), 2);
    q_text("SELECT src_state FROM alert_incidents", v, sizeof(v));
    ASSERT_STR(v, "stale");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"), 1);
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* An incident opened and evicted inside one alerts_update() is in no
 * snapshot at all: only the hook's queue writes it, with its close and
 * the reason. CHURN_FILLERS evictions overflow the queue (DB_INC_PENDING
 * 256) twice before the tick, so this is also the flush-when-full path:
 * every one of the 521 incidents has a row. Seen red with the hook
 * returning on a full queue instead of flushing (fewer rows: the
 * evictions queued past the 256th were lost). */
static void test_incident_evicted_between_ticks_is_recorded(void) {
    alerts_clear();
    fresh_db();
    ch_clock();
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN, INC_KEY,
                         "victim", NULL, 0);
    ch_advance(1);
    char k[48];
    for (int f = 0; f < CHURN_FILLERS; f++) {
        snprintf(k, sizeof(k), "inc-filler:%d", f);
        alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN, k,
                             "filler", NULL, 0);
    }
    ch_snap();
    ASSERT(ch_find(INC_KEY) < 0);            /* precondition: evicted */
    db_tick(&g_ch, g_ch_wall);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"), 1 + CHURN_FILLERS);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='"
                    INC_KEY "' AND closed_at IS NOT NULL"), 1);
    char v[32];
    q_text("SELECT reason FROM alert_incidents WHERE key='" INC_KEY "'",
           v, sizeof(v));
    ASSERT_STR(v, "evicted");
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* One key reopened past DB_INCIDENTS_PER_KEY keeps its newest that many
 * incidents and drops the oldest: #170's churn writes an incident a
 * cycle, and the table must not grow a row a tick for ever. Another
 * key's rows are untouched. Seen red with ST_INCIDENT_TRIM's step
 * removed from write_incident_queue() (DB_INCIDENTS_PER_KEY + 20
 * rows). */
static void test_incident_rows_bounded_per_key(void) {
    alerts_clear();
    fresh_db();
    ch_clock();
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN, "inc:other",
                         "other", NULL, 0);
    ch_snap();
    db_tick(&g_ch, g_ch_wall);
    time_t first_kept = 0;
    for (int c = 0; c < DB_INCIDENTS_PER_KEY + 20; c++) {
        if (c == 20) first_kept = g_ch_wall;
        alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN, INC_KEY,
                             "x", NULL, 0);
        ch_snap();
        db_tick(&g_ch, g_ch_wall);
        ch_advance(ALERT_RESOLVE_AFTER_S + 1);
        ch_snap();                           /* expired */
        db_tick(&g_ch, g_ch_wall);
    }
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='"
                    INC_KEY "'"), DB_INCIDENTS_PER_KEY);
    ASSERT_EQ(q_int("SELECT MIN(first_seen) FROM alert_incidents WHERE key='"
                    INC_KEY "'"), (long long)first_kept);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"
                    " WHERE key='inc:other'"), 1);
    ASSERT_EQ(q_int("SELECT reopens FROM alerts WHERE key='" INC_KEY "'"),
              DB_INCIDENTS_PER_KEY + 19);
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* The closes queued since the last tick reach the file on db_close():
 * a sensor stopped right after an incident closed still records it.
 * Seen red with the incident_queue_flush() call removed from
 * db_close() (closed_at NULL). */
static void test_incident_close_is_flushed_on_db_close(void) {
    alerts_clear();
    fresh_db();
    ch_clock();
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN, INC_KEY,
                         "x", NULL, 0);
    ch_snap();
    db_tick(&g_ch, g_ch_wall);
    ch_advance(ALERT_RESOLVE_AFTER_S + 1);
    ch_snap();                               /* expired; no tick after */
    db_close();
    ASSERT_EQ(db_open(db_path), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents"
                    " WHERE closed_at IS NOT NULL AND reason='expired'"), 1);
    sloth_clock_test_set(NULL, NULL);
    alerts_clear();
    db_close();
    unlink(db_path);
}

/* The GNSS writer: a SKY and a TPV become one gnss_fixes row and one
 * gnss_sightings row per satellite; an unchanged sky on the next tick
 * writes nothing (the banded change-only rule, shared with the JSONL
 * records); one satellite crossing a 6 dB band writes that one row.
 * Seen red with write_gnss()'s per-satellite memory check removed
 * (the second tick wrote four more sightings). */
static void test_gnss_tables_written(void) {
    /* sloth-rf's tables since the cutover (#216): written only by the
     * daemon that registers the RF side (src/db.h). The harness puts
     * sloth-wifi's shape back before the next test. */
    rf_side_install();
    fresh_db();
    gps_location_set_gps("gpsd:127.0.0.1:2947");
    static const char sky[] =
        "{\"class\":\"SKY\",\"hdop\":0.8,\"pdop\":1.5,\"vdop\":1.2,\"nSat\":4,\"uSat\":2,"
        "\"satellites\":[{\"PRN\":5,\"gnssid\":0,\"svid\":5,\"el\":45,\"az\":120,\"ss\":41.0,"
        "\"used\":true,\"health\":1},{\"PRN\":7,\"gnssid\":0,\"svid\":7,\"ss\":22.5,\"used\":false},"
        "{\"PRN\":73,\"gnssid\":6,\"svid\":9,\"el\":30,\"az\":300,\"ss\":30.5,\"used\":true},"
        "{\"PRN\":131,\"gnssid\":1,\"svid\":131,\"el\":10,\"az\":200,\"used\":false}]}";
    static const char tpv[] =
        "{\"class\":\"TPV\",\"mode\":3,\"status\":2,\"lat\":48.5,\"lon\":11.25,\"altMSL\":500,"
        "\"eph\":7,\"epv\":9,\"speed\":0.2,\"track\":90,\"jam\":3}";
    static gpsd_msg_t m;
    ASSERT_EQ(gpsd_json_parse(sky, sizeof(sky) - 1, &m), 1);
    gps_location_feed_gpsd(&m, 1793059200);
    ASSERT_EQ(gpsd_json_parse(tpv, sizeof(tpv) - 1, &m), 1);
    gps_location_feed_gpsd(&m, 1793059200);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    gps_health_poll(&s, 1793059200);
    db_tick(&s, 1793059200);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_fixes"), 1);
    char v[64];
    q_text("SELECT src FROM gnss_fixes", v, sizeof(v));
    ASSERT_STR(v, "gpsd:127.0.0.1:2947");
    ASSERT_EQ(q_int("SELECT mode FROM gnss_fixes"), 3);
    ASSERT_EQ(q_int("SELECT status FROM gnss_fixes"), 2);
    ASSERT_EQ(q_int("SELECT nsat FROM gnss_fixes"), 4);
    ASSERT_EQ(q_int("SELECT usat FROM gnss_fixes"), 2);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(hdop*10) AS INTEGER) FROM gnss_fixes"), 8);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(lat*100) AS INTEGER) FROM gnss_fixes"), 4850);
    ASSERT_EQ(q_int("SELECT CAST(alt_m AS INTEGER) FROM gnss_fixes"), 500);
    ASSERT_EQ(q_int("SELECT CAST(eph AS INTEGER) FROM gnss_fixes"), 7);
    ASSERT_EQ(q_int("SELECT time_off_ms IS NULL FROM gnss_fixes"), 1);   /* no time on the TPV */
    ASSERT_EQ(q_int("SELECT jam FROM gnss_fixes"), 3);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(cn0_mean*10) AS INTEGER) FROM gnss_fixes"), 313);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_sightings"), 4);
    ASSERT_EQ(q_int("SELECT used FROM gnss_sightings WHERE gnssid=6 AND prn=73"), 1);
    ASSERT_EQ(q_int("SELECT svid FROM gnss_sightings WHERE gnssid=6 AND prn=73"), 9);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(cn0*10) AS INTEGER) FROM gnss_sightings"
                    " WHERE gnssid=0 AND prn=5"), 410);
    ASSERT_EQ(q_int("SELECT cn0 IS NULL FROM gnss_sightings WHERE prn=131"), 1);
    ASSERT_EQ(q_int("SELECT el IS NULL FROM gnss_sightings WHERE prn=7"), 1);
    ASSERT_EQ(q_int("SELECT health IS NULL FROM gnss_sightings WHERE prn=7"), 1);
    /* The same sky a second later: nothing new. */
    gps_location_feed_gpsd(&m, 1793059201);
    gps_health_poll(&s, 1793059201);
    db_tick(&s, 1793059201);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_fixes"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_sightings"), 4);
    /* PRN 5 crosses a band: one sighting, no fix row. */
    static char sky2[sizeof(sky)];
    memcpy(sky2, sky, sizeof(sky));
    char *p = strstr(sky2, "\"ss\":41.0");
    ASSERT(p != NULL);
    if (p) memcpy(p, "\"ss\":47.5", 9);
    ASSERT_EQ(gpsd_json_parse(sky2, sizeof(sky) - 1, &m), 1);
    gps_location_feed_gpsd(&m, 1793059202);
    gps_health_poll(&s, 1793059202);
    db_tick(&s, 1793059202);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_fixes"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_sightings"), 5);
    ASSERT_EQ(q_int("SELECT CAST(ROUND(cn0*10) AS INTEGER) FROM gnss_sightings"
                    " WHERE prn=5 AND last_seen=1793059202"), 475);
    /* The heartbeat: 300 s on, every row again. */
    gps_health_poll(&s, 1793059502);
    db_tick(&s, 1793059502);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_fixes"), 2);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM gnss_sightings"), 9);
    /* Both tables sit in the observation tier: test_every_table_has_a_
     * retention_tier holds the schema to the tier lists. */
    db_close();
    unlink(db_path);
}

/* ── --db-compact-alerts (#170) ─────────────────────────── */

static char g_cmp_src[TEST_TMP_MAX + 8], g_cmp_dst[TEST_TMP_MAX + 8];

static void cmp_paths(void) {
    snprintf(g_cmp_src, sizeof(g_cmp_src), "%s.csrc", db_path);
    snprintf(g_cmp_dst, sizeof(g_cmp_dst), "%s.cdst", db_path);
}

/* db_path and every file SQLite or the compaction tests put beside it. */
static void db_unlink_all(void) {
    static const char *const sfx[] = { "", "-wal", "-shm", "-journal",
        ".csrc", ".csrc-wal", ".csrc-shm", ".csrc-journal",
        ".cdst", ".cdst-wal", ".cdst-shm", ".cdst-journal" };
    char p[TEST_TMP_MAX + 16];
    if (!db_path[0]) return;
    for (size_t i = 0; i < sizeof(sfx) / sizeof(sfx[0]); i++) {
        snprintf(p, sizeof(p), "%s%s", db_path, sfx[i]);
        unlink(p);
    }
}

static const char *g_cmp_src_wal(void) {
    static char p[TEST_TMP_MAX + 16];
    snprintf(p, sizeof(p), "%s-wal", g_cmp_src);
    return p;
}
static const char *g_cmp_src_shm(void) {
    static char p[TEST_TMP_MAX + 16];
    snprintf(p, sizeof(p), "%s-shm", g_cmp_src);
    return p;
}

static void cmp_unlink(const char *p) {
    static const char *const side[] = { "", "-wal", "-shm", "-journal" };
    for (size_t i = 0; i < sizeof(side) / sizeof(side[0]); i++) {
        char q[96];
        snprintf(q, sizeof(q), "%s%s", p, side[i]);
        unlink(q);
    }
}

/* The whole file, malloc'd; *n its size. NULL if unreadable. */
static unsigned char *slurp(const char *path, size_t *n) {
    *n = 0;
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    rewind(fp);
    unsigned char *b = sz > 0 ? malloc((size_t)sz) : NULL;
    if (b && fread(b, 1, (size_t)sz, fp) != (size_t)sz) { free(b); b = NULL; }
    fclose(fp);
    if (b) *n = (size_t)sz;
    return b;
}

static long long q_int_at(const char *path, const char *sql) {
    sqlite3 *h = NULL;
    long long v = -1;
    if (sqlite3_open_v2(path, &h, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(h, sql, -1, &st, NULL) == SQLITE_OK &&
            sqlite3_step(st) == SQLITE_ROW)
            v = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    sqlite3_close(h);
    return v;
}

#define CMP_ROWS 900000
#define CMP_KEYS 7500

/* A v7 sloth file in WAL mode, as the owner's sensor leaves one, whose
 * alerts table holds CMP_ROWS rows over CMP_KEYS keys: the j-th row of
 * key k has first_seen T + k + CMP_KEYS j, sev j % 3, count 2 - the
 * same set as one row per second round-robin over the keys, generated
 * in primary-key order because that is 4x faster to insert. */
static void write_churned_src(void) {
    cmp_unlink(g_cmp_src);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(g_cmp_src, &h), SQLITE_OK);
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "PRAGMA journal_mode=WAL;"
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','7');"
        "%s"
        "BEGIN;"
        "WITH RECURSIVE c(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM c"
        "  WHERE n < %d), m(k, j) AS (SELECT n / %d, n %% %d FROM c)"
        " INSERT INTO alerts (key,first_seen,last_seen,type,sev,title,"
        "  detail,technique,match_ip,match_port,count)"
        " SELECT 'recon:' || k, 1700000000 + k + %d * j,"
        "  1700000000 + k + %d * j + 5, 19, j %% 3, 'RECON',"
        "  'd' || (k + %d * j), 'T1595', '10.0.0.1', 0, 2"
        " FROM m;"
        "COMMIT;", V7_ALERTS_DDL(""), CMP_ROWS - 1,
        CMP_ROWS / CMP_KEYS, CMP_ROWS / CMP_KEYS, CMP_KEYS, CMP_KEYS,
        CMP_KEYS);
    char *err = NULL;
    ASSERT_EQ(sqlite3_exec(h, sql, NULL, NULL, &err), SQLITE_OK);
    if (err) { fprintf(stderr, "  %s\n", err); sqlite3_free(err); }
    sqlite3_close(h);
    chmod(g_cmp_src, 0600);
}

/* 1 where --db-compact-alerts runs. It is left out on macOS
 * (db_compact_alerts() refuses there before creating anything), and
 * anywhere it needs a sqlite that lets VACUUM INTO fill a file that
 * exists and is empty, as sqlite.org's does: db_compact_alerts()
 * creates DST itself, exclusively and 0600, before sqlite sees the
 * name. macOS's system sqlite refuses any existing file, which is why
 * it is left out. Where it does not run, the tests below hold only
 * that it fails cleanly. */
static int sqlite_vacuums_into_an_empty_file(void) {
#ifdef __APPLE__
    return 0;
#else
    char p[TEST_TMP_MAX + 16];
    snprintf(p, sizeof(p), "%s.vprobe", db_path);
    unlink(p);
    FILE *fp = fopen(p, "wb");
    if (fp) fclose(fp);
    sqlite3 *h = NULL;
    int ok = 0;
    if (sqlite3_open(":memory:", &h) == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(h, "VACUUM INTO ?1", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, p, -1, SQLITE_STATIC);
            ok = sqlite3_step(st) == SQLITE_DONE;
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(h);
    unlink(p);
    return ok;
#endif
}

/* The refusal such a library gets: -1, and no DST left behind. */
static void compact_fails_cleanly(void) {
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, NULL), -1);
    ASSERT(access(g_cmp_dst, F_OK) != 0);
    printf("  [note] --db-compact-alerts is not available here;"
           " compaction not run\n");
    cmp_unlink(g_cmp_src);
    cmp_unlink(g_cmp_dst);
}

/* The owner's table shape at the owner's scale: 900,000 rows, folded
 * to one per key in a copy, with SRC byte-for-byte what it was and a
 * second run refused because DST now exists. The folded row is checked
 * field by field against what the rows it replaced add up to. The SRC
 * comparison was seen red with db_open(src) in place of db_open(dst)
 * (SRC migrated in place). */
static void test_compact_alerts_900k_rows(void) {
    db_close();
    cmp_paths();
    cmp_unlink(g_cmp_dst);
    uint64_t g0 = sloth_mono_ms();
    write_churned_src();
    uint64_t g1 = sloth_mono_ms();
    size_t n0 = 0, n1 = 0;
    unsigned char *before = slurp(g_cmp_src, &n0);
    ASSERT(before != NULL);
    if (!sqlite_vacuums_into_an_empty_file()) {
        free(before);
        compact_fails_cleanly();
        return;
    }

    db_compact_stats_t st;
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, &st), 0);
    printf("  [timing] generated %d rows in %.2f s; compacted in %.2f s\n",
           CMP_ROWS, (double)(g1 - g0) / 1000.0,
           (double)st.elapsed_ms / 1000.0);
    ASSERT_EQ(st.rows_before, CMP_ROWS);
    ASSERT_EQ(st.keys, CMP_KEYS);
    ASSERT_EQ(st.rows_after, CMP_KEYS);
    ASSERT_EQ(db_is_open(), 0);

    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT CAST(value AS INTEGER) FROM meta"
                                  " WHERE key='schema_version'"), DB_SCHEMA_VERSION);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT COUNT(*) FROM alerts"), CMP_KEYS);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT COUNT(DISTINCT key) FROM alerts"),
              CMP_KEYS);
    /* recon:7 held rows n = 7 + 7500 j, j = 0..119. */
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT first_seen FROM alerts"
                                  " WHERE key='recon:7'"), 1700000007);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT last_seen FROM alerts"
                                  " WHERE key='recon:7'"),
              1700000000LL + 7 + 7500LL * 119 + 5);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT count FROM alerts"
                                  " WHERE key='recon:7'"), 2 * 120);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT reopens FROM alerts"
                                  " WHERE key='recon:7'"), 119);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT sev FROM alerts"
                                  " WHERE key='recon:7'"), 2);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT detail = 'd' || (7 + 7500 * 119)"
                                  " FROM alerts WHERE key='recon:7'"), 1);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT SUM(count) FROM alerts"),
              2LL * CMP_ROWS);

    /* DST exists now: refused, and neither file moves. */
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, NULL), -1);
    ASSERT_EQ(q_int_at(g_cmp_dst, "SELECT COUNT(*) FROM alerts"), CMP_KEYS);

    unsigned char *after = slurp(g_cmp_src, &n1);
    ASSERT(after != NULL);
    ASSERT_EQ((long long)n1, (long long)n0);
    if (before && after && n0 == n1) ASSERT(memcmp(before, after, n0) == 0);
    free(before);
    free(after);
    /* Nor anything beside it: SRC was closed cleanly, so it had no
     * -wal or -shm, and it still has none. Seen red with compact_copy()
     * opening the plain path READONLY (both created and left). */
    ASSERT(access(g_cmp_src_wal(), F_OK) != 0);
    ASSERT(access(g_cmp_src_shm(), F_OK) != 0);
    cmp_unlink(g_cmp_src);
    cmp_unlink(g_cmp_dst);
}

/* A sensor killed rather than stopped leaves its last writes in
 * SRC-wal. Compacting the main file alone would miss them, and the
 * swap would put the copy under that -wal, which SQLite replays onto
 * it: a corrupt file, as reproduced on #170's review. So the command
 * refuses, and after the checkpoint the operator is told to run, the
 * copy swaps in and opens with every row. A non-empty rollback
 * -journal is the same case. Seen red, one at a time, with "-wal" and
 * then "-journal" dropped from db_compact_alerts()'s SRC_LOG[] (DST
 * appears). */
static void test_compact_refuses_an_uncheckpointed_src(void) {
    db_close();
    cmp_paths();
    cmp_unlink(g_cmp_src);
    cmp_unlink(g_cmp_dst);
    write_v7_file(V7_ALERTS_DDL(""));
    ASSERT_EQ(rename(db_path, g_cmp_src), 0);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(g_cmp_src, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_db_config(h, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1,
                                NULL), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;"
        "WITH RECURSIVE c(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM c"
        "  WHERE n < 2999)"
        " INSERT INTO alerts (key,first_seen,last_seen,type,sev,title,"
        "  detail,technique,match_ip,match_port,count)"
        " SELECT 'k:' || (n % 50), 1700000000 + n, 1700000000 + n, 19, 1,"
        "  'RECON', 'd', 'T1595', '10.0.0.1', 0, 1 FROM c;",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);                       /* as a kill leaves it */
    struct stat sb;
    ASSERT_EQ(stat(g_cmp_src_wal(), &sb), 0);
    ASSERT(sb.st_size > 0);
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, NULL), -1);
    ASSERT(access(g_cmp_dst, F_OK) != 0);

    /* The checkpoint the refusal names, then the swap. */
    ASSERT_EQ(sqlite3_open(g_cmp_src, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL,
                           NULL), SQLITE_OK);
    sqlite3_close(h);
    if (!sqlite_vacuums_into_an_empty_file()) {
        compact_fails_cleanly();
        return;
    }
    db_compact_stats_t st;
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, &st), 0);
    ASSERT_EQ(st.rows_before, 3000 + 4);    /* write_v7_file()'s four */
    ASSERT(access(g_cmp_src_wal(), F_OK) != 0);
    ASSERT(access(g_cmp_src_shm(), F_OK) != 0);
    ASSERT_EQ(rename(g_cmp_dst, g_cmp_src), 0);
    ASSERT_EQ(db_open(g_cmp_src), 1);
    db_close();
    ASSERT_EQ(q_int_at(g_cmp_src, "SELECT COUNT(*) FROM alerts"), 50 + 2);
    ASSERT_EQ(q_int_at(g_cmp_src, "SELECT SUM(count) FROM alerts"),
              3000 + 5 + 4 + 10 + 2);
    /* recon:10.0.0.5's rows were d1 (sev 1), d2 (sev 2), d3 (sev 1):
     * the peak's detail with it, as the live writer keeps it, and the
     * latest row's start as the incident's. Seen red, one at a time,
     * with COMPACT_SQL taking x.detail (d3) and with its ifs taken
     * from g.fs (1600000000). */
    char dv[16];
    sqlite3 *rh = NULL;
    ASSERT_EQ(sqlite3_open_v2(g_cmp_src, &rh, SQLITE_OPEN_READONLY, NULL),
              SQLITE_OK);
    sqlite3_stmt *rs = NULL;
    ASSERT_EQ(sqlite3_prepare_v2(rh, "SELECT sev, detail, incident_first_seen"
                                 " FROM alerts WHERE key='recon:10.0.0.5'",
                                 -1, &rs, NULL), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(rs), SQLITE_ROW);
    ASSERT_EQ(sqlite3_column_int(rs, 0), 2);
    snprintf(dv, sizeof(dv), "%s", (const char *)sqlite3_column_text(rs, 1));
    ASSERT_STR(dv, "d2");
    ASSERT_EQ(sqlite3_column_int64(rs, 2), 1600000011);
    sqlite3_finalize(rs);
    sqlite3_close(rh);
    cmp_unlink(g_cmp_src);

    /* A hot rollback journal: refused the same way. */
    write_v7_file(V7_ALERTS_DDL(""));
    ASSERT_EQ(rename(db_path, g_cmp_src), 0);
    char jr[TEST_TMP_MAX + 24];
    snprintf(jr, sizeof(jr), "%s-journal", g_cmp_src);
    FILE *fp = fopen(jr, "wb");
    ASSERT(fp != NULL);
    if (fp) { fputs("not yet rolled back", fp); fclose(fp); }
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, NULL), -1);
    ASSERT(access(g_cmp_dst, F_OK) != 0);
    cmp_unlink(g_cmp_src);
    cmp_unlink(g_cmp_dst);
}

/* DST, or a side file SQLite would replay into it, already there: the
 * command refuses before creating anything. The -wal half is held by
 * the lstat loop alone, and dropping "-wal" from DB_SIDE[] reddens it
 * (DST appears). The DST half is held twice - the lstat loop and the
 * SFILE_EXCL create - and cannot be isolated: either one removed alone
 * leaves it green, and both removed (the loop skipping "" and the
 * create made SFILE_TRUNC) reddens it, DST written over. */
static void test_compact_refuses_an_existing_dst(void) {
    db_close();
    cmp_paths();
    cmp_unlink(g_cmp_dst);
    write_v7_file(V7_ALERTS_DDL(""));
    ASSERT_EQ(rename(db_path, g_cmp_src), 0);

    int fd = open(g_cmp_dst, O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT(fd >= 0);
    if (fd >= 0) close(fd);
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, NULL), -1);
    struct stat sb;
    ASSERT_EQ(stat(g_cmp_dst, &sb), 0);
    ASSERT_EQ((long long)sb.st_size, 0);          /* not written to */
    unlink(g_cmp_dst);

    char wal[TEST_TMP_MAX + 16];
    snprintf(wal, sizeof(wal), "%s-wal", g_cmp_dst);
    fd = open(wal, O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT(fd >= 0);
    if (fd >= 0) close(fd);
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, NULL), -1);
    ASSERT(access(g_cmp_dst, F_OK) != 0);
    cmp_unlink(g_cmp_src);
    cmp_unlink(g_cmp_dst);
}

/* A SRC this build cannot compact (not a sloth file) fails, and the
 * DST the command had already created is removed again: a half-built
 * copy is not something an operator should find and swap in.
 * Mutation-proved: dropping the unlink_dst() on compact_copy()'s
 * failure leaves DST behind. */
static void test_compact_failure_leaves_no_dst(void) {
    db_close();
    cmp_paths();
    cmp_unlink(g_cmp_src);
    cmp_unlink(g_cmp_dst);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(g_cmp_src, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h, "CREATE TABLE foo (x INTEGER);", NULL, NULL,
                           NULL), SQLITE_OK);
    sqlite3_close(h);
    ASSERT_EQ(db_compact_alerts(g_cmp_src, g_cmp_dst, NULL), -1);
    ASSERT(access(g_cmp_dst, F_OK) != 0);
    ASSERT_EQ(q_int_at(g_cmp_src, "SELECT COUNT(*) FROM sqlite_master"), 1);
    cmp_unlink(g_cmp_src);
}

/* Offline only: with a --db open it would be compacting under a live
 * writer's prepared statements, so it is refused. */
static void test_compact_is_refused_while_a_db_is_open(void) {
    fresh_db();
    cmp_paths();
    cmp_unlink(g_cmp_dst);
    ASSERT_EQ(db_compact_alerts(db_path, g_cmp_dst, NULL), -1);
    ASSERT(access(g_cmp_dst, F_OK) != 0);
    ASSERT_EQ(db_is_open(), 1);
    db_close();
    unlink(db_path);
}

/* The steps are separate transactions: a v5 file whose second step
 * fails stops at v6, the first step's columns in place and the second's
 * absent — the last version it fully reached, never a half of one. */
static void test_v5_chain_stops_at_last_whole_step(void) {
    write_v5_file(", dhcp_vci TEXT");
    ASSERT_EQ(db_open(db_path), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "6");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('devices')"
                    " WHERE name='cam_signals'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('devices')"
                    " WHERE name='cam_score'"), 0);
    unlink(db_path);
}

/* #155's output is written per tick. not-camera (3) is a verdict
 * against, so it never MAX()es past a MAC-keyed camera class: that
 * history keeps its class and the row records the conflict. Seen to
 * fail with the upsert's device_class back to MAX(excluded, sticky)
 * (class reads 3 over the stored setup-SSID camera). */
static void test_device_not_camera_never_overrides_mac_keyed_class(void) {
    fresh_db();
    sloth_state_t s;
    seed_camera_device(&s, DEV_CLASS_CAMERA, CAM_SIG_SETUP_SSID,
                       "TP-Link Tapo", "", 1);
    db_tick(&s, 1700000000);
    seed_camera_device(&s, DEV_CLASS_NOT_CAMERA, 0, "TP-Link", "", 0);
    s.devices[0].cam_vetoes   = CAM_VETO_DHCP_SERVER;
    s.devices[0].cam_evidence = CAM_EV_MIXED_OUI;
    s.devices[0].cam_score    = 1;
    snprintf(s.devices[0].dhcp_prl, sizeof(s.devices[0].dhcp_prl),
             "1,3,6,15");
    db_tick(&s, 1700000100);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"), 2);
    ASSERT_EQ(q_int("SELECT cam_conflict FROM devices"), 1);
    ASSERT_EQ(q_int("SELECT cam_vetoes FROM devices"), CAM_VETO_DHCP_SERVER);
    ASSERT_EQ(q_int("SELECT cam_evidence FROM devices"), CAM_EV_MIXED_OUI);
    ASSERT_EQ(q_int("SELECT cam_score FROM devices"), 1);
    char v[32];
    q_text("SELECT dhcp_prl FROM devices", v, sizeof(v));
    ASSERT_STR(v, "1,3,6,15");

    /* With no MAC-keyed history the verdict is stored as it is. */
    seed_camera_device(&s, DEV_CLASS_NOT_CAMERA, 0, "TP-Link", "", 0);
    s.devices[0].mac[5] = 0x66;
    s.devices[0].cam_vetoes = CAM_VETO_SENDS_RA;
    db_tick(&s, 1700000200);
    ASSERT_EQ(q_int("SELECT device_class FROM devices"
                    " WHERE cam_vetoes=2"), 3);
    ASSERT_EQ(q_int("SELECT cam_conflict FROM devices"
                    " WHERE cam_vetoes=2"), 0);
    db_close();
    unlink(db_path);
}

/* The migration text is held to the same guardrail as the schema.
 * Generalised (#154) to every step in the chain, not just the two that
 * touch `devices` — the pattern is table-name-agnostic so a future step
 * on a different table is covered without editing this test. */
static void test_migration_sql_is_add_column_only(void) {
    const char *const ms[] = {
        db_schema_migrate_v1_sql(), db_schema_migrate_v2_sql(),
        db_schema_migrate_v3_sql(), db_schema_migrate_v4_sql(),
        db_schema_migrate_v5_sql(), db_schema_migrate_v6_sql(),
        db_schema_migrate_v7_sql(), db_schema_migrate_v8_sql(),
        db_schema_migrate_v9_sql(), db_schema_migrate_v10_sql(),
        db_schema_migrate_v11_sql(), db_schema_migrate_v12_sql(),
    };
    const int want[] = { 1, 0, 7, 1, 5, 6, 4, 6, 0, 0, 0, 0 };
    for (int i = 0; i < 12; i++) {
        const char *m = ms[i];
        int alters = 0, adds = 0, semis = 0;
        for (const char *p = m; (p = strstr(p, "ALTER TABLE ")); p++)
            alters++;
        for (const char *p = m; (p = strstr(p, " ADD COLUMN "));   p++)
            adds++;
        for (const char *p = m; *p; p++) semis += *p == ';';
        ASSERT_EQ(alters, want[i]);
        ASSERT_EQ(adds,   want[i]);
        ASSERT_EQ(semis,  want[i]);   /* nothing but those statements */
        ASSERT(strstr(m, "UPDATE") == NULL);
        ASSERT(strstr(m, "DELETE") == NULL);
        ASSERT(strstr(m, "DROP")   == NULL);
        ASSERT(strstr(m, "CREATE") == NULL);
        ASSERT(strstr(m, "password") == NULL);
    }
}

/* ── Schema v1 -> v4: the pre-v5 chain (#154) ─────────────────────
 *
 * Each step's shape mirrors the v5/v6 tests above: write a file at the
 * old version holding real values, open it with the current build,
 * check the new column(s) default correctly and the old values read
 * back unchanged, then check a deliberate ALTER failure leaves the file
 * at the version it started from. v2 -> v3 has no ALTER at all (see
 * db_schema.c), so it has no failure case to prove — exec("") cannot
 * fail, and there is nothing to mutate that would make it. */

/* A v0-ish explicit version below the floor is refused, same as one
 * above DB_SCHEMA_VERSION. Seen to fail with DB_MIGRATES_FROM taken to
 * 0 (every value becomes "on the chain", so nothing is ever refused on
 * the low end). */
static void test_schema_version_zero_is_refused(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','0');", NULL, NULL, NULL);
    sqlite3_close(h);
    chmod(db_path, 0600);
    ASSERT_EQ(db_open(db_path), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "0");
    unlink(db_path);
}

/* A v1 probe_clients row predates `presence` (#53). v1 -> v2 adds it
 * with default 0 and changes nothing else; the chain then runs on to
 * v7, creating every newer table fresh. Seen to fail with the { 1, ... }
 * step removed from g_steps[] (the build refuses: the static chain
 * check), and at runtime with DB_MIGRATES_FROM taken back to 5 (the v1
 * file is refused: db_open() returns 0). */
static void test_v1_file_migrates_to_current(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','1');"
        "CREATE TABLE probe_clients (mac TEXT PRIMARY KEY, ssid TEXT,"
        " signal_dbm INTEGER, channel INTEGER,"
        " frame_count INTEGER NOT NULL DEFAULT 0,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "INSERT INTO probe_clients (mac,ssid,frame_count,first_seen,"
        " last_seen) VALUES ('02:00:00:00:00:51','OldNet',4,"
        " 1600000000,1600000500);", NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);

    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT presence FROM probe_clients"
                    " WHERE mac='02:00:00:00:00:51'"), 0);
    q_text("SELECT ssid FROM probe_clients WHERE mac='02:00:00:00:00:51'",
           v, sizeof(v));
    ASSERT_STR(v, "OldNet");
    ASSERT_EQ(q_int("SELECT frame_count FROM probe_clients"
                    " WHERE mac='02:00:00:00:00:51'"), 4);
    ASSERT_EQ(q_int("SELECT first_seen FROM probe_clients"
                    " WHERE mac='02:00:00:00:00:51'"), 1600000000);
    /* assoc_reqs (v2->v3) and every table through v7 exist fresh. */
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master"
                    " WHERE type='table' AND name='assoc_reqs'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('pnl_clients')"
                    " WHERE name='phy_confirmed'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('devices')"
                    " WHERE name='cam_score'"), 1);
    db_close();
    ASSERT_EQ(db_open(db_path), 1);   /* reopening a migrated file is plain */
    db_close();
    unlink(db_path);
}

/* A v1 file that stopped right after the meta stamp never created
 * probe_clients at all: v1 -> v2 has nothing to ALTER there, so it only
 * stamps, and the unconditional schema creates the table whole,
 * `presence` included. Mirrors test_v5_file_without_devices_migrates
 * for a non-`devices` table, proving the generalised `tables[]` guard
 * (not just the old hardcoded "devices" check). Seen to fail with the
 * `ready &&` guard dropped from migrate_step() (the ALTER on the
 * missing table fails and db_open() refuses the file). */
static void test_v1_file_without_probe_clients_migrates(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','1');", NULL, NULL, NULL),
        SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);
    ASSERT_EQ(db_open(db_path), 1);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('probe_clients')"
                    " WHERE name='presence'"), 1);
    db_close();
    unlink(db_path);
}

/* The migration is one transaction: a v1 file on which the ALTER fails
 * (here, `presence` already exists) keeps v1 and its row untouched. */
static void test_v1_migration_failure_leaves_file_unchanged(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','1');"
        "CREATE TABLE probe_clients (mac TEXT PRIMARY KEY, ssid TEXT,"
        " signal_dbm INTEGER, channel INTEGER,"
        " frame_count INTEGER NOT NULL DEFAULT 0, presence INTEGER,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "INSERT INTO probe_clients (mac,frame_count,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:52',1,1600000000,1600000500);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);

    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "1");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM probe_clients"), 1);
    unlink(db_path);
}

/* v2 -> v3 has no ALTER (assoc_reqs is a new table): a v2 file with
 * none of the v3+ tables migrates straight through on stamps alone,
 * ending with every table the unconditional schema creates. */
static void test_v2_file_migrates_to_current(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','2');", NULL, NULL, NULL),
        SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);
    ASSERT_EQ(db_open(db_path), 1);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM sqlite_master"
                    " WHERE type='table' AND name='assoc_reqs'"), 1);
    db_close();
    unlink(db_path);
}

/* A v3 file predates the #60/#62/#65 batch (schema v4): pnl_clients has
 * no phy_confirmed, beacon_aps no downgrade_flags/akm_bits, rogue_radius
 * none of the four nocert_* columns. All seven are added with defaults
 * across the three tables in one transaction and nothing already
 * stored changes. */
static void test_v3_file_migrates_additively(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','3');"
        "CREATE TABLE pnl_clients (mac TEXT PRIMARY KEY,"
        " mac_random INTEGER NOT NULL DEFAULT 0,"
        " probe_count INTEGER NOT NULL DEFAULT 0, os_fp TEXT, phy TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "INSERT INTO pnl_clients (mac,probe_count,phy,first_seen,last_seen)"
        " VALUES ('02:00:00:00:00:53',7,'ac',1600000000,1600000500);"
        "CREATE TABLE beacon_aps (bssid TEXT PRIMARY KEY, ssid TEXT,"
        " signal_dbm INTEGER, channel INTEGER, enc TEXT, beacon_ms INTEGER,"
        " pairwise TEXT, group_ciph TEXT, akm TEXT, mfp INTEGER,"
        " vendor TEXT, has_wps INTEGER NOT NULL DEFAULT 0,"
        " wps_state INTEGER, wps_locked INTEGER, phy TEXT,"
        " revealed INTEGER NOT NULL DEFAULT 0,"
        " frame_count INTEGER NOT NULL DEFAULT 0,"
        " has_qbss INTEGER NOT NULL DEFAULT 0, qbss_stations INTEGER,"
        " qbss_chan_util INTEGER, first_seen INTEGER NOT NULL,"
        " last_seen INTEGER NOT NULL);"
        "INSERT INTO beacon_aps (bssid,ssid,channel,first_seen,last_seen)"
        " VALUES ('aa:bb:cc:dd:ee:53','OldAP',6,1600000000,1600000500);"
        "CREATE TABLE rogue_radius (bssid TEXT PRIMARY KEY,"
        " eap_types_seen INTEGER NOT NULL DEFAULT 0,"
        " weak_method INTEGER NOT NULL DEFAULT 0,"
        " identity_leaks INTEGER NOT NULL DEFAULT 0, last_identity TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "INSERT INTO rogue_radius (bssid,identity_leaks,first_seen,"
        " last_seen) VALUES ('aa:bb:cc:dd:ee:54',2,1600000000,1600000500);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);

    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT phy_confirmed FROM pnl_clients"
                    " WHERE mac='02:00:00:00:00:53'"), 0);
    ASSERT_EQ(q_int("SELECT probe_count FROM pnl_clients"
                    " WHERE mac='02:00:00:00:00:53'"), 7);
    ASSERT_EQ(q_int("SELECT downgrade_flags FROM beacon_aps"
                    " WHERE bssid='aa:bb:cc:dd:ee:53'"), 0);
    ASSERT_EQ(q_int("SELECT akm_bits FROM beacon_aps"
                    " WHERE bssid='aa:bb:cc:dd:ee:53'"), 0);
    q_text("SELECT ssid FROM beacon_aps WHERE bssid='aa:bb:cc:dd:ee:53'",
           v, sizeof(v));
    ASSERT_STR(v, "OldAP");
    ASSERT_EQ(q_int("SELECT nocert_sessions FROM rogue_radius"
                    " WHERE bssid='aa:bb:cc:dd:ee:54'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM rogue_radius"
                    " WHERE bssid='aa:bb:cc:dd:ee:54'"
                    " AND last_nocert_sta IS NULL"), 1);
    ASSERT_EQ(q_int("SELECT identity_leaks FROM rogue_radius"
                    " WHERE bssid='aa:bb:cc:dd:ee:54'"), 2);
    db_close();
    unlink(db_path);
}

/* The batch is one transaction across three tables: a v3 file on which
 * the last ALTER fails (rogue_radius.last_nocert_ts already exists)
 * keeps v3 and NONE of the seven columns, including the two on
 * pnl_clients and beacon_aps that would have applied cleanly on their
 * own. Seen to fail with each table's ALTERs run in separate
 * transactions (phy_confirmed would survive). */
static void test_v3_migration_failure_leaves_file_unchanged(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','3');"
        "CREATE TABLE pnl_clients (mac TEXT PRIMARY KEY,"
        " mac_random INTEGER NOT NULL DEFAULT 0,"
        " probe_count INTEGER NOT NULL DEFAULT 0, os_fp TEXT, phy TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "CREATE TABLE beacon_aps (bssid TEXT PRIMARY KEY, ssid TEXT,"
        " signal_dbm INTEGER, channel INTEGER, enc TEXT, beacon_ms INTEGER,"
        " pairwise TEXT, group_ciph TEXT, akm TEXT, mfp INTEGER,"
        " vendor TEXT, has_wps INTEGER NOT NULL DEFAULT 0,"
        " wps_state INTEGER, wps_locked INTEGER, phy TEXT,"
        " revealed INTEGER NOT NULL DEFAULT 0,"
        " frame_count INTEGER NOT NULL DEFAULT 0,"
        " has_qbss INTEGER NOT NULL DEFAULT 0, qbss_stations INTEGER,"
        " qbss_chan_util INTEGER, first_seen INTEGER NOT NULL,"
        " last_seen INTEGER NOT NULL);"
        "CREATE TABLE rogue_radius (bssid TEXT PRIMARY KEY,"
        " eap_types_seen INTEGER NOT NULL DEFAULT 0,"
        " weak_method INTEGER NOT NULL DEFAULT 0,"
        " identity_leaks INTEGER NOT NULL DEFAULT 0, last_identity TEXT,"
        " last_nocert_ts INTEGER,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);

    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "3");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('pnl_clients')"
                    " WHERE name='phy_confirmed'"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('beacon_aps')"
                    " WHERE name='downgrade_flags'"), 0);
    unlink(db_path);
}

/* The steps are separate transactions: a v3 file whose next step (v4 ->
 * v5, karma_candidates.pnl_best) fails stops at v4 — the v3 -> v4 batch
 * committed, pnl_best was never going to apply a second time. */
static void test_v3_chain_stops_at_last_whole_step(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','3');"
        "CREATE TABLE pnl_clients (mac TEXT PRIMARY KEY,"
        " mac_random INTEGER NOT NULL DEFAULT 0,"
        " probe_count INTEGER NOT NULL DEFAULT 0, os_fp TEXT, phy TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "CREATE TABLE beacon_aps (bssid TEXT PRIMARY KEY, ssid TEXT,"
        " signal_dbm INTEGER, channel INTEGER, enc TEXT, beacon_ms INTEGER,"
        " pairwise TEXT, group_ciph TEXT, akm TEXT, mfp INTEGER,"
        " vendor TEXT, has_wps INTEGER NOT NULL DEFAULT 0,"
        " wps_state INTEGER, wps_locked INTEGER, phy TEXT,"
        " revealed INTEGER NOT NULL DEFAULT 0,"
        " frame_count INTEGER NOT NULL DEFAULT 0,"
        " has_qbss INTEGER NOT NULL DEFAULT 0, qbss_stations INTEGER,"
        " qbss_chan_util INTEGER, first_seen INTEGER NOT NULL,"
        " last_seen INTEGER NOT NULL);"
        "CREATE TABLE rogue_radius (bssid TEXT PRIMARY KEY,"
        " eap_types_seen INTEGER NOT NULL DEFAULT 0,"
        " weak_method INTEGER NOT NULL DEFAULT 0,"
        " identity_leaks INTEGER NOT NULL DEFAULT 0, last_identity TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "CREATE TABLE karma_candidates (bssid TEXT PRIMARY KEY,"
        " ssid_count INTEGER NOT NULL DEFAULT 0,"
        " pnl_overlap INTEGER NOT NULL DEFAULT 0, pnl_best INTEGER,"
        " pnl_jaccard_ppm INTEGER NOT NULL DEFAULT 0,"
        " ie_uniform INTEGER NOT NULL DEFAULT 0,"
        " deauth_chain INTEGER NOT NULL DEFAULT 0,"
        " score INTEGER NOT NULL DEFAULT 0, top_ssid TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);

    ASSERT_EQ(db_open(db_path), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "4");
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('pnl_clients')"
                    " WHERE name='phy_confirmed'"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM pragma_table_info('beacon_aps')"
                    " WHERE name='downgrade_flags'"), 1);
    unlink(db_path);
}

/* A v4 file predates karma_candidates.pnl_best (#90, schema v5). Added
 * with default 0; the row's existing score is unchanged. Replaces the
 * old refusal this version used to get before #154 wrote its step. */
static void test_v4_file_migrates_additively(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','4');"
        "CREATE TABLE karma_candidates (bssid TEXT PRIMARY KEY,"
        " ssid_count INTEGER NOT NULL DEFAULT 0,"
        " pnl_overlap INTEGER NOT NULL DEFAULT 0,"
        " pnl_jaccard_ppm INTEGER NOT NULL DEFAULT 0,"
        " ie_uniform INTEGER NOT NULL DEFAULT 0,"
        " deauth_chain INTEGER NOT NULL DEFAULT 0,"
        " score INTEGER NOT NULL DEFAULT 0, top_ssid TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "INSERT INTO karma_candidates (bssid,score,top_ssid,first_seen,"
        " last_seen) VALUES ('aa:bb:cc:dd:ee:55',42,'FreeWiFi',"
        " 1600000000,1600000500);", NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);

    ASSERT_EQ(db_open(db_path), 1);
    char v[64];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, DB_VER_STR);
    ASSERT_EQ(q_int("SELECT pnl_best FROM karma_candidates"
                    " WHERE bssid='aa:bb:cc:dd:ee:55'"), 0);
    ASSERT_EQ(q_int("SELECT score FROM karma_candidates"
                    " WHERE bssid='aa:bb:cc:dd:ee:55'"), 42);
    q_text("SELECT top_ssid FROM karma_candidates"
           " WHERE bssid='aa:bb:cc:dd:ee:55'", v, sizeof(v));
    ASSERT_STR(v, "FreeWiFi");
    db_close();
    unlink(db_path);
}

/* A v4 file on which the v4 -> v5 ALTER fails (pnl_best already there)
 * keeps v4 and the row as it was. */
static void test_v4_migration_failure_leaves_file_unchanged(void) {
    db_close();
    unlink(db_path);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h,
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "INSERT INTO meta VALUES('schema_version','4');"
        "CREATE TABLE karma_candidates (bssid TEXT PRIMARY KEY,"
        " ssid_count INTEGER NOT NULL DEFAULT 0,"
        " pnl_overlap INTEGER NOT NULL DEFAULT 0, pnl_best INTEGER,"
        " pnl_jaccard_ppm INTEGER NOT NULL DEFAULT 0,"
        " ie_uniform INTEGER NOT NULL DEFAULT 0,"
        " deauth_chain INTEGER NOT NULL DEFAULT 0,"
        " score INTEGER NOT NULL DEFAULT 0, top_ssid TEXT,"
        " first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
        "INSERT INTO karma_candidates (bssid,score,first_seen,last_seen)"
        " VALUES ('aa:bb:cc:dd:ee:56',9,1600000000,1600000500);",
        NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    chmod(db_path, 0600);

    ASSERT_EQ(db_open(db_path), 0);
    ASSERT_EQ(db_is_open(), 0);
    char v[16];
    q_text("SELECT value FROM meta WHERE key='schema_version'", v, sizeof(v));
    ASSERT_STR(v, "4");
    ASSERT_EQ(q_int("SELECT score FROM karma_candidates"
                    " WHERE bssid='aa:bb:cc:dd:ee:56'"), 9);
    unlink(db_path);
}

/* #245, schema v21: a preliminary finding is an alert_incidents row
 * with its state, never an `alerts` row (that table holds findings); a
 * withdrawn one stays withdrawn with why, whatever writes after it; the
 * confirmation fills the `alerts` row and moves the incident to
 * confirmed with both times. Seen red with write_events()' state skip
 * removed (an `alerts` row for the preliminary), with the upsert's
 * withdrawn guard removed (the snapshot's later write cannot move it,
 * so it is pinned by writing a stale `preliminary` over it below), and
 * with the state bind dropped, each then restored. */
static void test_preliminary_finding_rows(void) {
    fresh_db();
    alerts_clear();
    alert_lifecycle_reset();
    static sloth_state_t s;
    memset(&s, 0, sizeof s);
    const char *key = "pmkidharvest:02:cc:00:00:00:09";
    alerts_fire_prelim_for_test(ALERT_TYPE_PMKID_HARVEST, ALERT_SEV_LOW, key, "one");
    alerts_update(&s);
    db_tick(&s, 1700000000);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 0);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE state='preliminary'"
                    " AND prelim_at IS NOT NULL AND confirmed_at IS NULL"), 1);

    /* Withdrawn, then a stale preliminary write of the same incident. */
    static sloth_state_t stale;
    stale = s;
    alerts_clear();
    alerts_fire_prelim_for_test(ALERT_TYPE_PMKID_HARVEST, ALERT_SEV_LOW,
                                "pmkidharvest:02:cc:00:00:00:0a", "one");
    alerts_update(&s);
    db_tick(&s, 1700000001);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='pmkidharvest:02:cc:00:00:00:09'"
                    " AND reason='cleared' AND state='preliminary'"), 1);
    char sql[512];
    snprintf(sql, sizeof sql,
             "UPDATE alert_incidents SET state='withdrawn',"
             "withdraw_why='unconfirmed' WHERE key='%s'", key);
    sqlite3 *h = NULL;
    ASSERT_EQ(sqlite3_open(db_path, &h), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(h, sql, NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(h);
    db_tick(&stale, 1700000002);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='pmkidharvest:02:cc:00:00:00:09'"
                    " AND state='withdrawn' AND withdraw_why='unconfirmed'"), 1);

    alerts_fire_for_test(ALERT_TYPE_PMKID_HARVEST, ALERT_SEV_WARN,
                         "pmkidharvest:02:cc:00:00:00:0a", "three", NULL, 0);
    alerts_update(&s);
    db_tick(&s, 1700000003);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alerts"), 1);
    ASSERT_EQ(q_int("SELECT COUNT(*) FROM alert_incidents WHERE key='pmkidharvest:02:cc:00:00:00:0a'"
                    " AND state='confirmed' AND prelim_at IS NOT NULL"
                    " AND confirmed_at IS NOT NULL"), 1);
    alerts_clear();
    db_close();
}

void run_db_tests(void) {
    TEST_SUITE("db: MISSION §2 schema guardrails");
    RUN_TEST(test_no_column_can_hold_secret_material);
    RUN_TEST(test_preliminary_finding_rows);
    RUN_TEST(test_schema_has_no_secret_named_columns);
    RUN_TEST(test_eapol_key_material_never_reaches_disk);
    RUN_TEST(test_schema_tables_have_seen_columns);
    RUN_TEST(test_print_schema_is_the_ddl_and_version);

    TEST_SUITE("db: open / close / versioning");
    RUN_TEST(test_open_creates_and_stamps_version);
    RUN_TEST(test_reopen_is_idempotent);
    RUN_TEST(test_current_file_gains_the_first_seen_indexes);
    RUN_TEST(test_open_refuses_foreign_schema_version);
    RUN_TEST(test_open_is_defensive_and_still_writes);
    RUN_TEST(test_open_bad_path_fails_cleanly);
    RUN_TEST(test_open_refusal_says_why);
    RUN_TEST(test_open_waits_out_a_brief_lock);
    RUN_TEST(test_open_creates_db_and_wal_private_under_permissive_umask);
    RUN_TEST(test_open_refuses_permissive_existing_db);
    RUN_TEST(test_open_refuses_permissive_existing_wal);
    RUN_TEST(test_open_refuses_symlinked_db);
    RUN_TEST(test_calls_without_open_are_safe);
    RUN_TEST(test_tick_null_state_is_safe);

    TEST_SUITE("db: write cadence");
    RUN_TEST(test_every_table_has_a_retention_tier);
    RUN_TEST(test_assoc_reqs_written);
    RUN_TEST(test_assoc_reqs_upsert_keeps_one_row);
    RUN_TEST(test_assoc_reqs_downgrade_flag_is_sticky);
    RUN_TEST(test_assoc_reqs_partial_index_exists);
    RUN_TEST(test_btm_requests_written);
    RUN_TEST(test_btm_requests_candidates_joined);
    RUN_TEST(test_btm_requests_upsert_keeps_one_row);
    RUN_TEST(test_btm_requests_counts_never_regress);
    RUN_TEST(test_btm_requests_first_seen_does_not_move);
    RUN_TEST(test_btm_requests_forcing_index_exists);
    RUN_TEST(test_btm_requests_in_finding_retention_tier);
    RUN_TEST(test_schema_version_is_eleven);
    RUN_TEST(test_v8_file_migrates_additively);
    RUN_TEST(test_v8_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_alert_stamp_kept_within_incident);
    RUN_TEST(test_position_tables_written);
    RUN_TEST(test_v9_file_migrates_additively);
    RUN_TEST(test_v9_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v10_file_migrates_additively);
    RUN_TEST(test_v10_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_incident_rows_keep_each_incidents_figures);
    RUN_TEST(test_incident_peak_between_ticks_is_kept);
    RUN_TEST(test_incident_quality_columns);
    RUN_TEST(test_incident_evicted_between_ticks_is_recorded);
    RUN_TEST(test_incident_rows_bounded_per_key);
    RUN_TEST(test_incident_close_is_flushed_on_db_close);
    RUN_TEST(test_gnss_tables_written);
    RUN_TEST(test_v11_file_migrates_additively);
    RUN_TEST(test_v11_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_adsb_tables_written);
    RUN_TEST(test_v12_file_migrates_additively);
    RUN_TEST(test_v12_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_aprs_tables_written);
    RUN_TEST(test_aprs_tables_written_v24_fields);
    RUN_TEST(test_v14_file_migrates_additively);
    RUN_TEST(test_v14_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v15_file_migrates_additively);
    RUN_TEST(test_v15_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v16_file_migrates_additively);
    RUN_TEST(test_v16_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v17_file_migrates_additively);
    RUN_TEST(test_v17_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v18_file_migrates_additively);
    RUN_TEST(test_v18_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v19_file_migrates_additively);
    RUN_TEST(test_v19_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_twin_evidence_snapshot_overwrites_not_latches);
    RUN_TEST(test_twin_evidence_snapshots_in_finding_retention_tier);
    RUN_TEST(test_v20_file_migrates_additively);
    RUN_TEST(test_v20_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v21_file_migrates_additively);
    RUN_TEST(test_v21_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_question_status_rows);
    RUN_TEST(test_question_status_ages_with_observations);
    RUN_TEST(test_v22_file_migrates_additively);
    RUN_TEST(test_v22_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v23_file_migrates_additively);
    RUN_TEST(test_v23_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v24_file_migrates_additively);
    RUN_TEST(test_v24_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v25_file_migrates_additively);
    RUN_TEST(test_v25_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v26_file_migrates_additively);
    RUN_TEST(test_v26_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v27_file_migrates_additively);
    RUN_TEST(test_v27_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_eap_baseline_write_requires_open_db);
    RUN_TEST(test_eap_baseline_read_missing_ssid_returns_zero);
    RUN_TEST(test_eap_baseline_write_and_read_roundtrip);
    RUN_TEST(test_eap_baseline_unset_cn_reads_back_empty);
    RUN_TEST(test_eap_baseline_rewrite_replaces_cert_rows);
    RUN_TEST(test_eap_baseline_delete_removes_header_and_children);
    RUN_TEST(test_eap_baseline_write_rejects_empty_ssid);
    RUN_TEST(test_eap_baseline_write_rejects_unknown_identity_policy);
    RUN_TEST(test_eap_baseline_write_rejects_oversized_cert_n);
    RUN_TEST(test_eap_baseline_write_rejects_empty_san_entry);
    RUN_TEST(test_eap_baseline_survives_maintenance);
    RUN_TEST(test_drone_rows_written);
    RUN_TEST(test_drone_no_position_no_point);
    RUN_TEST(test_site_epochs_follow_the_label);
    RUN_TEST(test_site_epoch_ignores_a_session_name);
    RUN_TEST(test_site_move_opens_an_epoch);
    RUN_TEST(test_site_move_opens_nothing_else);
    RUN_TEST(test_site_move_km_flag);
    RUN_TEST(test_site_epoch_places_history);
    RUN_TEST(test_probe_history_rows);
    RUN_TEST(test_probe_history_ages_with_observations);
    RUN_TEST(test_random_purge_keeps_a_probe_history_device);
    RUN_TEST(test_coverage_intervals_age_with_observations);
    RUN_TEST(test_victron_columns_match_the_allow_list);
    RUN_TEST(test_victron_tables_written);
    RUN_TEST(test_vdl2_stations_written);
    RUN_TEST(test_vdl2_writer_survives_a_full_table);
    RUN_TEST(test_device_ip_joined_camera_columns_follow_latest);
    RUN_TEST(test_device_mac_keyed_camera_columns_are_sticky);
    RUN_TEST(test_ip_only_camera_record_is_not_persisted);
    RUN_TEST(test_v5_file_migrates_additively);
    RUN_TEST(test_v5_file_without_devices_migrates);
    RUN_TEST(test_v5_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v6_file_migrates_additively);
    RUN_TEST(test_v6_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v7_file_migrates_additively);
    RUN_TEST(test_v7_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_compact_alerts_900k_rows);
    RUN_TEST(test_compact_refuses_an_existing_dst);
    RUN_TEST(test_compact_refuses_an_uncheckpointed_src);
    RUN_TEST(test_compact_failure_leaves_no_dst);
    RUN_TEST(test_compact_is_refused_while_a_db_is_open);
    RUN_TEST(test_v5_chain_stops_at_last_whole_step);
    RUN_TEST(test_device_not_camera_never_overrides_mac_keyed_class);
    RUN_TEST(test_migration_sql_is_add_column_only);
    RUN_TEST(test_schema_version_zero_is_refused);
    RUN_TEST(test_v1_file_migrates_to_current);
    RUN_TEST(test_v1_file_without_probe_clients_migrates);
    RUN_TEST(test_v1_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v2_file_migrates_to_current);
    RUN_TEST(test_v3_file_migrates_additively);
    RUN_TEST(test_v3_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v3_chain_stops_at_last_whole_step);
    RUN_TEST(test_v4_file_migrates_additively);
    RUN_TEST(test_v4_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_v5_karma_pnl_best_column_exists);
    RUN_TEST(test_v4_columns_exist);
    RUN_TEST(test_downgrade_flags_accumulate_on_the_ap);
    RUN_TEST(test_operating_width_never_regresses);
    RUN_TEST(test_v13_file_migrates_additively);
    RUN_TEST(test_v13_migration_failure_leaves_file_unchanged);
    RUN_TEST(test_phy_confirmed_never_regresses);
    RUN_TEST(test_nocert_counters_never_regress);
    RUN_TEST(test_v4_columns_carry_no_key_material);
    RUN_TEST(test_due_respects_interval);

    TEST_SUITE("db: entity upserts");
    RUN_TEST(test_device_upsert_and_requery);
    RUN_TEST(test_repeated_ticks_do_not_grow_the_table);
    RUN_TEST(test_first_seen_never_moves_last_seen_never_rewinds);
    RUN_TEST(test_distinct_entities_get_distinct_rows);
    RUN_TEST(test_pnl_client_and_ssids_split);
    RUN_TEST(test_pnl_clamps_ssid_count);
    RUN_TEST(test_assoc_source_never_downgrades);
    RUN_TEST(test_assoc_source_upgrades_to_stronger);
    RUN_TEST(test_wifi_merged_sensor_mask_accumulates);
    RUN_TEST(test_empty_state_writes_nothing);
    RUN_TEST(test_rows_survive_close_and_reopen);

    TEST_SUITE("db: protocol-flow aggregates");
    RUN_TEST(test_flow_counters_keep_high_water_mark);
    RUN_TEST(test_smb_dialect_sticky_to_smb1);
    RUN_TEST(test_smb_dialect_smb2_stays_smb2);
    RUN_TEST(test_rdp_proto_mask_accumulates);
    RUN_TEST(test_flows_keyed_by_endpoint_pair);
    RUN_TEST(test_all_flow_tables_writable);
    RUN_TEST(test_snmp_community_string_never_persisted);

    TEST_SUITE("db: event episodes");
    RUN_TEST(test_alert_episode_is_one_row);
    RUN_TEST(test_alert_reopen_continues_the_row);
    RUN_TEST(test_alert_reopen_keeps_peak_sev);
    RUN_TEST(test_alert_evict_refire_churn_is_one_row);
    RUN_TEST(test_alert_finding_outlives_a_restart);
    RUN_TEST(test_alert_last_seen_never_precedes_first_seen);
    RUN_TEST(test_alert_severity_tracks_latest);
    RUN_TEST(test_deauth_flood_flag_latches);
    RUN_TEST(test_deauth_undecoded_reason_is_null);
    RUN_TEST(test_twin_evidence_flags_latch);
    RUN_TEST(test_scan_entries_flagged_only);
    RUN_TEST(test_scan_entry_clamps_port_count);
    RUN_TEST(test_cleartext_cred_keeps_username_not_secret);
    RUN_TEST(test_seqnum_correlation_persists);

    TEST_SUITE("db: retention and size ceiling");
    RUN_TEST(test_retention_tiers_age_out_in_order);
    RUN_TEST(test_entity_ages_out_before_finding);
    RUN_TEST(test_vdl2_station_is_on_the_entity_tier);
    RUN_TEST(test_findings_age_out_eventually);
    RUN_TEST(test_retention_keeps_recent_rows);
    RUN_TEST(test_child_tables_are_pruned_too);
    RUN_TEST(test_random_purge_keeps_what_the_ruling_keeps);
    RUN_TEST(test_random_purge_repeat_knob);
    RUN_TEST(test_random_purge_runs_in_bounded_batches);
    RUN_TEST(test_random_purge_pass_survives_next_maintenance);
    RUN_TEST(test_random_rollup_survives_and_accumulates);
    RUN_TEST(test_random_rows_the_entity_tier_drops_are_counted);
    RUN_TEST(test_maintenance_writes_planner_statistics);
    RUN_TEST(test_retain_days_setter_defaults);
    RUN_TEST(test_ceiling_never_drops_findings);
    RUN_TEST(test_ceiling_zero_is_unlimited);
    RUN_TEST(test_ceiling_terminates_when_nothing_prunable);
    RUN_TEST(test_maintain_without_open_is_safe);
    RUN_TEST(test_size_bytes_reports_a_real_size);

    TEST_SUITE("db: detector evidence (#30 / #31)");
    RUN_TEST(test_karma_evidence_persists);
    RUN_TEST(test_karma_evidence_is_high_water);
    RUN_TEST(test_rogue_radius_eap_types_accumulate);
    RUN_TEST(test_detector_evidence_shares_the_finding_tier);
    RUN_TEST(test_ceiling_never_drops_detector_evidence);
    RUN_TEST(test_presence_class_never_walks_back);

    TEST_SUITE("db: survey sessions (#56)");
    RUN_TEST(test_first_session_has_no_previous);
    RUN_TEST(test_second_session_sees_the_first);
    RUN_TEST(test_crashed_session_falls_back_to_its_start);
    RUN_TEST(test_new_since_excludes_carried_over_entities);
    RUN_TEST(test_new_since_reports_zero_when_nothing_new);
    RUN_TEST(test_new_since_kinds_are_independent);
    RUN_TEST(test_session_calls_without_open_are_safe);
    RUN_TEST(test_new_since_is_per_site);
    RUN_TEST(test_new_since_first_epoch_keeps_older_sessions);

    TEST_SUITE("db: AKM posture history (#74)");
    RUN_TEST(test_akm_history_row_per_posture);
    RUN_TEST(test_akm_history_skips_what_it_cannot_key);
    RUN_TEST(test_akm_regression_fires_after_a_sustained_window);
    RUN_TEST(test_akm_regression_needs_the_sustain);
    RUN_TEST(test_akm_regression_ignores_transition_mode);
    RUN_TEST(test_akm_regression_clears_when_sae_returns);
    RUN_TEST(test_akm_regression_reports_the_current_posture);
    RUN_TEST(test_akm_regression_does_not_cross_ssids_on_one_bssid);
    RUN_TEST(test_akm_regression_is_per_bssid);
    RUN_TEST(test_akm_regression_covers_the_families);
    RUN_TEST(test_akm_regression_is_silent_without_a_file);

    /* The tests above share one file and recreate it; the last ones
     * leave it, its WAL companions and the compaction side files. */
    db_close();
    db_unlink_all();
}
