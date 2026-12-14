#include <stdio.h>
#include <string.h>
#include <sqlite3.h>
#include "runner.h"
#include "sloth.h"
#include "alerts.h"

/*
 * The corpus guard — issue #73, slice 1.
 *
 * Two directions, and only one of them can be enforced today.
 *
 * **Enforced: no document cites an alert kind that does not exist.**
 * Frontmatter names alert kinds as strings, so a renamed or deleted
 * ALERT_TYPE_* leaves documents pointing at nothing and the runtime
 * query silently returns zero hits. This catches that immediately, and
 * it passes now.
 *
 * **Enforced since the content pass: every alert kind that *can* be
 * cited is.** Warning-only through slices 1-3, on the grounds that a
 * red suite until the corpus was finished would make the guard
 * something to work around rather than satisfy. The corpus is finished,
 * so it fails now.
 *
 * "Can be cited" is doing work. alert_technique() returns "" for a rule
 * reporting sloth's own operational state rather than an adversary —
 * ALERT_TYPE_NO_MONITOR_MODE is the case that exists — and there is no
 * CVE, advisory or clause to cite for one. Those are excluded rather
 * than counted as gaps: a target that cannot be met stops being read.
 *
 * ── The tokenizer trap, again ──
 *
 * This file's coverage query used `alert_kinds MATCH <kind>` from slice
 * 1 until the content pass. That is wrong, for the reason documented on
 * rq_for_alert: FTS5's unicode61 tokenizer splits on underscores and a
 * bare term sequence is a *phrase*, so MATCH 'ALERT_TYPE_EVIL_TWIN'
 * is satisfied by a document naming only ALERT_TYPE_EVIL_TWIN_PROXIMITY
 * — the shorter kind's tokens are a consecutive prefix of the longer
 * one's.
 *
 * The guard therefore over-reported coverage for three slices. It
 * happened to reach the same number as an exact query today, because
 * every kind that is a token-prefix of another is also independently
 * cited, but that is luck and not correctness. Now delimiter-wrapped
 * LIKE, the same comparison research/query.c makes, with a test that
 * fails if it ever goes back.
 */

/* Every ALERT_TYPE_* the build knows about. Until #117 the enum had no
 * reflection, so this grepped include/sloth.h for the name as a whole
 * token; the enum and alert_type_name() are now generated from one
 * list (include/sloth_alerts.def), so the compiled table is the source
 * of truth the frontmatter references, and an exact comparison needs
 * none of the token-boundary care the grep did (ALERT_TYPE_ROGUE_RA vs
 * ALERT_TYPE_ROGUE_RADIUS). */
static int alert_kind_exists(const char *name) {
    for (int t = 0; t < ALERT_TYPE_COUNT; t++)
        if (!strcmp(alert_type_name((alert_type_t)t), name)) return 1;
    return 0;
}

static sqlite3 *open_corpus(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2("research.db", &db, SQLITE_OPEN_READONLY, NULL)
        != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    return db;
}

static void test_corpus_is_present_and_readable(void) {
    /* Committed, so it is here from a fresh clone with no build step —
     * which is the property that makes --with-research work without
     * one. If this fails, `make research-index` was not run. */
    sqlite3 *db = open_corpus();
    ASSERT(db != NULL);
    if (!db) return;
    sqlite3_stmt *st = NULL;
    ASSERT_EQ(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM research", -1,
                                 &st, NULL), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(st), SQLITE_ROW);
    ASSERT(sqlite3_column_int(st, 0) > 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
}

static void test_no_document_cites_a_nonexistent_alert_kind(void) {
    /* The enforceable direction. A renamed alert leaves its documents
     * pointing at nothing, and the runtime query returns zero hits with
     * no indication why. */
    sqlite3 *db = open_corpus();
    ASSERT(db != NULL);
    if (!db) return;

    sqlite3_stmt *st = NULL;
    sqlite3_prepare_v2(db,
        "SELECT DISTINCT alert_kinds, path FROM research "
        "WHERE alert_kinds <> ''", -1, &st, NULL);
    int checked = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *kinds = (const char *)sqlite3_column_text(st, 0);
        const char *path  = (const char *)sqlite3_column_text(st, 1);
        if (!kinds) continue;
        char buf[1024];
        snprintf(buf, sizeof(buf), "%s", kinds);
        for (char *tok = strtok(buf, " "); tok; tok = strtok(NULL, " ")) {
            int ok = alert_kind_exists(tok);
            if (!ok)
                printf("    corpus: %s cites unknown %s\n",
                       path ? path : "?", tok);
            ASSERT(ok == 1);
            checked++;
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    /* The check is worthless if it examined nothing. */
    ASSERT(checked > 0);
}

static void test_every_row_carries_provenance(void) {
    /* A hit that cannot say where it came from or when is not a
     * citation. The parser enforces this per document; this asserts it
     * survived into every row. */
    sqlite3 *db = open_corpus();
    ASSERT(db != NULL);
    if (!db) return;
    sqlite3_stmt *st = NULL;
    sqlite3_prepare_v2(db,
        "SELECT COUNT(*) FROM research "
        "WHERE source_url IS NULL OR source_url = '' "
        "   OR retrieved  IS NULL OR retrieved  = ''", -1, &st, NULL);
    ASSERT_EQ(sqlite3_step(st), SQLITE_ROW);
    ASSERT_EQ(sqlite3_column_int(st, 0), 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
}

/* Exact whole-token containment, not FTS5 MATCH. See the tokenizer note
 * at the top of this file. Identical comparison to rq_for_alert's. */
static int corpus_cites(sqlite3 *db, const char *kind) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM research"
            " WHERE (' ' || alert_kinds || ' ') LIKE ('% ' || ?1 || ' %')",
            -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(st, 1, kind, -1, SQLITE_TRANSIENT);
    int hits = (sqlite3_step(st) == SQLITE_ROW) ? sqlite3_column_int(st, 0) : 0;
    sqlite3_finalize(st);
    return hits;
}

static void test_coverage_query_is_exact_not_fts_match(void) {
    /* The regression this guard shipped with for three slices. A
     * document naming only ALERT_TYPE_EVIL_TWIN_PROXIMITY must not
     * satisfy coverage for ALERT_TYPE_EVIL_TWIN — under MATCH it does,
     * because the shorter kind's tokens are a consecutive prefix of the
     * longer one's and a bare term sequence is a phrase query.
     *
     * Built as its own one-row corpus so the assertion holds whatever
     * the shipped corpus happens to contain. */
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) { sqlite3_close(db); return; }
    char *err = NULL;
    int ok = sqlite3_exec(db,
        "CREATE VIRTUAL TABLE research USING fts5(title, body,"
        " source_url UNINDEXED, retrieved UNINDEXED, topics, alert_kinds,"
        " path UNINDEXED, tokenize = 'porter unicode61');"
        "INSERT INTO research VALUES('d','b','u','2026-01-01','t',"
        "'ALERT_TYPE_EVIL_TWIN_PROXIMITY','p');",
        NULL, NULL, &err) == SQLITE_OK;
    if (err) sqlite3_free(err);
    ASSERT(ok);
    if (!ok) { sqlite3_close(db); return; }

    ASSERT_EQ(corpus_cites(db, "ALERT_TYPE_EVIL_TWIN"), 0);
    ASSERT_EQ(corpus_cites(db, "ALERT_TYPE_EVIL_TWIN_PROXIMITY"), 1);

    /* And the shape MATCH gets wrong, asserted directly so the comment
     * above is not the only record of why this function exists. */
    sqlite3_stmt *st = NULL;
    sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM research"
                           " WHERE alert_kinds MATCH 'ALERT_TYPE_EVIL_TWIN'",
                       -1, &st, NULL);
    int fts = (sqlite3_step(st) == SQLITE_ROW) ? sqlite3_column_int(st, 0) : -1;
    sqlite3_finalize(st);
    ASSERT_EQ(fts, 1);          /* MATCH says yes; it is wrong */
    sqlite3_close(db);
}

static void test_every_citable_alert_kind_is_cited(void) {
    /* Enforced since the content pass. A new detector arrives uncited
     * and turns the suite red until someone writes down what it detects
     * *from* — which is the rule agents/AGENTS.md states and this is the
     * mechanism that holds it.
     *
     * Iterates the enum rather than parsing include/sloth.h, so a kind
     * cannot escape the guard by being formatted unusually. Both
     * alert_type_name() and alert_technique() are already asserted total
     * over the enum elsewhere. */
    sqlite3 *db = open_corpus();
    ASSERT(db != NULL);
    if (!db) return;

    int total = 0, citable = 0, cited = 0, no_basis = 0;
    char missing[512];
    int  moff = 0;
    missing[0] = '\0';

    for (int t = 0; t < (int)ALERT_TYPE_COUNT; t++) {
        const char *kind = alert_type_name((alert_type_t)t);
        ASSERT(kind && kind[0]);
        if (!kind || !kind[0]) continue;
        total++;

        const char *tech = alert_technique((alert_type_t)t);
        if (!tech || !tech[0]) { no_basis++; continue; }
        citable++;

        if (corpus_cites(db, kind) > 0) { cited++; continue; }
        if (moff < (int)sizeof(missing) - 40)
            moff += snprintf(missing + moff, sizeof(missing) - (size_t)moff,
                             "%s%s", moff ? ", " : "", kind);
    }
    sqlite3_close(db);

    printf("    corpus coverage: %d/%d citable alert kinds cited"
           " (%d have no external basis)\n", cited, citable, no_basis);
    if (cited != citable)
        printf("    UNCITED: %s\n", missing);

    ASSERT(total > 0);
    ASSERT(citable > 0);
    /* The guard. A detector with no cited basis is incomplete, the same
     * way an untested one is — agents/AGENTS.md § Discipline. */
    ASSERT_EQ(cited, citable);
}

static void test_uncitable_kinds_with_a_real_basis_are_still_cited(void) {
    /* The coverage guard above keys on alert_technique() being
     * non-empty, which leaves a hole: a detector that has a real,
     * citable basis but no *ATT&CK technique* is skipped entirely.
     *
     * ALERT_TYPE_OPEN_SETUP_AP (#80) is the first of those. It reports
     * an observed device's exposure rather than an adversary's
     * behaviour, so there is no honest technique to assign — but NIST
     * SP 1800-36 and the Wi-Fi P2P specification are exactly what it
     * detects from, and agents/AGENTS.md's rule is about the *source*,
     * not the technique. Named explicitly rather than inferred,
     * because the whole problem is that nothing else can tell this
     * case apart from NO_MONITOR_MODE, which genuinely has no source.
     *
     * A future detector in the same position belongs on this list. */
    static const char *const kinds[] = {
        "ALERT_TYPE_OPEN_SETUP_AP",
        "ALERT_TYPE_CAM_WS_DISCOVERY",
        "ALERT_TYPE_SURV_CLOUD_SNI",
        /* #105 family B close-out: the same watchlist read from DNS
         * queries rather than ClientHellos, the same vendor documents
         * behind it, and the same reason there is no technique. */
        "ALERT_TYPE_SURV_DNS",
        /* #101 slice 3. A designated AP publishing no local power
         * ceiling is a departure from IEEE 802.11-2020 §11.8 and
         * nothing more — no adversary transmitted anything to produce
         * it, so there is no honest technique, but §11.8 / §9.4.2.13 /
         * §9.4.2.16 are exactly what it detects from. */
        "ALERT_TYPE_TPC_ABSENT_HIGH_BAND",
        "ALERT_TYPE_CAM_SETUP_SSID",
        /* #264. The owner's own watch for a network name: no adversary
         * did anything, so no technique, but what it reads is the SSID
         * element of IEEE 802.11-2020 §9.4.2.2, whose limits (0 to 32
         * octets, no fixed character set) shape the matcher. */
        "ALERT_TYPE_SSID_WATCH",
        /* #101 slice A. Both heuristics with no public advisory —
         * the issue says so for each — but each is built on a clause:
         * IEEE 802.11d's Country element for the first, the 47 CFR
         * 15.407(h) / EN 301 893 radar-detection duty for the second.
         * A shape, not an adversary action, so no technique. */
        "ALERT_TYPE_COUNTRY_ABSENT",
        "ALERT_TYPE_DFS_MASKING",
        /* #106 slice A: a camera's own mDNS / SSDP announcement and
         * its transmitter's registry block. Cited by the IANA service
         * registry, the UPnP DCPs + UDA 1.0, and the IEEE RA listing;
         * no adversary step, so no technique. */
        "ALERT_TYPE_CAM_MDNS_SERVICE",
        "ALERT_TYPE_CAM_SSDP_DEVICE",
        "ALERT_TYPE_CAM_SETUP_OUI",
        /* #106 slice B. An RTSP server handing a stream description to
         * an unchallenged client is the server's exposure; T1078.001
         * needs an account and there was none. RFC 2326 / RFC 7826 are
         * what it detects from. */
        "ALERT_TYPE_CAM_RTSP_UNAUTH",
        /* #144 slice 4. A watched category of BLE advertiser in range
         * is a third party's device being present; T1430 would claim an
         * intent the advertisement cannot carry. The Bluetooth SIG
         * member-UUID registry and each row's own source are what it
         * detects from (research/bluetooth/ble-watchlist-categories.md). */
        "ALERT_TYPE_BLE_WATCHLIST",
        /* 2026-11-03, the GNSS rules. No technique in any ATT&CK matrix
         * names GNSS spoofing, and a time or position step comes from
         * faults (leap second, week rollover, cold start) as well as
         * attacks; Psiaki & Humphreys 2016, Humphreys et al. 2008, chrony
         * and the gpsd time HOWTO are what they detect from
         * (research/gnss/attack-mapping.md). GNSS_JAMMING is not here:
         * it takes Mobile T1464 and the coverage guard holds it. */
        "ALERT_TYPE_GNSS_SPOOF_SUSPECT",
        "ALERT_TYPE_GNSS_TIME_JUMP",
        "ALERT_TYPE_GNSS_POSITION_JUMP",
        /* #186. An aircraft squawking 7500/7600/7700 or reporting a
         * DO-260B emergency status is a third party declaring its own
         * state, not an adversary's step, and a forged one cannot be
         * told from a real one by one receiver. SERA.13005, readsb's
         * README-json.md, Costin & Francillon 2012 and Schafer et al.
         * 2013 are what it detects from
         * (research/adsb/emergency-squawks.md). */
        "ALERT_TYPE_ADSB_EMERGENCY",
    };
    sqlite3 *db = open_corpus();
    ASSERT(db != NULL);
    if (!db) return;
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        /* Empty technique is the precondition for being on this list —
         * if one acquires a technique, the coverage guard takes over
         * and the entry should move off. */
        int found = 0;
        for (int t = 0; t < (int)ALERT_TYPE_COUNT; t++) {
            const char *name = alert_type_name((alert_type_t)t);
            if (!name || strcmp(name, kinds[i]) != 0) continue;
            found = 1;
            const char *tech = alert_technique((alert_type_t)t);
            ASSERT(tech && !tech[0]);
            break;
        }
        if (!found) printf("    corpus: %s is not an alert kind\n", kinds[i]);
        ASSERT(found);
        if (corpus_cites(db, kinds[i]) <= 0)
            printf("    corpus: %s has no citing document\n", kinds[i]);
        ASSERT(corpus_cites(db, kinds[i]) > 0);
    }
    sqlite3_close(db);
}

/* The first exemption form, pinned the way the posture list above is:
 * a rule reporting sloth's OWN operational state, with no adversary and
 * so no ATT&CK technique, is excused the coverage count. Until #144
 * slice 2 that was NO_MONITOR_MODE alone and lived only in prose
 * (agents/AGENTS.md); BT_OWN_TRANSMIT is the second. Naming them here
 * makes the set the test's to hold: a kind that leaves it (gains a
 * technique, or is renamed) turns this red rather than silently moving
 * between forms. A new own-state rule belongs on this list. */
static void test_own_state_kinds_are_named(void) {
    static const char *const kinds[] = {
        "ALERT_TYPE_NO_MONITOR_MODE",
        "ALERT_TYPE_BT_OWN_TRANSMIT",   /* #144 slice 2 */
        "ALERT_TYPE_SENSOR_UNDERVOLT",  /* 2026-11-11, rules_sensor.c */
        "ALERT_TYPE_SENSOR_SOURCE_DOWN",/* 2026-11-11, rules_sensor.c */
        "ALERT_TYPE_SENSOR_SUPPRESSED", /* #242 item 4, rules_sensor.c */
        "ALERT_TYPE_SENSOR_RELOCATED",  /* #256 step 2, rules_sensor.c */
    };
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        int found = 0;
        for (int t = 0; t < (int)ALERT_TYPE_COUNT; t++) {
            const char *name = alert_type_name((alert_type_t)t);
            if (!name || strcmp(name, kinds[i]) != 0) continue;
            found = 1;
            const char *tech = alert_technique((alert_type_t)t);
            ASSERT(tech && !tech[0]);
            break;
        }
        if (!found) printf("    corpus: %s is not an alert kind\n", kinds[i]);
        ASSERT(found);
    }
}

void run_research_corpus_tests(void) {
    TEST_SUITE("research corpus guard (#73)");
    RUN_TEST(test_corpus_is_present_and_readable);
    RUN_TEST(test_no_document_cites_a_nonexistent_alert_kind);
    RUN_TEST(test_every_row_carries_provenance);
    RUN_TEST(test_coverage_query_is_exact_not_fts_match);
    RUN_TEST(test_every_citable_alert_kind_is_cited);
    RUN_TEST(test_uncitable_kinds_with_a_real_basis_are_still_cited);
    RUN_TEST(test_own_state_kinds_are_named);
}
