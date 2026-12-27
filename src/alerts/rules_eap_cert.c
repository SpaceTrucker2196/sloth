/* EAP_CERT_CN_MISMATCH, EAP_CERT_SELF_SIGNED, EAP_CERT_DEFAULT and
 * EAP_OUTER_IDENTITY_LEAK -- issue #273 week 4. CN_MISMATCH is the
 * "smallest real version" the issue's own plan recommends shipping
 * first ("Cert-CN capture + operator baseline + one alert. The
 * default-string table and self-signed flag can land in the
 * follow-up PR without breaking the design"); SELF_SIGNED and DEFAULT
 * are that follow-up, in the order the issue lists its three cert
 * rules. OUTER_IDENTITY_LEAK is the issue's fourth signal, the
 * outer-identity one, added once the baseline's identity_policy field
 * existed to gate it (db.h, shipped 2026-12-17) -- unlike the three
 * cert rules, it is an exposure finding (sloth_exposure.def CREDS/
 * AIR), not an AiTM one: it says the operator's own client leaked a
 * username, not that the AP is rogue. The JSONL record and
 * `--preflight --learn-eap` are still not built here; #273 stays open
 * for them.
 *
 * The comparison itself (src/eap_cert_verdict.c, #273 week 2) and the
 * decoded-session table it compares against (src/eap_track.c, fed
 * from the capture path since week 3) both already exist and are
 * already mutation-tested on their own terms. This file is the thin
 * remaining layer: walk every live session with a decoded
 * certificate, find its BSSID's SSID, read that SSID's operator
 * baseline, and fire when eap_cert_check() says the cert does not
 * match.
 *
 * Both the baseline store (src/db.h's eap_baseline_t) and the
 * comparison (src/eap_cert_verdict.c, in SQLITE_CORE_SRCS) are
 * SQLite-only -- db.h declares neither under WITH_SQLITE=0, with no
 * stub, unlike db_akm_regressions()'s always-available no-op. This
 * file is always compiled (CORE_BASE_SRCS, like every other rule
 * file) and supplies that missing stub itself: the #else branch below
 * is the rule's whole contribution under WITH_SQLITE=0 -- silent, same
 * as rule_akm_regression already is when db_akm_regressions() hands
 * it nothing, for the same reason (no store, nothing to compare).
 *
 * rule_eap_cert_default() is different: it is baseline-free (see
 * src/eap_cert_default.h) and reads no SQLite symbol at all, so it is
 * declared once, below, outside the #ifdef entirely -- it needs no
 * #else stub because there is nothing in it that WITH_SQLITE=0 would
 * remove. */
#include "engine_internal.h"
#include "sloth.h"
#include "eap_track.h"
#include "eap_cert_default.h"
#include <string.h>

/* The SSID beaconed by `bssid`, or NULL if the sensor has not heard a
 * beacon from it. A session with no matching beacon has no SSID to
 * look a baseline up by -- correctly "no finding possible" (fail
 * closed, same reading agents/AGENTS.md's fleet-sharing rule gives an
 * unknown-provenance field), never "mismatch". Used by all three
 * rules in this file (moved out of the #ifdef below for
 * rule_eap_cert_default(), which needs it in every build config). */
static const char *ssid_for_bssid(const sloth_state_t *s,
                                  const uint8_t bssid[6]) {
    for (int i = 0; i < s->beacon_count; i++) {
        if (memcmp(s->beacon_aps[i].bssid, bssid, 6) == 0)
            return s->beacon_aps[i].ssid;
    }
    return NULL;
}

#ifdef WITH_SQLITE
#include "eap_cert_verdict.h"
#include "db.h"

/* Does this BSSID already carry an EVIL_TWIN taint or a KARMA_AP
 * candidate row? Either is independent corroboration that the BSSID
 * is a lure rather than a cert that merely drifted -- the issue's own
 * confidence split (95 corroborated, 80 alone). */
static int bssid_already_flagged(const sloth_state_t *s,
                                  const uint8_t bssid[6]) {
    if (evil_twin_bssid_is_tainted(bssid)) return 1;
    for (int i = 0; i < s->karma_count && i < MAX_KARMA_APS; i++) {
        if (memcmp(s->karma_aps[i].bssid, bssid, 6) == 0) return 1;
    }
    return 0;
}

void rule_eap_cert_cn_mismatch(const sloth_state_t *s, time_t now) {
    sloth_eap_session_t sess[EAP_SESSION_MAX];
    int n = eap_track_sessions_snapshot(sess, EAP_SESSION_MAX);

    for (int i = 0; i < n; i++) {
        const sloth_eap_session_t *sv = &sess[i];
        if (!sv->have_cert) continue;

        const char *ssid = ssid_for_bssid(s, sv->bssid);
        if (!ssid || !ssid[0]) continue;

        eap_baseline_t baseline;
        char err[128];
        if (db_eap_baseline_read(ssid, &baseline, err, sizeof(err)) != 1)
            continue;   /* no baseline learned for this SSID: not checked */

        eap_cert_check_t check;
        eap_cert_check(sv, &baseline, &check);
        if (!check.cn_mismatch) continue;

        int corroborated = bssid_already_flagged(s, sv->bssid);

        char bssid_s[20], sta_s[20];
        fmt_bssid(bssid_s, sv->bssid);
        mac_to_str(sv->station_mac, sta_s, sizeof(sta_s));

        char key[ALERT_KEY_LEN];
        char detail[ALERT_DETAIL_LEN];
        snprintf(key, sizeof(key), "eapcertcn:%s", bssid_s);
        snprintf(detail, sizeof(detail),
                 "%.17s -> %.17s EAP-TLS server certificate for \"%.32s\" "
                 "matches neither the SSID's baseline Subject CN nor any "
                 "SAN entry, and the BSSID is not allow-listed%s",
                 sta_s, bssid_s, ssid,
                 corroborated
                     ? " - BSSID already flagged EVIL_TWIN/KARMA_AP"
                     : "");

        fire_conf(ALERT_TYPE_EAP_CERT_CN_MISMATCH, ALERT_SEV_CRIT,
                  corroborated ? 95 : 80,
                  "EAP_CERT_CN_MISMATCH", detail, key, NULL, 0, now);
    }
}
void rule_eap_cert_self_signed(const sloth_state_t *s, time_t now) {
    sloth_eap_session_t sess[EAP_SESSION_MAX];
    int n = eap_track_sessions_snapshot(sess, EAP_SESSION_MAX);

    for (int i = 0; i < n; i++) {
        const sloth_eap_session_t *sv = &sess[i];
        if (!sv->have_cert) continue;

        const char *ssid = ssid_for_bssid(s, sv->bssid);
        if (!ssid || !ssid[0]) continue;

        eap_baseline_t baseline;
        char err[128];
        if (db_eap_baseline_read(ssid, &baseline, err, sizeof(err)) != 1)
            continue;   /* no baseline learned for this SSID: not checked */

        eap_cert_check_t check;
        eap_cert_check(sv, &baseline, &check);
        if (!check.self_signed) continue;

        int corroborated = bssid_already_flagged(s, sv->bssid);
        alert_sev_t sev = corroborated ? ALERT_SEV_CRIT : ALERT_SEV_WARN;

        char bssid_s[20], sta_s[20];
        fmt_bssid(bssid_s, sv->bssid);
        mac_to_str(sv->station_mac, sta_s, sizeof(sta_s));

        char key[ALERT_KEY_LEN];
        char detail[ALERT_DETAIL_LEN];
        snprintf(key, sizeof(key), "eapcertss:%s", bssid_s);
        snprintf(detail, sizeof(detail),
                 "%.17s -> %.17s EAP-TLS server certificate for \"%.32s\" "
                 "is self-signed (issuer == subject), and the SSID has a "
                 "learned baseline%s",
                 sta_s, bssid_s, ssid,
                 corroborated
                     ? " - BSSID already flagged EVIL_TWIN/KARMA_AP"
                     : "");

        fire(ALERT_TYPE_EAP_CERT_SELF_SIGNED, sev,
             "EAP_CERT_SELF_SIGNED", detail, key, NULL, 0, now);
    }
}

/* Does `id` violate `policy`, using the same anonymous/@realm
 * classification eap_session.c and eap_track.c already use (the
 * identity itself is unclamped raw bytes up to outer_identity's 64-byte
 * cap, which is always NUL-terminated by clamp_copy()). FREE never
 * violates. REALM_ONLY accepts a bare "@realm" or a full anonymous
 * identity in addition to it -- that is exactly outer_leak's own
 * anon test, so REALM_ONLY reuses it rather than duplicating it.
 * MUST_BE_ANONYMOUS is stricter: a bare "@realm" is no longer enough,
 * only "anonymous" or "anonymous@realm" passes. */
static int identity_violates_policy(const char *id, eap_identity_policy_t policy) {
    switch (policy) {
    case EAP_IDENTITY_FREE:
        return 0;
    case EAP_IDENTITY_REALM_ONLY:
        return (strncmp(id, "anonymous", 9) != 0) && id[0] != '@';
    case EAP_IDENTITY_MUST_BE_ANONYMOUS:
        return strncmp(id, "anonymous", 9) != 0;
    }
    return 0;
}

/* #273 week 4 (fourth signal): the outer identity eap_session.c already
 * records for every live session violates the SSID's learned
 * identity_policy. An exposure finding (sloth_exposure.def CREDS/AIR),
 * not an AiTM one like its three siblings above -- the operator's own
 * client leaked a username, independent of whether the BSSID is rogue.
 * No corroboration ladder: unlike a cert mismatch, there is nothing an
 * EVIL_TWIN/KARMA_AP finding on the BSSID would add to "this client's
 * own identity is not anonymous," so this stays a fixed WARN. */
void rule_eap_outer_identity_leak(const sloth_state_t *s, time_t now) {
    sloth_eap_session_t sess[EAP_SESSION_MAX];
    int n = eap_track_sessions_snapshot(sess, EAP_SESSION_MAX);

    for (int i = 0; i < n; i++) {
        const sloth_eap_session_t *sv = &sess[i];
        if (!sv->outer_set) continue;

        const char *ssid = ssid_for_bssid(s, sv->bssid);
        if (!ssid || !ssid[0]) continue;

        eap_baseline_t baseline;
        char err[128];
        if (db_eap_baseline_read(ssid, &baseline, err, sizeof(err)) != 1)
            continue;   /* no baseline learned for this SSID: not checked */

        if (!identity_violates_policy(sv->outer_identity,
                                       baseline.identity_policy))
            continue;

        char bssid_s[20], sta_s[20];
        fmt_bssid(bssid_s, sv->bssid);
        mac_to_str(sv->station_mac, sta_s, sizeof(sta_s));

        char key[ALERT_KEY_LEN];
        char detail[ALERT_DETAIL_LEN];
        snprintf(key, sizeof(key), "eapouterid:%s:%s", bssid_s, sta_s);
        snprintf(detail, sizeof(detail),
                 "%.17s -> %.17s sent EAP outer identity \"%.64s\" on SSID "
                 "\"%.32s\", whose learned policy requires %s",
                 sta_s, bssid_s, sv->outer_identity, ssid,
                 baseline.identity_policy == EAP_IDENTITY_MUST_BE_ANONYMOUS
                     ? "an anonymous identity"
                     : "a realm-only or anonymous identity");

        fire(ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK, ALERT_SEV_WARN,
             "EAP_OUTER_IDENTITY_LEAK", detail, key, NULL, 0, now);
    }
}
#else
void rule_eap_cert_cn_mismatch(const sloth_state_t *s, time_t now) {
    (void)s; (void)now;
}
void rule_eap_cert_self_signed(const sloth_state_t *s, time_t now) {
    (void)s; (void)now;
}
void rule_eap_outer_identity_leak(const sloth_state_t *s, time_t now) {
    (void)s; (void)now;
}
#endif /* WITH_SQLITE */

/* EAP_CERT_DEFAULT -- baseline-free, so it needs no #else stub: every
 * symbol it touches (eap_track_sessions_snapshot(), ssid_for_bssid(),
 * eap_cert_default_match()) is built in every config. No baseline, no
 * SSID and no beacon are required to fire -- only a decoded
 * certificate whose Subject CN or Issuer CN matches the table
 * (src/eap_cert_default.h). Fixed WARN, no corroboration escalation:
 * the issue's own detection-design table gives this rule WARN alone,
 * unlike EAP_CERT_SELF_SIGNED's WARN/CRIT split -- a known-default
 * string is already a stronger, harder-to-coincidentally-produce
 * signal than a bare self-signed flag, so the issue does not ask for
 * an EVIL_TWIN/KARMA_AP ladder here, and this rule does not invent
 * one. */
void rule_eap_cert_default(const sloth_state_t *s, time_t now) {
    sloth_eap_session_t sess[EAP_SESSION_MAX];
    int n = eap_track_sessions_snapshot(sess, EAP_SESSION_MAX);

    for (int i = 0; i < n; i++) {
        const sloth_eap_session_t *sv = &sess[i];
        if (!sv->have_cert) continue;

        const eap_default_cn_t *hit = NULL;
        const char *which = NULL;
        if (sv->has_subject_cn) {
            hit = eap_cert_default_match(sv->subject_cn);
            if (hit) which = "Subject CN";
        }
        if (!hit && sv->has_issuer_cn) {
            hit = eap_cert_default_match(sv->issuer_cn);
            if (hit) which = "Issuer CN";
        }
        if (!hit) continue;

        const char *ssid = ssid_for_bssid(s, sv->bssid);

        char bssid_s[20], sta_s[20];
        fmt_bssid(bssid_s, sv->bssid);
        mac_to_str(sv->station_mac, sta_s, sizeof(sta_s));

        char ssid_note[48];
        ssid_note[0] = '\0';
        if (ssid && ssid[0])
            snprintf(ssid_note, sizeof(ssid_note), " on SSID \"%.32s\"", ssid);

        char key[ALERT_KEY_LEN];
        char detail[ALERT_DETAIL_LEN];
        snprintf(key, sizeof(key), "eapcertdef:%s", bssid_s);
        snprintf(detail, sizeof(detail),
                 "%.17s -> %.17s EAP-TLS server certificate's %s is "
                 "\"%.64s\"%s, a documented out-of-the-box default%s",
                 sta_s, bssid_s, which, hit->cn, ssid_note,
                 hit->unverified
                     ? " (documentation-sourced; no sensor capture has "
                       "confirmed a live tool instance still ships it)"
                     : "");

        fire(ALERT_TYPE_EAP_CERT_DEFAULT, ALERT_SEV_WARN,
             "EAP_CERT_DEFAULT", detail, key, NULL, 0, now);
    }
}
