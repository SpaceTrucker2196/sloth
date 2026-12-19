#ifndef EAP_CERT_VERDICT_H
#define EAP_CERT_VERDICT_H

#include "eap_session.h"
#include "db.h"

/* Compares a decoded EAP-TLS server session (src/eap_session.h) against
 * the operator's per-SSID baseline (src/db.h's eap_baseline_t, #273
 * week 2) -- the comparison the issue's EAP_CERT_CN_MISMATCH and
 * EAP_CERT_SELF_SIGNED rules both need. WIRED TO NOTHING: no rule, no
 * fire(), no capture-path call, no switch; neither daemon links a
 * symbol of it. Kept as its own slice, same reason eap_session.c and
 * the eap_baseline store were each their own day's module: the logic
 * is worth proving correct and mutation-killed before any alert
 * plumbing touches it.
 *
 * EAP_CERT_DEFAULT (a known-default-certificate-string match) is a
 * different, baseline-free comparison against a cited table of
 * default-shipped CA/server names -- not this module's job, and not
 * yet built.
 *
 * Fail-closed throughout: no baseline for the SSID, or no cert
 * decoded yet for this session, means "no finding possible", not "no
 * finding" -- both outputs stay 0, same reading agents/AGENTS.md's
 * fleet-sharing rule gives an unknown-provenance field. */

typedef struct {
    /* Neither the session's subject CN nor any of its SAN dNSName
     * entries matched anything in the baseline, and the session's
     * BSSID is not on the SSID's allow-list. Only ever set when the
     * baseline actually names an expected subject CN or at least one
     * SAN entry -- a baseline row that names neither (an operator who
     * only set an identity_policy or an allow-list) has nothing to
     * compare against, and this stays 0 rather than treating "nothing
     * recorded" as "everything mismatches". */
    uint8_t cn_mismatch;

    /* The session's leaf certificate is self-signed (issuer Name ==
     * subject Name, x509_leaf.c's byte-for-byte check) and a baseline
     * row exists for the SSID at all -- the baseline's own fields are
     * not consulted for this one, matching the issue's own condition
     * ("Leaf cert is self-signed ... and SSID baseline exists"). */
    uint8_t self_signed;
} eap_cert_check_t;

/* Fills *out per the rules above. baseline may be NULL (no row learned
 * for this SSID yet). sess may have have_cert == 0 (no cert decoded
 * for this session yet); either leaves both outputs 0. sess and out
 * must not be NULL. */
void eap_cert_check(const sloth_eap_session_t *sess,
                    const eap_baseline_t *baseline,
                    eap_cert_check_t *out);

#endif /* EAP_CERT_VERDICT_H */
