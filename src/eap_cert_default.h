#ifndef EAP_CERT_DEFAULT_H
#define EAP_CERT_DEFAULT_H

#include <stdint.h>

/* Default-shipped certificate commonName table -- #273 week 4, third
 * rule (EAP_CERT_DEFAULT). A decoded EAP-TLS/PEAP/TTLS leaf
 * (src/x509_leaf.h) whose Subject CN or Issuer CN is one of these
 * strings was presented by a server that never changed the
 * certificate-generation script's own defaults -- the out-of-the-box
 * shape a rogue AP running `hostapd-wpe` or a stock `FreeRADIUS`
 * `bootstrap` deployment produces with zero attacker effort.
 *
 * Unlike EAP_CERT_CN_MISMATCH and EAP_CERT_SELF_SIGNED (both in
 * src/eap_cert_verdict.c), this check is baseline-free: it needs no
 * `eap_baseline` row, no SSID, not even a beacon. It is purely "does
 * this string match a documented default", so it is CORE_BASE_SRCS
 * like eap_session.c and x509_leaf.c, not SQLITE_CORE_SRCS.
 *
 * ── Capture-provenance guard (same rule as HW_STACKS /
 * TOOL_SIGNATURES, src/tool_fingerprint.c) ──
 *
 * Every row names its evidence. No row here is confirmed by a capture
 * this sensor or its operator took of a live tool instance -- each is
 * sourced from public documentation of the tool's own
 * certificate-generation script, so every row ships `unverified = 1`.
 * That is the same cap tool_fingerprint.c's two shipped rows carry
 * ("UNVERIFIED (from #74's research, no rig capture)"), for the same
 * reason: a default string is a fact about a script's source as
 * published, and a published default can change in a later release
 * without this table knowing.
 *
 * The issue (#273) proposed six strings: "Example Certificate
 * Authority", "anonymous", "wpe", "hostapd-wpe", "FreeRADIUS default
 * CA", "Example Server Certificate". Re-verified against public
 * sources before shipping (converge.md step 1 -- do not trust the
 * issue text) rather than transcribed as given:
 *
 *   - "Example Certificate Authority" and "Example Server
 *     Certificate" are real: FreeRADIUS's own `raddb/certs/bootstrap`
 *     script (the certificate generator `hostapd-wpe` vendors
 *     verbatim into its own `hostapd/certs/bootstrap` -- the
 *     aircrack-ng hostapd-wpe integration patch adds no field changes
 *     to the CA/server `commonName`/`organizationName` defaults) signs
 *     a CA with CN "Example Certificate Authority" / O "Example Inc."
 *     and a server leaf with CN "Example Server Certificate" when the
 *     operator runs `bootstrap` unmodified. An RSM Security writeup of
 *     a spoofed-cert evil-AP exercise independently reports seeing
 *     "Example Server Certificate" on a connecting iOS device against
 *     an unmodified `hostapd-wpe`, and a Red Hat Bugzilla report of a
 *     stock FreeRADIUS `bootstrap` run on a CentOS package build shows
 *     the same CA CN. Two independent tools, one shared script
 *     lineage, one real pair of strings.
 *   - "anonymous" is not a certificate commonName at all in any source
 *     found -- it is the *EAP outer identity* a well-configured PEAP
 *     client sends (see EAP_OUTER_IDENTITY_LEAK, #273, still unbuilt),
 *     a different field this table must not be confused with. Not
 *     shipped.
 *   - "wpe" / "hostapd-wpe" as a literal commonName, and a distinct
 *     "FreeRADIUS default CA" string (as opposed to the real
 *     "Example Certificate Authority" bootstrap default above): not
 *     found in any hostapd-wpe, FreeRADIUS or packaging source this
 *     search reached. Not shipped rather than guessed.
 *   - `eaphammer`'s own certificate wizard takes `--cn` as a mandatory
 *     argument (its wiki: "the mandatory --cn flag is used to set the
 *     Common Name (CN) of the certificate") -- it has no default CN to
 *     table at all. `eaphammer`'s self-signed-by-default *shape*
 *     (issuer == subject) is what EAP_CERT_SELF_SIGNED already covers;
 *     it contributes no row here.
 *
 * Research citation: research/cve/2023-52160.md (extended for this
 * rule; see its EAP_CERT_DEFAULT section for the full bibliography).
 *
 * Adding a row: cite a source naming the exact string and the tool/
 * script version, same discipline as docs/wiki/tool-fingerprints.md.
 * A row with a real rig capture behind it may drop `unverified`. */

typedef struct {
    const char *cn;         /* exact commonName string, byte-for-byte */
    const char *evidence;   /* where this default is documented */
    uint8_t     unverified; /* 1: documentation-sourced, no rig capture */
} eap_default_cn_t;

/* Exact, case-sensitive match against the table (same convention
 * x509_leaf.c's own issuer/subject byte comparison uses). Returns the
 * matching row, or NULL. cn may be NULL (treated as no match). */
const eap_default_cn_t *eap_cert_default_match(const char *cn);

int eap_cert_default_table_count(void);
const eap_default_cn_t *eap_cert_default_table_at(int i);

#endif /* EAP_CERT_DEFAULT_H */
