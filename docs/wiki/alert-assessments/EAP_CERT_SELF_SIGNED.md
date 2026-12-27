---
type: EAP_CERT_SELF_SIGNED
technique: T1557.004
rule_file: src/alerts/rules_eap_cert.c:123 rule_eap_cert_self_signed()
count_semantics: fires once per poll tick for each live (station, bssid) EAP-TLS/PEAP/TTLS session that has a decoded server certificate (`have_cert`), a resolvable SSID (the BSSID has beaconed), a learned `eap_baseline` row for that SSID (any row — its fields are not consulted, only its existence), and a `self_signed` verdict from `eap_cert_check()` — the same "fires every tick the condition still holds" shape `EAP_CERT_CN_MISMATCH` has, not a per-event count. The session itself is held by `eap_track.c`'s bounded table and ages out under its own LRU/eviction rule, independent of this rule.
severity_assessment: not yet run against field traffic, a design read rather than a measured one. WARN as the uncorroborated floor is deliberately lower than `EAP_CERT_CN_MISMATCH`'s unconditional CRIT: a self-signed leaf is weaker evidence on its own, because a legitimate internal-CA enterprise RADIUS deployment can also present a self-signed root with no lure involved — the check cannot distinguish "an operator who runs their own self-signed CA" from "eaphammer's out-of-the-box default" by this signal alone. CRIT on EVIL_TWIN/KARMA_AP corroboration follows the same reasoning `EAP_CERT_CN_MISMATCH` and `PMKID_HARVEST` already use: an independently-flagged BSSID converts a weak signal into a strong one. Neither threshold is derived from field data.
false_positive_risk: unmeasured in the field. The single largest unexcluded shape: an operator who deliberately runs their own self-signed internal CA for 802.1X (common in smaller enterprise deployments that never bought a CA-signed server certificate) triggers this rule on every session, forever, once a baseline is learned for that SSID — there is no "this specific self-signed cert is expected" allow-list, only the SSID-level baseline-exists gate that `EAP_CERT_CN_MISMATCH` also uses. That operator reads as a permanent WARN unless and until a CA-signed cert is deployed. A second, narrower shape: a captive or guest SSID that intentionally issues its own ad hoc self-signed cert for a low-stakes 802.1X deployment, with a baseline written anyway (e.g. by a test or by an overzealous `--preflight --learn-eap`, were it to exist).
noise_verdict: not measured — no field deployment yet, same caveat `EAP_CERT_CN_MISMATCH`'s assessment gives, and the same reason (no `--preflight --learn-eap` to populate a baseline on a real sensor without a hand-written SQL row). Flagged rather than guessed, per `agents/AGENTS.md`'s rule that a wrong count is worse than no count.
prevalence: rests on the same cited sources `EAP_CERT_CN_MISMATCH` does for the detection gap (CVE-2023-52160, CVE-2023-52424), plus the specific claim that `eaphammer` and `hostapd-wpe` both default to generating a fresh self-signed leaf with no extra configuration — a property of those tools' shipped defaults, not a measured in-the-wild attack rate. No source here measures how common a legitimate self-signed internal CA is across real enterprise Wi-Fi deployments, which is exactly the false-positive population this rule cannot separate from an attack.
tuning: ["no CLI knob exists today — the baseline itself (src/db.h's eap_baseline) is the only tuning surface and it is operator-written (sqlite3 or a test), same as EAP_CERT_CN_MISMATCH; --iface <monitor radio>"]
researched: 2026-12-25
---

## What the rule checks

`rule_eap_cert_self_signed()` (`src/alerts/rules_eap_cert.c`) walks the
same live `(station, bssid)` EAP session snapshot
(`eap_track_sessions_snapshot()`) `rule_eap_cert_cn_mismatch()` reads,
and skips any session with no decoded certificate (`have_cert == 0`).
For the rest, it looks up the BSSID's SSID from `s->beacon_aps` (no
beacon, no SSID, no check — not treated as self-signed), reads that
SSID's `eap_baseline` row (`db_eap_baseline_read()`, [[eap-baseline]]),
and — only if a baseline row exists at all — calls `eap_cert_check()`
([[eap-cert-verdict]]). `self_signed` set means the leaf's issuer Name
DER equals its subject Name DER byte-for-byte (`src/x509_leaf.c`); the
baseline's own CN/SAN/allow-list fields are **not** consulted for this
verdict, unlike `EAP_CERT_CN_MISMATCH`'s. On a hit, the rule checks
whether the BSSID already carries an `EVIL_TWIN` taint
(`evil_twin_bssid_is_tainted()`) or a `KARMA_AP` candidate row
(`s->karma_aps[]`); either raises severity from WARN to CRIT. Fires
`ALERT_TYPE_EAP_CERT_SELF_SIGNED`, keyed `eapcertss:<bssid>`.

## The mechanism

`eaphammer` and `hostapd-wpe` both default to generating a fresh
self-signed leaf certificate the moment they start, with no operator
configuration required — standing either tool up against a target SSID
produces exactly this shape with zero extra effort from the attacker.
A legitimate enterprise RADIUS deployment, by contrast, more often runs
a CA-issued certificate (purchased or issued by an internal PKI whose
root is not the leaf itself), though a self-signed internal root is
also a real, non-adversarial configuration some smaller deployments
run. This rule is therefore a weaker, cheaper, earlier signal than
`EAP_CERT_CN_MISMATCH`: it needs no prior knowledge of what the
legitimate certificate's Subject CN or SAN should be, only that *a*
baseline was learned for the SSID at all (so the sensor has seen this
SSID's 802.1X conversation enough to have a reference point), and that
the presented leaf is self-signed.

## Evidence that proves it

What sloth records: the `alert`/`alert.*` JSONL under the
`eapcertss:<bssid>` key, with the detail naming the station, BSSID,
SSID and whether an `EVIL_TWIN`/`KARMA_AP` corroborated it. No per-alert
pcap export is wired (no `match_ip` — the finding is 802.11 EAP, not an
IP flow). The certificate fields themselves are held in `eap_track.c`'s
live table but not yet written to JSONL or `sloth.db` (#273, same gap
`EAP_CERT_CN_MISMATCH` has).

What points to a real attack: `EAP_CERT_DEFAULT` also fired for the
same session (the Issuer CN or Subject CN matches a documented
default-shipped string, `src/eap_cert_default.c`) — independent
corroboration this rule does not itself check for or raise its own
severity on; the BSSID also carries `EVIL_TWIN` or `KARMA_AP`
(the CRIT path); the SSID's baseline was learned from a verified
legitimate connection that is known, independently, to use a CA-issued
certificate (so any self-signed presentation is a contradiction of a
known fact, not merely "unexpected").

What refutes it: the operator's own legitimate RADIUS deployment runs a
self-signed internal CA by design — see `false_positive_risk` above.
This rule has no way to record "self-signed is expected for this SSID"
short of never learning a baseline for it at all, which would also
silence `EAP_CERT_CN_MISMATCH` for the same SSID.

## Benign causes

- **A legitimate self-signed internal CA.** The single largest
  unexcluded false-positive shape — see `false_positive_risk` above.
  Every session on that SSID reads WARN forever once a baseline exists,
  with no way to mark the self-signed leaf as the expected one.
- **A guest or captive-portal SSID with an ad hoc self-signed cert**,
  if a baseline was ever written for it — outside this rule's intended
  population (an operator who has a CA-issued reference to compare
  against) but nothing stops it firing there.
- **A hand-written or test-written baseline never verified against a
  real connection**, the same caveat `EAP_CERT_CN_MISMATCH`'s
  assessment gives: the baseline's mere existence, not its accuracy, is
  what this rule trusts.

## Assessment

WARN as the uncorroborated floor, CRIT on independent corroboration, is
the right shape for a signal this cheap: it costs the attacker nothing
to avoid (any CA-issued-looking certificate, even a self-signed one
with a plausible chain length, defeats it, while `EAP_CERT_CN_MISMATCH`
still catches a lookalike CN), so treating an uncorroborated hit as
merely a WARN rather than a CRIT is the honest read of how much an
operator should act on it alone. The same caveat as
`EAP_CERT_CN_MISMATCH`'s assessment: **no field deployment exists yet**,
so the one number that would most change this rule's practical value —
what fraction of real enterprise sites run a self-signed internal CA
with no lure involved — is absent rather than estimated.
`EAP_CERT_DEFAULT` is now built and fires independently when the leaf
also carries a known-default name, but this rule's own severity is
not wired to that corroboration (its design is fixed WARN with no
ladder of its own) — a future revision could change that, still
without waiting on field data.

## Bibliography

1. [CVE-2023-52160](https://nvd.nist.gov/vuln/detail/CVE-2023-52160) —
   `wpa_supplicant` PEAP Phase 2 bypass; the client-side half of the
   same conversation this rule reads the server side of.
2. [CVE-2023-52424](https://bugzilla.redhat.com/show_bug.cgi?id=2282013)
   — SSID Confusion: SSID is not bound into the handshake, the 802.11
   side of the same gap a learned baseline closes.
3. `research/cve/2023-52160.md` — this filing's extension of the
   existing CVE-2023-52160 research note, naming
   `EAP_CERT_SELF_SIGNED` explicitly and citing `eaphammer`'s and
   `hostapd-wpe`'s self-signed-by-default behaviour.
4. `docs/wiki/alert-assessments/EAP_CERT_CN_MISMATCH.md` — the sibling
   rule this one's severity reasoning, evidence shape and "no field
   deployment yet" caveat are built against.
5. Issue #273 ("Detection design" table, `EAP_CERT_SELF_SIGNED` row —
   this rule is exactly that row, built as the second #273 week 4
   slice after `EAP_CERT_CN_MISMATCH`).
