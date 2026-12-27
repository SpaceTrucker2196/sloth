---
type: EAP_OUTER_IDENTITY_LEAK
technique: T1040
rule_file: src/alerts/rules_eap_cert.c:196 rule_eap_outer_identity_leak()
count_semantics: fires once per poll tick for each live (station, bssid) EAP session that has recorded an outer identity (`outer_set`) and whose SSID carries a learned `eap_baseline.identity_policy` the identity violates — the same "fires every tick the condition still holds" shape its three cert-rule siblings have, not a per-event count. Unlike `EAP_CERT_SELF_SIGNED`/`EAP_CERT_CN_MISMATCH`, it needs no decoded certificate at all: the outer identity is read from the clear-text EAP-Response/Identity frame alone, which arrives before any TLS handshake starts.
severity_assessment: not yet run against field traffic, a design read rather than a measured one. Fixed WARN, no corroboration ladder: unlike a cert mismatch, an `EVIL_TWIN`/`KARMA_AP` finding on the BSSID adds nothing to the claim "this client's own identity is not anonymous" — the leak is a fact about the client's configuration, not about the AP, so escalating it because the AP happens to be flagged would conflate two independent findings. Classified as an exposure (`sloth_exposure.def` CREDS/AIR), which the three cert rules are not: it reports what the operator's own fleet reveals, not evidence the AP is rogue.
false_positive_risk: unmeasured in the field. The shape this rule cannot exclude: a baseline learned against the wrong reference connection — if the operator's `--learn-eap` run (not yet built) or hand-written baseline recorded a stricter policy than the fleet's actual supplicant profiles enforce, every compliant-but-unlearned device reads WARN. A second shape: a guest or BYOD device on the same SSID with its own, looser-configured supplicant, which is a real exposure but not an attack — this rule reports it as exactly that, an exposure, not an incident.
noise_verdict: not measured — no field deployment yet, same caveat its three siblings' assessments give. Flagged rather than guessed, per `agents/AGENTS.md`'s rule that a wrong count is worse than no count.
prevalence: no source measures how often real enterprise fleets run outer identities that violate their own declared policy; the technique itself (RFC 3748 §5.1 — the identity frame is unencrypted by the protocol's own design, not a bug in any implementation) is universal to every EAP deployment that has not set an anonymous outer identity, independent of any attack. See `research/mitre/T1040.md`.
tuning: ["no CLI knob exists today — the baseline's identity_policy field (src/db.h's eap_baseline_t, written only by db_eap_baseline_write(), today called by hand or by a test) is the only tuning surface; --iface <monitor radio>"]
researched: 2026-12-27
---

## What the rule checks

`rule_eap_outer_identity_leak()` (`src/alerts/rules_eap_cert.c`) walks
the same live `(station, bssid)` EAP session snapshot
(`eap_track_sessions_snapshot()`) its three cert-rule siblings read,
and skips any session with no recorded outer identity (`outer_set ==
0`). For the rest, it looks up the BSSID's beaconed SSID and that
SSID's learned `eap_baseline` row — no row, no check, the same
fail-closed rule the cert rules use. With a baseline, it compares the
identity against `identity_policy`: `FREE` never fires; `REALM_ONLY`
accepts a bare `@realm` or a full `anonymous`/`anonymous@realm`
identity and fires on anything else; `MUST_BE_ANONYMOUS` accepts only
`anonymous`/`anonymous@realm` and fires on anything else, including a
bare `@realm`. A violation fires `ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK`
at a fixed `ALERT_SEV_WARN`, keyed `eapouterid:<bssid>:<sta>`.

## The mechanism

PEAP, EAP-TTLS and EAP-TLS all exist specifically so that the *inner*
identity and credentials travel inside a TLS tunnel the server's
certificate protects. The *outer* identity that opens the exchange is
sent before that tunnel exists, in the clear, by RFC 3748 §5.1's own
design — there is no implementation bug to fix, only a supplicant
configuration choice: set the outer identity to `anonymous` (or
`anonymous@realm` for routing) and the inner, real identity stays
inside the tunnel; send a real username as the outer identity and
anyone within range of the AP reads it off the air, with no
cryptographic weakness and no rogue infrastructure required. This rule
does not detect an attack; it detects that the protection the protocol
offers was not configured, against whatever policy the operator
declared for the SSID.

## Evidence that proves it

What sloth records: the `alert`/`alert.*` JSONL under the
`eapouterid:<bssid>:<sta>` key, with the detail naming the station,
BSSID, the leaked identity, the SSID, and which policy it violates. No
per-alert pcap export is wired (no `match_ip` — the finding is 802.11
EAP, not an IP flow). The identity itself is held in `eap_track.c`'s
live table but not yet written to JSONL or `sloth.db` (#273, same gap
its three siblings have).

What points to a real exposure, not noise: the same station leaks on
more than one association (a repeated supplicant misconfiguration, not
a one-off); many distinct stations leak against the same SSID (a fleet
profile issue, not one device); the exposure report's "Credentials and
user names in clear text" section lists it beside `CLEARTEXT_CRED` and
`PEAP_NO_SERVER_CERT`.

What refutes it: the baseline's `identity_policy` was learned wrong —
set stricter than the fleet's actual, intentional supplicant profile.
This rule has no way to tell a wrong baseline from a real leak; both
read identically from the air.

## Benign causes

- **A baseline learned from the wrong reference connection.** Until
  `--preflight --learn-eap` exists, the baseline is hand-written or
  test-written, and a mistaken `identity_policy` value produces a
  finding that is correct about the identity it saw and wrong about
  what the fleet was ever supposed to send.
- **A guest, BYOD or contractor device** on the same enterprise SSID
  with a supplicant profile the operator did not configure and whose
  outer identity was never set to anonymous — a real exposure, exactly
  as reported, but not evidence of an attacker.
- **A device mid-enrolment**, whose supplicant profile has not yet
  been pushed the anonymous-outer-identity setting the rest of the
  fleet carries.

## Assessment

Fixed WARN with no escalation path is the right shape here for a
different reason than `EAP_CERT_DEFAULT`'s: this finding is never
evidence of an attacker's infrastructure in the first place, so there
is nothing an `EVIL_TWIN`/`KARMA_AP` corroboration could add to it —
escalating it on that basis would borrow confidence from an unrelated
finding. Classifying it as an exposure rather than an AiTM alert (the
shape its three cert-rule siblings have) is the more consequential
design choice this assessment can make explicit: an operator working
through the exposure report sees this beside `CLEARTEXT_CRED` and
`PEAP_NO_SERVER_CERT` as "what my own site reveals," which is the
audience the issue itself named ("an exposure finding
([[exposure-report]]), not a rogue-AP finding"), not the Alerts view's
"something is attacking me" framing the cert rules use. **No field
deployment exists yet**, so whether real enterprise fleets' outer
identities violate their own declared policy at a rate worth alerting
on, versus being already uniformly anonymous, is argued from the
protocol's design, not measured from captures.

## Bibliography

1. RFC 3748 §5.1 — EAP Identity. Defines the Response/Identity frame
   this rule reads and states its content is advisory and
   unauthenticated, the basis for why it is readable in the clear at
   all.
2. `research/mitre/T1040.md` — MITRE ATT&CK T1040, Network Sniffing;
   extended by this filing with the `ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK`
   kind, the same citation `CLEARTEXT_CRED` uses for the same
   technique one layer down the stack.
3. `docs/wiki/eap-baseline.md` — the `eap_baseline.identity_policy`
   field this rule reads, and the three policy levels it implements.
4. `docs/wiki/alert-assessments/EAP_CERT_DEFAULT.md` — the sibling
   rule this one's "fixed WARN, no ladder" design choice is argued
   against for a different reason (there, a stronger-signal string;
   here, no AiTM relationship to corroborate at all).
5. Issue #273 ("Detection design" table, `EAP_OUTER_IDENTITY_LEAK`
   row, and its Test Plan §4 — the two disagreed on when the rule
   should fire; this build follows the baseline's three-level
   `identity_policy`, the version consistent with what `eap_baseline_t`
   actually ships, re-verified against the tree before shipping per
   `agents/converge.md` step 1).
