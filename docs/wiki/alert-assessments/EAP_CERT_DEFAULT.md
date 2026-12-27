---
type: EAP_CERT_DEFAULT
technique: T1557.004
rule_file: src/alerts/rules_eap_cert.c:259 rule_eap_cert_default()
count_semantics: fires once per poll tick for each live (station, bssid) EAP-TLS/PEAP/TTLS session that has a decoded server certificate (`have_cert`) whose Subject CN or Issuer CN matches `src/eap_cert_default.c`'s table — the same "fires every tick the condition still holds" shape `EAP_CERT_CN_MISMATCH` and `EAP_CERT_SELF_SIGNED` have, not a per-event count. Unlike either sibling, no SSID lookup, no `eap_baseline` row and no open database gate the check at all: a session with a matching certificate fires the first tick it is seen, before any beacon from the BSSID has even been heard.
severity_assessment: not yet run against field traffic, a design read rather than a measured one. Fixed WARN, with no corroboration ladder to CRIT — a deliberate departure from `EAP_CERT_SELF_SIGNED`'s WARN/CRIT split. The issue's own detection-design table gives this rule WARN alone: a documented default certificate string is harder to produce by coincidence than a bare self-signed flag (an operator's own internal CA can easily be self-signed; it is far less likely to carry the exact commonName a certificate-generation script ships unmodified), so the rule does not need an EVIL_TWIN/KARMA_AP escalation to justify acting on an uncorroborated hit the way `EAP_CERT_SELF_SIGNED` does. Neither threshold is derived from field data.
false_positive_risk: unmeasured in the field. The shape this rule cannot exclude: an operator who stood up a lab, demo or proof-of-concept 802.1X deployment on the bootstrap script's own defaults and never rotated past them before going into real use — every session against that server reads WARN forever, with no allow-list for "yes, I know, it's still the demo cert." This is a narrower population than `EAP_CERT_SELF_SIGNED`'s false-positive shape (a deliberate, maintained self-signed internal CA): the operating population here is specifically a RADIUS deployment that never got past `./bootstrap`'s own output, which is a configuration mistake independent of any attacker, not a durable intentional choice the way a self-signed internal CA can be.
noise_verdict: not measured — no field deployment yet, same caveat `EAP_CERT_CN_MISMATCH`'s and `EAP_CERT_SELF_SIGNED`'s assessments give. Flagged rather than guessed, per `agents/AGENTS.md`'s rule that a wrong count is worse than no count.
prevalence: the two shipped table rows ("Example Certificate Authority", "Example Server Certificate") are traced to FreeRADIUS's own `raddb/certs/bootstrap` script, vendored unmodified into `hostapd-wpe`'s `hostapd/certs/bootstrap` — not a measured in-the-wild attack rate, a documented fact about two tools' shipped defaults. No source found measures how often a captured rogue-AP sample in the wild still carries these exact unmodified strings versus a customised one; see `research/cve/2023-52160.md`'s `EAP_CERT_DEFAULT` section for the citations and for the four strings the originating issue proposed but this table does not ship (re-checked against public sources and not found, or — for "anonymous" — found to name a different field entirely).
tuning: ["no CLI knob exists today — the table itself (src/eap_cert_default.c's DEFAULT_CN_TABLE) is the only tuning surface and it is compiled in, not operator-editable; --iface <monitor radio>"]
researched: 2026-12-26
---

## What the rule checks

`rule_eap_cert_default()` (`src/alerts/rules_eap_cert.c`) walks the
same live `(station, bssid)` EAP session snapshot
(`eap_track_sessions_snapshot()`) its two siblings read, and skips any
session with no decoded certificate (`have_cert == 0`). For the rest,
it checks the session's Subject CN against
`eap_cert_default_match()` (`src/eap_cert_default.h`); if that misses,
it checks the Issuer CN. A match fires `ALERT_TYPE_EAP_CERT_DEFAULT`
at a fixed `ALERT_SEV_WARN`, keyed `eapcertdef:<bssid>`. No SSID
lookup is required to fire — the BSSID's beaconed SSID is looked up
only to enrich the detail text when one is known, exactly the
baseline-free design `src/eap_cert_default.h`'s own header comment
calls for.

## The mechanism

A certificate-generation script's own out-of-the-box default is the
cheapest possible tell: an operator (or an attacker standing up a
rogue AP with zero configuration effort) who runs
`hostapd-wpe`'s bundled cert-generation step, or FreeRADIUS's own
`raddb/certs/bootstrap` unmodified, gets a CA named "Example
Certificate Authority" and a server leaf named "Example Server
Certificate" — strings that cost the attacker nothing to produce and
that a real, intentionally-configured enterprise deployment has no
reason to still be presenting. Unlike `EAP_CERT_SELF_SIGNED`, this
check needs no baseline at all: the string itself is the evidence,
not a deviation from what this specific SSID is supposed to look
like.

## Evidence that proves it

What sloth records: the `alert`/`alert.*` JSONL under the
`eapcertdef:<bssid>` key, with the detail naming the station, BSSID,
which certificate field matched (`Subject CN` or `Issuer CN`), the
matched string, the beaconed SSID if one is known, and whether the
matched row is `unverified` (both shipped rows are). No per-alert
pcap export is wired (no `match_ip` — the finding is 802.11 EAP, not
an IP flow). The certificate fields themselves are held in
`eap_track.c`'s live table but not yet written to JSONL or
`sloth.db` (#273, same gap its two siblings have).

What points to a real attack: `EAP_CERT_CN_MISMATCH` or
`EAP_CERT_SELF_SIGNED` also fired for the same session — this rule
does not check either itself, but an operator reading the live
Alerts view sees all three keyed to the same BSSID; the BSSID also
carries `EVIL_TWIN` or `KARMA_AP`; the SSID is one the operator knows
to be a production enterprise deployment, which has no legitimate
reason to still be running a script's unmodified demo certificate.

What refutes it: a lab, demo or training deployment that the operator
knows is intentionally running the bootstrap defaults — this rule has
no way to mark a specific BSSID as "yes, this is the lab AP, stop
telling me." It also cannot be refuted by a learned baseline the way
its two siblings can, because it reads no baseline at all.

## Benign causes

- **A lab, demo or training 802.1X deployment** stood up with
  `hostapd-wpe`'s or FreeRADIUS's bundled certificate-generation step
  and never customised past it. The single largest unexcluded shape —
  see `false_positive_risk` above.
- **A proof-of-concept RADIUS server** left running past its intended
  lifetime, on a real SSID, without anyone rotating its certificate —
  a configuration-hygiene issue independent of any attacker, but one
  this rule cannot distinguish from a rogue AP presenting the same
  defaults deliberately.

## Assessment

Fixed WARN with no escalation path is the right shape for a signal
this specific and this cheap for a legitimate operator to avoid: any
custom-generated certificate, however weak otherwise (even a
self-signed one with a plausible-looking name), defeats this check
entirely, so an operator who merely runs `bootstrap` once during setup
and never again should see this at most during that setup window, not
as an ongoing CRIT warranting the same urgency as a confirmed evil
twin. The caveat both sibling assessments give is unchanged here: **no
field deployment exists yet**, so whether real rogue-AP samples in the
wild still carry these exact unmodified strings, versus a customised
lookalike, is cited from the tools' shipped defaults, not measured
from captures. Building the JSONL record would let a future revision
export `cert_default` as a field other rules or an external consumer
could corroborate against, without this rule itself needing to grow a
corroboration ladder it was deliberately designed not to need.

## Bibliography

1. [CVE-2023-52160](https://nvd.nist.gov/vuln/detail/CVE-2023-52160) —
   `wpa_supplicant` PEAP Phase 2 bypass; the client-side half of the
   same conversation this rule reads the server side of, same citation
   its two siblings use.
2. RSM Security, "Evil AP with Spoofed Certs"
   (warroom.rsmus.com/evil-ap-with-spoofed-certs) — reports the
   "Example Server Certificate" commonName visible to a connecting
   iOS device against an unmodified `hostapd-wpe`.
3. The aircrack-ng `hostapd-wpe` integration patch
   (`patches/wpe/hostapd-wpe/hostapd-wpe.patch`) — shows the vendored
   `hostapd/certs/bootstrap` script's CA defaults (organization
   "Example Inc.", commonName "Example Certificate Authority"),
   unchanged from FreeRADIUS's own `raddb/certs/bootstrap`.
4. A Red Hat Bugzilla report of a stock FreeRADIUS `bootstrap`
   certificate-generation run — independently shows the same CA
   commonName, corroborating item 3 from an unrelated packaging
   context.
5. `eaphammer`'s wiki
   (github.com/s0lst1c3/eaphammer/wiki/Using-External-CA-Certs-and-Keys)
   — confirms `--cn` is a mandatory argument, i.e. `eaphammer` has no
   default commonName to table at all; cited here to record why it
   contributes no row.
6. `research/cve/2023-52160.md` — this filing's extension of the
   existing CVE-2023-52160 research note, with the full citation
   detail and the four issue-proposed strings re-checked and not
   shipped.
7. `docs/wiki/alert-assessments/EAP_CERT_SELF_SIGNED.md` — the sibling
   rule this one's "fixed WARN, no ladder" design choice is argued
   against.
8. Issue #273 ("Detection design" table, `EAP_CERT_DEFAULT` row — this
   rule is exactly that row, re-verified against public sources
   before shipping per `agents/converge.md` step 1).
