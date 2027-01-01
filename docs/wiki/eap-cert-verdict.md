---
name: eap-cert-verdict
description: The pure comparison between a decoded EAP-TLS session (src/eap_session.c) and the operator's per-SSID baseline (eap_baseline) — fail-closed semantics, and the EAP_CERT_CN_MISMATCH and EAP_CERT_SELF_SIGNED rules that both read it since #273 week 4
type: reference
---

# EAP certificate verdict (session vs. baseline)

**Summary**: `eap_cert_check()` (`src/eap_cert_verdict.c`) compares one
decoded `sloth_eap_session_t` ([[eap-tls-reassembly]]) against the
operator's [[eap-baseline]] row for the session's SSID, and reports two
independent booleans: `cn_mismatch` (neither the subject CN nor any SAN
dNSName the session's leaf carries matched the baseline, and the
session's BSSID is not on the SSID's allow-list) and `self_signed` (the
leaf is self-signed and a baseline exists for the SSID at all). It is
pure comparison logic — no severity, no confidence, no corroboration
with `EVIL_TWIN`/`KARMA_AP`, no `fire()` — kept as its own slice so the
logic is mutation-tested before any alert plumbing touches it, the same
reason `eap_session.c` and the `eap_baseline` store were each their own
day's module. **Since #273 week 4, both outputs have a real caller**:
`rule_eap_cert_cn_mismatch()` reads `cn_mismatch` and fires
`ALERT_TYPE_EAP_CERT_CN_MISMATCH`; `rule_eap_cert_self_signed()` reads
`self_signed` and fires `ALERT_TYPE_EAP_CERT_SELF_SIGNED` (WARN alone,
CRIT on the same `EVIL_TWIN`/`KARMA_AP` corroboration). Both live in
`src/alerts/rules_eap_cert.c`.

**Sources**: `src/eap_cert_verdict.h`, `src/eap_cert_verdict.c`,
`tests/test_eap_cert_verdict.c`, `src/eap_session.h`
(`sloth_eap_session_t`, [[eap-tls-reassembly]]), `src/db.h`
(`eap_baseline_t`, [[eap-baseline]]), `src/alerts/rules_eap_cert.c`,
issue #273 ("Detection design" table, rows for `EAP_CERT_CN_MISMATCH`
and `EAP_CERT_SELF_SIGNED`).

**Last updated**: 2027-01-01 (#273, daily triage: withdrawing
`PEAP_NO_SERVER_CERT` for a session the reassembler later confirmed —
see the "What is deliberately not here" note below, now corrected),
2026-12-25 (#273 week 4, second rule:
`rule_eap_cert_self_signed()` is now a real caller of `self_signed` —
neither output of this module is wired to nothing any longer),
2026-12-24 (#273 week 4: `rule_eap_cert_cn_mismatch()` is a real caller
of `cn_mismatch` — this module's own cert comparison is no longer wired
to nothing, though `self_signed` still was), 2026-12-21 (#273 week 3:
corrected — `eap_track.c` is now wired into the capture path, see
[[eap-tls-reassembly]]; this module itself was still called by
nothing), 2026-12-19 (#273 week 2/3: first module to actually compare a
session against a baseline).

---

## Why a separate module

`eap_session.c` decodes what the AP presented; `eap_baseline` stores
what the operator expects. Nothing joined the two before this: the
`eap_tls-reassembly` wiki page's own note said the baseline "exists now
but is not yet compared against anything" the session assembler
produces. The three `EAP_CERT_*` rules the issue still names each need
that comparison, plus severity, plus (for `EAP_CERT_CN_MISMATCH`)
corroboration against an existing `EVIL_TWIN`/`KARMA_AP` on the same
BSSID — a mix of concerns that is easier to get right, and to mutation-
test, split apart. This module is only the comparison.

## The two verdicts

### `cn_mismatch`

Fires when **all** of these hold:

- the session has a decoded certificate (`sess->have_cert`);
- the baseline names something to compare against — a `subject_cn` or
  at least one `san_dns[]` entry. A baseline row that sets neither (an
  operator who configured only an `identity_policy` or an allow-list)
  leaves `cn_mismatch` at 0 rather than treating "nothing recorded" as
  "everything differs" — fail-closed in the direction of not alerting
  on missing operator input, same stance [[eap-baseline]] takes for an
  unset field;
- neither the session's `subject_cn` nor any of its `san_dns[]` entries
  matches the baseline's `subject_cn` or `san_dns[]` (a SAN-only match is
  enough — the issue's own negative-acceptance test names "same Subject
  CN, same issuer" as what lets a legitimate cert rotation pass even
  though the leaf SHA changed, so the gate is the human-readable identity
  fields, not the SHA list);
- the session's BSSID is not on the baseline's `bssid_allow[]`.

The baseline's `certs[]` (expected leaf SHA-256, kept for rotation
history) is **not** read by this comparison — it is the baseline
store's own audit trail, not this module's gate. See
[[eap-baseline]] for why the SHA list and the CN/SAN fields serve
different jobs.

### `self_signed`

Fires when the session's leaf is self-signed (`sess->self_signed`,
[[x509-leaf-decode]]'s byte-for-byte issuer/subject check) and a
baseline row exists for the SSID at all — the baseline's own fields are
not consulted for this verdict, matching the issue's condition exactly
("Leaf cert is self-signed ... and SSID baseline exists"). Since #273
week 4, `rule_eap_cert_self_signed()` reads this output directly: WARN
when uncorroborated, CRIT when the BSSID already carries an
`EVIL_TWIN`/`KARMA_AP` finding — see
[Alert assessments](alert-assessments/EAP_CERT_SELF_SIGNED.md).

## Fail-closed, both ways

No baseline for the SSID (`baseline == NULL`, no row learned yet) or no
cert decoded yet for the session (`sess->have_cert == 0`) leaves **both**
outputs at 0. This is "no finding possible," not "no finding" — the
caller (a future rule) is expected to know the difference between "this
BSSID is clean" and "this BSSID has not been checked yet," the same
distinction [[coverage-assessment]] draws for every rule.

## What is deliberately not here

- **No severity, confidence or corroboration in this file.** `CRIT`,
  the confidence-80-vs-95 split for `cn_mismatch` and the WARN/CRIT
  split for `self_signed` against an existing `EVIL_TWIN`/`KARMA_AP`
  are the rule file's job (`rules_eap_cert.c`), not this module's —
  both built, #273 week 4. **Withdrawing `PEAP_NO_SERVER_CERT` for the
  same session once a cert *was* seen** (the issue's own cross-rule
  note) is built, but not here either: it lives in `eap_track.c` itself
  (`eap_track_observe()`'s EAP-Success handler), not in this comparison
  module or `rules_eap_cert.c` — the #65 rule and its `nocert_sessions`
  counter predate this module and read `eap_session_find()` directly,
  since the fix is about correcting what `nocert_sessions` counts, not
  about the `cn_mismatch`/`self_signed` verdict this module produces.
- **`EAP_CERT_DEFAULT` is built, but not here.** The
  known-default-certificate-string match (`src/eap_cert_default.c`,
  two rows traced to FreeRADIUS's `raddb/certs/bootstrap` script,
  vendored unmodified into `hostapd-wpe`; `research/cve/2023-52160.md`
  has the full citation) is a different, baseline-free comparison
  against a cited table — never this module's job, since it needs no
  `eap_cert_check()` call and no `eap_baseline_t` at all.
- **No JSONL record, no `--preflight --learn-eap`.** `fire()` and
  severity/confidence/corroboration *are* now this module's business by
  way of `rule_eap_cert_cn_mismatch()` and `rule_eap_cert_self_signed()`
  (#273 week 4), which each walk `eap_track_sessions_snapshot()`'s live
  rows, resolve each BSSID's SSID from `s->beacon_aps`, read that SSID's
  `eap_baseline` row and call `eap_cert_check()` — one reading
  `cn_mismatch`, the other `self_signed`. Neither output of this module
  has no caller any longer.
  `tests/test_eap_cert_verdict.c :: test_nothing_calls_the_module` was
  removed in the commit that added the first caller.
- **The `certs[]` SHA list stays unread here**, by design — see above.

## Related pages

- [[eap-tls-reassembly]] — produces the `sloth_eap_session_t` this
  module reads.
- [[eap-baseline]] — produces the `eap_baseline_t` this module reads.
- [[attack-hardware-fingerprints]] — names the original gap (#151's
  deferral) that issue #273 as a whole closes.
- [[enterprise-rogue]] — the alert-level narrative this comparison will
  eventually back.
