---
name: eap-baseline
description: The eap_baseline SQLite store (#273 week 2) — the operator's per-SSID EAP/802.1X reference (expected server certificate, SAN names, outer-identity policy, an optional BSSID allow-list), its schema, its write/read/delete API, and what still has to be built before anything calls it
type: reference
---

# EAP baseline store

**Summary**: `db_eap_baseline_write()`, `db_eap_baseline_read()` and
`db_eap_baseline_delete()` (`src/db.c`, declared in `src/db.h`) hold the
operator's reference for one SSID's enterprise (802.1X) exchange:
the expected server leaf certificate(s), the expected `subjectAltName`
DNS names, an outer-identity policy, and an optional BSSID allow-list.
It is **primary data** — set by the operator, not derived from
anything a rule observed — the same role `sites` plays for a sensor's
location. Schema v27, four tables (`eap_baseline` and its three
children), outside every retention tier. **Since #273 week 4,
`db_eap_baseline_read()` has a real caller**:
`rule_eap_cert_cn_mismatch()` (`src/alerts/rules_eap_cert.c`) reads a
baseline for every BSSID with a decoded certificate and compares it
through [[eap-cert-verdict]]'s `eap_cert_check()`. `db_eap_baseline_write()`
and `_delete()` are still only exercised by tests — no CLI flag writes
a row yet. The cert-sighting JSONL record and
`sloth --preflight --learn-eap` (which would populate a row from a
supervised connection instead of by hand or by test) remain #273's
next slices.

**Sources**: `src/db.h` (`eap_baseline_t`, `EAP_BASELINE_MAX_*`,
`eap_identity_policy_t`, the three function declarations and the
`DB_SCHEMA_VERSION` v27 comment), `src/db.c` (`eap_baseline_valid()`,
`eap_identity_policy_str()` / `_parse()`, `db_eap_baseline_write()`,
`db_eap_baseline_read()`, `db_eap_baseline_delete()`, `hex32()` /
`unhex32()`), `src/db_schema.c` (`EAP_BASELINE_DDL`,
`MIGRATE_V26_SQL`), `tests/test_db.c` (the store tests and the v26 →
v27 migration tests), [[sqlite-schema]] § EAP baseline and § Schema,
[[eap-tls-reassembly]] (the capture-side chain), [[eap-cert-verdict]]
(the comparison against it), issue #273.

**Last updated**: 2026-12-24 (#273 week 4: `rule_eap_cert_cn_mismatch()` is a real caller of `db_eap_baseline_read()` — the store is no longer read by tests alone), 2026-12-19 (#273 week 2/3: [[eap-cert-verdict]] now compares a decoded session against this store), 2026-12-17 (#273 week 2, first version).

---

## Why this exists

Issue #273's design names four passive signals a monitor radio already
hears in an EAP-TLS/TTLS/PEAP exchange — the outer identity, the
server's certificate chain, the offered EAP method list, and the
operator's own expectation for all three — and three of the signals
need something to compare against: an SSID with no expected certificate
cannot have a *mismatched* one. `eap_baseline` is that something. It
exists one slice before the rules that will read it (`eap_session.c`,
[[eap-tls-reassembly]], ships the "what sloth actually saw" half; this
ships the "what the operator expects" half), because the schema and its
migration are themselves a unit of work with their own tests, same
reasoning `eap_tls_reassemble.c` and `x509_leaf.c` were landed separate
from the assembler that now calls them.

## Why a baseline is not an observation

Every other table `src/db_schema.c` defines is something sloth *heard*.
`eap_baseline` is something the operator *decided* — today by writing
rows with `sqlite3` directly or calling `db_eap_baseline_write()` from
a test; `--preflight --learn-eap` (a later slice) will populate it from
a supervised legitimate connection instead. That has three
consequences, each enforced somewhere:

- **No retention tier ages it out.** `src/db.c`'s `TIER_OBSERVATION`,
  `TIER_ENTITY` and `TIER_FINDING` arrays do not name any of the four
  tables, the same omission that keeps `sites` and
  `random_devices_daily` unpruned ([[retention]]).
- **`db_tick()` never writes it.** Every other table's writer is called
  from the poll loop each second; `db_eap_baseline_write()` is called
  by nothing but a test and, eventually, `--learn-eap`.
- **It is exempt from the first_seen/last_seen entity rule.** The
  header table (`eap_baseline`) carries `learned_at`, a single stamp of
  when the operator last set it, not a span — the same shape `sites`
  has with `started`/`ended` instead. `tests/test_db.c ::
  test_schema_tables_have_seen_columns` names it in its `exempt[]`
  array for exactly that reason; the three child tables are *not*
  exempt, because each of their rows is something arriving over time
  (a cert hash first trusted, then reconfirmed on a later write) and
  does carry `first_seen`/`last_seen`.

## Schema

```
eap_baseline (ssid PK, subject_cn, issuer_cn, identity_policy, learned_at)
eap_baseline_certs        (ssid, leaf_sha256, first_seen, last_seen)  PK(ssid, leaf_sha256)
eap_baseline_san          (ssid, dns,         first_seen, last_seen)  PK(ssid, dns)
eap_baseline_bssid_allow  (ssid, bssid,       first_seen, last_seen)  PK(ssid, bssid)
```

The schema has no array column type, so every one-to-many field the
issue's design calls `BLOB[]` / `TEXT[]` is a child table keyed by
`(ssid, value)` — the same shape `beacon_ap_ssids`, `scan_entry_ports`
and `device_sites` already use elsewhere in this file, not a new
encoding. `leaf_sha256` is lowercase hex, the same encoding
`alert_pcap.c` and `evidence_export.c` use for a capture's SHA-256.
`subject_cn` and `issuer_cn` are `NULL` when the operator has not set
them — not an empty string, so "left blank" and "set to empty" are
never confused, and `db_eap_baseline_read()` hands both back as `""` in
`eap_baseline_t` since the in-memory struct has no NULL to distinguish
them with (`EAP_BASELINE_NAME_LEN`-sized `char[]` fields).

An empty `eap_baseline_bssid_allow` for an SSID means *every* BSSID
advertising it is in scope — it is an opt-in narrowing, not a default
deny.

## The write/read/delete API

```c
int db_eap_baseline_write(const eap_baseline_t *b, char *err, size_t errsz);
int db_eap_baseline_read(const char *ssid, eap_baseline_t *out, char *err, size_t errsz);
int db_eap_baseline_delete(const char *ssid, char *err, size_t errsz);
```

All three require an already-open `--db` (`db_is_open()`) — unlike
`db_site_epoch()`, which opens its own file because `--site-epoch` runs
as its own offline command, nothing drives these from the command line
yet, so there is no equivalent open/write/close shape to give them.

**`db_eap_baseline_write()` replaces an SSID's rows wholesale, it does
not merge.** The header is a plain upsert (`ON CONFLICT(ssid) DO
UPDATE`). Each child table gets one `DELETE ... WHERE ssid=?1 AND
<column> NOT IN (<the new set, padded to the fixed cap with an empty
sentinel>)` followed by one `INSERT ... ON CONFLICT(...) DO UPDATE SET
last_seen=excluded.last_seen` per surviving/new row — so a value still
present on the new write keeps the `first_seen` it already had (the
`ON CONFLICT` clause touches only `last_seen`) and a value missing from
the new write is gone after the call returns. This is deliberate: the
caller (today a test, later `--learn-eap`) always supplies the
*complete current* baseline for the SSID, the same contract
`db_site_epoch`'s label update uses, not an incremental patch.

**Validation (`eap_baseline_valid()`) rejects, before any SQL runs:**
an empty SSID, `cert_n` / `san_n` / `allow_n` outside
`[0, EAP_BASELINE_MAX_*]`, an unrecognised `identity_policy`, and any
used `san_dns[i]` entry that is an empty string. Each rejection leaves
the file exactly as it was — no header row, no child row — proved by
mutating `eap_baseline_valid()` to accept the input, confirming the row
then appears, and reverting
(`tests/test_db.c :: test_eap_baseline_write_rejects_*`).

**`identity_policy`** is one of three values, stored as the matching
TEXT: `'free'` (`EAP_IDENTITY_FREE`, no policy enforced — the default),
`'realm_only'` (`EAP_IDENTITY_REALM_ONLY`, a bare `@realm` is accepted,
a full `user@realm` is not), `'must_be_anonymous'`
(`EAP_IDENTITY_MUST_BE_ANONYMOUS`, only `anonymous` /
`anonymous@realm`). `eap_identity_policy_str()` / `_parse()` are the
two-way mapping; an unreadable or absent column on read defaults to
`EAP_IDENTITY_FREE` rather than failing the read.

## What is deliberately not here

- **No comparison logic in this module.** [[eap-cert-verdict]] now does
  that comparison, as its own standalone function — nothing in
  `src/db.c` itself reads an `eap_session_t`. Severity, confidence and
  firing the result are `src/alerts/rules_eap_cert.c`'s job — built for
  `EAP_CERT_CN_MISMATCH`, #273 week 4; `EAP_CERT_SELF_SIGNED` is not.
- **No `--preflight --learn-eap`.** The CLI path that would populate a
  baseline from a supervised connection is still unbuilt; today the
  callers of `db_eap_baseline_write()` are `tests/test_db.c` and, by
  hand, `sqlite3` — `rule_eap_cert_cn_mismatch()` only reads.
- **No JSONL record.** A baseline is operator state, not a sighting;
  if a cert-sighting record is ever added (week 2/3's remaining item),
  it records what `eap_session.c` saw, and a baseline comparison result
  is a separate concern from the schema described here.
- **No merge-by-key semantics.** A rewrite is whole-row replacement by
  design (above); a caller wanting to add one cert hash to an existing
  baseline must read it first, then write the union back.

## Related pages

- [[sqlite-schema]] — the full schema, retention tiers, and the
  migration-chain conventions this store follows.
- [[eap-tls-reassembly]] — the capture-side chain (`eap_tls_reassemble.c`,
  `x509_leaf.c`, `eap_session.c`) that produces what this baseline is
  compared against.
- [[eap-cert-verdict]] — the comparison itself.
- [[attack-hardware-fingerprints]] — names the gap this issue closes.
- [[retention]] — why `eap_baseline` and its children are never aged out.
- [[contract]] — schema v27 and its effect on `make contract-check`.
