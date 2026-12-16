---
name: x509-leaf-decode
description: Leaf-only X.509 certificate decode (#273 week 1, second half) — the hand-rolled DER reader, what fields it extracts and what it deliberately skips; built, tested, and now called by the week-2 session assembler
type: reference
---

# Leaf-only X.509 certificate decode

**Summary**: `src/x509_leaf.c` reads the fields issue #273's detector design needs out of one DER-encoded X.509 certificate's TBSCertificate: issuer and subject commonName, the subjectAltName extension's dNSName entries, the serial number, and validity dates — nothing past the leaf, no chain walk, no signature check, no OCSP/CRL. `src/eap_session.c` ([[eap-tls-reassembly]] § The session assembler, #273 week 2) is this module's first caller.

**Sources**: `src/x509_leaf.h`, `src/x509_leaf.c`, `tests/test_x509_leaf.c`, `tests/fuzz/fuzz_x509_leaf.c`, issue #273, [[eap-tls-reassembly]] (the sibling module that hands this one a whole TLS flight, and the session assembler that now calls both), RFC 5280 §4.1 (Certificate and TBSCertificate ASN.1), RFC 5280 §4.2.1.6 (subjectAltName), ITU-T X.690 (DER).

**Last updated**: 2026-12-16 (#273 week 2: now called by `src/eap_session.c`).

---

## Why this exists

[[eap-tls-reassembly]] reassembles a TLS flight across fragmented EAP-TLS/TTLS/PEAP packets, but it only hands back raw TLS-record bytes — nothing in sloth reads a Certificate message's fields. This module is the other half of week 1: given the leaf certificate's DER bytes (the first certificate in a TLS Certificate message's chain), extract the handful of fields the detector design in #273 actually needs. Everything about *finding* those bytes inside a TLS handshake (and everything about turning the extracted fields into an alert) is later work.

## A hand-rolled DER reader, not a library

`der_tlv()` reads one definite-length Tag-Length-Value at a time, bounds-checked against the buffer actually supplied. Every byte here is attacker-controlled — a certificate presented by whatever answered an EAP-TLS/PEAP/TTLS handshake — so a short or malformed buffer must fail, never read past its end. DER (unlike BER) forbids indefinite length and requires the minimal length encoding; both are rejected rather than guessed at.

There is no recursive descent anywhere in the module. X.509's structure is fixed and shallow by schema (a handful of nesting levels, never attacker-controlled depth), so every field — the Name attributes inside issuer/subject, the GeneralNames inside a subjectAltName extension — is reached by a bounded loop over siblings at that one level, not by recursing.

## What is extracted

| Field | Source | Notes |
|---|---|---|
| `issuer_cn` / `has_issuer_cn` | issuer `Name`'s first `commonName` (OID 2.5.4.3) attribute | later `commonName` attributes, if any, are left alone |
| `subject_cn` / `has_subject_cn` | subject `Name`, same rule | |
| `san_dns[]` / `san_dns_n` | `subjectAltName` extension (OID 2.5.29.17), `dNSName` ([2] IMPLICIT IA5String) entries only | capped at `X509_LEAF_MAX_SAN` (8); other `GeneralName` choices (IP, URI, email, ...) are skipped |
| `serial[]` / `serial_len` / `serial_truncated` | `serialNumber` `INTEGER`, raw bytes | capped at `X509_LEAF_MAX_SERIAL` (20, RFC 5280 §4.1.2.2's own recommended ceiling); longer ones are kept up to the cap and flagged |
| `not_before` / `not_after` / `has_validity` | `Validity`'s two `Time` fields, each `UTCTime` or `GeneralizedTime` | converted to Unix seconds (UTC) by a hand-rolled civil-date calculation (Howard Hinnant's `days_from_civil`); a form DER doesn't allow (fractional seconds, a UTC offset instead of `Z`) is refused rather than guessed at, leaving `has_validity` clear without failing the whole certificate |
| `self_signed` | issuer and subject `Name` TLVs compared **byte-for-byte** | DER's canonical encoding makes this a safe proxy for "same name" without a string comparison |

`version`, `signature` (the outer `AlgorithmIdentifier`) and `subjectPublicKeyInfo` are read only far enough to skip past them — their content is never inspected. `issuerUniqueID`/`subjectUniqueID` are skipped the same way if present.

## The zeroed-on-failure contract, and the bug a fuzzer found in it

`x509_leaf_parse()` is documented to leave `*out` entirely zeroed whenever it returns 0, exactly as if the buffer had failed on its very first byte — a caller should never have to distinguish "failed immediately" from "failed after three fields parsed". The first version of this module did not actually do that: `serialNumber` was written straight into `*out` as soon as it parsed, and a buffer that failed on the *next* field (the mandatory `signature AlgorithmIdentifier`) returned 0 with the serial number still sitting in `*out`. `tests/fuzz/fuzz_x509_leaf.c`'s very first run found this in under a second, on an 11-byte input. The fix: every field is written into a local scratch `x509_leaf_t`, and `*out` is assigned from it only once, at the single success return — a failure anywhere never touches `*out` at all past the initial `memset`. `tests/test_x509_leaf.c :: test_failure_after_partial_fields_leaves_out_zeroed` pins the exact byte sequence the fuzzer found, and is mutation-proven (reverting to the direct-write pattern reddens it).

## What is deliberately not here

- **No chain.** Only the first certificate in a buffer is read; bytes after it (a chain's intermediate and root certificates) are never touched. Walking a chain, if sloth ever needs to, is separate work.
- **No signature verification, no key extraction.** `subjectPublicKeyInfo` is skipped unread. This module answers "what does this certificate claim", never "is this certificate valid".
- **No OCSP, no CRL.** Revocation is out of scope for a passive sensor with no network path to a responder anyway (`MISSION.md` §2).
- **Still no `ALERT_TYPE_*`, no JSONL record, no `eap_baseline` store.** `src/eap_session.c` ([[eap-tls-reassembly]] § The session assembler) now calls `x509_leaf_parse()` to fill a per-session record, which is why `tests/test_x509_leaf.c` no longer carries its own `test_nothing_calls_the_module` — that guard is `tests/test_eap_session.c`'s to hold now, since the assembler itself is still called by nothing.

## Related pages

- [[eap-tls-reassembly]]
- [[attack-hardware-fingerprints]]
- [[enterprise-rogue]]
