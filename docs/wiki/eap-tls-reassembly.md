---
name: eap-tls-reassembly
description: TLS-record reassembly across fragmented EAP-TLS/TTLS/PEAP packets (#273 week 1) — the flight model, bounds and eviction rule — plus the leaf-certificate extraction that bridges a flight to the DER decoder, and the session assembler that now calls both and is itself fed from the capture path (#273 week 3)
type: reference
---

# EAP-TLS fragment reassembly

**Summary**: `src/eap_tls_reassemble.c` stitches the TLS bytes of one "flight" (RFC 5216 terms it that way) back together across however many EAP-TLS/TTLS/PEAP packets the authenticator split it over, so a server certificate chain that doesn't fit in one fragment — the normal case for anything but a tiny self-signed leaf — can still be scanned whole. `src/eap_parse.c :: tls_extract_leaf_cert()` finds that flight's Certificate message and returns the first certificate's raw DER bytes. `src/eap_session.c` (#273 week 2) is the first thing that calls both, plus `x509_leaf_parse()` ([[x509-leaf-decode]]): it assembles a per-`(station, bssid)` record — outer identity, decoded leaf certificate fields, a SHA-256 of the leaf DER. Since week 3, `src/eap_track.c :: eap_track_observe()` is a real caller of it from the capture path (every EAP-Response/Identity, every AP-sourced TLS-based fragment). Since week 4, `rule_eap_cert_cn_mismatch()` (`src/alerts/rules_eap_cert.c`) reads the assembled sessions through `eap_track_sessions_snapshot()` and fires `ALERT_TYPE_EAP_CERT_CN_MISMATCH` on a baseline mismatch — the chain still reaches no JSONL record or schema.

**Sources**: `src/eap_tls_reassemble.h`, `src/eap_tls_reassemble.c`, `tests/test_eap_tls_reassemble.c`, `tests/fuzz/fuzz_eap_tls_reassemble.c`, `src/eap_parse.{c,h}` (the existing single-packet TLS-handshake scan, `tls_scan_handshake()`; the `eap_parse()` call that already extracts a fragment's Flags octet and TLS bytes; and `tls_extract_leaf_cert()`), `tests/test_eap_track.c` (the leaf-extraction tests sit beside `tls_scan_handshake()`'s own), `src/eap_session.{c,h}`, `tests/test_eap_session.c`, `tests/fuzz/fuzz_eap_session.c`, issue #273, RFC 5216 §3.1 (EAP-TLS fragmentation), RFC 5281 §3.3.3 (EAP-TTLS, same octet), RFC 5246 §7.4.2 (TLS 1.2 Certificate message / `certificate_list` wire shape).

**Last updated**: 2026-12-24 (#273 week 4: `eap_track_sessions_snapshot()` is a new read side alongside `eap_track_eap_session()`, and `rule_eap_cert_cn_mismatch()` is the first rule to read it — `EAP_CERT_CN_MISMATCH` fires; no JSONL record or schema yet), 2026-12-21 (#273 week 3: `src/eap_track.c :: eap_track_observe()` now calls `eap_session_identity()` / `eap_session_tls_fragment()` from the capture path, and `eap_track_eap_session()` is the read side — the session assembler is no longer wired to nothing, though no rule, JSONL record or schema read it yet), 2026-12-19 (#273 week 2/3: [[eap-cert-verdict]] now compares a decoded session against the `eap_baseline` store, as a standalone pure function), 2026-12-17 (#273 week 2: [[eap-baseline]], the `eap_baseline` store, exists now but is not yet read by anything this module produces), 2026-12-16 (#273 week 2: `src/eap_session.c`, the session assembler).

---

## Why this exists

`src/eap_parse.c :: tls_scan_handshake()` already looks for a ServerHello/Certificate pair inside the TLS bytes of **one** EAP-TLS packet, and its entry guard deliberately refuses a buffer that doesn't open on a TLS record boundary — reading a continuation fragment's bytes as a record header would invent handshake types out of certificate data. That guard is correct, but it means a certificate chain spanning more than one fragment never reaches the scan at all. This module closes that gap one layer below: it reassembles the fragments into a whole flight first, so the existing scanner (or, eventually, a leaf-certificate parser — issue #273's week 2) can be handed something that actually starts on a record boundary.

## The flight model

RFC 5216 §3.1's EAP-TLS Flags octet carries three bits this module reads:

| Bit | Name | Meaning here |
|---|---|---|
| `L` (0x80) | Length present | not read by this module — `eap_parse()` already strips the 4-byte Message Length field before handing bytes over |
| `M` (0x40) | More fragments | set on every fragment but the flight's last |
| `S` (0x20) | Start | opens a brand-new TLS conversation, with no TLS bytes of its own |

A **flight** is the concatenation of every fragment's TLS bytes from one Start (or from the first byte of a conversation) up to and including the fragment that clears `M`. `eap_tls_reasm_feed()` takes one fragment's Flags, TLS pointer and length — exactly what `eap_parse()` leaves in an `eap_info_t` — and returns 1 with the whole flight's bytes only on that last fragment. Every fragment in between returns 0 and simply grows the buffer.

A fragment with no TLS bytes and no `S` bit (an empty fragment-ACK response, which carries neither) is a no-op: it is never mistaken for a zero-length flight, and it never disturbs a flight already in progress.

## Session key and bounds

The inner EAP conversation carries no identifier of its own, so a session is keyed by `(station_mac, bssid)` — the capture context, not anything the exchange names. At most `EAP_TLS_REASM_MAX_SESSIONS` (128) pairs are held; a new pair past that evicts the **least-recently-fed** one (not FIFO by creation order) and counts it in `eap_tls_reasm_t.evictions`. A flight over `EAP_TLS_REASM_MAX_BYTES` (4 KiB) is kept up to the cap — the overrun bytes are dropped, never wrapped over the buffer's start — and `eap_tls_reasm_truncated()` reports it until the next flight on that pair starts clean.

## Leaf-certificate extraction (`tls_extract_leaf_cert()`)

A completed flight (or any buffer that opens on a TLS record boundary, same restriction as `tls_scan_handshake()`) is still just TLS-record bytes. `tls_extract_leaf_cert()` walks records the same way `tls_scan_handshake()` does, and inside a Handshake record's messages looks for type 11 (Certificate, RFC 5246 §7.4.2 / RFC 8446 §4.4.2 agree up to this point). That message's body is a 3-byte `certificate_list` length, then one or more `(3-byte length, DER bytes)` entries; this returns the **first** entry's DER span — the leaf — and ignores any intermediate or root certificates that follow it in the chain.

Every length the message carries is checked against the bytes actually supplied before anything is read from them, and any mismatch returns 0 rather than reading a short or wrong buffer as a complete certificate:

- the Certificate message's own declared length must fit inside the record actually present — a message whose chain is big enough to split across TLS records is not reassembled here, same boundary `tls_scan_handshake()` draws for fragments;
- the `certificate_list` length must fit inside the message;
- the leaf entry's length must fit inside the list.

Each of those three checks is mutation-proven: removing it individually was confirmed to flip the matching test red (a too-short record no longer rejected, an oversized list no longer rejected, an oversized leaf entry no longer rejected) before being restored.

The DER bytes this returns are exactly what a sibling decoder ([[x509-leaf-decode]]) reads TBSCertificate fields out of — nothing here parses ASN.1 itself.

## The session assembler (`src/eap_session.c`)

`sloth_eap_session_t`, one per `(station_mac, bssid)` pair, is the record the issue's design calls for: an outer identity (and whether it leaks a real username — the same anonymous/`@realm` classification `eap_track.c` already uses for its TUI counter) plus, once a flight decodes, the server leaf certificate's `subject_cn`, `issuer_cn`, `san_dns[]`, validity and self-signed flag, and a SHA-256 of the leaf's raw DER (`src/sha256.h` — no earlier module in this chain had a reason to hash anything).

`eap_session_tls_fragment()` is the one function that calls all three of `eap_tls_reasm_feed()`, `tls_extract_leaf_cert()` and `x509_leaf_parse()` in sequence. A fragment that only grows a flight in progress, or completes a flight with no Certificate message, or whose DER fails to parse, returns 0 and leaves the session's existing cert fields exactly as they were — the same "no new message keeps the row's values" rule `src/db.c :: write_drones()` uses, so a quiet fragment can't erase evidence a rule still needs to see.

The table's own eviction is least-recently-**seen** (every call touches a pair's `last_seen`, not only a cert-bearing one), independent of `eap_tls_reasm_t`'s least-recently-**fed** eviction inside it — two different tables, two different clocks, same keying.

## What is deliberately not here

- **No certificate field parsing** in the reassembly or extraction modules themselves. Reading a leaf's fields is `src/x509_leaf.c` ([[x509-leaf-decode]]); assembling the full record is `src/eap_session.c`, above.
- **`src/eap_session.c` is fed from the capture path, not from a rule.** `src/eap_track.c :: eap_track_observe()` calls `eap_session_identity()` on every EAP-Response/Identity and `eap_session_tls_fragment()` on every AP-sourced TLS-based fragment (never the client's own — a Certificate travelling STA→AP is the client authenticating, the same exclusion `eap_track.c`'s own CVE-2023-52160 tracking already draws), and `eap_track_eap_session()` is the read side. `tests/test_eap_session.c` no longer carries its own `test_nothing_calls_the_module` — `eap_track.c` is now a real caller — the same way `tests/test_eap_tls_reassemble.c` and `tests/test_x509_leaf.c` lost theirs when `eap_session.c` became a caller of them. Since week 4, `rule_eap_cert_cn_mismatch()` reads a session through the new `eap_track_sessions_snapshot()` and `ALERT_TYPE_EAP_CERT_CN_MISMATCH` can fire from it; `EAP_CERT_SELF_SIGNED`, a JSONL record and a schema read of a session remain unbuilt. A known, unfixed gap: a bare `EAP_TLS_FLAG_START` frame with no TLS bytes is never fed, so a flight abandoned mid-fragment and restarted without a data-bearing Start keeps its old partial bytes.
- **The `eap_baseline` store ([[eap-baseline]], schema v27) is
  compared against a decoded session** — [[eap-cert-verdict]]'s
  `eap_cert_check()` — **as a standalone, pure function that
  `src/eap_session.c` itself still does not call.** `rules_eap_cert.c`
  calls both the comparison and the baseline read directly; the
  severity/confidence logic for `EAP_CERT_CN_MISMATCH` is built, #273
  week 4. `EAP_CERT_SELF_SIGNED` has no rule yet.
- **No decryption.** A flight is the clear-text handshake only (ServerHello, Certificate, etc.); nothing past that point is attempted (`MISSION.md` §2).
- **No `sensor_health` eviction counter** on either table, even though both are fed from the capture path now. `eap_tls_reasm_t.evictions` and `eap_session_tab_t.evictions` are each the module's own field; folding them into `sh_evict_t` is unbuilt follow-up, not part of this slice.

## Related pages

- [[attack-hardware-fingerprints]]
- [[enterprise-rogue]]
- [[x509-leaf-decode]]
- [[eap-baseline]]
- [[eap-cert-verdict]]
- [[contract]]
