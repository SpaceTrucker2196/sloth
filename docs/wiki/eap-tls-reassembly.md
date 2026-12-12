---
name: eap-tls-reassembly
description: TLS-record reassembly across fragmented EAP-TLS/TTLS/PEAP packets (#273 week 1) — the flight model, bounds and eviction rule; built, tested and wired to nothing
type: reference
---

# EAP-TLS fragment reassembly

**Summary**: `src/eap_tls_reassemble.c` stitches the TLS bytes of one "flight" (RFC 5216 terms it that way) back together across however many EAP-TLS/TTLS/PEAP packets the authenticator split it over, so a server certificate chain that doesn't fit in one fragment — the normal case for anything but a tiny self-signed leaf — can still be scanned whole. **Nothing calls it**: no switch, rule, record or call from the capture path; neither daemon links a symbol of it.

**Sources**: `src/eap_tls_reassemble.h`, `src/eap_tls_reassemble.c`, `tests/test_eap_tls_reassemble.c`, `tests/fuzz/fuzz_eap_tls_reassemble.c`, `src/eap_parse.{c,h}` (the existing single-packet TLS-handshake scan, `tls_scan_handshake()`, and the `eap_parse()` call that already extracts a fragment's Flags octet and TLS bytes), issue #273, RFC 5216 §3.1 (EAP-TLS fragmentation), RFC 5281 §3.3.3 (EAP-TTLS, same octet).

**Last updated**: 2026-12-12 (new page; #273 week-1 slice).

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

## What is deliberately not here

- **No certificate parsing.** The output of a completed flight is raw TLS-record bytes; reading a Certificate message's leaf fields is `src/x509_leaf.c`, issue #273 week 2.
- **No wiring.** No `ALERT_TYPE_*`, no JSONL record, no call from `src/eapol_log.c` or anywhere else. `tests/test_eap_tls_reassemble.c :: test_nothing_calls_the_module` enforces this the same way `tests/test_ssid_pattern.c` and `tests/test_probe_feature.c` do, and is removed by whichever slice wires the module in.
- **No decryption.** A flight is the clear-text handshake only (ServerHello, Certificate, etc.); nothing past that point is attempted (`MISSION.md` §2).
- **No `sensor_health` eviction counter.** `eap_tls_reasm_t.evictions` is this module's own field, the same pattern `src/probe_feature.c` uses while wired to nothing. It folds into `sh_evict_t` the day something actually calls `eap_tls_reasm_feed()`.

## Related pages

- [[attack-hardware-fingerprints]]
- [[enterprise-rogue]]
- [[contract]]
