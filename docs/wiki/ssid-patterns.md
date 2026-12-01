---
name: ssid-patterns
description: Owner-defined SSID patterns (#264) — the pattern language, its limits and the bounded matcher; built, tested and wired to nothing
type: reference
---

# SSID patterns

**Summary**: The owner may name up to 8 Wi-Fi name patterns of their own, each with an optional label. `src/ssid_pattern.c` validates a pattern and matches an SSID against the list. **Nothing calls it**: there is no switch, file, rule, alert kind or record, and neither daemon behaves differently for it.

**Sources**: `src/ssid_pattern.h`, `src/ssid_pattern.c`, `tests/test_ssid_pattern.c`, `src/netstr.h`, issue #264, IEEE 802.11-2020 9.4.2.2 (an SSID is 0 to 32 octets), RFC 3629. The idea is SquachWatch-CYD's; no code, table or row of it was copied (GPL-3.0).

**Last updated**: 2026-12-01 (new page).

---

## The language

| Pattern | Matches |
|---|---|
| `Heron` (no wildcard) | an SSID that starts with `Heron` |
| `*` in a pattern | any run of characters, the empty one included |
| `?` in a pattern | exactly one character |
| `Heron*`, `*Heron`, `*Heron*`, `He?on` | the whole SSID, with a wildcard in it |

- At least two characters are neither `*` nor `?`. No pattern matches a
  hidden SSID or every network in range.
- A character is one UTF-8 scalar value, or one octet where the SSID is
  not UTF-8. Matching is exact: case counts, nothing is normalised.
- There is no escape. `?` stands for a literal `*` or `?`.
- Pattern text is at most 64 octets and a label 24, both UTF-8 with no
  control or bidi override character. A pattern that needs more than 32
  octets is refused, because it could never match.
- The matcher keeps one retry point and neither allocates nor recurses;
  one match is at most `SSIDPAT_STEPS_MAX` loop steps.

## Privacy

Patterns and labels say what their owner is looking for. They belong in
no log, export, fleet message or tracked file. The module does no
output and its errors are codes without text; a test fails if it
includes an output header.

## Not built

The alert itself. A new `ALERT_TYPE_*` is a row in
`include/sloth_alerts.def`, which the [[contract]] carries and
sloth-mesh's tests classify row by row, and its text would be stored in
`sloth.db` and sent in JSONL `alert` records. Where patterns are kept,
and whether the alert may carry the label, are the owner's to rule on.

## Related pages

- [[contract]]
- [[alerts]]
- [[probe-features]]
