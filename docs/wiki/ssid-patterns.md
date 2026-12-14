---
name: ssid-patterns
description: Owner-defined SSID patterns (#264) — the pattern language, the --ssid-patterns file, the SSID_WATCH alert and the privacy rules
type: reference
---

# SSID patterns

**Summary**: The owner names up to 8 Wi-Fi name patterns of their own, each with an optional label, in a file that `--ssid-patterns FILE` gives to `sloth-wifi`. A beaconing network whose SSID matches one raises `SSID_WATCH` (WARN), with the SSID heard and the label. Without the switch nothing changes. The pattern's text is never stored, logged or exported, and the kind is withheld from fleet exports.

**Sources**: `src/ssid_pattern.h`, `src/ssid_pattern.c`, `src/ssid_watch.h`, `src/ssid_watch.c`, `rule_ssid_watch()` in `src/alerts/rules_twin.c`, `tests/test_ssid_pattern.c`, `tests/test_ssid_watch.c`, `tests/test_alerts.c`, issue #264 (owner ruling 2026-12-14: "File on sensor, label in alert"), IEEE 802.11-2020 9.4.2.2 (an SSID is 0 to 32 octets; `research/ieee/802.11-2020-9.4.2.2-ssid.md`), RFC 3629. The idea is SquachWatch-CYD's; no code, table or row of it was copied (GPL-3.0).

**Last updated**: 2026-12-14 (the file, the switch and the `SSID_WATCH` alert). 2026-12-01 (new page: the matcher alone).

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

## The file

```
# one pattern a line; after a TAB, an optional label
Heron	the van
*Marsh #2*
```

- `--ssid-patterns FILE`, read once at start. At most 8 patterns.
- A line that is empty or starts with `#` is skipped. `#` anywhere else
  is pattern text. Nothing is trimmed: a space is part of an SSID.
- The file must be a regular file (a symlink is refused), owned by root
  or by the user sloth runs as, with no group or other permission bits
  (`chmod 600`). A list a second account can read or write is not the
  owner's.
- Any fault is a hard failure, exit 2, before capture starts. The
  message names the file, the line number and a fixed reason. It never
  holds the line's text.

## The alert

`SSID_WATCH`, WARN, one per BSSID (key `ssidwatch:<bssid>`), from the
beacon table:

```
watched SSID Heron-5G BSSID 02:0a:0b:0c:0d:21 ch 6 matches pattern 1: the van
```

The row number is the pattern's place among the file's patterns. A
match is a name on the air: an SSID is not authenticated, so the alert
does not say whose network it is. The kind has no ATT&CK technique, no
default site question and no exposure group; its assessment is
`alert-assessments/SSID_WATCH.md`. The coverage record counts it with
the beacon-state kinds whether or not a list is loaded.

## Privacy

Patterns and labels say what their owner is looking for.

- The pattern's text is in the file and in memory, and nowhere else:
  not in the alert, its key, a log, `sloth.db` or a JSONL record. A
  test pins the alert against it.
- The label and the SSID heard are in the alert's detail (owner ruling
  2026-12-14), so they are in `sloth.db` and the JSONL stream on the
  sensor host.
- The kind is not fleet-shared: sloth-mesh's allow-list withholds a
  kind until it is classified, and this one is classified as never
  shared.
- `tests/test_ssid_pattern.c` lists the files that may name the module;
  a new caller fails the suite until it is added there on purpose. The
  matcher itself still does no output.

## Related pages

- [[contract]]
- [[alerts]]
- [[cli-reference]]
- [[probe-features]]
