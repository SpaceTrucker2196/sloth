---
type: SSID_WATCH
technique: ""
rule_file: src/alerts/rules_twin.c:2539 of rule_ssid_watch(); list src/ssid_watch.c (ssid_watch_load, the --ssid-patterns file); matcher src/ssid_pattern.c (ssidpat_find)
count_semantics: per rule tick (one alerts_update() pass, POLL_MS=250 ms default) on which a beacon_ap row whose SSID matches one of the owner's patterns is still in the beacon table. Keyed per BSSID, so one incident with a rising count per access point, not one per beacon frame.
severity_assessment: agree - WARN. The owner asked to be told when the name is on the air; it is not an attack, so CRIT would overclaim, and LOW would bury the one thing the owner configured by hand.
false_positive_risk: low for the match (an exact pattern match on the octets of a beacon's SSID element); the inference is the owner's. An SSID is not authenticated, so a match is a name on the air, not proof of which network or operator it is.
noise_verdict: not seen on the reference host - the switch is new and no list is installed. Expected shape - one key per matching BSSID (`ssidwatch:<bssid>`), count rising while the beacon is heard, resolving when the row ages out. A pattern that is too broad fires once for each matching access point; the two-fixed-character minimum bounds that, and the owner narrows the pattern.
prevalence: not applicable - the rule reports what the owner chose to watch for, not a phenomenon with a rate in the wild.
tuning: []
researched: 2026-12-14
---
## What the rule checks

Input: the beacon table `s->beacon_aps[]` and the list `--ssid-patterns FILE` loaded at start (`src/ssid_watch.c`). Run order: `src/alerts/rules_table.c:57`, after `CAM_SETUP_SSID`.

1. No list, or an empty one: the rule returns at once. Without the switch the kind never fires.
2. For each beacon row, `ssidpat_find()` returns the first pattern that matches the row's SSID (at most 8 patterns, at most `SSIDPAT_STEPS_MAX` loop steps each, no allocation). A hidden SSID matches nothing: every pattern has two fixed characters.
3. A match fires `ALERT_SEV_WARN` with key `ssidwatch:<bssid>` and the detail `watched SSID <ssid> BSSID <bssid> ch <channel> matches pattern <row>`, then `: <label>` when the pattern has one.

There is no hotspot guardrail and no exception for the operator's own network: the owner wrote the pattern, so a match is what was asked for.

## The attack

This is not an attack; the technique is empty on purpose. The rule answers a question the owner asked: is a network with this name in range. No adversary behaviour is claimed, and no ATT&CK technique describes "a named network exists" [1].

## Evidence that proves it

The detail carries the SSID as heard, the BSSID, the channel, the pattern's row number and its label. The SSID is the octets of the beacon's SSID element (IEEE 802.11-2020 9.4.2.2) [1][3]. The pattern's own text is never in the alert, the key, a log or a record: the row number points the owner to the line of their file [2].

## Benign causes

- **The network the owner had in mind.** Then the alert is the answer.
- **Another network with a matching name.** Names are not unique and not authenticated; a prefix such as a vendor's default name matches many access points.
- **A transmitter that chose the name on purpose.** Any device can beacon any SSID. The alert does not tell these cases apart.

## Assessment

WARN is right: the finding is exactly as strong as "this name was heard from this BSSID on this channel". What to do with it is the owner's decision, which is why the kind maps to no default site question and to no exposure group. The label and the kind stay on the sensor host: sloth-mesh's fleet allow-list withholds the kind (owner ruling 2026-12-14), and the file must be the owner's alone (mode 600) or sloth refuses to start [2].

## Bibliography

1. sloth, research/ieee/802.11-2020-9.4.2.2-ssid.md (repo corpus; cites ALERT_TYPE_SSID_WATCH; the SSID element's limits and what a match does not say)
2. sloth, docs/wiki/ssid-patterns.md (the pattern language, the file and the privacy rules); docs/wiki/cli-reference.md `--ssid-patterns` (repo)
3. IEEE 802.11-2020, 9.4.2.2 SSID element; 9.3.3.2 Beacon frame body - https://standards.ieee.org/ieee/802.11/7028/ (accessed 2026-12-14; described in our own words, not excerpted)

## Verification notes

Written 2026-12-14 with the rule, against the working tree: the rule at rules_twin.c:2539, its table row at rules_table.c:57, the key and detail strings as tests/test_alerts.c pins them. Not seen on a live sensor yet.
