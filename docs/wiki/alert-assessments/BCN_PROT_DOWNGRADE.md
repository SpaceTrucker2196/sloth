---
type: BCN_PROT_DOWNGRADE
technique: T1562.004
rule_file: src/alerts/rules_bcn_prot.c:92 rule_bcn_prot_downgrade()
count_semantics: one standing condition per BSSID, re-asserted each tick until a protected beacon is heard; not a count of beacons
severity_assessment: design read, not run against field traffic - WARN, because a changed setting is the likely cause; CRIT when forged beacons or a deauth flood were seen on the BSSID within 300 s of the loss
false_positive_risk: unmeasured, medium - a changed setting, a firmware update that resets the AP and a replacement unit under the same BSSID are true losses of protection and not attacks
noise_verdict: not measured - no field deployment yet
prevalence: unknown - no public report of forged beacons against a protected BSS was found; issue #300 searched on 2026-12-28. Beacon protection is mandatory for Wi-Fi 7 and rare elsewhere, so the rule is silent on most networks
tuning: [--tune bp.consec_mme (default 5), --tune bp.min_hold_s (default 3600)]
researched: 2027-01-02
---

## What the rule checks

A BSSID that protected its beacons for at least `bp.min_hold_s` (3600 s),
and then sends at least `bp.consec_mme` (5) beacons with Extended
Capabilities bit 84 clear and no Management MIC Element, with no protected
beacon for 10 s. The 10 s keep a fast forger out: it can fit many beacons
between two of the AP's, but the AP's beacons go on and the finding is
`BCN_PROT_FORGED`.

`rule_bcn_prot_downgrade()` uses the key `bpdown:<bssid>`. A beacon with
the bit set and no MME is not counted as a loss.

## The attack

Management frame protection does not cover beacons. An outsider can forge
one for any AP: a channel switch disconnects clients, other power and EDCA
elements slow them, and other bandwidth elements give a partial
machine-in-the-middle position [1, section 3]. Beacon Protection adds a
MIC, a Key ID and a rising packet number to every beacon [1, section 4]
[2]. A client checks them only after it has connected [1, section 4.2].

## Evidence that proves it

The detail says if forged beacons or a deauth flood came with the loss.
The `[b]` detail screen shows the last known state. Compare the vendor
elements and the signal level with those from before the loss.

## Benign causes

- **The operator turned it off**, or a firmware update did.
- **A replacement AP** configured with the same BSSID.

## Assessment

Written with the rule and checked against hand-built frames only. It has
not run against a real AP with beacon protection or against a forger; the
lab test of issue #300 and a 24 h run with no attacker are still to do.
The time limits in `src/bcn_prot.h` are judgements, not measurements.

## Bibliography

1. Vanhoef, Adhikari, Poepper, "Protecting Wi-Fi Beacons from Outsider
   Forgeries", ACM WiSec 2020. `research/papers/beacon-protection-wisec2020.md`
2. IEEE Std 802.11-2020, Table 9-153 (Extended Capabilities bit 84) and
   §9.4.2.90 (Management MIC Element), as cited by issue #300.
