---
type: BCN_PROT_FORGED
technique: T1557
rule_file: src/alerts/rules_bcn_prot.c:45 rule_bcn_prot_forged()
count_semantics: per frame judged, not per tick - the detail carries the number of odd beacons in the episode as a decade band; an episode ends after 60 s with no new one, and the rule re-asserts its key on each tick of those 60 s
severity_assessment: design read, not run against field traffic - WARN for a beacon that only lacks a correct MIC element, CRIT when it also changes an element the WiSec 2020 attacks use or the BSSID is the operator's, because then it has an effect on a client
false_positive_risk: unmeasured, low by design - one odd beacon is never enough: the AP's own stream must go on after it. Not excluded: an AP whose firmware leaves the MIC element out of some beacons, and a second radio whose driver changes the element list
noise_verdict: not measured - no field deployment yet
prevalence: unknown - no public report of forged beacons against a protected BSS was found; issue #300 searched on 2026-12-28. Beacon protection is mandatory for Wi-Fi 7 and rare elsewhere, so the rule is silent on most networks
tuning: [--tune bp.consec_mme (default 5), --my-bssid (forces CRIT)]
researched: 2027-01-02
---

## What the rule checks

`src/bcn_prot.c` judges every whole beacon of a BSSID that reached
`BP_STATE_PROTECTED`: `bp.consec_mme` (5) beacons in a row with Extended
Capabilities bit 84 set and a Management MIC Element (MME) as the last
element. A beacon is held as pending when it has no MME, elements follow
the MME, the MIC has another length, the Key ID is another one, or the
newest packet number comes again with another body. It
becomes a finding when a beacon of the AP's own stream (same Key ID, same
MIC length, a higher packet number) was captured more than 50 ms after
it. A beacon captured before the stream began is not judged.

`rule_bcn_prot_forged()` reports a finding for 60 s after its newest
frame, under the key `bpforge:<bssid>`.

## The attack

Management frame protection does not cover beacons. An outsider can forge
one for any AP: a channel switch disconnects clients, other power and EDCA
elements slow them, and other bandwidth elements give a partial
machine-in-the-middle position [1, section 3]. Beacon Protection adds a
MIC, a Key ID and a rising packet number to every beacon [1, section 4]
[2]. A client checks them only after it has connected [1, section 4.2].

## Evidence that proves it

The alert cites up to four frames of the evidence ring: the odd beacons
and, last, the AP's own beacon that settled it. Two signal levels that
differ by many dB point to two transmitters. The same level does not
exclude an attack.

## Benign causes

- **Firmware that leaves the MME out** of some beacons, for example during
  a channel switch. It would repeat on that AP with the same signal level.
- **A capture fault.** Cut, malformed and FCS-failed beacons are not
  judged, nor one with exactly four octets after the MME (an FCS the
  driver did not report).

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
