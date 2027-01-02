---
type: BCN_PROT_REPLAY
technique: T1557
rule_file: src/alerts/rules_bcn_prot.c:69 rule_bcn_prot_replay()
count_semantics: per frame judged, not per tick - the detail carries the number of stale beacons in the episode as a decade band; an episode ends after 60 s with no new one, and the rule re-asserts its key on each tick of those 60 s
severity_assessment: design read, not run against field traffic - WARN, because a client with beacon protection drops a stale beacon and one without it gets elements the AP did send; CRIT on the operator's own BSSID
false_positive_risk: unmeasured, low by design - a restarted AP, a rotated key and a late copy from a second radio are each excluded. Not excluded: a backward step of the capture clock hides a replay, and a forward jump of the packet number by a forger makes the AP's own beacons look stale for a moment
noise_verdict: not measured - no field deployment yet
prevalence: unknown - no public report of forged beacons against a protected BSS was found; issue #300 searched on 2026-12-28. Beacon protection is mandatory for Wi-Fi 7 and rare elsewhere, so the rule is silent on most networks
tuning: [--tune bp.consec_mme (default 5), --my-bssid (forces CRIT)]
researched: 2027-01-02
---

## What the rule checks

For a BSSID that reached `BP_STATE_PROTECTED`, `src/bcn_prot.c` keeps the
highest packet number (BIPN) of the AP's stream and the last ten beacons
with their capture time and a hash of their elements. A beacon whose
number is not above the highest is pending, except when it is the same
frame within 250 ms, or when everything newer was captured at most 250 ms
before it: those are the copies and the late frames of a second radio.
It becomes a finding when the AP's own number goes on rising after it.

`rule_bcn_prot_replay()` reports a finding for 60 s after its newest
frame, under the key `bpreplay:<bssid>`.

## The attack

Management frame protection does not cover beacons. An outsider can forge
one for any AP: a channel switch disconnects clients, other power and EDCA
elements slow them, and other bandwidth elements give a partial
machine-in-the-middle position [1, section 3]. Beacon Protection adds a
MIC, a Key ID and a rising packet number to every beacon [1, section 4]
[2]. A client checks them only after it has connected [1, section 4.2].

## Evidence that proves it

The alert cites up to four frames: the stale beacons and, last, the AP's
own beacon that settled it. The packet number is octets 3 to 8 of the
MME body.

## Benign causes

- **An AP that restarts** begins again at a low number. Five of those in a
  row with none of the old stream between are followed as a new stream.
- **Two radios of one sensor** deliver one beacon twice or late.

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
