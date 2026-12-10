---
type: NR_POISON
technique: T1557.001
rule_file: src/alerts/rules_wired.c:1023 rule_nr_poison()
count_semantics: per rule evaluation - one increment per alerts_update() tick (at most 250 ms apart) for every responder address currently at or above nr.poison_n distinct names in name_res_feed.c's 900 s window; dedup key is the responder's IPv4 address alone, so a responder that stays over the threshold for a long run stays one incident and its count climbs with every tick, not with every answer
severity_assessment: WARN is the ceiling for this slice (owner ruling 2026-11-28) - the rule is rule (a) alone, the forged-answer shape with no NTLM follow-up confirmation; CRIT is reserved for NR_RELAY (the TCP/445/139/80/8080 follow-up) and WPAD_POISON (the WPAD-specific lane), neither built yet, and rule (b) (the answered name differs from the responder's own known name) is a confidence mark on top of this rule rather than a severity lever, also not built yet
false_positive_risk: medium - research/tools/responder.md's own analysis is that an honest multi-name host (an RFC 4795 host answering for two LLMNR names, a NetBIOS node answering for its unique name and its group names, an mDNS proxy answering on another host's behalf) can reach N = 3 distinct names inside 900 s without being a poisoner; the note's N and T are both stated judgements with no source giving either value, chosen as a floor above what the RFCs describe rather than measured against real traffic
noise_verdict: not measured - the rule shipped 2026-12-10 with no reference-host field data yet; research/tools/responder.md lists what a capture would need to settle (how often real segments ask for unowned names, how many names real Windows/Samba/printer/mDNS-proxy hosts answer for) and defers all of it to the bench (#199)
prevalence: Responder is a standard tool in internal-network penetration tests and red-team engagements, and CISA's AA23-278A (2023-10-05, NSA/CISA top-ten misconfigurations) and AA23-349A (2023-12-15, a Healthcare and Public Health Sector risk and vulnerability assessment, fifty-five NTLMv2 hashes captured with Responder) both document it in active use; neither advisory nor the tool documentation reviewed in research/tools/responder.md gives a rate or a count of how often the specific "N distinct names in T" shape appears against real traffic
tuning: ["nr.poison_n"]
researched: 2026-12-10
---

## What the rule checks

Input: `name_res_feed.c`'s process-wide responder table (`name_res.c`'s
`name_res_table_t`, owned by `name_res_feed.c` as the one shared
instance three snoop modules write into). `nbns_snoop`, `mdns_snoop`
and `llmnr_snoop` each feed a resolved NB / A / AAAA address answer to
`name_res_feed(responder, name, now)` (2026-12-05 slice, #220), which
folds the name (`name_res_fold()`: first label, case-folded, through
`netstr_copy`) and records it against the IPv4 responder address,
windowed at the fixed `NAME_RES_FEED_WINDOW_S` = 900 s
(`include/name_res_feed.h`).

Each `alerts_update()` tick, `rule_nr_poison()` (`src/alerts/rules_wired.c`)
copies every tracked responder address out via
`name_res_feed_responders()` and reads each one's current windowed
distinct-name count back through `name_res_feed_count()`. A responder
at or above `nr.poison_n` (the `--tune` registry entry,
`NAME_RES_POISON_N_DEFAULT` = 3, capped at `NAME_RES_MAX_NAMES` = 8 —
the per-responder ring size, above which the rule could never fire)
fires WARN, keyed `nr_poison:<responder ip>` (`akey_begin` + `akey_ip`,
#112), with `match_ip` set to the responder so a per-alert pcap export
can filter on it. The detail string names the responder, the count and
the window.

## The mechanism

Responder, Inveigh and mitm6's LLMNR/NBT-NS/mDNS poisoners (as read
from source and README in research/tools/responder.md) answer
whichever name a client asks for, with no check that the name exists or
that the tool is authoritative for it — the opposite of what RFC 4795
§2 ("responds to this query only if it is authoritative"), RFC 1001
§15.3.1 and RFC 6762 §6 all require of an honest responder. A victim
that falls back to broadcast/multicast name resolution because DNS
answered NXDOMAIN (the common case: a typo, a VPN split-DNS miss, a
decommissioned host) gets an attacker-controlled address back and, if
it then authenticates over SMB/HTTP to that address, the attacker
relays or captures the NTLM exchange (T1557.001, CISA AA23-278A,
AA23-349A). Because the tools answer indiscriminately, the number of
distinct names one responder answers for grows with every stray query
on the segment — a shape no single-purpose honest host produces,
per research/tools/responder.md's reading of the governing RFCs.

## Evidence that proves it

What sloth records: `alert` / `alert.*` JSONL under the
`nr_poison:<ip>` key, detail naming the responder, the distinct-name
count and the 900 s window; a per-alert pcap if `--pcap-dir` is set and
`pcap.min_severity` allows WARN, filtered on the responder's address.

What points to a real Responder/Inveigh run: the responder is not a
host the operator recognises as a DNS/DHCP server or a multi-service
print/NAS appliance; the names it answered for are varied and
unrelated (not one host's own name in two forms); the segment is open
or otherwise one the operator does not control end to end.

What refutes it: the responder is a documented multi-name host (a
Samba server announcing several service names, a NetBIOS node's unique
and group name, an mDNS proxy); the names answered are plausibly all
the same device's own identities in different protocols' spellings.
Neither this rule nor rule (b) (not built) can currently tell the two
apart on its own — see "Benign causes".

## Benign causes

- **A host with several configured names** (RFC 4795 §2.3's own
  example: `host1.` and `host1.example.com.` — folded to one by
  `name_res_fold()`, so this specific pair does not inflate the count,
  but a host with genuinely distinct names still can).
- **A NetBIOS node answering for its unique name and its group names**
  (RFC 1001 §15.1.1 permits more than one name per node).
- **An mDNS proxy answering on behalf of several other hosts** (RFC
  6762 §9 explicitly permits this).
- **A quiet segment with one responder legitimately resolving several
  unrelated queries** over the 900 s window — the window is long
  enough (the note's own reasoning: matching `PMKID_HARVEST`'s
  `harvest.window_s`) that an active DNS/DHCP/print server doing
  ordinary work could, in principle, be asked enough distinct names
  to reach N = 3; research/tools/responder.md states plainly that
  this cannot be ruled out without a capture.

## Assessment

WARN fits a rule with no corroboration and two stated judgement
values (N, T): research/tools/responder.md is explicit that neither is
sourced, only floored against what the RFCs describe, and that the
honest-host false-positive cases above are real, not hypothetical. The
owner's ruling keeping rule (b) as a mark rather than a second gate,
and reserving CRIT for the NTLM follow-up (`NR_RELAY`, not yet built),
is the right shape for a first slice: this alone is "something is
answering too many names," not "a credential relay happened." A
responder should (1) check whether the answering address is a DNS,
DHCP, print or NAS server the site already knows; (2) if not, treat it
as a candidate Responder/Inveigh run and look for a laptop or SBC on
the segment actively answering traffic it was never configured for;
(3) raise `nr.poison_n` on a site with many legitimate multi-name
hosts rather than disabling the rule, since the research note's N = 3
floor is deliberately conservative, not measured.

## Bibliography

1. research/tools/responder.md — this filing's own research note
   (2026-12-02): Responder 3.2.2.0, Inveigh and mitm6 read from source
   and README; RFC 4795, 1001/1002, 6762; MITRE ATT&CK T1557.001 and
   detection strategy DET0462; CISA AA23-278A and AA23-349A.
2. CISA Cybersecurity Advisory AA23-278A (2023-10-05) —
   https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
   (as cited in research/tools/responder.md; not independently read for
   this page).
3. CISA Cybersecurity Advisory AA23-349A (2023-12-15) —
   https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-349a
   (same caveat as above).
4. MITRE ATT&CK T1557.001, Adversary-in-the-Middle: LLMNR/NBT-NS
   Poisoning and SMB Relay — https://attack.mitre.org/techniques/T1557/001/
   (same caveat as above).
5. Issue #220 filing and its owner rulings (2026-11-28, 2026-12-02):
   the four-signal design, the narrowing to rule (a) alone for a first
   alert, and N = 3 / T = 900 s as the firing values.
