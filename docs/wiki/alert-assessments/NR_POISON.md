---
type: NR_POISON
technique: T1557.001
rule_file: src/alerts/rules_wired.c:1036 rule_nr_poison()
count_semantics: per rule evaluation - one increment per alerts_update() tick (at most 250 ms apart) for every responder address currently at or above nr.poison_n distinct non-mDNS names, or nr.poison_n_mdns distinct names counting mDNS too (#288), in name_res_feed.c's 900 s window; dedup key is the responder's IPv4 address alone, so a responder that stays over the threshold for a long run stays one incident and its count climbs with every tick, not with every answer
severity_assessment: WARN is the ceiling for this slice (owner ruling 2026-11-28) - the rule is rule (a) alone, the forged-answer shape with no NTLM follow-up confirmation; CRIT is reserved for NR_RELAY (the TCP/445/139/80/8080 follow-up) and WPAD_POISON (the WPAD-specific lane), neither built yet, and rule (b) (the answered name differs from the responder's own known name) is a confidence mark on top of this rule rather than a severity lever, also not built yet
false_positive_risk: medium, mitigated for mDNS since #288 - field data confirmed the predicted honest multi-name host case (below) is real and common for mDNS/avahi specifically, so an mDNS-only responder now needs nr.poison_n_mdns (8) rather than nr.poison_n (3); an LLMNR/NBT-NS host answering 3 distinct names inside 900 s still fires at the original bar, unmeasured as before - research/tools/responder.md's N and T are both stated judgements with no source giving either value
noise_verdict: measured once, on one sensor (#288, 2026-12-15 to 2026-12-18, ~3.8 days): 19 WARN incidents, 16 an honest mDNS multi-name host (14 of them one LAN client, avahi-style) and 2 the sensor's own avahi traffic, 0 an NTLM follow-up, a WPAD answer or a name-ownership mismatch - i.e. 100% false positive at the pre-#288 single threshold on this sensor's traffic mix; the LLMNR/NBT-NS-only bar this fix keeps is still unmeasured, and the sensor's own traffic is not yet excluded (no own-IPv4 roster; see "Benign causes")
prevalence: Responder is a standard tool in internal-network penetration tests and red-team engagements, and CISA's AA23-278A (2023-10-05, NSA/CISA top-ten misconfigurations) and AA23-349A (2023-12-15, a Healthcare and Public Health Sector risk and vulnerability assessment, fifty-five NTLMv2 hashes captured with Responder) both document it in active use; neither advisory nor the tool documentation reviewed in research/tools/responder.md gives a rate or a count of how often the specific "N distinct names in T" shape appears against real traffic
tuning: ["nr.poison_n", "nr.poison_n_mdns"]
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
distinct-name count back through `name_res_feed_count()` (all
protocols) and `name_res_feed_count_non_mdns()` (LLMNR/NBT-NS only,
#288). A responder fires WARN when the non-mDNS count alone is at or
above `nr.poison_n` (the `--tune` registry entry,
`NAME_RES_POISON_N_DEFAULT` = 3) **or** the all-protocol count is at or
above `nr.poison_n_mdns` (`NAME_RES_POISON_N_MDNS_DEFAULT` =
`NAME_RES_MAX_NAMES` = 8), keyed `nr_poison:<responder ip>`
(`akey_begin` + `akey_ip`, #112), with `match_ip` set to the responder
so a per-alert pcap export can filter on it. The detail string names
the responder, the total distinct-name count, how many of those were
non-mDNS, and the window. `nbns_snoop`, `mdns_snoop` and `llmnr_snoop`
each tag the answers they feed with their own protocol
(`name_res_proto_t`, `include/name_res.h`); a folded name keeps the
protocol it was first seen under, so a later echo of the same name over
a different protocol cannot re-tag it.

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

- **An honest avahi/Bonjour host answering for several of its own
  mDNS names** (service-instance hosts, the sleep-proxy name,
  per-interface variants) — confirmed by #288's field data (16 of 19
  incidents on one sensor) and now held off by `nr.poison_n_mdns`
  rather than `nr.poison_n`.
- **The sensor's own mDNS/avahi traffic** — 2 of #288's 19 incidents.
  Not excluded by this fix: `name_res_feed`'s responder key is an IPv4
  address, and the sensor's self roster (#183, `ownership.c`) tracks
  only MAC addresses, so it cannot be consulted here as-is. Excluding
  the sensor's own address needs a `get_self_ipv4s`-shaped platform op
  mirroring `get_self_macs` — a follow-up, not built in #288.
- **A host with several configured names** (RFC 4795 §2.3's own
  example: `host1.` and `host1.example.com.` — folded to one by
  `name_res_fold()`, so this specific pair does not inflate the count,
  but a host with genuinely distinct names still can).
- **A NetBIOS node answering for its unique name and its group names**
  (RFC 1001 §15.1.1 permits more than one name per node). Still counted
  under `nr.poison_n` (unchanged, #288 touches only the mDNS branch),
  and still unmeasured against real LLMNR/NBT-NS traffic.
- **An mDNS proxy answering on behalf of several other hosts** (RFC
  6762 §9 explicitly permits this) — the same mDNS branch as avahi,
  above.
- **A quiet segment with one LLMNR/NBT-NS responder legitimately
  resolving several unrelated queries** over the 900 s window — the
  window is long enough (the note's own reasoning: matching
  `PMKID_HARVEST`'s `harvest.window_s`) that an active DNS/DHCP/print
  server doing ordinary work could, in principle, be asked enough
  distinct names to reach N = 3 over LLMNR/NBT-NS specifically;
  research/tools/responder.md states plainly that this cannot be ruled
  out without a capture, and #288's field data does not bear on it
  (none of the 19 incidents were LLMNR/NBT-NS).

## Assessment

WARN fits a rule with no corroboration and two stated judgement
values (N, T): research/tools/responder.md is explicit that neither is
sourced, only floored against what the RFCs describe, and that the
honest-host false-positive cases above are real, not hypothetical.
#288 confirmed the mDNS cases are not just real but *dominant* on at
least one sensor (16/19 incidents), which is why the rule is now split
by protocol rather than left to the operator to raise `nr.poison_n`
site by site — the owner's original prescription (below) held off an
honest multi-name host only by also holding off a genuine LLMNR/NBT-NS
poisoner at the same site, since both shared one counter. The owner's
ruling keeping rule (b) as a mark rather than a second gate, and
reserving CRIT for the NTLM follow-up (`NR_RELAY`, not yet built), is
unaffected and still the right shape: this alone is "something is
answering too many names," not "a credential relay happened." A
responder should (1) check whether the answering address is a DNS,
DHCP, print or NAS server the site already knows; (2) if not, treat it
as a candidate Responder/Inveigh run and look for a laptop or SBC on
the segment actively answering traffic it was never configured for;
(3) the `detail` field's non-mDNS count says whether LLMNR/NBT-NS was
involved at all — zero means this is the mDNS branch and the first
question to ask is whether the responder is the sensor itself or a
known avahi/Bonjour host, not whether to raise a knob.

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
6. Issue #288 filing (2026-12-18): one CHD sensor's field data,
   2026-12-15 08:30 to 2026-12-18 04:53 MST (~3.8 days) — 19 WARN
   incidents, their responder/count/cause breakdown, and the protocol
   split this page documents.
