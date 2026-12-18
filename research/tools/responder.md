---
source_url: https://github.com/lgandx/Responder
retrieved: 2026-12-02
topics: [llmnr, nbt-ns, mdns, wpad, responder, inveigh, mitm6, name-resolution, poisoning, ntlm-relay, t1557-001]
citation: Responder 3.2.2.0, Inveigh and mitm6 (source, READMEs); RFC 4795, 1001/1002, 6762; ATT&CK T1557.001; CISA AA23-349A
alert_kinds: [ALERT_TYPE_NR_POISON]
---
# Responder, Inveigh and mitm6: two rules for telling a poisoner from a host

The note asked for before a name-resolution poisoning detector is built
(#220, owner ruling 2026-11-28: "a cited note goes into `research/`
first"). No alert kind reads it. The detector as first proposed matched
an answer whose address record is the answerer's own address, and every
honest host answering for its own name has that shape. Two rules were
put forward to separate the tool from the host:

- **(a)** one responder answers **N or more distinct names within T**;
- **(b)** the answered name **differs from the responder's own known
  name**.

This note sets out what the tools send, which honest hosts match each
rule, what sloth already holds to evaluate each, what N and T can be
sourced, and what only a capture can settle. It ends with the question
and a recommendation.

## How the sources were read

Read on 2026-12-02, each from its publisher:

- Responder, `lgandx/Responder` master at commit `424fbe5` (2026-06-10),
  version string `Responder 3.2.2.0`: `README.md`, `Responder.conf`,
  `Responder.py` (options), `settings.py`, `utils.py`, `packets.py` and
  `poisoners/LLMNR.py`, `NBTNS.py`, `MDNS.py`. The code was read, not
  run.
- Inveigh, `Kevin-Robertson/Inveigh` master at commit `7aea2e7`
  (2025-11-19): `README.md` only. Its source was **not read**.
- mitm6, `dirkjanm/mitm6` master at commit `8e75884` (2022-02-22):
  `Readme.md` and `mitm6/mitm6.py`. The Fox-IT article and signatures
  the README links to were **not read**.
- RFC 4795, RFC 1001, RFC 1002 and RFC 6762 from rfc-editor.org
  (`research/rfc/4795.md`, `1002.md`, `6762.md`).
- MITRE ATT&CK T1557.001 and detection strategy DET0462
  (`research/mitre/T1557-001.md`).
- CISA AA23-278A and AA23-349A (below).

**Not read**, so nothing here rests on them: any Microsoft statement of
which of LLMNR, NBT-NS and mDNS a current Windows release has on by
default (the address given for "KB 4476939" returned not found;
[MS-LLMNRP] was located and not opened), the ntlmrelayx documentation,
and any published detection rule set.

## What the advisories say

- **CISA AA23-349A** (15 December 2023, the Healthcare and Public Health
  Sector risk and vulnerability assessment) names the tool: the team
  "initiated LLMNR/NBT-NS/mDNS/DHCP poisoning [T1557.001] with
  Responder", which listens to multicast name resolution queries (the
  advisory's examples are LLMNR on UDP 5355 and NBT-NS on UDP 137) "and
  under the right conditions spoofs a response to direct the victim
  host to a CISA-controlled machine on which Responder is running". It
  reports fifty-five NTLMv2 hashes captured that way.
- **CISA AA23-278A** (5 October 2023, NSA and CISA's top ten
  misconfigurations) lists LLMNR and NBT-NS under insecure legacy
  protocols: "actors can use spoofing, poisoning, and relay techniques
  [T1557.001] to obtain domain hashes, system access, and potential
  administrative system sessions". It names no tool, and its advice is
  to disable both where not required.

Neither advisory gives a count, a rate or a time window.

## What Responder puts on the wire

With the shipped `Responder.conf` the three poisoners are on, the lists
of clients and names to answer are empty (answer all), and two names
are skipped: `ISATAP` and the mDNS suffix `_dosvc`. The README says
Responder answers "when a client attempts to resolve a non-existent
hostname"; the handlers read contain no test of whether a name exists.
Each answers every query it is not configured to skip.

- **LLMNR** (`poisoners/LLMNR.py`, `LLMNR_Ans`): to a query it sends,
  to the querier's address, a response with the query's ID, flags
  `0x8000`, the question echoed and one A record (AAAA to an AAAA query
  when IPv6 is on), TTL 30 s.
- **NBT-NS** (`poisoners/NBTNS.py`, `NBT_Ans`): to a packet whose flags
  are `0x0110` it sends, to the querier's address, a response with the
  query's ID, flags `0x8500`, and one NB record carrying the queried
  name, TTL `0x000493e0` (300,000 s).
- **mDNS** (`poisoners/MDNS.py`, `MDNS_Ans`): it sends **to the
  querier's address**, not to the group, a response with ID 0, flags
  `0x8400`, no question and one A record, TTL 120 s.

The address in each record is Responder's own, or any other when `-e`
is given ("Poison with a different IPv4 address than Responder's"), so
"the record is the answerer's own address" holds only by default. `-N`
sets a different owner name in the LLMNR answer. `RespondToName` limits
the tool to a list of names and `RespondTo` to a list of clients. `-A`
("See requests without poisoning") sends nothing.

Nothing in these shapes departs from the protocols. The 30 s and 120 s
TTLs are the values RFC 4795 §2.8 and RFC 6762 §10 recommend, and
`settings.py` carries a list of the three default TTLs (30, 120, 165)
commented "Known to be detected by SOC / XDR", which `-t random`
avoids. A rule keyed on TTL or flags is therefore a rule the tool
already has an option against. No delay, rate or pacing appears in the
code read.

## What Inveigh and mitm6 put on the wire

**Inveigh** (README only). Defaults: LLMNR spoofing on, TTL 30; mDNS
spoofing on, TTL 120, type A, both QU and QM questions, with "sending a
unicast only response to a QM request" on; NBNS spoofing **off**, TTL
165, types 00 and 20 when enabled; DHCPv6 spoofing off. It answers all
names and all clients unless `ReplyToQueries` or `ReplyToIPs` narrow
it, the address in its answers can be set (`SpooferIP`), and `Inspect`
sends nothing. The exact bytes were not read.

**mitm6** answers none of the three protocols. It replies to DHCPv6
with an ADVERTISE and a REPLY that name itself as the DNS server (lease
times 300 s), optionally sends a Router Advertisement with the managed
and other flags and a router lifetime of 0 (`--no-ra` suppresses it),
and then answers unicast DNS on port 53 for the names it is told to
spoof, with its own address and TTL 100. Neither rule, nor any rule
over LLMNR, NBT-NS and mDNS, sees it. Its lane is DHCPv6 and DNS, and
sloth has no DHCPv6 parser.

## What an honest responder does

- **LLMNR.** "A responder responds to this query only if it is
  authoritative for the name in the query" and "MUST NOT respond using
  data from the LLMNR or DNS resolver cache" (RFC 4795 §2, §2.3). The
  RFC's own example host is authoritative for two names, `host1.` and
  `host1.example.com.`, and it allows a host "configured with multiple
  names".
- **NBT-NS.** "Each NetBIOS node can own more than one name", unique or
  group (RFC 1001 §15.1.1), and "a name holder will make this response
  to every NAME QUERY REQUEST that it hears" (§15.3.1). Every member of
  a group answers for the group's name. The NetBIOS name server does
  not answer broadcasts: "NetBIOS servers do not listen to broadcast
  traffic" (§11.4).
- **mDNS.** A response "must contain only records for which that
  responder is explicitly authoritative" (RFC 6762 §6). A host answers
  for its host name and for every service it offers, and announces all
  of them unsolicited at startup (§8.3). Identical answers from several
  hosts are allowed "to permit use of proxies" (§9), so a proxy
  answering another host's name with that host's address is within the
  protocol.

So an honest host answers more than one name in all three protocols,
and in mDNS may answer names that are not its own.

## Rule (a): N or more distinct names within T

**What it catches.** Responder and Inveigh as shipped: each answers
whatever is asked, so the count of distinct names one responder has
answered grows with every stray query on the segment. The rule needs no
knowledge of the responder, and `-e`, `-t` and `-N` do not affect it,
because it counts by the frame's sender and the name asked.

**What it misses.** A tool held to one name (`RespondToName = WPAD`)
never reaches N. A quiet segment reaches N slowly or not at all: with
one victim asking one bad name, the first and only answer is the
attack.

**Honest hosts that match.** A host with several configured names; a
NetBIOS node answering for its unique name and its group names; an mDNS
proxy; and any mDNS host, if service names are counted. Counting only
address answers (A, AAAA, NB), comparing names by first label with case
folded and the NetBIOS suffix dropped, and counting only answers to a
query heard on multicast or broadcast removes the service names and the
`host1` / `host1.example.com` pair. The group-name and multi-name cases
remain and are what N must clear.

## Rule (b): the name differs from the responder's own

**What it catches.** The first poisoned answer, with no wait, when
sloth already knows what the responder calls itself. It also catches
the single-name configuration that (a) misses.

**What it misses.** A responder whose name sloth does not know: one
that took its lease before sloth was listening, has a static address,
or sends no host name. The rule must then either stay silent, which
leaves that responder unseen, or fire, which is the original design
again and fires on every honest host in the same position. The name is
also the responder's own claim. It cannot make its name equal every
name asked, but it can withhold one.

**Honest hosts that match.** Every multi-name case under rule (a),
on the first answer instead of the Nth, and any host whose names differ
in form between sources: a DHCP host name, a 15-character upper-case
NetBIOS name, an LLMNR single label and an mDNS name that RFC 6762 §9
makes the host change when it loses a conflict.

## What sloth already holds

Data frames from the monitor radio reach the IP decoder when they are
unprotected (`src/capture/capture.c`, the #72 bridge), so on an open
network the unicast answers are parsed like the multicast queries. On a
protected network, and on a switched wired port, the answers are not
seen: all three tools answer LLMNR and NBT-NS by unicast, and Responder
answers mDNS by unicast too.

| state | holds | gap for these rules |
|---|---|---|
| `nbns_snoop` | 64 names with the address an NB response gave, 3600 s age-out | a response overwrites the name's address |
| `mdns_snoop` | 64 services, and host name to address from A / AAAA records | no query and answer pairing |
| `dhcp_events` | 128 rows of MAC, address, host name (option 12), server identifier | the name is the client's claim; absent for static hosts |
| `lan_role` | 32 addresses seen answering DHCP or DNS | by address, not MAC |

**Closed** (sender-IP-plumbing slice, after this note): `nbns_snoop`
and `mdns_snoop` each gained a `_from` / `_from_at` entry point that
also takes the packet's source IP, and a new `llmnr_snoop` parses
UDP 5355 the same way (RFC 4795 §2.1 reuses the DNS wire shape).
`src/capture/capture.c`'s `decode_udp()` now calls all three with
`pkt->src`, and each NB / A / AAAA address answer feeds
`name_res_feed(sender_ip, name, now)` (`src/name_res_feed.c`), the
process-wide instance of rule (a)'s own `name_res.c` table at the fixed
window this note proposed, T = 900 s.

**Closed** (alert slice, 2026-12-10, daily triage): `ALERT_TYPE_NR_POISON`
(`rule_nr_poison()`, `src/alerts/rules_wired.c`) fires WARN when
`name_res_feed_count()` reaches N for a responder, N read from the
`--tune nr.poison_n` registry entry (default `NAME_RES_POISON_N_DEFAULT`
= 3) rather than hardcoded, since the owner's ruling below called N (and
T) operator settings; T stays the fixed 900 s above. No schema or JSONL
change — the alert rides the existing generic alert record. One effect
from above still applies unchanged for a future rule (b): an NB or mDNS
address answer is written into the name tables and the DNS cache as
received, so the responder's "known name" must still be read before the
answer under test is recorded, or a poisoner names itself.

Rule (a) needed nothing further to fire. Rule (b) still needs the DHCP
host name or an earlier mDNS announcement for the responder, and a
comparison that survives the differences in form — not built in this
slice.

## N and T, and where they come from

**The answer window** (how long after a query an answer counts as its
answer) can be sourced:

- LLMNR: `LLMNR_TIMEOUT` 1 s plus `JITTER_INTERVAL` 100 ms, with a
  query sent at most three times (RFC 4795 §2.7, §7): 1.1 s after each
  transmission heard.
- NBT-NS: `BCAST_REQ_RETRY_TIMEOUT` 250 ms, `BCAST_REQ_RETRY_COUNT` 3
  (RFC 1002 §6): 250 ms after each transmission heard.
- mDNS: a responder may delay "by up to 500 ms" (RFC 6762 §6): 500 ms.

A single 500 ms window, as first proposed, is right for mDNS, long
enough for NBT-NS and too short for LLMNR.

**N and T for rule (a) cannot be sourced.** The RFCs set no limit on
how many names a host answers. DET0462 lists `TimeWindow` and a
`TrustedResponderList` as elements to tune and gives no values. The
advisories and the tool documentation give none. What the sources
support is a floor: RFC 4795's example host has two names and a NetBIOS
node has at least a unique name and usually a group name, so N below 3
fires on hosts the RFCs describe.

The proposal is **N = 3 distinct names, T = 900 s**, both judgements.
N is the floor above. T is the span `PMKID_HARVEST` already counts over
(`harvest.window_s`), chosen so that a tool answering a few stray
queries a minute is held, with no claim that 900 s is measured.

## What cannot be told without a capture

- How often clients on a real segment ask for names nobody owns, and so
  how long rule (a) takes to reach N, or whether it does.
- How many distinct names real Windows hosts, Samba servers, printers
  and mDNS proxies answer for, and so whether N = 3 is clear of them.
- Whether one monitor radio decodes the unicast answer frames at the
  rates stations send them, and how many it loses.
- What current Windows releases send by default on each protocol.
- Whether Responder's and Inveigh's bytes on the air match the source
  and README read here.

These belong to the bench capture the issue's `needs-pcap-fixture`
label already asks for. They do not block the pure module, whose tests
are hand-built frames.

## The question, and a recommendation

**Question for the owner:** which rule fires the finding, (a) or (b)?

**Recommendation: (a) fires, with N = 3 and T = 900 s as operator
settings; (b) is recorded on the finding as a mark and never fires
alone.**

- (a) can be evaluated for every responder; (b) only for those whose
  name sloth happens to know, and its unknown case has no good answer.
- (a) rests on what the tool does, which is to answer everything; (b)
  rests on a name the responder supplies.
- (b) is still worth keeping as a mark: when the responder's name is
  known and differs, the operator has a second, independent reason, and
  when the answered name is the responder's known name that answer
  should not be counted towards N.

The cost is stated plainly: a tool limited to one name, and a single
poisoned answer on a quiet segment, raise nothing under this
recommendation. Letting (b) fire alone would cover both only for
responders with a known name, at the price of firing on honest
multi-name hosts at their first answer.

## Field data update (#288, 2026-12-18)

The "cannot be told without a capture" list above included "how many
distinct names real Windows hosts, Samba servers, printers and mDNS
proxies answer for." A sensor's own field data (one CHD site,
2026-12-15 to 2026-12-18, ~3.8 days) answered it for mDNS specifically:
19 WARN incidents, 16 an honest mDNS multi-name host (14 of them one
LAN client, avahi-style, answering for service-instance names and a
sleep-proxy name routinely past N = 3) and 2 the sensor's own avahi
traffic; 0 an LLMNR/NBT-NS answer, an NTLM follow-up or a name-ownership
mismatch. Rule (a) as shipped counted all three protocols in one
total, so this recommendation's own N = 3 floor fired on exactly the
honest-mDNS-host case this note predicted.

LLMNR/NBT-NS answer volume is still unmeasured — none of the 19
incidents were LLMNR or NBT-NS, so this data says nothing about whether
N = 3 is clear of a real Windows/Samba host over those two protocols.

**Fix shipped in #288**: rule (a) now counts LLMNR/NBT-NS answers
separately from mDNS (`name_res_proto_t`, `include/name_res.h`). The
original N = 3 / T = 900 s applies to the non-mDNS count alone
(unchanged for a genuine Responder/Inveigh run); an mDNS-only responder
needs a separate, much higher `nr.poison_n_mdns` (default 8, the
per-responder ring's own ceiling) before it fires. This is a threshold
adjustment within the existing recommendation, not a change to which
rule fires — (a) still fires alone, (b) is still a mark, not built.

Not settled by this data: the sensor's own mDNS/avahi traffic (2 of 19
incidents) is not excluded by address, because no sensor-own-IPv4
roster exists to exclude it against (the self roster, #183, is
MAC-only) — a follow-up, not this note's question to answer.
