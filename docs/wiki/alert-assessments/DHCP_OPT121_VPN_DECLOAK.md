---
type: DHCP_OPT121_VPN_DECLOAK
technique: T1557
rule_file: src/alerts/rules_wired.c:961 rule_dhcp_opt121_vpn_decloak()
count_semantics: per rule evaluation - one increment per alerts_update() tick (at most 250 ms apart) while a client row in the 128-row DHCP event table carries a server identifier and at least one option 121 route matching the dangerous shapes; dedup key is the server IP plus the set of dangerous routes, so the same server repeating the same shape (a lease renewal, for example) stays one incident and a changed route set or a different server mints a new one
severity_assessment: WARN is deliberately the ceiling today - the rule has no baseline and no cross-source correlation (issue #263 ships those as further slices), and a legitimate enterprise split-tunnel gateway can still cross the RFC 1918 shape when it routes to something other than the option-3 gateway it also assigned (a second, uncorrelated gateway on the same segment, for instance); a /0 or a public /32 route has no such benign reading and is flagged with the same severity as the RFC 1918 case regardless
false_positive_risk: medium - the RFC 1918-to-a-different-gateway shape also matches a segment with more than one legitimate router (a failover pair, a secondary VPN concentrator) that the rule cannot distinguish from TunnelVision without an operator-supplied baseline; the /0 and public-/32 shapes are narrower and have no observed benign cause in the source material reviewed for this filing
noise_verdict: not seen on the reference host - host is null, consistent with a segment whose DHCP server sends no option 121 at all, which is the common case; cite from field data once any site runs a VPN concentrator that uses split-tunnel routes
prevalence: TunnelVision (CVE-2024-3661) was disclosed by Leviathan Security Group in 2024-05 and affects every VPN client that honors system routing without disabling it, per the issue's own citation trail (Sophos SA-20240610-TunnelVision, Fortinet FG-IR-24-170, Red Hat's CVE page); no source reviewed for this filing quantifies how often the attack shape is seen in the wild outside the disclosure's own lab demonstration
tuning: []
researched: 2026-12-01
---

## What the rule checks

Input: `s->dhcp_events`, the same `MAX_DHCP_EVENTS` = 128 client-keyed
DHCP snoop table `ALERT_TYPE_ROGUE_DHCP` reads (`include/sloth.h`,
`src/dhcp_snoop.c`). Two fields added for this rule (#263): `router`
(option 3, RFC 2132 §3.5 — the gateway this message assigned, raw
host-order `uint32_t`, 0 = unknown) and `routes[MAX_DHCP_ROUTES]` /
`route_count` (option 121, RFC 3442 §3 — up to 8 classless static
routes from the same message, also raw host-order integers).
`dhcp_snoop()` parses both only from a BOOTREPLY (`op == 2`): a
BOOTREQUEST carrying either is a client asserting its own route table,
which RFC 3442 gives it no standing to do, and is dropped the same way
options 55/60 are kept client-side-only in the other direction
(`test_router_and_routes_ignored_on_request`,
`tests/test_dhcp_snoop.c`).

Per tick, for every client row with at least one route and a non-empty
`server_ip`, the rule tests each route against
`opt121_route_is_dangerous()` (`src/alerts/rules_wired.c`): a `/0`
route (any next hop — a default-route override has no benign shape);
a `/32` route to a public unicast address (not RFC 1918, loopback,
link-local, CGNAT, "this network" or multicast/reserved space); or an
RFC 1918 route whose next hop is not the `router` the *same message*
assigned. The third test is the one the issue's negative fixture
exercises: a corporate split-tunnel gateway that routes its own block
back to itself is excluded, because `next_hop == router` there by
construction. Routes that match are collected, formatted
`prefix/prefix_len->next_hop`, and if any matched, the rule keys on
`dhcp_opt121:<server_ip>:<n>:<hash of the sorted route strings>`
(`akey_ip` + `akey_set`, #112) and fires WARN with every matching route
in the detail. `match_ip` is the server, `match_port` 67, matching
`ROGUE_DHCP`'s per-alert pcap filter convention.

## The mechanism

A VPN client installs a route (commonly `0.0.0.0/0` via its own
tunnel interface) intended to carry all traffic through the tunnel.
RFC 3442 gives the DHCP server's Option 121 priority over the
interface's own configured default route on every major OS network
stack, and most VPN clients honor system routing rather than overriding
it unconditionally. A DHCP server under an attacker's control — most
plausibly the server on an open or captive-portal Wi-Fi network the
victim is also connected to, as filed on issue #263 — can therefore
push a route that is more specific or equal priority to the VPN's own
and is installed ahead of it, carrying matching traffic outside the
tunnel in the clear toward whatever gateway the DHCP server names. The
VPN's control channel and client UI keep reporting a connected tunnel
throughout, because the tunnel itself is untouched; only the host's
routing table has traffic silently bypassing it. This is the attack
Leviathan Security Group published as TunnelVision in 2024-05
(CVE-2024-3661); MITRE's AiTM technique (T1557) is the repo's existing
mapping for DHCP-side route and server attacks (`ROGUE_DHCP`,
`ROGUE_RA`, `ARP_SPOOF` all map to it) and this rule follows the same
mapping rather than inventing a new one, because the mechanism — a LAN
protocol answer steering a victim's traffic to an attacker-chosen path
— is the same.

## Evidence that proves it

What sloth records:

- `alert` / `alert.*` JSONL under the `dhcp_opt121:<ip>:<n>:<hash>` key,
  detail listing the server and every matching route in
  `prefix/len->next_hop` form;
- the `dhcp_event` state for the affected client (not yet exported to
  JSONL — same gap `ROGUE_DHCP`'s assessment notes for the pre-existing
  fields) carries `router` and `routes[]` for whoever inspects live
  state through the `[d]` view or a debugger;
- a per-alert pcap if `--pcap-dir` is set and `pcap.min_severity` allows
  WARN; filter is the server address and port 67.

What points to a real TunnelVision rig: the server answering is on an
open, captive-portal or otherwise untrusted network; the route targets
exactly the shapes a VPN client would otherwise carry (a `/0`, or a
block the operator's own traffic is known to use); multiple clients on
the segment show the same server pushing the same route set.

What refutes it: the RFC 1918 route's next hop is the same gateway
Option 3 assigned in the same message (already excluded by the rule);
a documented VPN concentrator or corporate split-tunnel appliance is
the server, and its route set is stable across the site's whole
history rather than appearing on an unfamiliar network.

## Benign causes

- **Enterprise split-tunnel VPN gateway** routing its own address block
  back to itself — excluded by the rule's own RFC 1918 check, so this
  is a cause the rule has already priced in rather than a residual risk.
- **A segment with more than one legitimate router** (a failover pair,
  a secondary concentrator) that routes a private block through a
  router other than the primary gateway for a real operational reason.
  No baseline exists yet to tell this from an attacker (tracked as a
  further slice on issue #263).

## Assessment

WARN fits a first slice with no baseline: the `/0` and public-`/32`
shapes have no benign reading found in the material reviewed for this
filing and could reasonably be a CRIT once cross-source correlation
(an open or captive-portal network, per the issue's design) is built,
while the RFC 1918 shape alone is closer to `ROGUE_DHCP`'s
"fires on any two, with no baseline" honesty than to a confirmed
attack. No field data exists yet (reference host: null, consistent
with a site whose DHCP server sends no Option 121 at all). A responder
should (1) check whether the answering server is one the site's own
VPN or network team deployed; (2) if not, and the route is a `/0` or a
public host, treat it as the DHCP side of an active decloak attempt and
move affected clients off the network; (3) if it is an RFC 1918 route
to an unfamiliar gateway, confirm with whoever runs the segment before
treating it as hostile.

## Bibliography

1. research/cve/2024-3661.md — repo corpus document citing
   `ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK` (not independently fetched this
   session; reproduces issue #263's own citation trail).
2. RFC 3442, "The Classless Static Route Option for DHCPv4" —
   https://datatracker.ietf.org/doc/html/rfc3442 (format cross-checked
   against the existing RFC 2131/2132 citations in `src/dhcp_snoop.c`;
   not independently re-fetched this session).
3. RFC 2132 §3.5 (Router option) — same source document as above.
4. MITRE ATT&CK, Adversary-in-the-Middle (T1557) —
   https://attack.mitre.org/techniques/T1557/ (the repo's existing
   citation for `ROGUE_DHCP`, `research/mitre/T1557.md`).
5. Issue #263 filing, 2026-11-30 (CVE-2024-3661 NVD entry, Leviathan
   Security Group's TunnelVision disclosure, Sophos SA-20240610,
   Fortinet FG-IR-24-170, Red Hat's CVE page — none independently
   re-fetched this session; see research/cve/2024-3661.md for why).
