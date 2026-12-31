---
name: what-sloth-does
description: The complete picture of sloth as a Citizen SIGINT tool — the signal domains and sensing surfaces it reads, the views, the alert rules, the outputs, and the hard lines it never crosses
type: reference
---

# What sloth does

**Summary**: sloth is an open, **receive-only** tool for RF signals
intelligence — Citizen SIGINT (`MISSION.md` §1) — for Linux, in C99.
It reads what is already on the wire and in the air (Wi-Fi, Bluetooth
and BLE, ADS-B, APRS, rtl_433, GNSS, SDR sweeps, the host network),
characterises the emitters, flags hostile or anomalous activity aimed
at the operator's own networks, and surfaces it through <!-- count:views -->39<!-- /count --> views and <!-- count:rules -->110<!-- /count --> alert rules. Since the cutover
(#216, [ADR 0010](adr/0010-wifi-rf-daemons.md)) the sensor is two
daemons: **`sloth-wifi`** (IP, 802.11, BLE and every view; `sloth` is a
symlink to it), which raises <!-- count:rules-wifi -->105<!-- /count --> of the alert kinds, and the
headless **`sloth-rf`** (ADS-B, APRS, rtl_433, Victron, the GNSS
records), which raises <!-- count:rules-rf -->7<!-- /count -->; one kind is both's. It never
injects a frame onto a network it monitors; everything else that uses
the network is opt-in and announced (`MISSION.md` §2). This page is the one-screen map of everything it does; each row links to the
page that covers it in full.

**Sources**: `MISSION.md`, `CLAUDE.md`, `src/main.c`, `include/sloth.h`,
all `docs/views/*.md`.

**Last updated**: 2026-12-31 (#301 slice 1: the VDL Mode 2 row, [[vdl2]]), 2026-11-26 (the Citizen SIGINT mission: summary, one-line version, the RF rows of the sensing table, "radios, not people" and the lawful-use pointer in the never-does list); 2026-11-23 (#242 item 4: `sloth-wifi` also raises `SENSOR_SUPPRESSED`, the sensor losing what its sources still deliver); 2026-11-15 (#216: two daemons, which binary has which views and alert kinds; the ADS-B view is gone); 2026-11-07 (the sensor-family views — BLE `[*]`, GNSS `[#]`, ADS-B `[^]` — were missing from the view groups); 2026-10-15.

---

## The one-line version

> Point sloth at a monitor-mode Wi-Fi radio, the host's interfaces and
> the decoders you already run. It tells you which radios are near you,
> what they are and how they behave, which of the alert rules' hostile
> or anomalous patterns it just saw, and how sure it is — and it writes
> none of its own traffic to do it. It describes radios, never the
> people carrying them.

## What it reads (the sensing surfaces)

| Surface | Via | What it yields |
|---------|-----|----------------|
| Interfaces / link state | rtnetlink + `/sys` | every iface, up/down, addresses |
| Sockets | INET_DIAG | TCP/UDP connections + owning PID + RTT + retransmits |
| Wi-Fi stations | nl80211 | associated STAs, signal, link state |
| ARP / neighbour | netlink | the kernel ARP table |
| Packet stream | libpcap | the L2–L7 decode chain below |
| 802.11 management | libpcap on a monitor iface | beacons, probes, auth/assoc, deauth, action frames |
| `/proc/net` | procfs | protocol counters (Stats view) |
| BLE advertisements | HCI monitor channel (`--bt-monitor`), Ubertooth capture (`--bt-capture`) | advertisers per sensor and the BLE rules ([[ble]]) |
| GNSS | gpsd or a serial NMEA receiver (`--gps`, both daemons) | the sensor's position, the sky, jamming and spoofing indicators ([[gnss]]) |
| ADS-B, APRS, rtl_433 | the decoders' output files and sockets (`sloth-rf`) | aircraft, APRS stations and packets, ISM-band devices ([[adsb]], [[aprs]], [[rtl433]]) |
| VDL Mode 2 | dumpvdl2's JSON file (`sloth-rf --vdl2`) | which aircraft and ground-station radios are on the VHF data link and how they were heard; the link layer only, never the messages ([[vdl2]]; counters only until #301 slice 2) |
| Spectrum | `sloth-sdrsweep` through SoapySDR, shown in slothweb | a 0.5–2000 MHz max-hold sweep ([[sdr-sweep]]) |

The packet thread decodes IPv4/IPv6 → TCP/UDP → DNS, TLS, HTTP, QUIC,
NTP, ICMP, and the 802.11 frame classes ([[how-wifi-works]] §2). It reads
every layer; it writes to none. See [[platform-vtable]] for the kernel
seam and [[architecture]] for the code tree.

## What it shows (<!-- count:views -->39<!-- /count --> views)

Grouped four ways. Full keybinding map: [[views-catalog]].

- **Observation** — straight from the wire/kernel: Interfaces, Connections,
  WiFi, Packets, Processes, Stats, Probe, ARP, mDNS, NBNS, DHCP, SSDP,
  Beacons, Deauth, HTTP, TLS, QUIC, DNS, NTP, ICMP, Channel.
- **Synthesis** — derived: Alerts, Devices, Dashboard, OSI stack, Twins,
  KARMA, Rogue RADIUS, FragAttacks, Research, Help.
- **WiFi SIGINT** — PNL, EAPOL, Seqnum, Assoc. See [[wifi-sigint]].
- **Sensor families** — what a receiver the operator already runs
  reports, never a radio sloth drives: BLE `[*]` ([[ble]]), GNSS `[#]`
  ([[gnss]]).

All of them are `sloth-wifi`'s. `sloth-rf` has no terminal: what it
reads (ADS-B, APRS, rtl_433, Victron, VDL Mode 2: [[adsb]], [[aprs]],
[[rtl433]], [[victron]], [[vdl2]]) is shown in [[slothweb]]. The ADS-B view `[^]` that the
one binary had until #216 is gone.

The **Dashboard** `[o]` tiles seven bands into one screen; see [[dashboard]].

## What it decides (<!-- count:rules -->110<!-- /count --> alert rules)

Which daemon decides what: `sloth-wifi` raises <!-- count:rules-wifi -->105<!-- /count --> of the kinds
(everything from the capture, the monitor radio and BLE, the host's
under-voltage, a source of its own going down, and the sensor losing
what its sources still deliver); `sloth-rf` raises
<!-- count:rules-rf -->7<!-- /count --> (the four `GNSS_*`, `ADSB_EMERGENCY`, and a source of its own
going down). The list and its numbers are one for both.

One rule per `ALERT_TYPE_*`, each with a cited basis (a CVE, CERT
advisory, MITRE technique, IEEE clause, or paper — the repo enforces the
citation, see [[research-corpus]]). Severity is LOW / WARN / CRIT, and
for the WiFi impersonation rules a **confidence %** separate from
severity. Full catalogue with triggers: [[alerts]] and
`docs/views/alerts.md`. The threat-intel matcher ships **synthetic demo
IOCs**, not a feed ([[threat-intel]]). Which attack maps to which view:
[[attack-map]] and [[where-exploits-happen]].

## What it writes (outputs, all opt-in)

| Flag | Output | Page |
|------|--------|------|
| `-o FILE` | JSONL / CEF / syslog forensic log | [[jsonl-schema]] |
| `--data-socket SPEC` | read-only live stream of the same records | [[data-socket-exposure]] |
| `--pcap-dir DIR` | per-alert packet capture | [[pcap-export]] |
| `--eapol-dir DIR` (needs `--collect-handshakes`) | captured PMKID / 4-way handshakes (hashcat 22000 + per-handshake pcap). Opt-in, off by default; swept after `--handshake-retention` days (default 7) | [[wifi-sigint]], [[pcap-export]], [[retention]] |
| `--db FILE` | bounded SQLite entity state | [[sqlite-schema]], [[retention]] |
| `--report FILE.md` / `--report-json` | posture report on exit | [[posture-report]] |
| `--snapshot-out` / `--baseline-in` | AP-inventory snapshot + diff | [[posture-report]] |

Everything sloth writes can hold captured traffic, so directories are
`0700` and files `0600`, validated not repaired. Full CLI: [[cli-reference]].

## What it never does

This is the charter, from `MISSION.md` §2, and it is load-bearing. Since
2026-10-14 it has **one absolute** and two properties that make the word
"passive" worth something:

- **No injection — ever, under any flag.** sloth never crafts and sends
  a frame onto a network it is monitoring: no deauth, no probes, no
  beacons, no ARP poisoning, no forged frames. No flag, build option or
  deployment mode turns this off.
- **Optional services may use the network.** A resolver, a scan
  trigger, the data socket, an mDNS advertisement, a local web
  interface — these transmit from the host over paths you configured,
  and none puts a frame on the monitored segment. What sloth *observes*
  it observes passively; what it *offers* it may offer like any daemon.
- **sloth never puts an interface into monitor mode.** You do that with
  `iw` first; sloth only tunes a receiver already in it (`--hop`), and
  only its own. See [[monitor-mode]].
- **Every network-using service is opt-in and announced.** None is on
  by default; `--allow-active` prints on stderr exactly what it enabled;
  `--strict` locks the active behaviours off for the run and refuses a
  routable `--data-socket`. The failure this guards against is a passive
  tool that quietly becomes active — about silence, not capability.

The one write that is neither opt-in nor announced is **promiscuous
mode**: libpcap sets it when the capture handle opens. It changes what
sloth's own NIC accepts, never what the segment carries.

The older wording — "never scans, never modifies kernel state" — was
retired because three documented opt-ins (`--hop` #22, discovery #29,
`--allow-active` #84) had already eaten it, and promiscuous mode was
never in it at all. See [[log]] 2026-10-14.

- **No mocks of real-data interfaces** in tests; the fake platform in
  `tests/fake_platform.c` is the seam.
- **No network fetch.** No threat feed, no self-update, no telemetry. A
  version check reads a locally-populated manifest ([[version-checkin]]).
- **Radios, not people** (`MISSION.md` §2 rule 6, operator 2026-11-25).
  Sloth reports a device's presence, its technical behaviour and its
  position or movement relative to the sensor. It never infers who uses
  a device, or that person's activity, purpose or routine.

The one sloth-family program that transmits is `sloth-va`, which
connects only to the operator's own listed Victron devices and is kept
out of the sensor ([ADR 0011](adr/0011-sloth-va-transmits.md)). The
terms of use — receive only, no decryption, no key recovery, clear-text
collection only, third-party identifiers minimised in anything shared,
and the local law the operator's responsibility — are `MISSION.md`
§2, "Lawful and ethical use".

The line is the product: sloth is trustworthy *because* it is passive.
An operator can run it on a sensitive segment and know it added nothing
to the air.

## Related pages

- [[how-wifi-works]] — the 802.11 ground truth underneath the WiFi views.
- [[monitor-mode]] — the capability that unlocks the WiFi frame classes.
- [[where-exploits-happen]] — the attack surface sloth watches, mapped.
- [[wifi-sigint-techniques]] — the passive analyst techniques sloth supports.
- [[cli-reference]] — every flag and argument.
- [[views-catalog]] · [[alerts]] · [[attack-map]] · [[architecture]].
