---
name: attack-map
description: Threat-to-view map — start here if you're hunting a specific threat class
type: reference
---

# Attack map

**Summary**: Cross-reference table from threat class → which sloth view (or wiki concept page) is the right entry point.

**Sources**: `docs/views/README.md`, `docs/views/alerts.md`, all per-view docs.

**Last updated**: 2026-11-08 (ADS-B emergency declarations, flag only); 2026-11-03 (GNSS receiver attacks); 2026-10-15.

---

## Network-layer attacks

| Threat | Start here |
|--------|------------|
| DGA / DNS tunnelling | [dns.md](../views/dns.md), [[alerts]] (`NXDOMAIN_BURST`) |
| TLS downgrade / weak crypto | [tls.md](../views/tls.md), [[ja3-fingerprinting]] |
| Implant / C2 fingerprint | [[ja3-fingerprinting]], [[beacon-detection]] |
| ARP spoofing / MITM | [arp.md](../views/arp.md) |
| Rogue DHCP | [dhcp.md](../views/dhcp.md) |
| Port scan | [[alerts]] (`PORT_SCAN`) |
| Credential stuffing on HTTP | [http.md](../views/http.md) |
| Threat-intel domain / IP hit | [[threat-intel]], [[alerts]] |
| Responder / LLMNR poisoning | [nbns.md](../views/nbns.md) |
| UPnP-IGD abuse / CallStranger | [ssdp.md](../views/ssdp.md) |
| NTP amplification | [ntp.md](../views/ntp.md) |
| ICMP tunnel / RA flood | [icmp.md](../views/icmp.md) |

## WiFi / 802.11 attacks

| Threat | Start here |
|--------|------------|
| Evil-twin / rogue AP | [beacons.md](../views/beacons.md), [deauth.md](../views/deauth.md), [[wifi-sigint]] |
| WPA capture / PMKID harvest | [eapol.md](../views/eapol.md), [[wifi-sigint]] |
| Deauth-driven handshake harvest | [deauth.md](../views/deauth.md) + [eapol.md](../views/eapol.md) |
| Hidden-SSID disclosure | [beacons.md](../views/beacons.md) (revealed `*` rows) |
| Probe-request PNL leakage | [probe.md](../views/probe.md), [pnl.md](../views/pnl.md) |
| MAC-randomisation deanonymisation | [[mac-randomisation]], [seqnum.md](../views/seqnum.md), [pnl.md](../views/pnl.md) |
| KARMA / mana — auto-respond to every probe | [pnl.md](../views/pnl.md), [assoc.md](../views/assoc.md) |
| Beacon flood (mdk3/4) | [beacons.md](../views/beacons.md) |

## GNSS receiver attacks (`--gps`)

| Threat | Start here |
|--------|------------|
| GPS jamming / interference | [gnss.md](../views/gnss.md), [[gnss]], [[alerts]] (`GNSS_JAMMING`) |
| GPS spoofing | [gnss.md](../views/gnss.md), [[alerts]] (`GNSS_SPOOF_SUSPECT`) |
| Receiver clock moved (host time steered by GNSS) | [[gnss]] (the clock offset), [[alerts]] (`GNSS_TIME_JUMP`) |
| Position moved implausibly | [[location]], [[alerts]] (`GNSS_POSITION_JUMP`) |
| Aircraft declaring an emergency (7500 / 7600 / 7700 or ADS-B status; flag only, may be forged) | [[adsb]], [[alerts]] (`ADSB_EMERGENCY`) |

## Triage tips

- **Bold IP across multiple [[dashboard]] panels** → start with
  [connections.md](../views/connections.md) and pivot to
  [packets.md](../views/packets.md).
- **Sustained CRIT alert** → the alert footer shows RIR + hosting-org
  enrichment; the alert key already names the IP / domain.
- **WiFi anomaly** → run the four [[wifi-sigint]] views side-by-side;
  they're designed to compose.

## Related pages

- [[alerts]] — the <!-- count:rules -->108<!-- /count --> alert kinds (<!-- count:rules-wifi -->103<!-- /count --> raised by `sloth-wifi`, <!-- count:rules-rf -->7<!-- /count --> by `sloth-rf`) and what each one keys on.
- [[threat-intel]] — the IOC list and its match semantics.
- [[ja3-fingerprinting]] — TLS-client identification primitive.
- [[beacon-detection]] — C2 periodicity detector.
- [[mac-randomisation]] — the seqnum deanonymisation primitive.
- [[wifi-sigint]] — the four 802.11 SIGINT views.
