---
source_url: https://ndss-symposium.org/ndss-paper/airsnitch-demystifying-and-breaking-client-isolation-in-wi-fi-networks/
retrieved: 2026-12-23
topics: [client-isolation, port-stealing, gtk, wnm-sleep, gateway-bouncing, 802.11, wifi, airsnitch]
alert_kinds: [ALERT_TYPE_ISO_PORT_STEAL]
citation: "Mathy Vanhoef et al., \"AirSnitch: Demystifying and Breaking Client Isolation in Wi-Fi Networks\", NDSS Symposium 2026 (UC Riverside, KU Leuven)"
---
# AirSnitch — client isolation fails on every router tested

Filed against issue #277. "Client isolation" is the one control many
guest, hotel, clinic and retail Wi-Fi deployments rely on to keep one
guest from reaching another's traffic — stations associate to the same
AP/SSID but are kept from talking to each other. AirSnitch (NDSS 2026,
UC Riverside and KU Leuven) shows the control fails, by several
independent primitives, on every router the authors tested. The paper
and PDF (https://www.cs.ucr.edu/~zhiyunq/pub/ndss26_airsnitch.pdf)
were read for the primitives this filing cites: section V-B (port
stealing), IV-B.1 (GTK abuse), IV-B.2 (the Passpoint WNM-Sleep
escalation) and the uplink gateway variant also in V-B.

## Why sloth cites this

**`ISO_PORT_STEAL`** is section V-B's port-stealing primitive: an
attacker who knows the network's passphrase (ordinary client isolation
assumes every guest does, or none does) sends a frame claiming another
client's source address to a BSSID, which makes the AP re-point that
client's forwarding-table entry — its "port" — at the attacker. Framed
differently but mechanically the same primitive MacStealer
(independently disclosed, CVE-2022-47522, also cited by this filing)
names: 802.11 does not authenticate which radio is allowed to claim a
given transmit address, and ToDS, the BSSID and the transmitter address
that make the claim legible are MAC-header fields, never encrypted —
not on WPA2, not on WPA3 — so the forgery is visible to a passive
receiver with no key at all. One honest, half-duplex station associated
to one AP cannot send ToDS data to two BSSIDs of the same physical
AP/ESS inside a short window; an ordinary roam between them is
sequential (the old BSSID's stream stops before the new one starts),
never overlapping.

## What this filing does not build (tracked on #277, not this slice)

- **IV-B.1, GTK abuse.** A forged group-addressed frame whose CCMP
  packet number forks from the real AP's group stream. Needs a
  per-BSSID group-PN table this slice does not add.
- **IV-B.2, broadcast WNM-Sleep Mode Response.** A legitimate response
  is always unicast; `action_snoop.c`'s WNM branch today dispatches
  only BTM Request and would need a second case.
- **The uplink gateway-MAC-spoof variant (V-B).** Needs a learned
  gateway MAC (DHCP/ARP or `--my-gateway`) this slice does not add.
- **Gateway bouncing.** The paper's own text, and this filing's design,
  both note it is not detectable on an encrypted network at all — the
  victim IP is inside the payload — so there is nothing to build
  against it beyond the open-SSID hairpin case named in #277.
- **Sequence-number-split and RSSI-split corroboration.** The design in
  #277 states both are corroboration only ("raises confidence and does
  not fire alone"); `ISO_PORT_STEAL` fires on the timing-and-BSSID-
  relation overlap alone, which is complete without them. The two
  values are kept per station and shown in the finding's detail, not
  checked.

## What it does not say

AirSnitch's own scope is one client isolation control on one BSS; it
says nothing about which half of an overlapping pair is the attacker.
Sloth has no key and no location fix either, so `ISO_PORT_STEAL`
reports the overlap as a pattern, never an accusation against one
address — the same wording discipline #90 established for KARMA/PMKID
and that `PM_FORGE` (CVE-2022-47522's other primitive, the same CVE)
already follows for a different half-duplex contradiction.

## Related

`research/cve/2022-47522.md` — Framing Frames / MacStealer, the same
CVE this filing's port-stealing primitive is also filed under, and the
PM-bit forgery (`PM_FORGE`) and queue-release (`QUEUE_EVICT`)
detectors it already backs.
