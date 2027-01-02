# Wiki index

Sloth is an open intelligence tool for RF signals intelligence:
**Citizen Signals Intelligence (Citizen SIGINT)**. It is receive-only.
It lets a private citizen see and understand the radio spectrum around
them — Wi-Fi, Bluetooth and BLE, ADS-B, APRS, GNSS, SDR sweeps — and
the host network, flags hostile or anomalous activity aimed at the
operator's own networks, and reports findings as assessments. It
reports radios, not people. The charter is `MISSION.md`; the one-screen
map is [[what-sloth-does]].

Table of contents for the sloth wiki. Pages are concept-oriented; raw
per-view documentation lives in `../views/` and is treated as immutable
source material.

**This wiki is the complete information source for sloth.** It is
mirrored to the [GitHub wiki](https://github.com/SpaceTrucker2196/sloth/wiki)
automatically — `docs/wiki/` is the source of truth, the GitHub wiki is a
render of it (see [[wiki-maintenance]]). Edit here, never there.

## Read this first — the complete reference

The eight pages that make this a from-scratch reference to sloth and to
the Wi-Fi it watches most closely (Bluetooth, GNSS, ADS-B, APRS,
rtl_433 and the SDR sweep have their own pages under "WiFi SIGINT"
below):

- [[what-sloth-does]] — the whole tool on one screen: surfaces, views, alerts, outputs, and the line it never crosses.
- [[how-wifi-works]] — 802.11 from the radio up: bands, frames, the join sequence, security generations, roaming, MAC randomisation.
- [[monitor-mode]] — the capability that unlocks the Wi-Fi frame classes, what it gathers, its limits.
- [[where-exploits-happen]] — the 802.11 attack surface mapped to the join sequence and to each detector.
- [[wifi-sigint-techniques]] — common passive Wi-Fi SIGINT techniques, defender-side.
- [[wifi-sigint-guide]] — for the non-specialist: the radio cloud around a person — routers, phones (every iOS and Android radio emission), cars, body cameras, plate readers, Bluetooth — what a listener can infer, and the limits.
- [[cli-reference]] — every flag, argument, keybinding, env var and exit code.
- [[wifi-state-of-the-art]] — living overview of Wi-Fi tech and security research (Wi-Fi 7 / 8).

## Start here

- [[sloth]] — what sloth is, what it explicitly never does.
- [[architecture]] — code-tree layout and the seams between layers.
- [[architecture-split]] — the measured coupling between the sensor, the
  dashboard and the intelligence tables: every reference out of `web/`
  (removed at Stage 4, #235; slothweb is sloth-mesh's) and every
  intelligence table in `src/`, with #184's contract table
  C1–C10 filled in and the places the grep disagrees with it.
- [ADRs 0001–0011](adr/README.md) — the architecture decision records for
  the three-repository programme (#184), one per decision, with the gaps
  that still need an owner ruling marked in place; 0009 is the owner's
  monitor-only rule for fleet sharing (2026-11-12); 0010 splits the
  sensor into the `sloth-wifi` and `sloth-rf` daemons (#211); 0011 is
  `sloth-va`, the one helper that transmits, to the operator's own Victron
  devices.
- [[architecture-rf-split]] — the measured coupling between the Wi-Fi
  monitor and the SDR and GNSS modules (ADS-B, APRS, rtl_433, GNSS) in
  today's one process, slothweb's one-socket and one-database
  assumptions, the packaging, the slices #211–#217 and the places the
  tree and #211 disagree.
- [[contract]] — the sensor's contract artifact (`make contract`,
  #185 item 4): `libsloth-wire`, `schema.sql`, the JSONL contract, the
  palette, the alert knowledge bundle and the golden fixtures in one
  reproducible tar on `sloth`'s releases, how to verify it, and the
  decisions behind it.
- [[pack-schema]] — the intel pack manifest, file set and immutability; §6 sloth's consumer side (`intel/`, `make update-intel`, the `intel_pack` hash, #231)
  rule, v1 draft.
- [[threat-model]] — assets A1–A5, adversaries ADV-1..4, trust
  boundaries TB-1..7, and the finding → boundary map every security
  issue cites by ID.
- [[views-catalog]] — keybinding-to-view map for all <!-- count:views -->39<!-- /count --> views (`sloth-wifi`'s; `sloth-rf` is headless).
- [[dashboard]] — the seven-band composite view.

## Engines

- [[alerts]] — alert engine internals and the <!-- count:rules -->113<!-- /count --> rules, and which daemon raises which (`sloth-wifi` <!-- count:rules-wifi -->108<!-- /count --> of the kinds, `sloth-rf` <!-- count:rules-rf -->7<!-- /count -->).
- [[alert-remediation]] — how to investigate and fix every alert type, each step grounded in the research corpus; shown on slothweb's alert detail page.
- [Alert assessments](alert-assessments/README.md) — one cited research assessment per alert type (the types not yet assessed are listed on that page): what the rule checks (file:line), how its count accumulates, the evidence that proves or refutes a firing, benign causes, severity and false-positive judgements, a noise verdict against reference-host firing data, and a bibliography; the material for the alert detail page.
- [[beacon-detection]] — periodicity detector for C2 / implants.
- [[threat-intel]] — embedded IOC matcher (synthetic demo data, not a feed).
- [[retention]] — what `--db` actually deletes, and what nothing deletes.
- [[collection-cycle]] — how sloth processes data over time, cycle by cycle, and which steps are proposed.
- [[preflight]] — `sloth --preflight`: check a command line's interfaces, clock, storage, intel pack, sources, host, passive contract and expected rule statuses before a session, starting nothing; exit 0 ready, 1 warnings, 2 not ready (#247).
- [[handoff]] — `sloth --handoff DIR`: the site handoff packet (config, preflight, designations, snapshot, findings, interference, README), and `sloth --interference-report`: one section per `RF_DEGRADED`, `RTS_FLOOD` or `GNSS_JAMMING` episode; both read sloth.db read-only and withhold credential user names (#250).
- [[record-integrity]] — what sloth hashes (step 0 of #251), `--jsonl-chain N`: a hash chain over the `-o` JSONL file with `pcap_sha256` on alert records, `sloth --verify PATH` naming the first break in a chained file or an evidence directory, and the head in `--report` (#251).
- [[sensor-compromise]] — a lost or stolen sensor: what it holds and what a finder reads, the steps (tailnet, allow-lists, the distrust time, passphrases), holding less, and the `--preflight` warning for captures kept on a disk with no dm-crypt (#251).
- [[exposure-report]] — what the operator's designated site reveals to an outside observer, grouped by what it learns, each group with its rules' coverage status; a `--report` / `--report-json` section and the `exposure_summary` record (JSONL 2.11.0, #243).
- [[site-questions]] — the operator's site questions: seven defaults, each alert kind tied to the questions it answers or a reason it answers none (#244).
- [[coverage-assessment]] — which alert rules can fire in the present configuration: the per-rule input declaration and the observable / partly / blind status (#242; in the stream as `rule_status` and `coverage` since JSONL 2.8.0, and what the radios did each minute as `coverage_interval` and the `coverage_intervals` table since JSONL 2.9.0 / schema v18; each finding's quality fields, complete, latency, corroboration and source state, since JSONL 2.10.0 / schema v19, § 9).
- [[inventory]] — the approved-inventory trust anchor (#89): the only
  evil-twin trust input that does not arrive over the air, its JSON
  format, how it merges with `--my-ssid`/`--my-bssid`, and why `site`
  is configuration-only.
- [[ja3-fingerprinting]] — TLS ClientHello fingerprinting.
- [[camera-detection]] — passive IP-camera recognition (#106): the
  camera rules, their cited sources, and the device-record join behind
  the `CAMERA` row on `[g]` Devices — joined on IP or MAC only, never a
  setup SoftAP to a LAN IP; no default-credential matching.

## WiFi SIGINT

- [[wifi-sigint]] — overview of the v1.1 SIGINT view set.
- [[wifi-sigint-guide]] — plain-language guide to passive RF inference and its limits, with every radio emission of a current iPhone and Android phone (sourced, 117 references).
- [[non-ip-sensors]] — passive RF / non-IP sensor-family roadmap (#26).
- [[ble]] — the Bluetooth host source: `--bt-monitor` over the HCI monitor channel, the passive-scan procedure, what is refused and never written (#144).
- [[sweep-session]] — `--sweep LABEL --sweep-minutes N` (#249): a time-limited sweep of a room, every 2.4 and 5 GHz channel once for an equal time, and a report of every emitter heard (APs, clients, BLE) as new, known or missing against the label's accepted baseline, with the channels and bands not swept and the limits; the baseline is a snapshot v2 file; the `sweep_report` record since JSONL 2.16.0.
- [[passive-cueing]] — `--cue` (#248): a finding of six fixed 802.11 kinds holds the `--hop` scheduler 4x longer on the channel it was heard on for 120 s; at most 4 cues at once, 8 per 10 minutes and half of a radio's time; refusals feed `SENSOR_SUPPRESSED`; receive-only, refused under `--strict`; the `cue` record since JSONL 2.13.0.
- [[multi-radio-sensing]] — `--monitor-iface` repeated: up to four sensor radios feeding one set of detectors; a frame two radios hear is delivered once (identity, the 5 ms window and what it costs for control frames); the hop list dealt out so the radios sit on different channels; a radio lost mid-run; the `mon_rK_*` members of `sensor_health`.
- [[direction-finding]] — `--df-iface`: extra monitor radios that feed only a per-transmitter, per-radio signal-level table; which radio hears a transmitter loudest, by how much, and a point along a baseline; what a row of independent radios cannot say (side, range, bearing); the `wifi_df` and `df_radio` records.
- [[rf-distance]] — the RSSI distance data point: an estimate from signal strength (ITU-R P.1238 log-distance), bands and trend, announced vs assumed transmit power, calibration, and why it is not a location.
- [[antenna-fixture-rev-n]] — the three-sector passive antenna fixture (Rev N): print, assemble, mount on a 1-1/2 NPT PVC mast, foil the reflectors, validate passively with sloth, maintain; how three sectors reach a sloth that drives one monitor radio (2026-11-02).
- [[gnss]] — what the `--gps` receiver sees: satellites in view with C/N0, the DOPs, the receiver's clock against the host's; the `[#]` view, the `gnss_fix` / `gnss_sky` / `gnss_sat` records, schema v10, slothweb's GNSS tab; observation only, the detectors' hooks named (2026-11-02).
- [[adsb]] — ADS-B aircraft: `--adsb` tails the `aircraft.json` a local readsb / dump1090-fa already writes (no SDR control, no network); the aircraft table, freshness and 60 s expiry, the `adsb` sensor, `sensor_health`'s `adsb_*`, the change-only `adsb_aircraft` record with its altitude bands and position cells (#26 slice 1, 2026-11-05); the flag-only `ADSB_EMERGENCY` alert (#186, 2026-11-08).
- [[sdr-sweep]] — the SDR sweep: `sloth-sdrsweep`, a separate receive-only helper, sweeps a receiver the operator dedicated over 0.5-2000 MHz for about a minute (SoapySDR, the RSPdx-R2) and writes a max-hold waterfall and a labelled peak list; slothweb's Spectrum tab draws it isometrically and asks for a run through a path unit; why it is consistent with MISSION §2.
- [[aprs]] — APRS stations: `--aprs` tails the packet log a local Dire Wolf already writes (on the region's APRS channel, derived from the GNSS position and checked against `--aprs-freq`; no radio control, no network); the silent-decoder check; the CSV parser, the station table and its one-hour expiry, the `aprs` sensor, `sensor_health`'s `aprs_*`, the `aprs_packet` and change-only `aprs_station` records, sloth.db v13 and slothweb's APRS tab.
- [[rtl433]] — rtl_433 sub-GHz devices: `--rtl433` tails the JSON event log a local rtl_433 already writes (TPMS, weather stations, remotes, door and PIR sensors on the ISM bands; no SDR control, no network); the line parser and its allow-list, the bounded `(model, id)` device table and its eviction tally, the `rtl433` sensor, `sensor_health`'s `rtl433_*` and the change-only `rtl433_device` record.
- [[vdl2]] — VDL Mode 2 (aeronautical VHF data link): `--vdl2` tails the JSON file a local dumpvdl2 already writes (no SDR control, no network); the nested line parser with its depth and length bounds, what is kept (the AVLC link layer and the burst's radio metadata) and never read (the payload, the station name), the bounded `(address, type)` station table, the `vdl2` sensor and source row and `sensor_health`'s `vdl2_*`. The change-only `vdl2_station` record and the `vdl2_stations` table (schema v28), #301
- [[victron]] — Victron devices: `sloth-va`, a separate helper (ADR 0011, the first sloth-family component that transmits), decrypts the owner's Victron Instant Readout advertisements with the owner's keys under a passive scan and holds short scheduled GATT sessions (connect, pair with the PIN, read, disconnect) with the owner's listed devices only; the per-device support table, the secret files, the record it appends to `/var/lib/sloth-va/victron.jsonl`.
- [[location]] — where the sensor is: `--location` for a fixed sensor, `--gps` for an NMEA serial receiver or loopback gpsd; the stamp on alerts and on captures' manifests, device position samples, GeoJSON / GPX export (2026-10-27).
- [[ubertooth]] — the over-the-air Bluetooth source: `--bt-capture` reading an Ubertooth's pcap file or FIFO, the allowed and forbidden tools and flags, jam mode and DISABLE_TX firmware (#144 slice 3).
- [[mac-randomisation]] — the 802.11 seqnum deanonymisation primitive.
- [[probe-features]] — the per-burst probe-request feature record (#229 slice A1): element extractor with its cited mask list, burst aggregator, directed SSIDs as keyed digests, pair distances in one band only, the three cannot-link rules; tested and fuzzed, called by nothing, no switch and no log (2026-11-28).
- [[ssid-patterns]] — owner-defined SSID patterns (#264): the pattern language, the `--ssid-patterns` file, the `SSID_WATCH` alert and what never leaves the sensor
- [[remote-id]] — drone Remote ID decoders (#265 slice 1): Basic ID, Location and System messages from BLE service data 0xFFFA and the beacon vendor element, each field with its public source; tested, a fuzz target written, called by nothing (2026-12-01).
- [[eap-tls-reassembly]] — TLS-record reassembly across fragmented EAP-TLS/TTLS/PEAP packets (#273 week 1), plus `tls_extract_leaf_cert()` (#273 week 2) and the `src/eap_session.c` assembler that now calls both and `x509_leaf_parse()` (#273 week 2): the flight model (RFC 5216 §3.1's S/M flags), the bounded `(station, bssid)` session tables and their least-recently-fed/seen eviction, the bounds-checked walk to a leaf certificate's raw DER, and the per-session record (outer identity, decoded cert fields, SHA-256); tested, fuzzed and mutation-proven. Since #273 week 3 (2026-12-21), `src/eap_track.c` feeds the assembler from the live capture path and `eap_track_eap_session()` reads a session back out; since week 4 (2026-12-24), a new `eap_track_sessions_snapshot()` iterates every live session and `rule_eap_cert_cn_mismatch()` is the first rule to read one — `EAP_CERT_CN_MISMATCH` fires; no JSONL record or schema reads a session yet (2026-12-12, extended 2026-12-14, 2026-12-16, noted 2026-12-19 that [[eap-cert-verdict]] now compares [[eap-baseline]] against a decoded session, as its own standalone module).
- [[x509-leaf-decode]] — leaf-only X.509 certificate decode (#273 week 1, second module): a hand-rolled bounds-checked DER reader, no recursion; issuer/subject commonName, subjectAltName dNSName entries, serial number, validity dates, byte-for-byte self-signed check; tested, mutation-proven and fuzzed (the fuzzer's first run found a real "failure leaves `*out` non-zero" bug, since fixed); now called by `src/eap_session.c` (2026-12-13, extended 2026-12-16).
- [[eap-baseline]] — the `eap_baseline` SQLite store (#273 week 2, schema v27): the operator's per-SSID EAP/802.1X reference — expected leaf-cert SHA-256(es), expected SAN DNS names, an outer-identity policy, an optional BSSID allow-list — primary data outside every retention tier, same reasoning as `sites`; its write/read/delete API replaces an SSID's rows wholesale rather than merging. [[eap-cert-verdict]] now compares it against a decoded session (2026-12-19); since week 4 (2026-12-24), `rule_eap_cert_cn_mismatch()` is a real caller of `db_eap_baseline_read()`; since 2026-12-25, `rule_eap_cert_self_signed()` is the second — `sloth --preflight --learn-eap` (which would populate a row from a supervised connection) remains unbuilt (2026-12-17).
- [[eap-cert-verdict]] — the pure comparison between a decoded EAP-TLS session and its SSID's `eap_baseline` row (#273 week 2/3): `cn_mismatch` (neither subject CN nor any SAN dNSName matched, BSSID not allow-listed, only evaluated when the baseline names something to compare against) and `self_signed` (leaf is self-signed and a baseline exists at all), both fail-closed when there is no baseline or no decoded cert yet; thirteen hand-built tests, eight mutations confirmed red then reverted. Since week 4 (2026-12-24), `rule_eap_cert_cn_mismatch()` (`src/alerts/rules_eap_cert.c`) is a real caller of `cn_mismatch` and fires `ALERT_TYPE_EAP_CERT_CN_MISMATCH`; since 2026-12-25, `rule_eap_cert_self_signed()` is a real caller of `self_signed` and fires `ALERT_TYPE_EAP_CERT_SELF_SIGNED` (WARN, CRIT on `EVIL_TWIN`/`KARMA_AP` corroboration) — neither output of this module is called by nothing any longer (2026-12-19).
- [[evil-twin-reproducer]] — scapy snippets for live-testing each
  evil-twin detection layer (Phases 1-4).
- [[btm-abuse]] — 802.11v BSS-Transition forcing + `BTM_ABUSE` alert
- [[action-frames]] — the MFP-era attack surface (#76): why an SA-Query
  storm is the *symptom* of a spoofed-disassoc flood rather than an
  attack in itself, and why "robust category" is an exclusion list
  (#59): the forced roam that leaves no deauth frame behind.
- [[regulatory-table]] — the compiled-in 5 GHz channel table (#101):
  FCC 47 CFR 15.407 and ETSI EN 301 893 rows, cited, dated and heuristic;
  what `DFS_MASKING` reads its DFS set from.
- [[research-corpus]] — the machine-readable side of the cite-sources
  habit (#73): one document per source, FTS5-indexed, guarded.
- [[vendor-research]] — slothweb's "vendor research" section under the
  OUI card: one cited Markdown file per OUI holder in the
  sloth-comint `vendor-research` pack, compiled in at build time, every claim with a
  source and a confidence; the file format and the rules the build
  enforces.
- [[captive-portal]] — connectivity-check interception (#69): the
  rogue portal that answers your OS's probe, and the three
  independent signals that catch it; graded by network context and
  extended with evil-twin kit page fingerprints in #169.
- [[fragattacks]] — the Vanhoef 2021 family (#75): eight of the twelve
  CVEs shipped across seven detectors, why the A-MSDU detector as
  usually described cannot work, why the gate is per-station and
  ordered, and the `[c] FragAttacks` view (slice 5) that surfaces them
- [[tool-fingerprints]] — naming the attacker's tool from passive
  beacon characteristics (#68). Ships with an **empty** signature
  table, and explains why that is the honest state.
- [[attack-hardware-fingerprints]] — #77's stack measurements (IE-order
  hash, TBTT jitter, WPS/WSC vendor strings) and their zero-reading
  rules on `[b]`; #151's stack table (empty, capture-gated), Pineapple
  setup-AP pairing and `suspected`/`corroborated` verdict on
  `KARMA_AP`; #187 S3's probe-response latency (measured, no
  verdict); and what still waits on captures.
- [[enterprise-rogue]] — the two halves of the WPA-Enterprise problem:
  `ROGUE_RADIUS` (#31, the AP) and `PEAP_NO_SERVER_CERT` (#65,
  CVE-2023-52160, your own fleet).
- [[ipv6-ndp]] — Router Advertisement tracker + `ROGUE_RA` alert
  (mitm6 / Slaacers detection).
- [[smb-snoop]] — SMB1 detection + `SMB1_USE` alert (EternalBlue /
  lateral-movement substrate).
- [[kerberos-snoop]] — Kerberos msg-type tracking + `KERB_PREAUTH_BURST`
  alert (AD password-spray detection).
- [[ldap-snoop]] — LDAP bind / search tracking + `LDAP_SEARCH_FLOOD`
  alert (BloodHound / ldapdomaindump detection).
- [[bgp-snoop]] — BGP session tracking + `BGP_NOTIFICATION_BURST`
  alert (peering instability / hijack-precursor detection).
- [[ssh-snoop]] — SSH banner-exchange counting + `SSH_BRUTE_FORCE`
  alert (hydra / medusa / ncrack detection).
- [[rdp-snoop]] — RDP X.224 CR counting + mstshash cookie
  extraction + `RDP_BRUTE_FORCE` alert (xfreerdp-loop / NLBrute /
  Crowbar detection).
- [[snmp-snoop]] — SNMP v1/v2c BER parsing + community-string
  tracking + `SNMP_COMMUNITY_BRUTE` alert (snmpwalk wordlist /
  metasploit snmp_login detection).
- [[mqtt-snoop]] — MQTT v3/v4/v5 CONNECT + CONNACK-fail counting
  with username extraction + `MQTT_BROKER_BRUTE` alert
  (IoT-broker brute / Mirai-class scanner detection).

## UI and infrastructure

- [[ip-palette]] — colour conventions and TUI rules.
- [[platform-vtable]] — the kernel seam (`platform_ops_t`).
- [[compiler-coverage]] — the one compiler / architecture CI builds on,
  and the alignment, byte-order and integer-width assumptions the
  parsers and platform code make.
- [[version-checkin]] — periodic release checks and the safe boundary
  between version awareness and self-update.
- [[manifest-format]] — JSON schema `--check-manifest FILE` reads.
- [[release-checklist]] — cutting a release: floors, SBOM,
  `SHA256SUMS`, the manual signed tag, and what is still pending.
- [[pcap-export]] — per-alert, manual, and per-EAPOL-handshake pcap.
- [[posture-report]] — the on-exit sign-off document (`--report`,
  `--report-json`).
- [[jsonl-schema]] — wire format for `-o FILE` and `--data-socket SPEC`.
- [[data-socket-exposure]] — who can read the data socket, the
  `unix:` trust boundary, the remote-bind guard, and the three
  supported ways to reach it from another host.
- [[slothweb]] — the browser dashboard's separate server, under `web/`
  until #235 and sloth-mesh's (private) since (#102): W0 (#157) is the loopback-default bind and the allowed-peer
  list refused at accept(); M0 (#158) the page, `/api/health` and the
  `/events` stream; M1 (#159) the data-socket client, `/api/live` and
  the Overview; M2 to M5 the time series, baselines and anomalies,
  Devices, WiFi, History and the SQL box; M6 (#164) the Flows view and
  the five-minute README (sloth-mesh's `README.md`) with its troubleshooting
  table and security section; alert triage, the FRRS emitter record
  and the TACDB tab, its spec [`docs/web-frrs-spec.md`](../web-frrs-spec.md).
- [[slothweb-mcp]] — the MCP server an agent on the sensor's own
  machine uses to read slothweb and to write triage, notes and links:
  its 27 tools and the route each maps to, the per-run agent secret
  behind `via: agent`, the untrusted-data rules, and how to register
  it (an OpenClaw example).
- [[fleet]] — the owner's own sensors sharing over the tailnet (#192,
  ADR 0008): slothweb's `/api/fleet/export`, the `--peer` pull into
  slothweb.db v8 (`peer_sites`, `peer_sightings`), what never travels,
  and the cross-site inferences built on it: emitters located (I5), GNSS
  regional or local (I6), aircraft cross-checked (I7) and the identity
  findings (I2, I3, I4, I8).
- [[post-protocol]] — the sloth-ios sensor-post protocol, vendored at
  `ver=1.0`: the one-way JSONL a phone serves, slothweb's `--post`
  reader and `/api/posts` roster (#205), and which record types may
  travel to a peer (only `ble_contact`).
- [[capture-scope]] — slothweb's Monitor / Hybrid / Local switch: what
  the passive monitor radio heard, what the host's own interfaces
  carried, or both; how each record, alert, metric, interface and
  device is placed, and what a device seen both ways shows in each.
- [[deployment]] — `make install` + `make install-service` (#139): the
  shipped hardened unit, why it runs as `sloth` and not root, what each
  sandbox key costs, and `sloth-migrate-sensor` (#153), the dry-run-first,
  checksum-verified, self-rolling-back migration off a build-tree unit,
  with the owner-ruled `tcp:` to unix socket move (`--data-socket-unix`)
  and `slothweb.service` (`--with-slothweb`).
- [[sqlite-schema]] — the `--db` retained artifact: 46-table schema
  (v11), findings and their per-incident rows (`alert_incidents`, #175),
  retention tiers, MISSION §2 guardrails, query recipes.
- [[ring-buffers]] — bounded-history pattern shared by every per-protocol log file.

## Factory infrastructure

- [[mutation-testing]] — verifying the test suite itself; `make mutate` harness.
- [[replay-integration]] — `--replay`/`--ticks` and `make replay-check`: the CI gate that executes the shipped binary.
- [[docs-drift-judge]] — LLM-as-judge GitHub Action that audits
  per-view docs against their source files.

## Reference

- [[attack-map]] — threat class → entry-point view.
- [[cli-reference]] — the authoritative flag / keybinding / exit-code list.
- [personas/](../personas/README.md) — operator personas and their
  scenario suites; the inspection step for operator experience, the way
  `make test` is the inspection step for correctness.
  - [wifi-surveyor](../personas/wifi-surveyor.md) — RF site surveys and
    surveillance detection. Scored 2026-07-28.

## Source material

Raw source documents (treat as immutable):

- `../views/*.md` — per-view deep dives (24 files).
- `../views/README.md` — index of per-view docs.
- `../../CLAUDE.md` — project conventions and discipline rules.

## Maintenance

- [[wiki-maintenance]] — how the wiki is kept complete and synced to
  GitHub, and the standing duty on every agent that touches sloth.
- [log.md](log.md) — append-only record of wiki operations.
- All page names are lowercase with hyphens (e.g. `mac-randomisation.md`).
- Cross-link with `[[page-name]]` wherever a concept is referenced.
