---
name: jsonl-schema
description: Wire format for the sloth forensic stream — file (`-o FILE`) and read-only socket (`--data-socket SPEC`) emit the same records
type: reference
---

# JSONL stream — wire format

**Summary**: Sloth emits one JSON object per line to a file (`-o FILE`)
and/or a read-only stream socket (`--data-socket SPEC`). Same records,
same encoding, line-delimited by `\n`. This page is the contract
downstream consumers (SIEMs, the planned iOS dashboard, ad-hoc
scripts) code against. **Two streams since `2.0.0`** (#216,
[ADR 0010](adr/0010-wifi-rf-daemons.md)): `sloth-wifi` (alias `sloth`)
writes the capture's, the monitor radio's and BLE's records, and
`sloth-rf` writes the SDR decoders' and the GNSS records, each to its
own file and socket under the one contract version. Which record is
whose, and what a `1.x` consumer has to change, is *Versioning* §
"1.x to 2.0.0".

**Sources**: `src/jsonl.c`, `src/jsonl_core.c`, `src/jsonl_rf.c`, `src/jsonl_internal.h`, `src/exposure.c` (`exposure_summary`), `src/jsonl_chain.c` (`chain`, `jc_format()`), `src/cue_live.c` (`cue`), `src/radio_noise.c` (the noise floors), `src/sweep_report.c` (`sweep_report`), `src/netstr.c`, `src/data_socket.c`, `src/sensor_health.c`, `src/sys_status.c`, `src/dns_wire.c`.

**Last updated**: 2027-01-02 (`jsonl_version` `2.31.0`, #300: `beacon` gains `bp`, the beacon protection learned for the BSSID; no existing field changed), 2026-12-31 (`jsonl_version` `2.30.0`, #301 slice 2, [[vdl2]]: the `vdl2_station` record, sloth-rf's, one per (address, address type) the `--vdl2` file fed, change-only with the heartbeat; [[sqlite-schema]] v28; no existing field changed), 2026-12-31 (`jsonl_version` `2.29.0`, #301 slice 1, [[vdl2]]: sloth-rf's `sensor_health` gains the `vdl2_*` block, only with `--vdl2`, and `sensor` the kind `vdl2`, sloth-rf's. No station record: the table is in memory until slice 2; no existing field changed), 2026-12-31 (`jsonl_version` `2.28.0`, #301 slice 1, [[vdl2]]: `evict_vdl2` appended to `sensor_health`'s eviction breakout, the `--vdl2` AVLC station table (`src/vdl2.c`); a side effect of the stab_t table convention (#110), not the `vdl2` JSONL record itself, which stays future slice 2's; no existing field changed), 2026-12-30 (`jsonl_version` `2.27.0`, #273 week 5, [[enterprise-rogue]]: the `eap_session` record, sloth-wifi's, one per live (station, bssid) row `src/eap_track.c` holds (`src/eap_session.h`): the outer identity EAP-Response/Identity carried and the server leaf certificate's facts (SHA-256, Subject/Issuer CN, SAN dNSName list, validity window, self-signed flag) once a TLS-in-EAP flight has decoded one; change-only with the heartbeat, keyed by (bssid, sta); carries only what was observed, never a verdict — `EAP_CERT_CN_MISMATCH`, `EAP_CERT_SELF_SIGNED` and `EAP_CERT_DEFAULT` (#273 weeks 2-4) are what compares this against the operator's baseline; no existing field changed), 2026-12-28 (`jsonl_version` `2.26.0`, [[ubertooth]] § The live packet view: the `bt_packet` record, sloth-wifi's, one per packet off the `--bt-capture` stream, to the data socket only and never the `-o` file; no payload octet; no existing field changed), 2026-12-23 (`jsonl_version` `2.25.0`, #277: `evict_iso_sta` appended to `sensor_health`'s eviction breakout, the client-isolation port-stealing station table (`src/iso_port_steal.c`); no existing field changed), 2026-12-15 (`jsonl_version` `2.24.0`, #265 slice 4, [[remote-id]]: the `drone` record, sloth-wifi's, one per transmitter in the drone table, change-only with the heartbeat: what its Basic ID and Location messages claimed; the operator's position is never on it (owner ruling 2026-12-15, "Store it, never share"), only `op_seen`; no existing field changed), 2026-12-13 (`jsonl_version` `2.23.0`, owner ruling 2026-12-13 "NVML, opt-in flag": the `sys_gpu` record and `gpus` on `sys_status`, both only with `sloth-wifi --gpu`; without the flag no byte of the stream changes but the version string), 2026-12-09 (`jsonl_version` `2.22.0`, [[aprs]] § Slice 4, #254, `--aprs-agw` only: `aprs_packet` gains `tocall`, `path`, `igate`, `msg_kind` with `msg_addressee` (never the message text or id: owner ruling 2026-11-30) and the ten `wx_*` weather fields; `aprs_station` gains sticky `igate` and a running `messages` count; [[sqlite-schema]] v24; no existing field or value changed; `tests/replay/golden.jsonl` changed by the version string only, since the replay fixture carries no `--aprs-agw` traffic), 2026-12-01 (`jsonl_version` `2.21.0`, #245: `--no-preliminary` drops `alert.preliminary` and `alert_lifecycle` only; `state`, `value_period_s` and the lapse stay under it; nothing changes without the flag), 2026-12-01 (`jsonl_version` `2.20.0`, sloth-mesh#22 part A: `noise_dbm` on `df_radio`, `monitor_noise_dbm` and `mon_rK_noise_dbm` on `sensor_health`, the radio's noise floor where its driver reports one, absent otherwise; no existing field changed), 2026-11-27 (`jsonl_version` `2.19.0`, [[sqlite-schema]] v23: `evict_probe_hist` appended to `sensor_health`'s eviction breakout, the directed probes the `--db` probe history refused a key for (a new MAC, SSID and 10-minute bucket past the per-bucket cap); no existing field changed), 2026-11-25 (#249 follow-up, still `2.18.0`, unreleased, owner ruling "6 GHz sweep plan": `sweep_report`'s `bands_not_swept` names `6ghz` only when no 6 GHz channel was swept, `not_swept` can name `6:N`, `channels_planned` can be 97), 2026-11-25 (`jsonl_version` `2.18.0`, #249 follow-up, owner ruling "resolve randomised addresses", [[sweep-session]] § 3: `sweep_report` gains `client_resolved`, `client_linked`, `client_unresolved`, `ble_resolved`, `ble_unresolved`, counts only; no existing field changed), 2026-11-25 (#244 review, still `2.17.0`, unreleased: `question_status`'s `ids` are the incidents newest opened first, not in the alert snapshot's last-heard order, so a new observation of a counted finding changes nothing), 2026-11-25 (`jsonl_version` `2.17.0`, #244, [[site-questions]]: the `question_status` record, both daemons', one per site question the daemon answers, change-only with the heartbeat: the question's id, priority, text and decision, its status word (`finding`, `no_finding`, `no_finding_partly`, `not_observable`, `not_assessed`), the reason, its indicators' coverage counts, the open findings' count, kinds and incident ids; never an address, a name or a key; no existing field changed), 2026-11-25 (`jsonl_version` `2.16.0`, #249, [[sweep-session]]: the `sweep_report` record, sloth-wifi's, one at the end of a `--sweep` run: counts of new, known and missing emitters by kind, the counts-only addresses, the channels and bands not swept; counts, words and channel numbers only, never an address, SSID or name; written only under `--sweep`; no existing field changed), 2026-11-25 (#245 review ruling, still `2.15.0`, unreleased: `value_period_s` is `0` for a standing condition, which never lapses), 2026-11-25 (`jsonl_version` `2.15.0`, #245, [[alerts]] § Finding lifecycle: `alert.preliminary`, `alert_lifecycle`, `state` / `value_period_s` / `prelim_at` / `confirmed_at` / `withdraw_why` on alert records, the resolve reason `withdrawn` and the `alert.update` reason `lapsed`; none of it under `--no-preliminary`), 2026-11-27 (`jsonl_version` `2.14.0`, #255: `wifi_csa_event` and `captive_portal_event` each wrote a second `ts` key — the frame's own time, over the top of the emit time `start_obj()` already writes under that key — and slothweb's decoder flags a duplicate key and drops the record, so every line of both types was lost. The frame's own time now has its own field, `event_ts`, additive on both; `ts` keeps the emit-time meaning every other record gives it. The identity key for both records is now `event_ts`, not `ts`), 2026-11-24 (#248 review, still `2.13.0`, unreleased: `cue` gains the refusal word `share_small`, a share too short for any cue, not a limit; the `cue_*` members are written whenever `--cue` is on, zeros with no monitor interface; `cue_cued_ms` survives a re-deal; `src/cue_live.c` on the Sources line), 2026-11-24 (`jsonl_version` `2.13.0`, #248, [[passive-cueing]]: the `cue` record, one line per cue started, ended or refused, and `sensor_health`'s `cue_active`, `cue_started`, `cue_refused`, `cue_refused_limit`, `cue_cued_ms`, all written only under `--cue`; `SENSOR_SUPPRESSED` gains the key `suppressed:cue`, a value of an existing field), 2026-11-24 (#251 review, still `2.12.0`, unreleased: the `chain` record gains `n`, the run's `--jsonl-chain N`, so `--verify` can tell a crash tail from removed chain records; `pcap_sha256` read through the exporter's pinned directory, present for a bare-name `pcap_path` too; `src/jsonl_chain.c` on the Sources line; the `jsonl_version` row says `2.12.0`), 2026-11-24 (`jsonl_version` `2.12.0`, #251, [[record-integrity]]: the `chain` record, written to the `-o` file only and only with `--jsonl-chain N`, a hash chain over the file; `pcap_sha256` on `alert.*` records beside `pcap_path` under the same flag; with the flag off no byte of the stream or the file changes; no existing field changed), 2026-11-24 (#243 review, still `2.11.0`, no stream change: `evidence` names its fallback to `count`; `src/exposure.c` on the Sources line), 2026-11-24 (`jsonl_version` `2.11.0`, #243, [[exposure-report]]: the `exposure_summary` record, sloth-wifi's, one per group of what the designated site reveals, change-only with the heartbeat: the group's state word, its findings and evidence counts, the kinds found, first and last seen, and its rules' coverage counts and reasons; kinds, counts, words and times only, never an address, a name or a user name; not shared through the fleet; no existing field changed), 2026-11-23 (#246 review: `complete` not written when a cited frame has left the evidence ring and not withdrawn once `full`; `corroboration` omitted in a `--replay`, no version change: the field's omission rule, not its shape), 2026-11-23 (`jsonl_version` `2.10.0`, #246, [[coverage-assessment]] § 9: `complete`, `complete_why`, `latency_ms`, `corroboration` and `src_state` on `alert` and every `alert.*` record, each omitted while not known; the reason word `drops`; no existing field changed), 2026-11-23 (#242 item 4 review, still `2.9.0`, no stream change: the `recovered` reason row names `SENSOR_SUPPRESSED`; the `rule_status` / `coverage` kind counts and example follow the build, 96 in sloth-wifi), 2026-11-23 (#242 item 4, still `2.9.0`: the alert kind `SENSOR_SUPPRESSED` (`ty` 100, appended to `include/sloth_alerts.def`) on `alert` / `alert.*` with keys `suppressed:evict`, `suppressed:drop`, `suppressed:silent` and the `recovered` resolve reason, and the `rule_status` reason word `suppressed`. It rides the `2.9.0` bump, which is not yet released, rather than taking its own: a new value of an existing field does take a `MINOR` once a version has shipped, as `2.5.0` did for the `source_status` state `not_installed` and `1.2.0` for the resolve reason `recovered`), 2026-11-23 (#242 item 2 review, still `2.9.0`, not yet released: a channel entry beyond the 32 keeps its time in `bands` and `radio_ms`; the record's nested members and slothweb's decoder; the sampler reads the clock after the hop stage), 2026-11-23 (`jsonl_version` `2.9.0`, #242 item 2, [[coverage-assessment]]: the `coverage_interval` record, sloth-wifi's, one a minute on a fixed cadence (not change-only): the monitor radios' time and frames per channel, the radio time by band and its share, the frames by class, the capture and monitor handles' drops in the minute, and the sources up or down at its end; not written in a `--replay` run; no existing field changed), 2026-11-23 (`jsonl_version` `2.8.0`, #242, [[coverage-assessment]]: the `rule_status` and `coverage` records, which of the daemon's alert rules can fire and why not, change-only with the heartbeat; `rules_observable`, `rules_partly` and `rules_blind` on `sensor_health` before `intel_pack`, absent until first derived, outside the signature; no existing field changed), 2026-11-20 (`jsonl_version` `2.7.0`, #144, [[ubertooth]]: `btcap_crc_bad`, `btcap_crc_ok` and `btcap_crc_unchecked` appended to the `btcap_*` block of `sensor_health`, after `btcap_bredr_laps`: sloth checks the BLE CRC itself and drops an advertising packet that fails it; `btcap_crc_bad` is a new bucket of `btcap_recv`, so `btcap_drop` no longer counts those; a none/some band of `btcap_crc_bad` joins the signature; no existing field renamed), 2026-11-18 (`jsonl_version` `2.6.0`, #231: `intel_pack`, the intel-pack snapshot the build's tables came from, `{"version","hash"}`, on every `sensor_health` before `daemon`, and on `alert` and every `alert.*` record whose rule consulted one of those tables; omitted on an alert that consulted none; no existing field changed), 2026-11-18 (`jsonl_version` `2.5.0`: the `source_status` state `not_installed`, sloth-rf's decoder inputs trimmed at startup with no SDR on USB; not counted in `sources_configured`; no existing field changed), 2026-11-17 (`jsonl_version` `2.4.0`, [[direction-finding]]: `bearing_deg` and `bearing_err_deg` on `wifi_df`, `x_m` and `y_m` on `df_radio`, only with `--df-iface NAME@X,Y`), 2026-11-16 (`jsonl_version` `2.3.0`, [[multi-radio-sensing]]: `mon_extra_radios` added to `sensor_health` after the `monitor_*` health block, and with any further sensor radio `mon_dup_dropped`, `mon_dedup_evicted` and one `mon_rK_*` block per radio; each further radio a `sensor` row of kind `wifi`; no existing field changed), 2026-11-16 (`jsonl_version` `2.2.0`, [[direction-finding]]: the `wifi_df` and `df_radio` records, only with `--df-iface`), 2026-11-16 (`jsonl_version` `2.1.0`, [[victron]]: `victron_device` carries the inverter record's `ac_voltage_v`, `ac_current_a` and `ac_apparent_va`), 2026-11-15 (#216 review, no stream change: the 1.x to 2.0.0 table places the members both daemons write, the `evict_*` breakout among them, and says `evict_rtl433` stays in sloth-wifi's record at `0`), 2026-11-15 (`jsonl_version` `2.0.0`, #216, the cutover, the first MAJOR: `gnss_fix`, `gnss_sky`, `gnss_sat`, `adsb_aircraft`, `aprs_station`, `aprs_packet`, `rtl433_device` and `victron_device`, the `adsb_*`, `aprs_*`, `rtl433_*` and `victron_*` blocks of `sensor_health`, the `adsb`, `aprs`, `rtl433` and `victron` `source_status` rows, their `sensor` rows and the `GNSS_*` and `ADSB_EMERGENCY` alerts left the Wi-Fi daemon's stream for sloth-rf's; nothing was renamed and no value changed; the migration table is under Versioning), 2026-11-15 (`jsonl_version` `1.10.0`, [[victron]]: `victron_device` gains `services` (the newest GATT session's service UUIDs, only when it listed some) and `values_src` (`readout` or `gatt`, the path of the newest values), both signed; a `victron` `source_status` row in both daemons' streams (`sloth` 9 rows, sloth-rf 5); no existing field changed), 2026-11-15 (#213 review: the `beacon_recall_*` rows say they are `sloth`'s only; sloth-rf's `sys_status` omits the block), 2026-11-15 (`jsonl_version` `1.9.0`, #213: `daemon` appended to `sensor_health`, `"wifi"` from `sloth` and `"rf"` from sloth-rf, after the last block and before `db_max_mb`; outside the change-only signature; what sloth-rf's `sensor_health`, `source_status` and `sys_status` carry and leave out; this bump also carries the `victron_*` fields and `victron_device`, pending until now. No existing field changed), 2026-11-15 ([[victron]]: the change-only `victron_device` record from `--victron`, sloth-va's file; the `victron_*` block on `sensor_health` after the `rtl433_*` block and before `db_max_mb`, only with `--victron`; the `sensor` kind `victron`; the `MINOR` bump pending, see Versioning; no existing field changed), 2026-11-14 (`jsonl_version` `1.8.0`, #208 slice 1, [[rtl433]]: the change-only `rtl433_device` record, one sub-GHz device the `--rtl433` rtl_433 event log fed, keyed `(model, id)`; the `rtl433_*` block appended to `sensor_health` with a per-reason reject breakout, present only with `--rtl433`, after the `aprs_*` fields and before `db_max_mb`; `evict_rtl433` appended to the eviction breakout; the `sensor` kind `rtl433` and a `source_status` row of that name. This bump also carries #204's pending `aprs_*` fields. No existing field changed), 2026-11-13 (#204: `aprs_region`, `aprs_region_hz`, `aprs_freq_hz`, `aprs_freq_mismatch`, `aprs_silent`, `aprs_silent_after_s` and `aprs_quiet_since` appended to `sensor_health` with `--aprs`, before `db_max_mb`; the region and its channel only, never a coordinate; `aprs_region`, the mismatch and the silent flag signed; the `MINOR` bump is pending, see Versioning), 2026-11-12 (`jsonl_version` `1.7.0`: `db_max_mb` on `sensor_health`, before `jsonl_version`: sloth's `db.max_mb` in MiB, 0 unlimited, -1 with no database open; in the change-only signature; slothweb draws it as the limit on sloth.db's size), 2026-11-12 (`jsonl_version` `1.7.0`: the `twin193_*` counts appended to `sensor_health` before `jsonl_version`, #193's field data on how often a deauth flood meets a late locally administered same-SSID copy the twin-chain rule leaves unnamed; a measurement, read by no rule; outside the change-only signature), 2026-11-12 (`jsonl_version` `1.7.0`, #172's follow-up: `harvest_cluster_id` appended to `eapol`, the harvest tracker's row the message was counted in, 0 for none; `cluster_id` and `qevict` appended to `harvest_station` and `harvest_chain`, both signed; `harvest_posture` appended to `beacon`, absent until the BSSID was heard handing out the PMKID KDE in M1; no existing field changed), 2026-11-12 (`jsonl_version` `1.6.0`: `probe_lat` appended to `beacon`, #187 S3's probe-response latency per BSSID — an observation, not used in any verdict, no cited threshold; absent until measured; `beacon` has no change-only signature so it signs nothing; and `evict_probe_latency` appended to `sensor_health`), 2026-11-12 (`jsonl_version` `1.5.0`: the `karma_suspect` record's `tool` and the `KARMA_AP` detail's attribution lose the `/low` `/med` `/high` confidence word, #151's one-vocabulary mapping; a `corroborated` `hw_verdict` now arrives on a CRIT record, `suspected` still moves nothing; no field added or renamed), 2026-11-12 (`jsonl_version` `1.4.0`: `hw_verdict` and `hw_signals` on `alert` and every `alert.*` record a #151 attack-hardware verdict shaped, `KARMA_AP` only; omitted when there is none), 2026-11-12 (`jsonl_version` `1.3.0`: the `karma_suspect`, `harvest_station` and `harvest_chain` records, the evidence tables behind `KARMA_AP` / `KARMA_PROBE_FORGE` and `PMKID_HARVEST` / `HANDSHAKE_HARVEST`, change-only per row with a `gone` record when a row leaves its table; no existing record changed), 2026-11-11 (`jsonl_version` `1.2.0`: the `ownership` record, the designated SSIDs and BSSIDs and the known-device roster's count; the `beacon_recall_*` fields appended to `sys_status`, a batch written at once when the memory overflows or goes quiet; the `alert.resolve` reason `recovered`), 2026-11-11 (host status and the source inventory: the `sys_status`, `sys_sensor`, `source_status` and `receiver_hw` records, on a 60 s cadence; `jsonl_version` `1.1.0`, a MINOR bump for four added record types; no existing record changed), 2026-11-10 (#185 item 3, [ADR 0007](adr/0007-versioning.md): `jsonl_version` appended to `sensor_health` as the stream's own contract version, `1.0.0`, from `SLOTH_JSONL_VERSION`; the *Versioning* section's "no version field" replaced by the bump rule), 2026-11-09 ([[adsb]]: `beast:HOST:PORT` as `adsb_src` / `src`, readsb's address-type names as `source_type` for Beast rows, and what the `adsb_*` tallies count for a Beast stream; no field added), 2026-11-06 ([[location]]: `loc_lat`, `loc_lon`, `loc_alt_m`, `loc_src` appended to `sensor_health` while a position exists, signed on the 0.01° cell; slothweb's Radar centre), 2026-11-05 ([[aprs]]: the `aprs_packet` record, one per packet Dire Wolf decoded, the change-only `aprs_station` record, the `aprs_*` block appended to `sensor_health`, present only with `--aprs`, and the `sensor` kind `aprs`), 2026-11-05 (#26 slice 1, [[adsb]]: the change-only `adsb_aircraft` record, and the `adsb_*` block appended to `sensor_health`, present only with `--adsb`), 2026-11-03 (#173: the MGMT_FUZZ lifecycle example carries the banded detail), 2026-11-03 (#180: `evict_frag_ap_ident` appended to the `sensor_health` breakout — the FragAttacks per-BSSID AP-identity table), 2026-11-02 ([[gnss]]: the change-only `gnss_fix`, `gnss_sky` and `gnss_sat` records, and `gnss_sats_in_view`, `gnss_sats_used`, `gnss_cn0_mean`, `gnss_time_offset_ms`, `gnss_jam` appended to `sensor_health` with a `--gps` reader; on review, the used count signed as a band, the offset band with hysteresis, `jam` sticky across the TPVs gpsd omits it from, `el` / `az` absent rather than -1, and a set satellite inferred from its heartbeat lapsing), 2026-10-27 ([[location]]: the `loc` object on `alert` and every `alert.*` record of a stamped incident; the `gps_*` block in `sensor_health`, present only with `--location` or `--gps`), 2026-10-26 (`capture_linktype` and `monitor_only` in `sensor_health`, for slothweb's capture scope), 2026-10-26 (RSSI distance data point: `est_dist_m`, `est_dist_band`, `est_dist_trend`, `est_ptx_source` on `beacon`, `probe_client`, `assoc`, `device` and `ble_device`, present only with an estimate; `ble_device` signs the band only, never metres or the trend), 2026-10-26 (#170: incidents versus `--db` findings stated under *Incident lifecycle*; no record changed), 2026-10-26 (#166: `pcap_retain_days`, `pcap_swept`, `pcap_sweep_errors` in `sensor_health`, present only with `--pcap-dir`), 2026-10-23 (#156: the three banded `ble_rot_*` `sensor_health` fields, present only with `--ble-rotation-hints`; review round: bands replace exact counts, no signature edge), 2026-10-23 (#148: `alert.resolve` reasons `displaced`
and `drained`; the `beacon-overflow` `BEACONING` finding; IPv4-mapped
beaconing peers keyed as IPv4), 2026-10-23 (#165 audit: a PTR `answer`
is whole up to 63 bytes, for a PTR question only; a target that would
be cut, the root name, the text `NXDOMAIN` or one not filling its RDATA
is skipped), 2026-10-23 (#165: `dns.answer` on a PTR response now
carries the PTR record's decoded target name instead of staying empty;
`qname` is unchanged — still the reverse `in-addr.arpa` / `ip6.arpa`
name), 2026-10-23 (multi-report BLE events decoded: `ble_multi_report_rejected` kept at 0, `ble_adv_reports` / `ble_ext_adv_reports` / `ble_ext_adv_undecoded` count events, `ble_ext_adv_fragments` per report; `primary_phy` / `secondary_phy` value 4; `ext_adv` no longer signed on its own), 2026-10-22 (0x0D slice: `ble_ext_adv_reports`, `ble_ext_adv_fragments`, `ble_ext_adv_partial`, `ble_ext_trains_evicted` in `sensor_health`, `ble_ext_adv_undecoded` narrowed; `ble_device` gained `ext_adv`, `primary_phy`, `secondary_phy`, `adv_sid`, `addr_type` 255, `EXT_*` PDU names); 2026-10-21 (#144 slice 4: `ble_device` and `ble_alert` records, change-only; `evict_ble_flood`; #144 slice 3: the Ubertooth stream block `btcap_*` appended to `sensor_health`; `evict_bredr_lap`; `ble_device` keyed by sensor too; #144 slice 2: the Bluetooth host block appended to `sensor_health` after `libs` — `btmon_*` stream health, `ble_*` decode counters, scan mode / filter policy, own-transmission recency; `evict_ble_device`; #155: `device` gained `cam_score`, `cam_evidence`, `cam_vetoes`, `cam_conflict`, `dhcp_prl`, `dhcp_vci`, `device_class` `"not-camera"`; `evict_lan_role` appended to the `sensor_health` breakout); 2026-10-20 (#106 slice B: `evict_rtsp_exchange` / `evict_rtsp_stream` appended to the `sensor_health` breakout); 2026-10-20 (#92 slice 3: `storage_pcap_failures` / `storage_eapol_failures` also count hashed-manifest failures; the manifest is its own JSONL file, not this stream); 2026-10-20 (#92 slices 1+2: `pcap_path` / `pcap_write_failures` on evidence-citing alerts; review: `-N` suffix on a name an earlier run used); 2026-10-19 (#143: `evict_deauth_obs`, `evict_deauth_victim`; #110: eleven more `evict_*` fields — fragattack and the last hand-written keyed tables; #132: `packet.info` fragment / length labels; `ip_truncated` and `ip_fragment` measured)., #131, #129, #138, #85, #90, #91

---

Not on this stream: the hashed evidence manifest
(`sloth-manifest-*.jsonl`, #92 slice 3) is also JSON Lines but is a
separate file per output directory with its own fields — see
[[pcap-export]] §5.

## Transports

| Transport       | Configured by                        | Use |
|-----------------|--------------------------------------|-----|
| File (append)   | `-o /var/log/sloth.jsonl`            | log forwarder pulls / `tail -f` |
| UNIX-domain     | `--data-socket unix:/run/sloth/sloth.sock` | **recommended**, and what bare `--data-socket` means (#136) — local consumer on the same host. Created `0600`, so the kernel's peer-credential check is the authentication |
| TCP (loopback)  | `--data-socket tcp:127.0.0.1:8765`   | explicit only (not the default since #136); any local user on the host |
| TCP (routable)  | `--data-socket tcp:HOST:PORT --data-socket-allow-remote` | opt-in only — refused without the flag, since the stream has no auth and no TLS. Prefer a tunnel; see [[data-socket-exposure]] |

Both `-o` and `--data-socket` can be set at the same time. Each record
is broadcast to every active sink — same line, same encoding.

**`-o FILE` is private (#87).** The stream carries cleartext-credential
alerts, probe lists and device MACs. The file is opened append-only and
created **0600** regardless of umask. If it already exists it must be a
regular file owned by sloth's effective uid, with no group/other
permission bits and a single link; a symlink at the path is refused.
sloth does not `chmod` it — a `0640` log from an older run is refused at
startup (`sloth: could not open jsonl output …: mode 0640 is
group/other accessible — refusing`). Make it private or pick a new
path. Devices and FIFOs (`/dev/stdout`, a named pipe) are not accepted;
use `--data-socket` for a live consumer. A record that fails to reach
the file (full disk) is counted and the first failure is printed to
stderr; writing continues.

**Read-only on the socket.** Sloth never reads from a connected
client. The protocol is one-way; there is no handshake, no auth, no
verbs. Access control is the caller's job (bind address, file
permissions on the UNIX socket, Tailscale ACLs).

**Delivery: whole records or none (#93).** The socket writer never
blocks sloth. Each client has its own queue of *complete* encoded
records (payload + `\n`, up to 512 KiB of unsent bytes on top of the
kernel send buffer), written from a saved byte offset. A record that
has started going out is always finished before the next one starts,
so a slow client receives late records, not glued or truncated ones.
When that client falls far enough behind:

| Condition | What sloth does | What the consumer sees |
|-----------|-----------------|------------------------|
| queue would exceed 512 KiB | drops the **incoming** record whole and counts it; a record already on the wire is never dropped | a `socket_gap` record before the next record it does receive (below) |
| no byte accepted for 30 s while bytes are queued | closes the connection | EOF, possibly after an unterminated fragment |
| `send()` error other than `EAGAIN`/`EINTR`, or `0` | closes the connection | EOF, possibly after an unterminated fragment |

The 30 s stall timer restarts on every byte the kernel takes, so a
client that is slow but draining stays connected (and sees gaps); only
one that has stopped reading is cut. It exists because a peer that
stops reading can hold a TCP window shut indefinitely without ever
producing `EPIPE`. Idle clients — nothing queued — are never timed out.

**Detecting loss.** A per-client sequence number counts every record
offered to that connection, delivered or dropped. It is carried by the
socket-only [`socket_gap`](#socket_gap-socket-only) record, which sloth
queues directly ahead of the first record delivered after a drop. For
every marker, *records received on this connection before it* +
*sum of `dropped` over all markers so far* = its `seq`. A connection
that never overflows never sees a marker, so the record types it
receives are unchanged by #93. The process-wide count is
`data_socket_dropped_total()`.

Reconnect to resume after a disconnect: a new connection starts on a
record boundary with `seq` 0, and gets a fresh baseline of snapshot
rows (#47). Records emitted while disconnected are gone — pair the
socket with `-o FILE` if you need them.

**Framing.** Newline-delimited JSON (NDJSON / JSONL). Every line is
one complete JSON object terminated by exactly one `\n`. There is no
record separator beyond the newline; consumers split on `\n` and
parse each line. Bytes after the last `\n` when the socket reaches EOF
are the head of a record sloth could not finish — discard them, never
parse them as a record.

## Output format

`--out-format FORMAT` selects the line encoding for both `-o` and
`--data-socket`. The internal record builder always produces JSONL;
non-JSONL formats are a transform applied at the single emit point.

| Format   | Use when |
|----------|----------|
| `jsonl`  | default. Native; consumers parse with any JSON lib |
| `cef`    | ArcSight / Micro Focus SIEMs that natively ingest CEF — single-line per record, severity mapped 0-10 |
| `syslog` | RFC 5424 syslog (forward via local syslogd / rsyslog / journald to most SIEMs). Original JSON is preserved as the MSG field for fidelity |

**`cef`** layout:

```
CEF:0|sloth-net|sloth|1|<type>|<type>|<sev>|key=val key=val …
```

- Fixed vendor/product/version cells.
- `SignatureID` and `Name` both carry the record `type` (`dns`,
  `alert`, `beacon`, …) — most ingest pipelines key on either.
- Severity 0-10 derived from the alert `sev` field for alert records
  (0=LOW→3, 1=WARN→6, 2=CRIT→9); other record types use the default
  severity 3.
- Extensions follow CEF escaping (`=` → `\=`, `\` → `\\`,
  newlines/tabs replaced with space).
- Nested arrays/objects (e.g. beacon's `neighbors`) are stringified
  as their raw JSON syntax in the extension value — preserves the
  structure for downstream parsing without inventing a CEF list
  encoding.

**`syslog`** layout (RFC 5424):

```
<134>1 <RFC3339 ts> <hostname> sloth <pid> <type> [sloth@32473 k="v" …] <original JSON line>
```

- PRI = 134 (local0.info).
- Hostname comes from `gethostname()`; spaces replaced with `-` to
  keep the header well-formed.
- MSGID = record type.
- Structured-data uses the private enterprise number `32473` (the
  IANA-allocated example PEN) under SD-ID `sloth@32473`. Replace
  with your own allocation if you need cross-organisation
  parseability.
- The MSG part is the original JSONL line so a parser that knows
  about sloth can recover full fidelity (nested arrays and all).
  SD-PARAM values intentionally exclude nested arrays/objects —
  RFC 5424 forbids them inside SD-PARAM, and the MSG preserves them.

## Common envelope

Every record has:

| Field | Type   | Notes |
|-------|--------|-------|
| `type` | string | record class (`dns`, `tls`, `quic`, `http`, `ntp`, `icmp`, `alert`, and the `alert.preliminary` / `alert.create` / `alert.update` / `alert.escalate` / `alert.resolve` lifecycle family added in #98) |
| `ts`   | int    | Unix timestamp in seconds. Per-record meaning: observation time for protocol logs, last-evaluated time for alerts, transition time for alert lifecycle events |

String fields are JSON-escaped per RFC 8259 and are **always valid
UTF-8** (#138). The writer decodes each value as UTF-8 (RFC 3629) and:

- escapes `"` and `\`, and uses the `\n` / `\r` / `\t` shorthand;
- writes every other code point below U+0020 as `\u00XX`;
- writes DEL and the C1 range, U+007F..U+009F, as `\u007f`..`\u009f` —
  legal raw in JSON, but U+009B is CSI to a terminal tailing the log;
- writes U+2028 / U+2029 as `\u2028` / `\u2029` (JavaScript line ends);
- replaces each octet that does not start a well-formed UTF-8 sequence
  with `\ufffd`.

A value that was valid UTF-8 parses to exactly the same string as
before; only input that was not valid UTF-8 changes, and that input used
to make the whole line invalid JSON text. Name-class fields (`ssid`,
`qname`, SNI `host`, HTTP `host` / `user_agent`, DHCP `hostname`, NBNS
and mDNS names) additionally have C0 and DEL mapped to `?` when they
are stored, so such a byte never reaches the log at all; octets above
0x7f in an SSID are kept as received and appear here as `\ufffd` when
they are not UTF-8.

## Record types

### `dns`

```json
{"type":"dns","ts":1700000000,"src":"192.168.1.5","qname":"example.com","qtype":"A","answer":"93.184.216.34","is_resp":1}
```

| Field    | Type   | Meaning |
|----------|--------|---------|
| `src`    | string | source IP (the host that issued the query / received the response) |
| `qname`  | string | queried name |
| `qtype`  | string | `A` / `AAAA` / `PTR` / `MX` / `NS` / `CNAME` / `TXT` / `SRV` |
| `answer` | string | first A/AAAA answer, or for a `PTR` question the first PTR record's target name (whole, at most 63 bytes — a target that would be cut, the root name, the text `NXDOMAIN`, or one not exactly filling its RDATA is skipped), or `NXDOMAIN`, or empty if Q-only |
| `is_resp`| int    | 1 for response, 0 for query |

### `tls`

```json
{"type":"tls","ts":1700000001,"src":"10.0.0.5","dst":"93.184.216.34","host":"example.com","ver":"TLS 1.3","ja3":"deadbeefcafef00d00112233445566ff"}
```

| Field  | Type   | Meaning |
|--------|--------|---------|
| `src`  | string | client IP |
| `dst`  | string | server IP |
| `host` | string | SNI hostname (empty if not present) |
| `ver`  | string | `TLS 1.3` / `TLS 1.2` / `TLS 1.1` / `TLS 1.0` / unknown |
| `ja3`  | string | 32-char hex JA3 fingerprint (see [[ja3-fingerprinting]]) |
| `ja4`  | string | 36-char JA4 client fingerprint (FoxIO spec); survives extension reordering that breaks JA3. Omitted when not computed. |

### `quic`

```json
{"type":"quic","ts":1700000002,"src":"10.0.0.5","dst":"1.1.1.1","host":"cloudflare.com","ver":"v1"}
```

| Field  | Type   | Meaning |
|--------|--------|---------|
| `src`  | string | client IP |
| `dst`  | string | server IP |
| `host` | string | resolved hostname (from DNS cache) |
| `ver`  | string | QUIC version string |

### `http`

```json
{"type":"http","ts":1700000003,"src":"10.0.0.5","host":"example.com","method":"GET","path":"/index.html","ja4h":"ge11nn020000_8daaf6152771_000000000000_000000000000"}
```

| Field    | Type   | Meaning |
|----------|--------|---------|
| `src`    | string | client IP |
| `host`   | string | `Host:` header value, port stripped |
| `method` | string | `GET` / `POST` / … |
| `path`   | string | request URI |
| `ja4h`   | string | 49-char JA4H client fingerprint (FoxIO spec). Omitted when not computed. See [`http`](../views/http.md) for the section breakdown. |

**Response records (#71).** The same record type carries responses,
distinguished by the presence of `status`. `host` and `path` are the
*request's*, filled in by pairing — absent when the response could not
be confidently paired.

| Field | Type | Meaning |
|-------|------|---------|
| `status` | int | HTTP status code |
| `content_length` | int | the declared length, or `-1` when the header was absent |
| `chunked` | int | 1 = `Transfer-Encoding: chunked`, which sloth does **not** decode |
| `body_complete` | int | **key on this before comparing bytes.** 1 = the whole declared body was captured; 0 = a prefix, or none |
| `body_len` | int | bytes actually captured, bounded at 512 |

`body_complete` is the field that matters. sloth does not reassemble
TCP, so a body larger than the segment carrying its status line arrives
short. **"Different" and "incomplete" are different answers**, and a
partial body that happens to differ from an expected value is not
evidence of anything. A consumer doing a byte-exact comparison must
compare only when `body_complete` is 1 and treat 0 as "don't know".

The body itself is not emitted: it can be page content of any kind, and
the forensic value is in the status and the completeness.

### `ntp`

```json
{"type":"ntp","ts":1700000004,"src":"10.0.0.1","dst":"192.168.1.5","mode":"server","version":4,"stratum":1,"ref":"GPS"}
```

`version` and `stratum` are integers.

### `icmp`

```json
{"type":"icmp","ts":1700000005,"src":"192.168.1.5","dst":"8.8.8.8","desc":"Echo Req","ty":8,"code":0,"seq":42,"plen":56,"v6":0}
```

`ty`, `code`, `seq`, `plen`, `v6` are integers (`v6=1` for ICMPv6).
`plen` is the payload length in bytes past the 8-byte ICMP header — the
signal the `ICMP_TUNNEL` rule keys on (added #40; older records omit it).

### `alert`

```json
{"type":"alert","ts":1700000006,"title":"THREAT_DOMAIN","detail":"192.168.1.5 queried malware.testing.com (IOC ...)","key":"threat-d:malware.testing.com","sev":2,"ty":3,"count":1}
```

| Field   | Type   | Meaning |
|---------|--------|---------|
| `title` | string | rule name (see [[alerts]]) |
| `detail`| string | one-line human-readable detail |
| `key`   | string | dedup key (`type:identifier`). Opaque for joining — use `incident_id`. Rules with a remote-chosen component build it with the typed builder since #112, which changed those rules' key text; shapes in [[alerts]] → *Dedup key shapes* |
| `sev`   | int    | severity: **0=LOW (yellow), 1=WARN (orange), 2=CRIT (red)**. See [[alerts]] for the tier semantics. |
| `ty`    | int    | `alert_type_t` enum value (stable: rows of `include/sloth_alerts.def` are only ever appended) |
| `count` | int    | **rule evaluations** under this dedup key — see the note below. Always `1` on this record, which is emitted only when the key is new |
| `technique` | string | MITRE ATT&CK technique ID (e.g. `T1110.001`). **Omitted whenever the kind has no external basis to cite**, which is not one kind but a set — `NO_MONITOR_MODE`, `OPEN_SETUP_AP`, `CAM_WS_DISCOVERY`, `SURV_CLOUD_SNI`, `SURV_DNS`, `TPC_ABSENT_HIGH_BAND`, `COUNTRY_ABSENT` and `DFS_MASKING` among them. `src/jsonl.c` drops the field whenever `alert_technique()` is empty, so a consumer must treat a missing `technique` as "this finding is a posture or a presence, not an adversary action" rather than as a bug or an omission. The authoritative list is the exemption set in `tests/test_research_corpus.c`, which fails if a kind is added to it without a citing document. This row named only `NO_MONITOR_MODE` from #80 until 2026-10-13. |
| `confidence` | int | additive, #89 — how likely the finding is to be **true**, in percent (5..95). A separate axis from `sev`, which is how **bad** it would be if true. **Omitted** when the rule reported none: most rules assert a condition they observed directly and have nothing to qualify, and a literal `0` would read as "certainly false". Emitted today by the `EVIL_TWIN` family (#89), `KARMA_AP` (#90) and `MY_NET_RECON` (#94) |
| `inventory` | string | additive, #89 slice 2 — 16 hex chars, the content hash of the approved inventory this finding consulted (`--inventory`, see [[inventory]]). **Omitted** when the rule consulted none; stamping every record would assert the anchor backed findings it never touched. Present on the `EVIL_TWIN` family when an inventory is loaded |
| `intel_pack` | object | additive, JSONL 2.6.0 (#231, #184 C6) — `{"version": "<pack_version>", "hash": "<64 hex>"}`, the intelligence-pack snapshot the tables this finding consulted were generated from: `version` is intel/LOCK's pack version, `hash` the SHA-256 over the seven pack manifests sloth consumes (six until #225) ([[pack-schema]] § sloth's consumer side says how to recompute it from the files). **Omitted** when the rule consulted none of those tables, for `inventory`'s reason. Present on `EVIL_TWIN`, `EVIL_TWIN_PROXIMITY` and `KARMA_AP` (the attacker-OUI and tool-signature tables), `CAM_SETUP_SSID`, `CAM_MDNS_SERVICE`, `CAM_SSDP_DEVICE` and `CAM_SETUP_OUI` (the camera-vendor tables), `SURV_CLOUD_SNI` and `SURV_DNS` (the surveillance endpoints), `BLE_WATCHLIST`, and `BLE_HID_UNEXPECTED` in its OUI form only (its address-rotation form reads no table). Not yet on `DGA_DOMAIN`, which reads the `domain-ngrams` table since #225: that is a stream change of its own |
| `ap_class` | string | additive, #89 slice 3 — what kind of AP a *paired* finding is about: `impostor` (over-the-air impersonator), `neighbor` (outside the operator's declared estate), `declared` (both halves in the approved inventory). **Omitted** when nothing established a class, and on every rule that is not about an AP pair. Emitted today by the `EVIL_TWIN` family |
| `wired_attachment` | string | additive, #89 slice 3 — `yes` or `no`, whether the accused AP is attached to the wired network. **Omitted when not established, which is always today**: nothing in-tree can see the wire. See the note below — absence is *not* a negative answer |
| `signature_id` | string | additive, #90 — stable id of the tool-signature row that shaped this finding (e.g. `esp32-marauder-01`, see [[tool-fingerprints]]). Never reused or renamed, so an archive can join on it. **All four `signature_*` / `validated` fields are omitted when no row matched**, and on every rule that does not consult the signature table. Emitted today by `KARMA_AP` only |
| `signature_version` | string | additive, #90 — which revision of that row's values the finding was matched against. A capture-backed row names its capture; an UNVERIFIED row has no firmware version to name and carries `research-<date>` (the date of the research its values came from), so it is never mistaken for one |
| `validated` | bool | additive, #90 — `true` only when the row is backed by a capture of the tool; `false` otherwise, which is **every row shipped today**. A JSON boolean, unlike the 0/1 ints elsewhere in this schema: it is the one field a consumer must not read past. Present whenever `signature_id` is |
| `signature_evidence` | string | additive, #90 — the row's provenance note, verbatim. Starts with `UNVERIFIED` exactly when `validated` is `false` (a test enforces the agreement in source) |
| `hw_verdict` | string | additive, #151 — the attack-hardware verdict tier: `suspected-<device>` or `corroborated-<device>` (`pineapple-mk7`, `esp32-marauder`, ...; never `identified-` or `CONFIRMED_`, plan #145 ruling 2). **Both `hw_*` fields are omitted when there is no verdict.** `corroborated` needs two independent signal classes, one of them capture-backed, and no dissent; no shipped input is capture-backed, so every verdict today reads `suspected-`. It never moves `confidence`; since 2026-11-12 (#151, owner decision) a `corroborated-` verdict makes `KARMA_AP` CRIT (`sev` 2), and `suspected-` moves nothing. Emitted by `KARMA_AP` only. See [[attack-hardware-fingerprints]] |
| `hw_signals` | string | additive, #151 — the signal classes behind `hw_verdict`, `+`-joined in a fixed order: `tool` (a tool-signature row), `stack` (a known-stack IE-order row), `pair` (a Pineapple setup AP beside the lure), `oui` (a Hak5 OUI, not counted when the tool row already pins it). Present whenever `hw_verdict` is |
| `evidence_count` | int | additive, #92 — how many evidence-ring frame IDs this incident cites, below. **Omitted** when the rule cited none. Populated by the no-IP wireless rules whose triggering frames are monitor frames (#92 slice 4; [[pcap-export]] § Which alerts cite frames is the list, and says what each rule cites) — because a frame with no IP has no flow to export on, so the ring's own frames are the only path from the alert back to the bytes that caused it |
| `evidence_id_0` .. `evidence_id_7` | int | additive, #92 — the cited frames' evidence-ring IDs, oldest first, present for `0 .. evidence_count-1` only. Opaque and **not** the same thing as this record's own `event_id` below — look one up with the evidence-ring retrieval path, never by assuming it is a byte offset or a packet count. Refreshed on every evaluation: a long-running incident cites the IDs still resolvable in the ring, not the first ones it opened with, which the ring may since have evicted |
| `complete` | string | additive, JSONL 2.10.0 (#246, [[coverage-assessment]] § 9) — `full` or `partial`: whether the sensor watched the whole of this finding's evidence. **Omitted when not assessed**: a `--replay` run, before the first status sample, a rule the assessment calls blind for anything but its source being down, or a cited frame gone from the evidence ring (the window is not known). Once written, `full` is not withdrawn by a later evaluation that cannot judge. Evidence about the observation only; it never moves when a rule fires, its `sev`, `key`, `title` or `detail`. Once `partial`, an incident stays `partial` with its first word |
| `complete_why` | string | additive, JSONL 2.10.0 (#246) — present only beside `partial`: `source_down`, `source_stale`, `suppressed` (`SENSOR_SUPPRESSED` open on the evidence), `drops` (the monitor handle dropped frames inside the window the cited frames span) or `hop` (a hopping radio was away from a cited frame's channel for part of that window, more than 100 ms; for a finding that cites no frame, its rule reads `partly`, `hop`), in that order of precedence. The `rule_status` reason words, `drops` appended |
| `latency_ms` | int | additive, JSONL 2.10.0 (#246) — ms from the oldest cited frame's capture time to the moment the incident opened. Taken once, as it opens. **Omitted** for a finding one of whose cited frames the evidence ring no longer holds and in an unassessed run; never `0` for unknown. The cited frames are the newest the rule kept, so this is a lower bound on how long the evidence took to become a finding |
| `corroboration` | int | additive, JSONL 2.10.0 (#246) — how many monitor radios ([[multi-radio-sensing]]) delivered a frame this incident cited, over its life. A radio whose copy lost the cross-radio de-duplication did not deliver it and is not counted, so this is a lower bound on the radios that heard the evidence. **Omitted** when no cited frame is held, and in a `--replay` (a replayed frame's radio is not one of this sensor's). `1` on a one-radio sensor. A second site, through the mesh, is not counted |
| `src_state` | string | additive, JSONL 2.10.0 (#246) — `ok`, `stale` or `down`: the rule's input source ([[coverage-assessment]] § 1) at this evaluation, the `sensor_health` word. **Omitted when not assessed** |
| `state` | string | additive, JSONL 2.15.0 (#245, [[alerts]] § Finding lifecycle) — the finding's lifecycle state: `preliminary` (first evidence only, not evaluated; only on `alert.preliminary` and while the incident is preliminary), `confirmed`, `withdrawn` (a preliminary that was not confirmed; only on its `alert.resolve`) or `lapsed` (no new observation for the kind's value period; the incident is still open). On `alert` and every `alert.*` record. Present under `--no-preliminary` too since JSONL 2.21.0 (absent there before, with the three fields below): the flag drops preliminaries only, so no incident is then `preliminary` or `withdrawn` |
| `value_period_s` | int | additive, JSONL 2.15.0 (#245) — the kind's value period in seconds (`include/sloth_alert_value.def`, 300 by default, `--value-period KIND=SECS`): a confirmed finding with no new observation for this long is `lapsed`; `0` for a standing condition (sloth's own state, or an 802.11 kind of SHAPE `STATE`), which never lapses (owner ruling 2026-11-25) |
| `prelim_at`, `confirmed_at` | int | additive, JSONL 2.15.0 (#245) — wall clock when the incident opened as preliminary and when it was confirmed. Present only on an incident that began preliminary (`confirmed_at` once it is confirmed); an incident that opened confirmed carries neither |
| `withdraw_why` | string | additive, JSONL 2.15.0 (#245) — beside `withdrawn` only: `unconfirmed` (the kind's window, counted from the newest first evidence, passed without its threshold being met) or `evidence_aged` (the rule stopped reporting the first evidence first) |
| `incident_id` | string | additive, #98 — 16 hex chars identifying the incident this record opens. Join key into the `alert.*` lifecycle records below |
| `loc` | object | additive, 2026-10-27 — where the sensor was as the incident opened ([[location]]): `{"lat":51.5007400,"lon":-0.1246900[,"alt_m":11.6][,"acc_m":4.5],"src":"gps","ts":1800000000}`. `lat`/`lon` WGS84 decimal degrees to 7 places, `alt_m` metres above mean sea level, `acc_m` an **estimate** of horizontal error (HDOP x 5 m, or gpsd's `eph`) omitted when the source gave none, `src` `"gps"` (a fix no older than `gps.max_fix_age_s`, `ts` the wall-clock time sloth received the sentence or object carrying the position, not the receiver's UTC) or `"fixed"` (`--location`, `ts` the stamp time). Stamped once, when the incident opens, never refreshed. **Omitted entirely** when nothing was known — never `0,0`. The only nested object on this record; written without `%f`, so a decimal-comma locale cannot reach it |

`ts` for alerts is the `last_seen` time of the dedup key, not the
first observation.

**`sev` and `confidence` are two axes, not one scale** (#89). Severity
is the consequence if the finding is real; confidence is the likelihood
that it is. A CRIT at 20 % and a WARN at 25 % are both meaningful and
neither dominates the other — an operator triaging needs the pair.
Collapsing them is what let an uncorroborated same-SSID RF coincidence
page at the same volume as an observed attack. Rules that infer from
circumstantial evidence report both; rules that assert what they
directly saw omit `confidence` entirely.

**`inventory` makes a finding reproducible** (#89 slice 2). The approved
inventory is the one evil-twin trust input that does not arrive over the
air, so a record that was shaped by it has to say *which* file that was.
The hash is over the file's bytes, which means a whitespace-only edit is
a different inventory — the question the field answers is "which file
did sloth read", not "were the semantics equivalent". The human-readable
`version` string inside the file cannot serve as this identity, because
nothing stops two files from both claiming `2026-09-24.1`; it is printed
at startup beside the hash and is a label only. Full semantics:
[[inventory]].

**`ap_class` and `wired_attachment` are two axes with different
evidence requirements** (#89 slice 3), and a consumer must not collapse
them. `ap_class` is decidable from RF plus the approved inventory:
impersonation is an over-the-air behaviour, so RF can evidence it.
Wired attachment is not decidable from RF at all — a Pineapple on an
LTE uplink and a rogue bridged onto the access VLAN emit
indistinguishable beacons — so it gets its own field, and no rule in
`src/alerts/` can set it. The only writer is a correlator registered
through `src/wired_attach.h` (a switch CAM reader, a controller export,
a DHCP correlator), and nothing in-tree registers one yet.

**A missing `wired_attachment` means "not established", never "not
attached".** A consumer that renders absence as "off the wire" is
asserting a negative sloth never checked; render it as unknown. The
`EVIL_TWIN` detail string carries a literal `wired=?` for the same
reason — a human reading "impostor" with no attachment field will fill
the gap themselves, usually with the alarming reading.

**There is no "confirmed" state, and none is coming** (#90; owner
ruling 2026-10-19, recorded in #145 as ruling 2). A passive sensor
corroborates but never confirms: it can show that independent
observations agree, never that an attack happened. So no record carries
a `CONFIRMED_ATTACK` value, `sev` has no tier above CRIT, and the
strongest thing a finding can claim is *corroborated*. `KARMA_AP`'s CRIT
is exactly that — one station's PNL, a shared-victim deauth chain, or a
capture-backed signature agreeing with the SSID count — and a PMKID from
the BSSID never lifts it on its own. The signature provenance fields
stay as shipped: `signature_version` a string, `validated` a plain JSON
boolean. A consumer wanting a three-state verdict
(unverified / validated / confirmed) should not wait for one; `validated`
says only whether a capture backs the *signature row*, never that the
finding is true.

**Dedup keys for paired findings are canonical** (#89). Where a finding
is about a *pair* of BSSIDs rather than one host, the key is
`<rule_id>:<bssid_lo>:<bssid_hi>:<site>:<security_profile>` with the two
BSSIDs in byte order, so `(A,B)` and `(B,A)` are one incident. The
`EVIL_TWIN` keys `twin:` and `twin-fp:` took this shape in #89; they
previously ended in the SSID, which collapsed every BSSID pair under one
name into a single record. `site` is the operator's label for where the
sensor is; since #89 slice 2 it is populated from `--site` or the
inventory file's `site` field, and stays **empty** when neither is
given. It is never derived from an observed SSID, a BSSID or the uplink
association — a trust input taken from unauthenticated over-the-air data
is the defect #89 exists to remove, and a site that re-keyed on every
roam would split one impersonator across several incidents. A consumer
that treated the old key as opaque is unaffected; one that parsed the
SSID out of it must read `detail` or the `beacon` records instead.

**This record is emitted only when the dedup key is new.** That has
always been true and #98 did not change it: everything that happens to
an alert *after* it is created — escalation, changed evidence,
expiry — is carried by the `alert.*` lifecycle records below. A
consumer that reads only `alert` sees exactly what it saw before #98,
plus the additive `incident_id`.

**What `count` means.** It counts **rule evaluations**, not packets,
not attacks, and not independent incidents. Every rule re-derives its
condition from retained state once per poll (~1 Hz), so a single
condition that stays true for an hour reaches `count` in the
thousands. #98 named this rather than changing it, because the TUI,
the `--db` `alerts` table and existing consumers all read the field.
Use `observations` on the lifecycle records when you want "how many
times did the evidence actually move".

### `alert.create` / `alert.update` / `alert.escalate` / `alert.resolve`

Added in #98; purely additive — four new record types, no change to any
existing field. A consumer that ignores unknown `type` values keeps
working unchanged.

```json
{"type":"alert.create","ts":1700000006,"event_id":"9f2c41ab77e30d58-0001","incident_id":"9f2c41ab77e30d58","key":"mgmtfuzz:ba:ad:f0:0d:00:01","title":"MGMT_FUZZ","detail":"BSSID ba:ad:f0:0d:00:01 malformed IEs (IE overrun): 1-9 per 100 frames heard - 802.11 mgmt fuzzing","sev":1,"ty":31,"observations":1,"evaluations":1,"count":1,"first_detected":1700000006,"last_evaluated":1700000006,"first_observed":1700000006,"last_observed":1700000006,"technique":"T1499"}
{"type":"alert.escalate","ts":1700000041,"event_id":"9f2c41ab77e30d58-0002","incident_id":"9f2c41ab77e30d58","key":"mgmtfuzz:ba:ad:f0:0d:00:01","title":"MGMT_FUZZ","detail":"...(IE overrun, truncated RSN)...","sev":2,"ty":31,"prev_sev":1,"observations":2,"evaluations":36,"count":36,"first_detected":1700000006,"last_evaluated":1700000041,"first_observed":1700000006,"last_observed":1700000041,"technique":"T1499"}
{"type":"alert.resolve","ts":1700000341,"event_id":"9f2c41ab77e30d58-0003","incident_id":"9f2c41ab77e30d58","key":"mgmtfuzz:ba:ad:f0:0d:00:01","title":"MGMT_FUZZ","detail":"...","sev":2,"ty":31,"observations":2,"evaluations":36,"count":36,"first_detected":1700000006,"last_evaluated":1700000041,"first_observed":1700000006,"last_observed":1700000041,"technique":"T1499","reason":"expired"}
```

**Why they exist.** Before #98 a WARN→CRIT transition updated sloth's
engine in place and emitted nothing. A consumer paging on CRIT never
saw the escalation — the only record it ever got for that alert was
the `alert` line written when the key was first created, at WARN.

**An incident** is one continuous run of a dedup key. It opens with
exactly one `alert.create`, carries one `incident_id` through every
`alert.update` and `alert.escalate`, and closes with exactly one
`alert.resolve`. A key that fires again after its resolve opens a
**new incident with a new `incident_id`** — the engine slot is reused,
the identity is not. What belongs to the *key* rather than the incident
(the pcap export state and `reopen_count`) survives the slot reuse in
a side table (#112).

**Incidents are not `--db` rows** (#170). The stream's unit is the
incident and it is unchanged: every reopen is a new `alert.create` with
a new `incident_id`, and the gap between two incidents of one key is
the `alert.resolve` of the first and the `alert.create` of the second.
The SQLite `alerts` table's unit is the *finding* — every incident of a
key while its row is retained — so one row advances across reopens,
sums their `count`, counts them in `reopens`, and holds the latest
`incident_id` as the join back to this stream. A consumer that wants
per-incident history reads it here, not from the file; [[sqlite-schema]]
→ *Findings and incidents*. No field in this stream changed with #170:
the record that would have — `first_seen`, which the engine now keeps
across every reopen rather than only an eviction — is not emitted on
any `alert*` record, whose incident start is `first_detected`.

| Record | Fires when |
|--------|-----------|
| `alert.preliminary` | additive, JSONL 2.15.0 (#245) — first evidence for a kind on the preliminary list (`PMKID_HARVEST`, `HANDSHAKE_HARVEST` and sloth-rf's `GNSS_JAMMING` today): the incident opens `state` `preliminary`, `detail` beginning `not evaluated: first evidence only - `. Once per incident. No legacy `alert` record and no `alert.create` yet: both wait for the confirmation. Nothing more is emitted while it stays preliminary |
| `alert.create` | a dedup key not currently open fires, or (#245) a preliminary incident is confirmed: the kind's normal threshold was met under its key, and the `alert.create` carries the `incident_id` the `alert.preliminary` did, with `prelim_at` and `confirmed_at`. Once per incident. Accompanied by the legacy `alert` record |
| `alert.escalate` | severity **increased** on an open incident (e.g. WARN→CRIT). Never throttled |
| `alert.update` | severity **decreased**, or the rendered evidence (`detail`) changed. Evidence-only updates are rate-limited to **one per 60 s** per incident. Since JSONL 2.15.0 (#245) also: once when a confirmed finding has had no new observation for its `value_period_s` (`reason` `lapsed`, `state` `lapsed`; the incident stays open, and nothing more is emitted for it until a new observation), and once, unthrottled, on the first new observation after that (`state` `confirmed` again) |
| `alert.resolve` | the incident closed. Once per incident, never repeated |

The lifecycle records carry `confidence`, `inventory`, `intel_pack` (2.6.0), the #90
signature provenance (`signature_id`, `signature_version`, `validated`,
`signature_evidence`), the #151 attack-hardware verdict (`hw_verdict`,
`hw_signals`) and the #92 evidence-ring citations
(`evidence_count`, `evidence_id_N`) on the same terms as the legacy
`alert` record: all are additive, all are omitted when the rule
reported none, so a lifecycle-only consumer never has to read both
families to get them. The provenance and the citations are both
refreshed on every evaluation, not fixed at `alert.create`: if the
match vanishes inside one incident (the same AP later seen negotiating
HT), the next record omits the signature rather than attributing the
current evidence to a row it no longer satisfies, and a long-running
`DEAUTH_FLOOD` cites whichever frames the ring still holds rather than
the ones it opened with.

**Material change, never a poll.** An evaluation that re-renders
identical evidence emits nothing, however long the condition persists:
a retained condition re-evaluated across 100 polls produces one
`alert.create` and nothing else. When a rule's detail does carry a live
counter, the 60 s floor bounds the update rate; the event that does
fire carries the *current* detail, so suppressed intermediate
renderings are summarised rather than lost. Severity transitions are
never throttled, in either direction — severity is what consumers page
on.

**The resolve rule.** An incident resolves when **no rule re-asserted
its key for 300 s** (`ALERT_RESOLVE_AFTER_S`). The test is
`last_evaluated`, not `last_observed`: rules re-derive their conditions
from retained state every poll, so a key that stops being *evaluated*
is one whose evidence aged out of the source ring — the condition is
gone. Keying on `last_observed` instead would resolve a standing
condition that is still true (`NO_MONITOR_MODE` renders the same detail
forever) and immediately re-create it, producing a resolve/create pair
every five minutes for nothing. 300 s matches
`JSONL_HEARTBEAT_SECS`, so "is this incident still live?" has the same
horizon as every other entity in the stream. The clock is
**CLOCK_MONOTONIC** (the clock seam, `src/sloth_clock.c`): an NTP step
or a manual `date` must neither resolve a live incident nor hold a dead
one open. Every *timestamp* in these records is wall clock — evidence,
not duration.

`reason` appears on `alert.resolve`, and since JSONL 2.15.0 (#245) on the lapse's `alert.update` as `lapsed`, which is not a resolve: the incident is still open and the 300 s rule above still closes it, as `expired`. The two words are different on purpose (owner ruling 2026-11-25): `expired` keeps its meaning.

| `reason` | Meaning |
|----------|---------|
| `expired` | no rule re-asserted the key for 300 s |
| `evicted` | the engine hit `MAX_ALERTS` (128) and reclaimed this slot. Resolved incidents are evicted first, so a live one is dropped only when all 128 are live |
| `cleared` | the operator pressed `c` in the TUI. Every open incident closes — leaving them open would strand a consumer waiting for a resolve that can never come |
| `displaced` | additive, #148 — a per-destination `BEACONING` finding (`beacon:<ip>:<port>`) lost its place among the `bd.max_findings` strongest tracks to a clearly stronger one, or — no longer strong itself — to any strong one, or the cap was lowered under it. The track may still be beaconing: from this record on it is counted in the `beacon-overflow` finding for as long as it stays strong (a holder displaced because it stopped being strong is not counted at all), and if it wins a place back its next `alert.create` is a new incident of the same key (`reopen_count` > 0) |
| `drained` | additive, #148 — the `beacon-overflow` finding closed because no strong beaconing track is without its own finding (K = 0) — whether the overflowed tracks won places or simply stopped being strong |
| `recovered` | additive, 2026-11-11 — an own-state finding closed by its rule because the condition has been clear for 120 s without a break: `SENSOR_UNDERVOLT` (the under-voltage alarm read 0), `SENSOR_SOURCE_DOWN` (the source read `ok`) and, since 2026-11-23, `SENSOR_SUPPRESSED` (`suppressed:evict`, `suppressed:drop`, `suppressed:silent`: each minute under its threshold, #242 item 4). The hold is what makes a flapping supply or source one incident ([[alerts]]) |
| `withdrawn` | additive, JSONL 2.15.0 (#245) — a preliminary incident closed without being confirmed; `withdraw_why` says why. Such an incident never had an `alert.create`; in `sloth.db` it is an `alert_incidents` row with `state` `withdrawn` and never an `alerts` row. Its key opens no new preliminary for one more window (a confirmation is not held off) |

| Field | Type | Meaning |
|-------|------|---------|
| `event_id` | string | unique per event: `<incident_id>-<4-digit per-incident sequence>`, starting at `0001` and increasing in emission order |
| `incident_id` | string | 16 hex chars, stable for the whole incident. Opaque — FNV-1a over the dedup key, the detection time and a process-wide counter. Collision-resistant, not a UUID, and not stable across sloth restarts |
| `key` | string | the dedup key, same value as on the `alert` record |
| `title`, `detail`, `sev`, `ty`, `technique`, `match_ip`, `match_port` | | same meaning as on the `alert` record; `detail` and `sev` are the **current** values at the moment of the event. `match_ip`/`match_port` are omitted when the rule has no single flow |
| `pcap_path` | string | the per-alert pcap this finding's evidence was written to (#92). Present only once export has actually written frames — omitted while nothing has matched yet. Two exporters fill it (#92 slice 1): an alert citing evidence-ring frames (`evidence_count` > 0) names `<--eapol-dir>/<incident_id>-<evidence_id_0>-<RULE>.pcap` (raw 802.11 + radiotap, written only with `--collect-handshakes` and `--eapol-dir`; `<RULE>-2.pcap` … `-99` when an earlier run already used the name — the name is unique within one process only); otherwise one with a `match_ip` names its `--pcap-dir` file. Absent when the alert has neither a `match_ip` nor any `evidence_id_N`. A path longer than 255 bytes is reported as the bare file name, never truncated. The file under this name is always complete: the evidence exporter writes a dotted temp, fsyncs, and renames (slice 2). Since #112 it belongs to the **key**, not the incident: a key that re-opens inside the export cooldown names the file its earlier incident wrote, because that file is where its frames are and no second one is written |
| `pcap_sha256` | string | #251, JSONL 2.12.0: the SHA-256 (64 lowercase hex) of the file `pcap_path` names, read back after the export committed it, by name through the directory descriptor the exporter pinned and wrote through (never through the `pcap_path` string), so a chained record binds the capture's bytes and not only its name ([[record-integrity]]). Only with `--jsonl-chain`; absent otherwise, and absent when the file could not be read back. The same digest the directory's manifest line holds |
| `pcap_write_failures` | int | failed export attempts for this key so far (#112: carried across incidents with `pcap_path`). Export retries every tick rather than giving up after one disk-full or permission error, so this can be non-zero while `pcap_path` is still absent. Same presence rule as `pcap_path` (a `match_ip` or cited evidence). Omitted at 0. A gate that is simply off (`--collect-handshakes` unset, no `--eapol-dir`) is not a failure and never counts. An evidence export with every candidate name taken counts once and is not retried |
| `reopen_count` | int | additive, #112 — how many earlier incidents this dedup key has had: absent (0) on a key's first incident, 1 on its first re-open, and so on. Present on every `alert.*` record of the incident, not only `alert.create`. Remembered in a bounded LRU table (512 keys), so it counts what sloth still remembers, not a lifetime total, and restarts at 0 after `c` or a restart |
| `evidence_count`, `evidence_id_0` .. `evidence_id_7` | int | additive, #92 — same meaning and same omission rule as on the legacy `alert` record above. Present on `alert.create`/`.escalate`/`.update` for the rules listed in [[pcap-export]] § Which alerts cite frames, refreshed each time rather than fixed at `alert.create` |
| `complete`, `complete_why`, `latency_ms`, `corroboration`, `src_state` | | additive, JSONL 2.10.0 (#246) — same meaning and same omission rules as on the legacy `alert` record above, on every `alert.*` record (`alert.resolve` included) with the values as of that event: `src_state` the latest, `complete` once `partial` staying so, `latency_ms` as the incident opened, `corroboration` the radios so far. A change in these alone emits no event; the next event carries it |
| `prev_sev` | int | severity before the transition. Present on `alert.escalate` and on severity-decrease `alert.update` only |
| `observations` | int | evaluations whose rendered evidence differed from the last *emitted* rendering (the `alert.create`, or the latest `alert.update` / `alert.escalate`). A change inside the 60 s update floor therefore counts on every evaluation until the floor passes and the update is emitted (#173). A retained condition re-evaluated unchanged does **not** move this. It is the honest answer to "how many distinct observations", which `count` never was — but it is not a packet count either: sloth's rules read retained state, not frames |
| `evaluations` | int | rule ticks under this key, i.e. what `count` has always counted |
| `count` | int | identical to `evaluations`, carried so a lifecycle-only consumer never has to read both record families |
| `first_detected` | int | wall clock when the incident opened |
| `last_evaluated` | int | wall clock of the most recent rule tick. Same value as `last_seen`/`ts` on the legacy record |
| `first_observed` | int | wall clock of the first counted observation (== `first_detected`) |
| `last_observed` | int | wall clock of the most recent counted observation |
| `reason` | string | resolve cause on `alert.resolve`; `lapsed` on the lapse's `alert.update` (#245) |
| `state`, `value_period_s`, `prelim_at`, `confirmed_at`, `withdraw_why` | | additive, JSONL 2.15.0 (#245) — same meaning and omission rules as on the `alert` record above, on every `alert.*` record |
| `loc` | object | additive, 2026-10-27 — the incident's location stamp, the same object and the same omission rule as on the `alert` record; identical on every record of one incident |

These are ordinary records: they go to `-o FILE` and every
`--data-socket` client alike, and under `--out-format cef` or `syslog`
each type is its own CEF signature / syslog MSGID (`alert.escalate`,
…), with `sev` mapped to CEF severity exactly as on `alert`.

**Not in `--db`.** The lifecycle is a stream contract; the `alerts`
table is unchanged and `DB_SCHEMA_VERSION` is still 4. An existing
database file stays readable.

**Known gap (#89).** Two distinct evil-twin pairs advertising one SSID
still collapse into one incident, because `rule_evil_twin` keys on
`twin:<ssid>` alone. The lifecycle layer never merges across keys — it
will produce two incidents the moment the key does — but re-keying the
twin rules is F07 / issue #89 and was deliberately not done in #98.

#### `BEACONING` overflow (#148)

`BEACONING` keeps one finding per strong (destination, port) track,
keyed `beacon:<ip>:<port>` — the same shape as before #148, so a
consumer joining on `key` keeps each destination's incident identity
across the upgrade. At most `bd.max_findings` (default 16) of those are
open at once. The strong tracks past the cap are **one** extra finding
of the same `ty` / `technique`:

```json
{"type":"alert.create","key":"beacon-overflow","title":"BEACONING","detail":"112 more beaconing tracks past the strongest 16; next: 198.51.100.1:443, 198.51.100.10:443, 198.51.100.100:443, 198.51.100.101:443 (+108 more)","sev":1,"technique":"T1071", ...}
```

- `key` is the literal `beacon-overflow`; there is at most one open.
- `detail` gives the exact count K, the cap, and the next (at most
  four) destinations strongest first, as address characters only and
  cut at a whole entry, then `(+N more)`. It changes as K changes, so it
  rides `alert.update` (throttled like any detail change).
- **No `match_ip` / `match_port`**: the finding spans many
  destinations, so it has no per-alert pcap. A destination gets its
  own finding — and its pcap — once it ranks into the cap.
- It opens while K > 0 and resolves with `reason` `drained` on the tick
  K returns to 0.

One more change rides along: a peer reported by a dual-stack socket as
`::ffff:a.b.c.d` is now the same track as `a.b.c.d` (it is the same
destination), so its key is `beacon:a.b.c.d:<port>`, not
`beacon:[::ffff:a.b.c.d]:<port>`. Only IPv4-mapped peers are affected.

### `cleartext_cred`

```json
{"type":"cleartext_cred","ts":1700000008,"src":"10.0.0.5","dst":"192.0.2.10","dst_port":80,"protocol":"HTTP-Basic","username":"alice","pw_observed":1}
```

| Field         | Type   | Meaning |
|---------------|--------|---------|
| `src`         | string | client IP that emitted the credential |
| `dst`         | string | server IP that received it |
| `dst_port`    | int    | server port (80 for HTTP Basic, 21 for FTP, …) |
| `protocol`    | string | `HTTP-Basic`, `FTP`, `POP3`, `IMAP`, `SMTP`, `Telnet` |
| `username`    | string | observed username, sanitized to printable ASCII |
| `pw_observed` | int    | 1 if a password token was seen on the wire, 0 otherwise |

**Guardrail — no password field, ever.** This event class records the
*fact* of a cleartext credential exposure and the username. The
password value is never stored, hashed, or truncated: `src/cleartext_creds.c`
has no code path that touches password bytes, and the JSONL schema
has no field for it. Adding one would be a scope violation on
sloth's passive-observation contract — see MISSION.md §2.

**Cadence**: event — one record per unique
`(src, dst, dst_port, protocol, username)` tuple. Repeat observations
coalesce on the ring side. Also feeds `CLEARTEXT_CRED` in the alert
stream (ATT&CK T1040).

### `connections`

```json
{"type":"connections","ts":1700000007,"src":"10.0.0.5:49152","dst":"93.184.216.34:443","proto":"tcp","state":"ESTABLISHED","rtt_ms":12.4,"retx":0,"rx_bytes":12345,"tx_bytes":6789}
```

| Field      | Type   | Meaning |
|------------|--------|---------|
| `src`      | string | local endpoint `host:port`; IPv6 is bracketed (`[fe80::1]:54321`) |
| `dst`      | string | remote endpoint `host:port`; IPv6 is bracketed |
| `proto`    | string | `tcp` or `udp` |
| `state`    | string | TCP state name (`ESTABLISHED`, `SYN_SENT`, …). **TCP only** — omitted for UDP |
| `rtt_ms`   | float  | smoothed RTT in milliseconds. **TCP only** — omitted when `rtt_us==0` (unknown) or proto is UDP |
| `retx`     | int    | total retransmissions on the flow. **TCP only** — omitted for UDP |
| `rx_bytes` | int    | cumulative bytes received since first observation (0 when pcap is off) |
| `tx_bytes` | int    | cumulative bytes transmitted since first observation (0 when pcap is off) |

**Cadence**: snapshot — one record per active flow per poll tick (≈1 Hz).
The consumer rebuilds its table from the latest snapshot keyed by
`(src, dst, proto)`. No event ring; no dedup; closed flows simply stop
appearing.

`ts` is the wall-clock time of the snapshot, not first observation. Age
of a flow is derivable client-side from the first record a consumer
sees for a given `(src, dst, proto)` tuple.

### `twin_episode`

```json
{"type":"twin_episode","ts":1700000007,"ssid":"Cafe-Net","real_bssid":"aa:bb:cc:01:02:03","twin_bssid":"11:22:33:44:55:66","enc":"WPA2","real_rssi":-70,"twin_rssi":-45,"rssi_swing_dbm":25,"attack_in_progress":1,"attacker_oui":1,"hash_mismatch":1,"late_arrival":0,"attributed":1,"confidence":60}
```

| Field                | Type   | Meaning |
|----------------------|--------|---------|
| `ssid`               | string | shared SSID |
| `real_bssid`         | string | when `attributed` is 1, the legit AP's BSSID (lowercase hex); when 0, simply the lower of the two BSSIDs |
| `twin_bssid`         | string | when `attributed` is 1, the suspected-rogue AP's BSSID; when 0, simply the higher of the two — **not an accusation** |
| `enc`                | string | shared encryption mode (`WPA2`, `WPA3`, …); SAE-EXT-KEY BSSes read `WPA3` since #128 (see the `beacon` row) |
| `real_rssi`          | int    | last observed signal of the real AP (dBm; 0 = unseen) |
| `twin_rssi`          | int    | last observed signal of the twin AP |
| `rssi_swing_dbm`     | int    | max RSSI swing on the twin in last 60 s (0 = unseen) |
| `attack_in_progress` | int    | 1 if the chain rule tainted `twin_bssid` (DEAUTH_FLOOD seen within 5 s) |
| `attacker_oui`       | int    | 1 if `twin_bssid`'s OUI is Hak5 or Espressif |
| `hash_mismatch`      | int    | 1 if the vendor-IE fingerprint hashes disagree |
| `late_arrival`       | int    | additive, #188 — 1 if the scorer counted the later half's arrival as evidence: first heard at least `twin.late_arrival_s` (120 s) after the earlier half, the earlier half heard again since, the sensor at rest that long, the later half's SSID new on its BSSID this session (not an AP the beacon table dropped and heard again), other positive evidence on the pair, and a locally administered half (always 0 on a pair of two globally administered addresses). The alert's `+late-arrival`. Absent from records written before it existed |
| `attributed`         | int    | additive, #89 — 1 when something other than radio physics established which half is the impostor (an operator-designated BSSID, a tainted BSSID from the deauth chain, or an attacker-tool OUI). **0 means unattributed**: the pair is a candidate and the two BSSID fields are only in canonical byte order |
| `confidence`         | int    | additive, #89 — same percentage the pair's `EVIL_TWIN` alert carries |
| `ap_class`           | string | additive, #89 slice 3 — `impostor`, `neighbor` or `declared`. **Omitted** when nothing established a class, which is every pair until an inventory is loaded. Same values and same meaning as on the alert records |
| `wired_attachment`   | string | additive, #89 slice 3 — `yes` or `no`, from a registered wired correlator. **Omitted when not established, which is always today.** Absence means *nobody looked*, never *not attached* |

**Cadence**: snapshot — one record per detected pair per poll (≈1 Hz).
The consumer rebuilds its table from the latest snapshot keyed by
`(ssid, real_bssid, twin_bssid)`. When a pair stops appearing on the
RF, its records simply stop arriving — there's no explicit "closed"
record.

**"Real" vs "twin" assignment.** Ranked by what the signal actually
establishes: an operator-designated BSSID (#52) is never the impostor;
then a BSSID `rule_evil_twin_attack_chain` has tainted; then an OUI in
the Hak5 / Espressif attacker tables. Any of those sets
`attributed: 1`. With none of them the pair is **unattributed**
(`attributed: 0`) and the two BSSID fields hold it in canonical byte
order — a stable identity for the pair, not a verdict on either half.

Before #89 the fallback was "the stronger signal is the impostor". RSSI
is not ownership: it is a fact about distance and antennas, and in the
commonest case it is backwards, because the operator's own AP is the
closest radio in the room. A consumer that read `twin_bssid` as an
accusation must now gate on `attributed`. The canonical order is also
why the `(ssid, real_bssid, twin_bssid)` key is now stable — it used to
swap, and so duplicate, whenever the two RSSIs crossed.

## State snapshot record types

**Which daemon writes which (JSONL 2.0.0).** Every record in this
section is `sloth-wifi`'s, except: `gnss_fix`, `gnss_sky`, `gnss_sat`,
`adsb_aircraft`, `aprs_packet`, `aprs_station`, `rtl433_device`,
`victron_device` and `vdl2_station` (2.30.0), which are **`sloth-rf`'s only** (emitted by
`jsonl_emit_state_rf()`); and `sensor`, `sensor_health`, `sys_status`,
`sys_sensor`, `receiver_hw`, `source_status`, `rule_status`, `coverage`, `alert` and the
`alert.*` lifecycle, which **both** write, each about itself. Until
2.0.0 the one binary wrote all of them into one stream.

These records carry the current contents of each view-backing table.
**Snapshot semantics — one record per entry per poll**, emitted by
`jsonl_emit_state_snapshots()` in the EMIT phase of `poll_tick()`. Consumers
(the iOS client; any other view-rebuilding consumer) reconstruct the
table from the latest snapshot keyed by the natural-identity field
indicated below. Late-joining clients pick up state on the next tick.

**Change-only emission (issue #42).** The high-volume snapshot types are
not re-serialised every tick when nothing about a row changed. Each row
is reduced to a 64-bit signature over its identity + observation fields
(everything except the envelope `ts`); a row is written only when it is
new, its signature changed, or `JSONL_HEARTBEAT_SECS` (300 s) have
elapsed since it was last emitted. This suppresses the idle-repeat
firehose (≈45 % of production volume was unchanged `seqnum_client` /
`pnl_client` rows) while the heartbeat guarantees every live entity still
refreshes at least every 5 minutes, so windowed queries ("who was here
2–4 AM?") keep working. Consumers see fewer rows but the same
latest-state-per-key reconstruction; the cache resets on sink (re)open so
a fresh file always starts with a full baseline.

A data-socket client that connects mid-run is a fresh sink in the same
sense, and resets the cache too (issue #47) — otherwise it would see only
what happens to change after it connects, and steady-state entities would
stay invisible to it until their next 5-minute heartbeat. The reset is
per *accept*, not per tick, so a reconnecting tailer always re-syncs; the
cost is one redundant baseline re-broadcast to any clients already
attached, which consumers already tolerate from the heartbeat. Currently applied to
`pnl_client`, `seqnum_client`, `wifi_regulatory`, and since #144 slice 4
`ble_device` and `ble_alert`; other snapshot types follow the same
pattern as they are converted.

| Record               | Identity key      | Fields |
|----------------------|-------------------|--------|
| `iface`              | `name`            | `rx_bytes`, `tx_bytes`, `rx_packets`, `tx_packets`, `rx_errors`, `rx_drops`, `tx_errors`, `tx_drops`, `rx_rate`, `tx_rate`, `mtu`, `speed_mbps` |
| `arp`                | `mac`+`ip`        | `mac`, `ip`, `iface`. Since #176 the table holds the kernel's IPv6 neighbour cache beside `/proc/net/arp`, so `ip` is an IPv4 or a textual IPv6 address (RFC 5952 form, as `inet_ntop` writes it) and one `mac` can carry several rows |
| `dhcp_lease`         | `ip`              | `ip`, `hostname`, `expire` (epoch; 0 = unknown) |
| `wifi_ap`            | `bssid`           | `ssid`, `bssid`, `signal_dbm`, `channel` (**semantics corrected, #167**: derived from the scan's centre frequency through the one shared band plan, `src/wifi_freq.c`. This path used to carry its own copy of the converter accepting 5180-5900 MHz where the monitor path accepted 5160-5895, so the same AP could be `channel: 0` to a managed scan and a channel to a capture. The reconciled 5 GHz span is the assignable centres, channel 32 (5160 MHz) to channel 177 (5885 MHz). A log from before this fix reports `0` for an AP on 5160-5175 MHz, and reports the unassignable numbers 178-180 for 5890-5900 MHz, where both now read `0` and `32`-`35` respectively; 5935 MHz now reads 6 GHz channel `2` instead of `0`, and 5960 MHz reads `0` instead of the wrong `2`. No field was added, renamed or retyped), `enc` (**semantics corrected, #128** — see the `beacon` row), `status` |
| `wifi_sta`           | `mac`             | `mac`, `signal_dbm`, `tx_rate_kbps`, `rx_rate_kbps`, `connected_secs`, `inactive_ms`, `tx_bytes`, `rx_bytes` |
| `top_host`           | `ip`              | `ip`, `hostname`, `owner`, `first_seen`, `last_seen`, `conn_count`, `rx_rate`, `tx_rate`, `rx_bytes`, `tx_bytes` |
| `device`             | `mac` (or `ip` when `mac` is `""`) | `mac`, `ip`, `hostname`, `vendor`, `last_ssid`, `is_ap`, `signal_dbm`, `probe_count`, `sources` (bitmask of `DEV_SRC_*`; bit 64 `DEV_SRC_CAMERA` since #106 round 2 = a camera-discovery row joined by IP), `last_seen`, `risk` + `risk_signals` (see `docs/views/devices.md`), and, additive since #106 round 2, `device_class` (`"camera"` — the device named its own class; `"camera-vendor"` — only an OUI block or SERVER token names a camera maker, or since #155 a mixed-vendor block served an RTSP SDP; `"not-camera"` since #155 — a mixed-vendor block seen in a router role with no camera evidence; `""` otherwise), `camera_vendor` (since #155 also set by a mixed-vendor block — Ubiquiti, TP-Link, Wyze — where it names the maker, not a camera: read it beside `device_class` and `cam_evidence`), `camera_model` (ONVIF `name` / `hardware` scopes, printable ASCII only), `setup_mode` (1 = this BSSID advertises a camera vendor's setup SSID; provisioning state not observed) and `cam_signals` (`CAM_SIG_*` mask: 1 WS-Discovery, 2 setup SSID, 4 mDNS, 8 SSDP, 16 OUI, 32 RTSP). All five are discrete; the record is emitted every tick with no change-only signature. Additive since #155: `cam_score` (integer, the classifier's sum), `cam_evidence` (comma-joined slugs in bit order from `mixed_oui`, `rtsp_sdp`, `rtsp_server`, `mdns_rtsp`; `""` for none), `cam_vetoes` (the same shape from `dhcp_server`, `sends_ra`, `dns_responder`), `cam_conflict` (1 = camera evidence and a veto both stand; not resolved), `dhcp_prl` (the client's DHCP option 55 codes, `"1,3,6,15"`) and `dhcp_vci` (option 60, filtered to printable ASCII) — the last two display-only, never scored. They describe this tick's join, so they can fall as well as rise: a LAN row past `camera.join_fresh_secs`, or at an IP two records hold, no longer counts (see [[camera-detection]], "When an IP is not a key"). **`mac` is `""`** on an IP-only camera record — a camera heard announcing itself on the LAN with no MAC-keyed record holding its IP; key such a record by `ip`. See [[camera-detection]], plus the distance estimate fields (additive, 2026-10-26, below), copied from the `beacon` or `probe_client` row `signal_dbm` came from |
| `beacon`             | `bssid`           | `ssid`, `bssid`, `signal_dbm`, `channel`, `enc` (**semantics corrected, #128**: `WPA3` whenever the RSNE offers any SAE-family AKM — 8 SAE, 9 FT-SAE, 24 SAE-EXT-KEY, 25 FT-SAE-EXT-KEY — the same family `akm_bits` and the `akm` label already used. Before #128 only 8/9 set `WPA3`, so a BSS offering SAE-EXT-KEY alone logged `enc:"WPA2"` beside an SAE `akm_bits`; a log from before this fix under-reports WPA3 for such BSSes, and `WPA_DOWNGRADE`/evil-twin rules that rank on `enc` now rank them as WPA3. An RSNE with a Version other than 1 still logs `WPA2` but decodes no suites), `beacon_ms`, `pairwise`, `group`, `akm`, `mfp` (0/1/2), `vendor`, `has_wps`, `wps_state`, `wps_locked`, `wps_config_methods` + `wps_device_pwd_id` (additive, #82 — raw WPS IE attributes 0x1008/0x1012; `0` means not observed for both, `0x0004` on the latter means an active Push-Button session right now; live, not sticky — reflects only the most recent beacon; not persisted to `--db`; see `docs/views/beacons.md`), `phy` (**semantics corrected, #127**: Wi-Fi 7 = Element ID Extension 106, 107 (Multi-Link) or 108; before #127 one classifier read ext 81 as Multi-Link and ignored 106/107, so a log from before this fix can under-report Wi-Fi 7 and may label an ext-81-only device Wi-Fi 7), `revealed`, `last_seen`, `frame_count`, `fp_flags` (`AP_FP_FLAG_*` bitset), `vendor_ies_hash`, `ie_order_hash` + `ie_order_count` (additive, #77 — FNV-1a over beacon element identity in order, bodies excluded, transient CSA/Quiet elements skipped; `0` = not decoded; see `docs/views/beacons.md`), `rssi_min_60s`, `rssi_max_60s`, `ssid_history[]`, `neighbors[{bssid, channel, phy_type}]`, `fuzz_ie_overruns`/`fuzz_oversize_ssid`/`fuzz_truncated_rsn` (malformed-IE counters, emitted only when non-zero — feed the `MGMT_FUZZ` alert; `fuzz_truncated_rsn` also counts an RSNE whose Pairwise/AKM/PMKID count or a fixed field runs past the element since #128, where before only an RSNE under 8 octets counted; **semantics corrected, #122/#123**: on a driver that delivers the FCS, radiotap FLAGS 0x10, the 4-octet trailer used to be walked as an element and `fuzz_ie_overruns` climbed on every healthy beacon — and `ie_order_hash` read `0` there, because an overrun suppresses it. The trailer is now stripped before parsing; no field changed, but a log from before this fix on such a driver over-counts `fuzz_ie_overruns` and under-reports `ie_order_hash`), `downgrade_flags` (`WPA_DG_*` bits — the weaker lanes this AP advertises beside its primary one, #62), `akm_bits` (00-0F-AC suite-type bitmap; the `akm` string above caps at three entries and cannot answer "PSK and SAE both?"), `operating_width` (MHz — 20/40/80/160/320, or 8080 for non-contiguous 80+80; **0 means not decoded**, which is not the same as 20, #66), `primary_channel` + `channel_source` (1=DS-Param 2=HT-Oper 3=HE-6GHz 4=EHT-Oper — much 6 GHz gear omits DS Param entirely, so this says where the number came from), `secondary_offset` (HT convention: 0 none, 1 above, 3 below), `wps_manufacturer`/`wps_model_name`/`wps_model_number`/`wps_serial` (additive, #77 — WPS IE vendor-string attributes when the beacon leaks them, `""` when absent. **Filtered to printable ASCII (0x20..0x7e) at the parse boundary**: every byte of these attributes is chosen by whoever is transmitting, and WFA WPS 2.0 §12 defines all four as ASCII strings, so anything outside that range is dropped and the logged value can be shorter than what was on the air — a consumer comparing two logs for a serial number is comparing the filtered form. `""` therefore also means a present attribute carried no printable byte at all. The field is guaranteed ASCII — stricter than the valid-UTF-8 floor every string field has had since #138. Not persisted to `--db`, see `docs/views/beacons.md`), `tbtt_jitter_us` + `tbtt_jitter_samples` + `tbtt_jitter_resets` (additive, #77 — standard deviation in µs of the residual between the observed TSF delta and the nearest whole multiple of the beacon interval, i.e. the AP's own medium-access deferral measured on the AP's clock; `0` µs with `0` samples means not enough beacons, not a perfectly-scheduled AP, so read the pair together; `resets` counts baselines discarded on a TSF that ran backwards, a changed beacon interval, or a gap past `BEACON_AGE_SECS`; monitor-mode only, no threshold or verdict attached, not persisted to `--db`, see `docs/views/beacons.md`), plus the distance estimate fields (additive, 2026-10-26, below; `est_ptx_source` `tpc_report`, `country_max` or `assumed`), and, additive in JSONL 1.6.0 (#187 S3), `probe_lat` — the last member, an object, **absent** until sloth has paired at least one Probe Request with this BSSID's Probe Response: `{"src":"tsft"|"pcap","n_dir":N,"med_dir_us":..,"p10_dir_us":..,"p90_dir_us":..,"min_dir_us":..,"n_wild":N,"med_wild_us":..}`. The time in µs from a station's Probe Request to the first Probe Response this BSSID addressed back to it, heard in one dwell; nearest-rank statistics (p50 the lower median) over the last 32 pairs per kind, `dir` for requests naming an SSID and `wild` for wildcard requests, each `0` when its `n` is `0`. `src` names the clock both ends of every pair were stamped from: `tsft` the receiver's radiotap TSF (start of request to start of response, so the request's airtime is inside the figure), `pcap` the host's capture timestamps (with driver and USB batching delay in them); one BSSID's figures never mix the two. Pairing rules and refusals: `src/probe_latency.h`. **Not used in any verdict; no cited threshold** — no alert, KARMA score or confidence reads it, and [research/papers/probe-response-latency.md](../../research/papers/probe-response-latency.md) records why no source gives a lure's latency a direction or magnitude. Monitor-mode only. `beacon` has no change-only signature, so the raw microseconds sign nothing; were one added, they stay out of it. Not persisted to `--db`, not carried by the fleet export; slothweb keeps the newest per BSSID for its KARMA detail (`/api/lures/bssid`, [[slothweb]], 2026-11-12). Additive in JSONL 1.7.0 (#172), after `probe_lat`: `harvest_posture`, **absent** until this BSSID was heard sending an M1 that carried the PMKID KDE (to any station); then `1` when `akm_bits` offers a PSK-family AKM (2 PSK, 4 FT-PSK, 6 PSK-SHA256), the harvest-friendly posture — the value is attackable offline from the passphrase (`research/papers/steube-2018-pmkid.md`) — and `0` when it offers none (SAE, 802.1X: the KDE is sent but is not a passphrase target). A hygiene observation about the AP, not an attacker signal, and no alert reads it. `src/harvest_track.h` `harvest_posture_psk()`. Additive in JSONL 2.31.0 (#300), last: `bp`, always present, the Beacon Protection (802.11-2020 §9.4.2.90) sloth learned for the BSSID: `{"state","capable"}`, with `mic_len`, `key_id` and `bipn` (the newest packet number followed) once a Management MIC Element was heard, `since` once protected and `lost_ts` after a loss. `state` is `off` (not announced), `capable` (Extended Capabilities bit 84, no protected beacon), `learning` (protected beacons, fewer than `bp.consec_mme` in a row), `protected` or `lost` (was protected, no protected beacon for 10 s); `capable` is that bit in the newest beacon. The MIC is not checked, sloth has no key. `bipn` moves with every beacon: it must stay out of any change-only signature. Not persisted to `--db`. `src/bcn_prot.h` `bcn_prot_view()` |
| `wifi_regulatory`    | `bssid`           | additive, #101 slice B — the regulatory envelope this BSSID **claims**, as its own record because it is change-only where `beacon` is per tick. **Emitted only once a regulatory element (malformed included) has been parsed from the BSSID**: an AP that never sent one has made no claim, and a line of zeros would read as one. Every value is raw, beside its `_present` flag — read the flag first. `country_present`, `country` (two octets verbatim, JSON-escaped), `env` (`any`/`indoor`/`outdoor`/`non_country`/`opclass_table`/`unknown`/`absent`) + `env_raw`, `triplets[]` (each either `{first_channel, num_channels, max_tx_power_dbm}` or, for an Operating Extension Identifier >= 201, `{ext_id, operating_class, coverage_class}`) + `triplets_truncated`, `power_constraint_present` + `power_constraint_db` (unsigned, §9.4.2.13), `tpc_present` + `tpc_tx_power_dbm` + `tpc_link_margin_db` (signed, §9.4.2.16), `he6_present` + `he6_reg_info` (HE 6 GHz Operation Information Control B3-B5, 802.11ax-2021 §9.4.2.249: 0 Indoor AP, 1 Standard Power AP, 2-7 reserved) + `he6_reg_info_name` (`indoor`/`standard_power`/`reserved`, `""` when absent), `tpe[{interp, interp_name, category, count, reserved, ext_octets, values_half_db[]}]` (Transmit Power Envelope, tag 195, §9.4.2.161: values are signed 0.5 dB steps — dBm for the EIRP interpretations, dBm/MHz for the PSD ones; `reserved` 1 with an empty list when the Interpretation or Count is reserved; at most 8 entries, one per (interp, category)) + `tpe_truncated`, `malformed_country`/`malformed_power_constraint`/`malformed_tpc`/`malformed_he6`/`malformed_tpe` (lifetime counts). **Change-only signature** holds the claim values only; the malformed counts enter it as "any malformed" and otherwise ride the 300 s heartbeat, because a crafted-frame stream moves them on every beacon. RSSI is not in this record. Not persisted to `--db` |
| `deauth`             | `bssid`+`src`+`dst`+`subtype` | `src`, `dst`, `bssid`, `reason`, `subtype`, `first_seen`, `last_seen`, `count`, `flood`, plus (additive, #88) `reason_valid` (**`reason` is meaningless when 0** — a PMF-protected body is ciphertext, a truncated one has no field), `retries` / `protected` / `truncated` (subsets of `count`; retries are Retry-bit repeats of the previous sequence number and do not count toward a flood), `flood_last` (epoch the 5-frames-in-5-s window threshold was last met; 0 = never). `flood` is *current* and decays 10 s after `flood_last`. The identity was documented as `bssid`+`dst` but rows were keyed `(src, dst)` with the BSSID overwritten; since #88 it is the four fields shown. `src` is the claimed transmitter — spoofable. The alert-driving `(BSSID, victim)` aggregate is not a JSONL record; it surfaces through the `DEAUTH_FLOOD` alert |
| `probe_client`       | `mac`             | `mac`, `ssid`, `signal_dbm`, `channel`, `first_seen`, `last_seen`, `frame_count` (lifetime, not a rate), plus (additive, #88) `flood` (decays), `flood_last` (epoch; 0 = never), `burst_frames` + `burst_span_ms` (the requests that met the 30-in-5-s threshold and the time between the first and last of them), plus the distance estimate fields (additive, 2026-10-26, below; `est_ptx_source` always `assumed` — a probe request names no power) |
| `pnl_client`         | `mac`             | `mac`, `mac_random`, `probe_count`, `os_fp`, `phy` (**semantics corrected, #127**: Wi-Fi 7 = Element ID Extension 106, 107 (Multi-Link) or 108; before #127 one classifier read ext 81 as Multi-Link and ignored 106/107, so a log from before this fix can under-report Wi-Fi 7 and may label an ext-81-only device Wi-Fi 7), `phy_confirmed` (1 = the tier was corroborated by an association request rather than inferred from probes, #60), `first_seen`, `last_seen`, `ssids[]` |
| `seqnum_client`      | `mac`             | `mac`, `mac_random`, `last_seen`, `frame_count`, `hist[]` (12-bit seqnums in observation order) |
| `seqnum_correlation` | `mac_a`+`mac_b`   | `mac_a`, `mac_b`, `mac_a_random`, `mac_b_random`, `gap`, `dt_ms`, `a_count`, `b_count`. **This record is a hypothesis about a radio, never an identification of a person** — see [[mac-randomisation]] for the limits on use, which are part of the contract and not advice. Seven additive fields (#94) carry the evidence a consumer needs in order not to read it as a verdict: `fwd_gap` is the **forward** counter advance across the transition (1…64), which `gap` — an absolute modular distance — could not distinguish from a counter that ran *backwards*; `confidence` (0…90, never 100) is a calibrated ranking of evidence strength and **not a posterior probability**, since the base rate of rotations in an environment is unobservable; `window_start` / `window_end` are the earliest and latest frame timestamps the pair was decided on, so a row read out of an archive shows whether it rests on four frames in six seconds or on a day of traffic; `a_hist_n` / `b_hist_n` are the trail depth each side; `a_is_earlier` says which address the transition ran *from*, the pair itself being unordered. No pre-#94 field changed meaning or value and `DB_SCHEMA_VERSION` does not move. Emitted only while longitudinal correlation is enabled — `--no-correlate` produces no rows of this type at all |
| `channel_summary`    | `channel`         | `channel`, `band` (additive, #91 — `"2.4 GHz"`/`"5 GHz"`/`"6 GHz"`/`"?"`; `channel` alone cannot say which band, since 5 GHz and 6 GHz channel numbers overlap (37, 149, …) — `ap_band_label()` is the one function behind this field, the `[m]` Channel view's `Band` column and the AP detail panel, so none of the three can disagree; see `docs/views/channel.md`), `ap_count`, `assoc_count`, `best_signal`, `top_ssid`, `ctrl_total` / `ctrl_rts` / `ctrl_cts` / `ctrl_ack` / `ctrl_blockack` (observed control-frame volume, #64 — the *measured* half of channel occupancy, as distinct from the QBSS Load IE an AP self-reports; per-channel because CTS and ACK carry no transmitter address), `last_seen` |
| `assoc`              | `bssid`+`sta_mac` | `bssid`, `sta_mac`, `ssid`, `sta_random`, `source` (`ASSOC_SRC_*`), `channel`, `signal_dbm`, `first_seen`, `last_seen`, `frame_count`, plus the distance estimate fields (additive, 2026-10-26, below) — **of the AP**, not the client: every frame behind the row is one the AP sent |
| `wifi_assoc_req`     | `bssid`+`sta_mac` | what the client *asked* for (#60), beside the `assoc` grant: `requested_ssid`, `is_reassoc`, `listen_interval`, `capability_info`, `akm_bits`, `pairwise_bits` (00-0F-AC suite-type bitmaps — see `RSN_AKM_*`), `requested_mfp` (0/1/2), `supported_rates`, `phy` (**semantics corrected, #127**: Wi-Fi 7 = Element ID Extension 106, 107 (Multi-Link) or 108; before #127 one classifier read ext 81 as Multi-Link and ignored 106/107, so a log from before this fix can under-report Wi-Fi 7 and may label an ext-81-only device Wi-Fi 7), `vendor_ie_hash`, `downgrade_flags` (`ASSOC_DG_*`), `prev_akm_bits`, `prev_mfp`, `last_seen` |
| `captive_portal_event` | `host`+`event_ts` | connectivity-check interception (#69). `kind` is a `CP_KIND_*` bit — body hijack, DNS spoof, DNS unexpected, or TLS MITM — and they are independent signals, so which one fired tells a consumer how the portal gave itself away. `evidence` carries what was seen instead (for a kit page, the matched row's label). Since #169, `server` / `server_port` name the responder (`""` / `0` for a DNS-sourced event) and `kit` the named attack kit (`""` for none). **`event_ts`, additive, JSONL 2.14.0 (#255):** before this version the detection's own time was written to the key `ts`, which `start_obj()` had already written once for the line's emit time — a duplicate key most parsers resolve with last-value-wins, but a strict decoder (slothweb's) drops the whole record as `duplicate_key`, so no `captive_portal_event` reached it. `event_ts` is a new field; `ts` keeps the emit-time meaning every other record gives it |
| `wifi_mld`           | `mld_mac`         | Wi-Fi 7 Multi-Link Devices (#67). `mld_mac` is the **stable identity**; `link_0_mac` … `link_n_mac` are the per-link addresses its radios use simultaneously. This is the mapping that stops one handset being counted as three devices — MLO defeats sequence-number correlation structurally, because an MLD's radios have independent sequence spaces and never correlate. `links_truncated` when more affiliated links were advertised than sloth holds. **Since #129 the records include client (non-AP) MLDs** learned from (Re)Association Requests, not only AP MLDs from Beacons: the parser used to read Multi-Link Control bit 4 as "MLD MAC Address Present" and drop every Basic MLE with it clear, but in the Basic variant that bit is Link ID Info Present and the MLD MAC is unconditional — so the client side was never recorded. A consumer will see more `wifi_mld` records, and per-link addresses of Wi-Fi 7 handsets now collapse to their `mld_mac`. No field changed |
| `rrm_beacon_request` | `bssid`+`sta_mac` | 802.11k survey activity (#61). `targeted_reqs` (named an SSID) and `broadcast_reqs` (did not) are **separate fields** because only the first is the signal — a request with no SSID subelement is ordinary steering. `reports_seen` is separate again: a reply is evidence a survey *succeeded*, not that one was attempted, and folding it in would let a chatty client incriminate its own AP. Plus `last_ssid`, `last_channel`, `measurement_mode` (0 passive, 1 active, 2 table). **Contract note (#124, 2026-10-14):** before this date `measurement_mode` held BSSID octet 1 of the request, not the mode — `255` on every wildcard request — because the parser read element octet 11 where §9.4.2.20.7 puts Measurement Mode at octet 9. Values recorded earlier are not modes and should be discarded. From the same change, Action frames with the Protected Frame bit set (PMF) are never parsed: their body is CCMP ciphertext, so no `rrm_beacon_request`, `btm_request` or `wifi_csa_event` record can originate from one, and on a PMF network these records describe only the unprotected minority |
| `wifi_csa_event`     | `bssid`+`event_ts` | channel-switch announcements (#63), every one — legitimate DFS included, since a consumer judging one needs the ordinary traffic around it. `ta` is the **real transmitter** and `bssid` the BSS it claims to speak for: a difference is the forgery signal and storing only one would erase it. Plus `new_channel`, `new_op_class` (0 when only tag 37 was present), `switch_mode` (1 = stop transmitting until the switch), `switch_count` (TBTTs), `source` (0=beacon 1=probe-resp 2=action), `from_channel`. **`event_ts`, additive, JSONL 2.14.0 (#255):** the same duplicate-`ts`-key fix as `captive_portal_event`, below — the frame's own time now has its own field instead of repeating the key `start_obj()` already wrote for the emit time, which a strict JSON decoder (slothweb's) read as `duplicate_key` and dropped every record over |
| `btm_request`        | `bssid`+`sta_mac` | 802.11v steering (#59). `req_count` is every BTM Request for the pair; `imminent_count` is the subset carrying Disassociation Imminent — **the field to key on**, since ordinary load balancing and a forced roam are otherwise the same record. Plus `request_mode`, `disassoc_timer` (beacon intervals), `validity_interval`, `candidate_count`, `candidates_truncated`, `candidate_0`…`candidate_n` (where the AP is pointing the client), `first_seen`, `last_seen` |
| `eapol`              | `bssid`+`sta_mac` | `bssid`, `sta_mac`, `ssid`, `event_ts`, `msg_num`, `has_pmkid`, `handshake_complete`, `signal_dbm`, `channel`. Three additive fields (#97) keep apart what one flag used to blur: `handshake_complete` is a **candidate message pair** — this M2 and a live M1 carry the same Key Replay Counter and landed within `EAPOL_PAIR_WINDOW_S` of each other, the only state a hashcat 22000 EAPOL record is exported from. `handshake_progress` (0-4) is how far M1..M4 got inside that attempt, reporting only. `assoc_evidence` is the one that means the AP committed to this client (M3, key install) — a consumer reading `handshake_complete` as "associated" was reading a half-exchange, since an M1 goes to whoever asks and an M2 can be replayed. `replay_counter_ok` records that the pairing was decided by an actual byte comparison. None of it is cryptographic verification: sloth never checks the MIC. Additive in JSONL 1.7.0 (#172), last: `harvest_cluster_id`, the harvest tracker's cluster this message was counted in, `0` for none — the station row's for an M1 or M2 between a station and a BSSID it sent a (re)association request to, or, for the M2 that joined a victim to a deauth-then-reconnect chain, the chain's (it takes precedence). Ids come from one counter, are never `0` and are not reused within a run; a row that ages out and returns is a new cluster. **Non-zero is not a finding**: every station that associates has a row. It is one when a `harvest_station` / `harvest_chain` record's `cluster_id` or a `PMKID_HARVEST` / `HANDSHAKE_HARVEST` detail's `cluster #N` names the same id; the EAPOL view's `[g]` groups by it (`docs/views/eapol.md`). `src/harvest_track.h` |
| `mdns_service`       | `instance`        | `instance`, `service`, `host`, `ip`, `port`, `last_seen` |
| `nbns_name`          | `name`+`ip`       | `name`, `ip`, `suffix`, `last_seen` |
| `ssdp_device`        | `usn`             | `ip`, `kind` (the SSDP `NT`/`ST` value; renamed from `type` to avoid colliding with the envelope's `type` field), `usn`, `location`, `nts`, `last_seen` |
| `scan_entry`         | `ip`              | `ip`, `port_count`, `first_seen`, `last_seen`, `flagged`, `ports[]` |
| `packet`             | `(ts_sec, ts_usec, src, dst)` | `ts_sec`, `ts_usec`, `src`, `dst`, `src_port`, `dst_port`, `proto`, `len`, `info`. Raw frame bytes are intentionally not emitted. Additive values of `info` since #132: `IPv4 frag` / `IPv6 frag` for a non-first fragment (ports 0, not parsed — sloth does not reassemble; `proto` is the fragmented datagram's protocol) and `IPv4 bad len` for a Total Length below the header length; both also count in `sensor_health`'s `parse_fault_ip_fragment` / `parse_fault_ip_truncated`. For IPv6, `proto` is the protocol after any Hop-by-Hop / Routing / Destination Options / AH / first-Fragment extension headers, no longer the fixed header's Next Header, so an MLD report behind a Router Alert is `58`, not `0`. `kerb_event` and `snmp_flow` now also arrive from IPv6 traffic. |
| `process`            | `pid`             | `pid` (-1 = unresolved bucket), `proc`, `ppid`, `depth`, `conn_count`, `tcp_count`, `udp_count`, `tx_bytes`, `rx_bytes`, `tx_rate`, `rx_rate`, `ports[]`. Synthesis record — aggregated from `connections` by PID; lets consumers reproduce the Processes view without re-implementing the aggregation. |
| `ndp_ra`             | `src_ip`          | `src_ip` (IPv6 source — usually link-local), `src_mac` + optional (present iff RA carried a Source Link-Layer Address option), `cur_hop_limit`, `flags`, `router_lifetime` (seconds; 0 = NOT a default router), `prefixes[]` (formatted `addr/len`), `first_seen`, `last_seen`, `count`. IPv6 NDP Router Advertisement tracker — feeds the `ROGUE_RA` alert. NS/NA neighbor cache is not yet emitted; see `docs/wiki/ipv6-ndp.md` for the scope decision. |
| `smb_session`        | `(client_ip, server_ip, server_port)` | `client_ip`, `server_ip`, `server_port` (445 or 139), `dialect` (`SMB1` or `SMB2`; sticky to `SMB1` once observed), `first_seen`, `last_seen`, `count`. Feeds the `SMB1_USE` alert — sessions with `dialect == "SMB1"` are CRIT-flagged because SMBv1 has been deprecated since 2017 (EternalBlue / WannaCry). See `docs/wiki/smb-snoop.md`. |
| `kerb_event`         | `src_ip`          | `src_ip`, `as_req_count`, `as_rep_count`, `tgs_req_count`, `tgs_rep_count`, `preauth_required_count` (KRB-ERROR 25 — normal first-AS-REQ response), `preauth_failed_count` (KRB-ERROR 24 — password spray indicator), `principal_unknown_count` (KRB-ERROR 6 — username enumeration indicator), `error_other_count`, `first_seen`, `last_seen`. Feeds the `KERB_PREAUTH_BURST` alert when `preauth_failed_count` exceeds the spray threshold. See `docs/wiki/kerberos-snoop.md`. |
| `ldap_event`         | `src_ip`          | `src_ip`, `bind_count`, `bind_anon_count` (empty-DN binds), `search_count`, `search_ref_count` (SearchResultReference; referral leakage indicator), `first_seen`, `last_seen`. Feeds the `LDAP_SEARCH_FLOOD` alert when `search_count` exceeds the BloodHound / ldapdomaindump threshold. See `docs/wiki/ldap-snoop.md`. |
| `bgp_session`        | `(peer_a, peer_b)` | `peer_a` and `peer_b` (peering endpoints — sorted lexically so traffic in either direction folds to one record), `open_count`, `update_count`, `notification_count`, `keepalive_count`, `first_seen`, `last_seen`. Feeds the `BGP_NOTIFICATION_BURST` alert when `notification_count` exceeds the session-instability / hijack-precursor threshold. See `docs/wiki/bgp-snoop.md`. |
| `ssh_flow`           | `(src_ip, dst_ip)` | `src_ip` (SSH client), `dst_ip` (SSH server), `banner_count` (server-banner exchanges observed; one per TCP connection that reached the SSH handshake), `server_banner` (last RFC 4253 §4.2 banner string seen — `SSH-2.0-OpenSSH_8.9` etc., truncated at CR/LF or non-printable), `first_seen`, `last_seen`. Feeds the `SSH_BRUTE_FORCE` alert when `banner_count` exceeds the hydra/medusa/ncrack threshold. See `docs/wiki/ssh-snoop.md`. |
| `rdp_flow`           | `(src_ip, dst_ip)` | `src_ip` (RDP client), `dst_ip` (RDP server), `connect_req_count` (X.224 Class 0 CR TPDUs observed; one per TCP connection that reached the RDP negotiation), `last_cookie` (last `mstshash=` username seen in the Cookie field — the username the attacker is guessing against), `proto_mask` (bitwise-OR of requested protocols across all CRs on the flow; 0x01=RDP, 0x02=SSL, 0x04=HYBRID/NLA, 0x08=HYBRID_EX), `first_seen`, `last_seen`. Feeds the `RDP_BRUTE_FORCE` alert when `connect_req_count` exceeds the xfreerdp-loop/NLBrute threshold. See `docs/wiki/rdp-snoop.md`. |
| `snmp_flow`          | `(src_ip, dst_ip)` | `src_ip` (querier — flipped from packet direction so responses attribute back to the original requester), `dst_ip` (agent), `version` (0=v1, 1=v2c, 3=v3), `get_count`, `getnext_count`, `getbulk_count`, `set_count` (rare — write attempts are a post-exploit signal), `response_count`, `trap_count`, `community_count` (distinct community strings seen, capped at 8), `last_community` (most recent community string — sanitised to printable ASCII, dropped if it contained non-printable bytes), `first_seen`, `last_seen`. Feeds the `SNMP_COMMUNITY_BRUTE` alert when `community_count` exceeds the snmpwalk-wordlist threshold. See `docs/wiki/snmp-snoop.md`. |
| `mqtt_flow`          | `(src_ip, dst_ip)` | `src_ip` (MQTT client — flipped on CONNACK so the conversation stays attributed to the client), `dst_ip` (broker), `connect_count` (CONNECT packets observed), `connack_fail_count` (CONNACK reason codes that mean bad-auth / not-authorised), `subscribe_count`, `publish_count`, `proto_level` (3 / 4 / 5 from the most recent CONNECT), `last_username` (Username field from the most recent CONNECT — sanitised to printable ASCII, dropped if it contained non-printable bytes), `first_seen`, `last_seen`. Feeds the `MQTT_BROKER_BRUTE` alert via dual thresholds (`connect_count ≥ 10` OR `connack_fail_count ≥ 5`). See `docs/wiki/mqtt-snoop.md`. |
| `ble_device`         | `addr`+`addr_type`+`sensor`+`iface` | additive, #144 slice 4 — one advertiser as one BLE sensor heard it (the host controller via `--bt-monitor` and an Ubertooth via `--bt-capture` are separate rows). `addr` (display order, most significant octet first), `addr_type` (0 public, 1 random, 2/3 resolved identity, 255 anonymous — a 0x0D advertisement with no AdvA, `addr` all zero, one row per sensor for all of them), `sensor` (`ble`), `iface` (`bluetooth-monitor` / `ubertooth`), `adapter` (HCI index; 0 for a capture), `sampled` (1 = a one-channel sample: `adv_count` is a fraction of what was sent), `channel` (LL channel 0..39, -1 unknown), `last_pdu` (`ADV_IND` / `ADV_DIRECT_IND` / `ADV_SCAN_IND` / `ADV_NONCONN_IND` / `SCAN_RSP` / `EXT_ADV` / `EXT_SCAN_RSP` / `adv`; as of the record, not signed; the two `EXT_*` names are extended PDUs from 0x0D reports, a Legacy-bit 0x0D report reads as its legacy name), `pdu_mask` (bit per Event_Type ever heard from the row: 1 ADV_IND, 2 ADV_DIRECT_IND, 4 ADV_SCAN_IND, 8 ADV_NONCONN_IND, 16 SCAN_RSP, 32 EXT_ADV, 64 EXT_SCAN_RSP), `name` + `name_complete`, `uuid16` (first 16-bit service UUID), `mfr_id` (company ID), `mfr_subtype` (the first manufacturer-data octet after it — the Continuity type for Apple; this pair is the **first** one heard, so a device rotating Continuity types is one state), `svc_data_uuid16` (first Service Data - 16-bit UUID), `appearance`, `hid` (mask: 1 a HID appearance 0x03C0..0x03CA was advertised, 2 the HID service 0x1812 was listed), `tx_power` (-128 absent), additive 2026-11-02 `ext_tx_power` (the extended advertising report header's TxPower, dBm, -128 absent or legacy-only; the value the distance estimate takes first, `est_ptx_source` `ble_ext_tx_power`; written, not signed: it changes only with the advertiser's own setting, and a heard advertiser's record follows within a 10 s slot), `flags` (AD Flags), `has_rssi` + `rssi` + `rssi_best`, `adv_count`, `watch_category` (`BLE_WATCHLIST` category, `""` none — **a category, never an identity**; the shipped table is empty), additive with the 0x0D slice `ext_adv` (1 once an extended, non-legacy PDU was heard from the row; not signed on its own, because it is set exactly when the `EXT_ADV` or `EXT_SCAN_RSP` bit of `pdu_mask` is, and that is signed), `primary_phy` (1 LE 1M, 3 LE Coded — S=8 where Advertising Coding Selection is supported — 4 LE Coded S=2, Core v5.4; 0 no 0x0D report yet; a Legacy-bit report is always 1), `secondary_phy` (0 none, 1 1M, 2 2M, 3 Coded S=8, 4 Coded S=2; a Legacy-bit report is always 0) and `adv_sid` (0..15, -1 none or no ADI, which includes every legacy PDU) — the last three the latest 0x0D report's, not signed, `first_seen`, `last_seen` (frame clock). Every id field reads `-1` when the advertisement never carried it. **Change-only**: the signature holds the discrete fields (`pdu_mask`, never `last_pdu`: an ADV_IND and its SCAN_RSP alternate), the **best** RSSI quantised to 10 dB, and (2026-11-02) the liveness slot `last_seen / 10` (`BLE_JSONL_LIVE_S`, slothweb's fine bucket); `last_pdu`, `adv_count`, `channel`, the current RSSI and the raw timestamps are written but not signed. So an advertiser sloth keeps hearing writes one record per 10 s slot its frame-clock `last_seen` enters, and one that went quiet (its `last_seen` frozen) rides the 300 s heartbeat: the same mechanism as `beacon`, which is re-sent while the AP is heard, bounded to the slot rather than every pass. **Rate**: at most 0.1 lines/s per heard advertiser, so at most 25.6 lines/s with all `MAX_BLE_DEVICES` 256 rows heard at once and about 5 lines/s (about 3 KB/s at roughly 0.6 KB a line) for fifty; `beacon` is one line per AP per pass, 4 lines/s per AP at the default 250 ms pass (`POLL_MS`), up to 1,024 lines/s at `MAX_BEACON_APS` 256. Before 2026-11-02 a steady advertiser was one line per 300 s, which left slothweb's per-advertiser signal series a point in five minutes. `tests/test_ble_rules.c` holds the slot over sixty passes with the RSSI wandering inside its bands (six records for the heard row, one for a row heard once). No raw AD byte is in the record. Additive 2026-10-26: the distance estimate fields (below; `est_ptx_source` `ble_ext_tx_power`, `ble_ad_tx_power` or `assumed`). The signature takes `est_dist_band` only: never `est_dist_m`, and never `est_dist_trend`, which is written on every record but under ordinary RSSI noise moves for an advertiser that is not, so a trend change reaches a consumer on the next record or heartbeat |
| `ble_alert`          | `key`             | additive, #144 slice 4 — the structured companion of a `BLE_ADV_FLOOD`, `BLE_HID_UNEXPECTED` or `BLE_WATCHLIST` finding, built from the same list the rules fire from (`src/ble_detect.c`), so the two cannot disagree. Common: `kind` (`adv_flood` / `hid_oui` / `hid_rotate` / `watchlist`), `alert` (`ALERT_TYPE_*`), `ty`, `key` (the alert's dedup key — join on it), `sensor`, `iface`, `sampled`. `adv_flood`: `adv_type`, `family` (`mfr` / `svc_data`), `id`, `subtype` (-1 none), `window` (`current` / `previous`), `window_s`, `distinct_addrs` + `distinct_capped` (1 = more than 128 were heard and not counted), `fresh_addrs` (gate 1: addresses new to the key since the two windows before; uncapped, Bloom-backed, can under-count, never over-count), `total_adv`, `rate` (advertisements per second over the whole window), `has_rssi` + `median_rssi`, `spam_source` (the tool-source line the key rests on). `hid_oui`: `addr`, `addr_type`, `hid`, `appearance`, `oui_table` (`Hak5` / `Espressif`). `hid_rotate`: `addrs`, `window_s`, `appearance`. `watchlist`: `category`, `addrs` (addresses, which rotate — **not** a device count), `window_s`. **Change-only**: signed on the key and the finding's state — for `adv_flood` the **last closed** window's fresh addresses and advertisements quantised by powers of two with its median RSSI by 10 dB, never the window in progress (which climbs from zero every window); for the others `addrs` by powers of two — so a steady flood is two records (onset, then its first closed window) and the 300 s heartbeat, and re-emits when the closed-window volume doubles or halves. The written `total_adv` / `rate` / `distinct_addrs` / `fresh_addrs` are the passing window's, as of the record. Emitted only while the finding stands; its end is the `alert.resolve` of the same key |
| `sensor`             | `kind`+`iface`    | `kind` (`wifi`/`ble`/`zigbee`/`sdr`/`gps`/`adsb`/`meshtastic`/`can`/`aprs`/`rtl433`/`victron`/`vdl2`), `state` (`present`/`active`/`hidden`/`error`), `name`, `iface`, `observed` (cumulative observation count), `first_seen`, `last_seen`. The passive sensor registry — one record per detected observation source. See `docs/wiki/non-ip-sensors.md`. |
| `wifi_merged`        | `key`             | `key` (observed entity — AP BSSID or STA MAC), `seen_by` (distinct radios that heard it), `sensor_mask` (bitmask, bit *i* = sensor id *i*), `best_rssi` (strongest signal in dBm across radios; 0 = none sampled), `best_sensor` (radio id that heard it strongest; -1 = none), `channel`, `freq_mhz`, `observations` (total merged hits), `first_seen`, `last_seen`. Multi-radio merged 802.11 world model — folds several monitor adapters into one entity-keyed view while retaining observer metadata. See `docs/wiki/wifi-sigint.md`. |
| `wifi_df`            | `mac`             | additive 2026-11-16 (JSONL 2.2.0), [[direction-finding]] — only with `--df-iface` and a second radio registered: one line per transmitter two or more radios hold a fresh signal level for. `mac`, `channel` (of its newest frame, 0 unknown), `heard_by` (radios with a fresh level), `quality` (`lean`: loudest minus quietest at or over 6 dB; `weak`: under it), `best_radio` (index into the `df_radio` lines) and `best_iface`, `margin_db`, `along_m` only when every radio that heard it has a position (the power-weighted mean of their positions along the baseline, metres), `bearing_deg` and `bearing_err_deg` (additive, JSONL 2.4.0, 2026-11-17) only when the radios are placed in two dimensions (`--df-iface NAME@X,Y`) and a bearing can be given: the compass direction, `0`, `45` .. `315` (0 north, 90 east), in which the levels lean from the centroid of the radio positions, and how far a 3 dB error on one radio moves it, `15`, `30` or `45`; both integers, both absent in the common case (a transmitter not close to the array, a radio that did not hear it), never with `along_m`, `rssi` (an array in `df_radio` order, the radio's mean level in dBm as measured, or `null`), `level` (the same less each radio's `bias_db`: what the loudest radio, the margin and `along_m` are computed from), `last_seen`. **Change-only** on the quality, the loudest radio, which radios heard it, the margin in 3 dB bands, `along_m` in 0.25 m bands, `bearing_deg` and `bearing_err_deg`. Not a fix: levels on a line say nothing of side or range, and the bearing is a lean in 45 degree steps with no range. No alert reads it. |
| `df_radio`           | `radio`           | additive 2026-11-16 (JSONL 2.2.0), [[direction-finding]] — only with `--df-iface`: one line per radio of the direction-finding table. `radio` (0 is the sensor radio), `iface`, `role` (`sensor` or `df`), `pos_m` when given, `x_m` and `y_m` (additive, JSONL 2.4.0: metres east and north, when the radio was placed with `NAME@X,Y`; never with `pos_m`), `open`, `running`, `noted` (frames that reached the table), and for a `df` radio `bias_db` once measured (dB it reads above radio 0, the median over shared transmitters), `frames` (admitted by the radiotap gate), `rejects`, `retune_failures`; `noise_dbm` (additive, JSONL 2.20.0, sloth-mesh#22), the radio's noise floor, written only while a level is held: the definition is `monitor_noise_dbm`'s on `sensor_health`, and radio 0's is that same value. **Change-only** on open, running, whether anything was noted, whether a retune was refused, `bias_db` in 3 dB bands, and whether a `noise_dbm` is held with its 3 dB band; never on a count. |
| `gnss_fix`           | *(singleton)*     | additive 2026-11-02, [[gnss]] — the `--gps` receiver's newest TPV, only with a `--gps` reader: `src`, `fix_ts`, `mode` (0 unknown, 1 none, 2 2D, 3 3D), `status` (gpsd's, -1 absent), `nsat` / `usat` (-1 before a SKY), `hdop` / `vdop` / `pdop` (0 unknown), `lat` / `lon` (five decimals, only with a position), `alt_m`, `eph`, `epv`, `speed_mps`, `track_deg`, `rx_time_ms` (the receiver's `time` as unix ms) and `time_off_ms` (receiver minus host wall clock at receipt; coarse, no PPS) when the TPV carried a parseable time, `leap`, `jam` (u-blox jamming indicator, -1 absent), the seven `gst_*` sigmas once a GST arrived, `tpv_count`. **Change-only** on bands: mode, status, the used-count band (0, 1–3, 4–5, 6–7, ≥8: `uSat` flaps by one every few seconds on a moving or urban receiver, and which bird joined or left is `gnss_sat`'s `used`), `nsat`/4, the HDOP / PDOP bands (<1, <2, <5, ≥5), the offset band (\|off\| <500 ms, <2 s, <10 s, ≥10 s, unknown) **with hysteresis** (the band moves only once the offset clears the edge by a quarter of it — 125 ms, 500 ms, 2.5 s — because a 9600-baud receiver's serial latency hovers around 500 ms), the speed band (<0.5, <2, <30, ≥30 m/s), the jam band (0, 1–63, 64–127, ≥128; `jam` is **sticky**: gpsd attaches it only to the TPV after a UBX-MON-HW poll, so the last value holds for 10 TPVs before reading -1), has-position; the position and the raw figures are written, never signed |
| `gnss_sky`           | *(singleton)*     | additive 2026-11-02 — the newest SKY's summary: `src`, `sky_ts`, `nsat`, `usat`, `rows` (satellites kept, at most 48), `overflow` (listed past that), `hdop`, `vdop`, `pdop`, `gdop`, `tdop`, `cn0_mean`, `cn0_max`, `cn0_sd` (over the rows with a C/N0), `cn0_n`, `passes`. **Change-only** on `nsat`/4, the used-count band (as `gnss_fix`), the three DOP bands and the mean-C/N0 band (<25, 25–35, ≥35 dB-Hz) |
| `gnss_sat`           | `gnssid`+`prn`    | additive 2026-11-02 — one satellite in view, per satellite rather than an array in `gnss_sky` so a consumer keeps a table keyed by the row and one change costs one line: `gnss` (GPS / SBAS / Galileo / BeiDou / IMES / QZSS / GLONASS / NavIC, `""` when gpsd sent no gnssid), `gnssid` (-1 absent), `svid`, `prn`, `sigid`, `el`, `az` (degrees; **absent** when gpsd sent none — never -1, which is a bird one degree under the horizon that gpsd still lists; `el` may be negative), `cn0` (dB-Hz, one decimal; **absent** when the receiver lists the satellite but does not track it), `used` (in the solution), `health` (0 unknown, 1 ok, 2 unhealthy, -1 absent), `sky_ts`. **Change-only** on identity, `used`, `health`, C/N0 to 6 dB, elevation and azimuth to 15° (absent as its own band): a steady sky is a 300 s heartbeat per satellite, a satellite rising, joining or leaving the solution or crossing a band is one record. **A satellite that sets writes nothing**: only the current sky is walked, so a consumer infers a set satellite from its heartbeat lapsing (slothweb drops a row quiet for 660 s, two heartbeats and a margin); one that sets and re-rises inside a heartbeat with the same bands is silent too. A row sitting on a band edge writes a line per pass until it moves off it — bounded to that row, accepted ([[gnss]]) |
| `adsb_aircraft`      | `hex`             | additive 2026-11-05, #26 slice 1, [[adsb]] — one aircraft the `--adsb` decoder (readsb / dump1090-fa `aircraft.json`) lists, only with `--adsb`: `hex` (the 24-bit address as 6 lower-case hex digits, `~`-prefixed for a non-ICAO address such as TIS-B — a separate key from the same digits without it), `non_icao` (0/1), `state` (`live`; `gone` once, when the decoder has not heard it for 60 s), `src` (`file:/path`, `sbs:HOST:PORT`, `beast:HOST:PORT`), `source_type` (the decoder's `type`: `adsb_icao`, `mode_s`, `mlat`, `tisb_other`, ...; for `beast://` sloth's own decode, readsb's names: `adsb_icao`, `adsb_icao_nt`, `adsb_other`, `tisb_icao`, `tisb_trackfile`, `tisb_other`, `adsr_icao`, `adsr_other`, `mode_s`, `mlat`; `""` absent, as for every `sbs://` row), `flight` (callsign, trailing spaces trimmed), `squawk` (4 octal digits), `category` (`A0`..`D7`), `emergency` (`none`, `general`, `lifeguard`, `minfuel`, `nordo`, `unlawful`, `downed`, `reserved`; `""` absent) — each `""` when the decoder never sent it — `on_ground` (0/1), `alt_baro` / `alt_geom` (ft; each **omitted** when unknown), `alt_band` (-2 ground, -1 unknown, 0..9 one per 1,000 ft below 9,750 ft with edges at x,750 ft, 10.. one per 4,000 ft above; the held band, below), `gs` (kt), `track` (°), `baro_rate` / `geom_rate` (ft/min), `lat` / `lon` (five decimals, only as a valid pair) with `pos_ts` (wall time of the position: read time minus `seen_pos`), `rssi` (dBFS), `messages` — each figure omitted when unknown, never 0 — `first_seen` (the first document that listed it), `last_seen` (read time minus `seen`). Sticky: a key the newest document omits keeps its last value. **Change-only** on identity, `first_seen`, the altitude band **held with 100 ft hysteresis** (every edge 250 ft from both the whole-thousand and the x,500 levels where aircraft fly level), the 0.1° position cell **held** until the position leaves it by 0.01°, has-position, squawk, emergency, callsign and category; never the altitude, position, speed, track, rates, RSSI, `seen`, `messages` or `source_type` (readsb's best source flips between ADS-B, MLAT and Mode S). An aircraft level in one cell is a 300 s heartbeat; a band crossing, a new cell, a squawk / emergency / callsign change is one record. The `gone` record is written once per expiry, unconditionally, and re-signs the slot so a returning address is fresh. No `%f` (locale) |
| `aprs_packet`        | *(event)*         | additive 2026-11-05, [[aprs]] — one APRS packet the `--aprs` Dire Wolf decoder logged (its `-L` CSV, `src/log.c` 1.7) or the `--aprs-agw` AGW socket read, only with `--aprs`; written once per packet (src/aprs.c's ring, this writer's own cursor), not deduplicated: `src` (`file:/path` or `agw://host:port`), `seq` (sloth's packet count from 1), `chan` (Dire Wolf's channel, or the AGW radio port), `utime` (Dire Wolf's clock at decode, or the AGW path's own read time), `source` (an AX.25 callsign: 1-6 of `[A-Z0-9]`, optionally `-` and 1-2 more), then **only when the line carried them**, never a 0 or `""` for absent: `heard` (the station heard on the air: the source itself, or the digipeater) with `direct` (0/1), `level` (audio level), `error`, `dti` (APRS101 data type indicator, one byte), `name` (object / item name, else the source), `symbol` (table + code, two bytes), `lat` / `lon` (6 dp, as a pair), `speed_kt`, `course` (degrees), `alt_m` (metres), `freq`, `offset`, `tone` (as Dire Wolf wrote them), `system`, `status` (Mic-E), `telemetry`, `comment` (free text from the transmitter: printable ASCII, any other byte `?`, at most 64 bytes, the comment 128), and, **additive JSONL 2.22.0, `--aprs-agw` only** ([[aprs]] § Slice 4, #254): `tocall` (the AX.25 destination), `path` (the full digipeater path, `*` on a digi that has repeated it), `igate` (1: this packet's info is a third-party header — the sender is gating RF), `msg_kind` (1-5: message / ack / rej / bulletin / announcement) with `msg_addressee` (never the message text or id: owner ruling 2026-11-30), and any of `wx_wind_dir_deg`, `wx_wind_mph`, `wx_gust_mph`, `wx_temp_f`, `wx_rain_1h_cin`, `wx_rain_24h_cin`, `wx_rain_mid_cin`, `wx_humidity_pct`, `wx_pressure_dmbar`, `wx_luminosity_wm2` the positionless weather report carried. |
| `aprs_station`       | `call`            | additive 2026-11-05, [[aprs]] — one station (a packet's `source`), only with `--aprs`: `call`, `state` (`live`; `gone` once, when unheard for 3600 s), `src`, `first_seen` / `last_seen` (Dire Wolf's `utime` of its first and newest packet this visit), `packets` (this visit), and when known `via` with `direct` (the newest packet's), `heard_direct` (0/1: any packet heard direct; always written), `level`, `best_level`, `dti`, `symbol`, `lat` / `lon` / `pos_ts` (the newest position and its `utime`) with the `speed_kt` / `course` / `alt_m` that came with it, `system`, `status`, `comment`, and, **additive JSONL 2.22.0** ([[aprs]] § Slice 4, #254): `igate` (1: sticky, any packet this visit was a third-party header) and `messages` (a running count of message/ack/rej/bulletin/announcement packets this visit, present only once non-zero). An object's or item's position, symbol and comment are not its sender's and never appear here (`igate` and `msg_kind` describe the sender regardless). **Change-only** on `aprs_station_sig()`: the call, `first_seen`, the held 0.01° cell (0.001° hysteresis), has-position, the symbol, `heard_direct`, `igate` — never the count, the message count, times, level, via or comment — plus the 300 s heartbeat; the gone record re-signs the slot. |
| `rtl433_device`      | `model`+`id`      | additive 2026-11-14, #208 slice 1, [[rtl433]] — one sub-GHz device the `--rtl433` `rtl_433` event log fed, only with `--rtl433`: `src` (`file:/path`), `model` and `id` (the key; `id` as written, an integer id as its own decimal spelling), `first_seen` / `last_seen` (the **host's** clock at the read — rtl_433's own `time` format follows its `-M time` options and the locale, and the file does not say which, so it is not read), `msgs` (lines merged into this row), `other_keys` (keys the decoder wrote that this slice does not store — the per-model fields; a rising value is the field set of whatever is on the air, not a fault), then **only when a line carried them**, never a 0 or `""` for absent: `dev_type` (rtl_433's `type`, renamed so it does not collide with the envelope's), `subtype`, `channel`, `mic` (`CRC` / `CHECKSUM` / `PARITY` only), `mod` (`ASK` / `FSK` / `LoRa` only), `protocol`, `freq_mhz` (rtl_433's `freq` for an ASK or LoRa decode, `freq1` for FSK — its branches are exclusive), `freq2_mhz` (the other FSK tone), `rssi`, `snr`, `noise` (dB), `battery_ok` (0 empty .. 1 full), `temperature_C` **or** `temperature_F`, `humidity` (%), and `pressure_kPa` **or** `pressure_hPa` **or** `pressure_psi` — a reading goes out under the key it arrived under and is never converted (DATA_FORMAT.md's rule is the sensor's native unit). **Change-only** on `rtl433_device_sig()`: the key, `first_seen` (an evicted row heard again is a new row), the discrete facts, RSSI in 3 dB steps, the frequency in whole MHz, the readings to one unit and `battery_ok` to a tenth — never `msgs`, `last_seen`, `other_keys`, `snr`, `noise` or `freq2_mhz` — plus the 300 s heartbeat. No `gone` record: the table retires nothing by age, so a row leaves only by eviction (`rtl433_evicted`). |
| `victron_device`     | `mac`             | additive 2026-11-15 (carried by JSONL 1.9.0, see Versioning; `services` and `values_src` 1.10.0), [[victron]] — one Victron device row from the file `--victron` tails (the `sloth-va` helper's output; sloth itself connects to nothing), only with `--victron`: `src`, `mac` (the key, lower case), then only when known `serial` (the owner's), `model`, `record` (the Instant Readout record type), `session` (the newest GATT session's outcome) and `services` (1.10.0: that session's service UUIDs, lower case, comma separated; sloth-va lists them only for `no_supported_service`, so a later session without a list clears it); `first_seen`, `last_seen`, `last_readout`, `last_gatt` (the host's clock at the read, 0 never), `readings`, `sessions`, `rssi` when known, `values_src` (1.10.0) once the row holds a value (`readout` or `gatt`: which path delivered the newest record that carried values; the fleet rule and slothweb's Victron tab read it), and each kept value under sloth-va's unit-suffixed name (`voltage_v`, `current_a`, `power_w`, `consumed_ah`, `soc_pct`, `ttg_min`, `temperature_c`, `aux_voltage_v`, `mid_voltage_v`, `input_v`, `output_v`, `alarm_reason`, `aux_input`, `device_state`, `charger_error`, `off_reason`, and since 2.1.0 the inverter record's `ac_voltage_v`, `ac_current_a`, `ac_apparent_va`), three decimals. Values are sticky: a record without one does not erase it. **Change-only** on `victron_device_sig()`: the key, `first_seen`, `serial`, `model`, `record`, `session`, `services`, `values_src`, which values are present, and each value banded (voltages 0.1 V, current and Ah 1, SOC 1 %, power 10 W, temperature 1 C, TTG 10 min, enumerations exact) — never `readings`, `sessions`, `last_*` or `rssi` — plus the 300 s heartbeat. No `gone` record. |
| `vdl2_station`       | `addr` + `addr_type` | additive 2026-12-31 (2.30.0, #301 slice 2), [[vdl2]] — one VDL Mode 2 transmitter from the file `--vdl2` tails, only with `--vdl2`: `src`, `addr` (six lower-case hex digits, `adsb_aircraft`'s `hex` spelling) and `addr_type` (`aircraft`, `ground_station`, `all_stations`, `reserved`), together the key because an aircraft and a ground station may carry the same 24 bits; `first_seen`, `last_seen` (the host's clock at the read), `msgs`, `payloads` (frames whose payload sloth stepped over and did not keep); then only when known `status` (`airborne`, `on_ground`), `cr` (`command`, `response`), `frame_type` (`I`, `S`, `U`), `cmd` (the frame type's command word, absent for an I frame), `dst_addr` with `dst_type`, `freq_hz`, `sig_dbfs` and `noise_dbfs` (dBFS, one decimal), `skew_ppm` (two decimals), `fec_octets`, `burst_octets`. Values are sticky, except that `cmd` follows `frame_type`. Every word is sloth's own for an enumeration: no string of dumpvdl2's file, no message text, registration or site name is on it. **Change-only** on `vdl2_station_sig()`: the key, `first_seen`, `status`, the 3 dB level band the row holds (it moves only 1.5 dB past an edge) and the 25 kHz channel, never the counts, `last_seen`, `cr`, `frame_type`, `cmd`, the destination, `noise_dbfs`, `skew_ppm`, `fec_octets` or `burst_octets`, plus the 300 s heartbeat. No `gone` record. |
| `sensor_health`      | *(singleton)*     | The sensor's own state rather than an observation — one line per tick, not one per table row (#91). Monitor radio's requested vs **confirmed** channel plus lifetime retune failures; both capture workers' `_open`/`_running` liveness, the classified `_exit` reason and libpcap's raw `_exit_detail`; `pcap_stats()` lifetime totals and per-tick deltas for received / libpcap-dropped / NIC-dropped; the bounded-table eviction tally; and lifetime write-failure counts across every on-disk sink (#92); whether a launch-time `--iface`/`--monitor-only` scope is enforced or has failed closed (`scope`, `scope_not_enforced`, #85), plus a lifetime count of frames the scope boundary itself refused (`scope_dropped`, #85 wave 8); and the data socket's own occupancy and per-peer refusals (`socket_clients`, `socket_peer_refused`, #135); and a lifetime parse-fault tally (`parse_faults` plus one `parse_fault_<kind>` each, #126). `_open` 1 with `_running` 0 is a dead capture thread behind a still-open handle — the case that used to be indistinguishable from a quiet segment. Change-only with a 300 s heartbeat. Full field list and the eviction tally's coverage limits in the section below. |

### Distance estimate fields (2026-10-26)

An **estimate from signal strength** of how far the transmitter is from
the sensor: walls, bodies and reflections dominate, and it is **not a
location**. The typical indoor error is a factor of two, and a factor of
five when a wall, a body or the antenna's orientation intervenes
(`research/papers/rssi-distance-estimation.md`). No alert rule reads it.
All four fields are **omitted** when the row has no estimate — an RSSI of
0 or "not available", or no known channel — so an absent `est_dist_m`
means "no estimate", never 0 m.

| Field | Type | Meaning |
|---|---|---|
| `est_dist_m` | number | ITU-R P.1238-10 eq. (1) solved for distance from the median RSSI of the last `rf.median_k` samples, **quantised**: 0.5 m steps below 10 m, 1 m below 100 m, 10 m above |
| `est_dist_band` | string | `immediate` (< 1 m), `near` (1–3 m), `room` (3–10 m), `building` (10–30 m), `far` (> 30 m). A boundary is crossed only by a margin (3 dB, or two standard errors of the median when larger) held for 10 s, so a stationary device keeps its band under noise |
| `est_dist_trend` | string | `approaching` / `steady` / `leaving` from the median-RSSI slope over 30 s with hysteresis; `unknown` until four points span 6 s |
| `est_ptx_source` | string | where the transmit power came from: `tpc_report` (802.11 TPC Report), `country_max` (Country element ceiling less Power Constraint, used only when at most 20 dBm and never on 6 GHz — **an upper bound**, so the distance is too and the band may read one farther than the AP is), `ble_ext_tx_power` (extended report header), `ble_ad_tx_power` (TX Power Level AD type), `assumed` (nothing announced) |

Nothing else about the estimate — the interval, the sample spread, the
calibration — leaves the process; those are on the TUI's detail panes.
See [[rf-distance]].

### `sensor_health` — the sensor's self-report (#91)

Every record above answers "what did sloth see". This one answers "was
sloth able to see". It is the only **singleton** record in the stream:
one line per tick describing the collector itself, not one line per row
of a table.

It exists because "healthy with no detections" and "not observing" were
indistinguishable to a consumer. A capture thread that died left its
pcap handle open and its tables static; a `--hop` retune that failed
left the UI on the intended channel; NIC and libpcap drops were never
read at all. All three look exactly like a quiet segment, and a quiet
segment is the normal state of a well-placed sensor — so the absence of
records carried no information either way.

**Additive.** A new record type. No existing record, field or field name
changes, so nothing downstream breaks (MISSION §4.3). A consumer that
does not know the type ignores it, as it would any other.

| Field | Meaning |
|-------|---------|
| `capture_iface` | device the IP data-stream handle is bound to (`any`, or a fallback device name); `""` = capture never opened; `replay` = an Ethernet/Linux-cooked `--replay` file is the source (#119) |
| `capture_linktype` | additive, 2026-10-26 — the IP data stream's pcap link type (DLT) while it is open: `1` Ethernet, `113` / `276` Linux cooked (`any`), `127` radiotap (IP decoded from 802.11 data frames heard on the air, #72); `-1` while the stream is not open. Set at open, so it is in the change-only signature as itself. A raw fact: slothweb's capture scope reads it to tell IP records heard off the air from the host's own interfaces' ([capture scope](capture-scope.md)); sloth classifies nothing |
| `monitor_only` | additive, 2026-10-26 — `1` when `--monitor-only` put the monitor radio on the IP stream's allow-list (#35), else `0` |
| `monitor_iface` | the 802.11 monitor radio; `""` = none found; `replay` = a radiotap `--replay` file is the source (#119) |
| `monitor_err` | last monitor open/retarget error, `""` = none |
| `chan_requested` | channel `--hop` last asked the radio for; `0` = the hopper has never ticked |
| `chan_confirmed` | channel the platform last **acknowledged** — where the radio actually is |
| `chan_confirmed_ok` | `1` when those agree (or nothing has been requested yet), `0` on a live unconfirmed retune |
| `chan_retune_failures` | lifetime failed `set_channel()` calls; never reset, so a flapping radio stays visible |
| `chan_retune_last_errno` | additive, #91 — errno of the most recent **failed** retune, carried from the nl80211 ack (`NLMSG_ERROR.error`) or synthesised by the platform layer (`ENODEV` unknown iface, `EOPNOTSUPP` no nl80211 / no radio / no `WITH_WIFI`, `ETIMEDOUT` no ack inside 200 ms). Kept across later successes, so it names the cause of the count above; `0` = no retune has ever failed. The number is the host's errno value — read `chan_retune_reason` for a portable name |
| `chan_retune_reason` | additive, #91 — `chan_retune_last_errno` bucketed: `none`, `EPERM` (no `CAP_NET_ADMIN`), `EACCES`, `EBUSY` (another user of the radio), `EINVAL` (a frequency the driver will not take), `ENODEV`, `ENOENT`, `EOPNOTSUPP`, `ETIMEDOUT`, `EIO`, or `other`. A closed vocabulary a consumer can switch on |
| `hop_channels` | channels in the `--hop` rotation; **0 means hopping is off**, which is why the counters below are emitted rather than suppressed — an absent field would read as "hopping, nothing heard" |
| `hop_visits`, `hop_frames` | lifetime dwells begun and monitor frames attributed to them, all channels. `hop_visits` not advancing between records is a stuck scheduler |
| `hop_silent_channels` | channels visited at least once that have never produced a frame — the "tuned but deaf" shape. An unvisited channel is not counted: it is unmeasured, not silent |
| `hop_cur_visits`, `hop_cur_frames` | the same two for the channel being dwelt on now |
| `hop_dwell_planned_ms`, `hop_dwell_measured_ms` | lifetime mean planned vs actually-served dwell. A dwell is serviced only when the poll loop next runs, so measured is the plan rounded up to the poll interval; when these diverge the scheduler's airtime model is wrong. Both are emitted so a consumer can read the ratio without knowing sloth's poll interval |
| `hop_dwell_last_planned_ms`, `hop_dwell_last_measured_ms` | the most recently completed dwell |
| `hop_dwell_worst_overshoot_ms` | largest measured-minus-planned seen, lifetime high-water mark |
| `hop_dwells_completed` | dwells that have ended; the denominator behind the means, and 0 while the first is still in flight |
| `cue_active` | additive, JSONL 2.13.0 (2026-11-24, #248, [[passive-cueing]]) — **only under `--cue`**, absent otherwise, and present (zeros) under `--cue` while no monitor interface runs the scheduler: the cues running now, 0..4. In the signature |
| `cue_started`, `cue_refused` | only under `--cue` — lifetime cues started, and cues refused for any reason (a limit, no channel, a channel in no rotation). Each enters the signature as its decade, never the count, so a flood of false triggers does not write a line per refusal |
| `cue_refused_limit` | only under `--cue` — the refusals at a limit (four at once, eight started in ten minutes, the cued half of a radio's time): what `SENSOR_SUPPRESSED`'s `suppressed:cue` reads per minute. Outside the signature |
| `cue_cued_ms` | only under `--cue` — radio 0's measured time in cued dwells, lifetime (a re-deal of the shares when a sensor radio is lost or returns does not reset it), by the scheduler's own dwell accounting. Outside the signature |
| `capture_*` / `monitor_*` | the per-stream block below, once for each of the two handles |
| `monitor_noise_dbm` | additive, JSONL 2.20.0 (2026-12-01, sloth-mesh#22) — the first sensor radio's noise floor in whole dBm, **written only while a level is held**, never as 0 or a placeholder. From radiotap dBm Antenna Noise (present bit 6): frames from that radio that passed their FCS and carried -127..-1 (0, positive and -128 are not readings), a dropped duplicate included; a plain mean of the first 64, then an exponential mean of weight 1/64, rounded to 1 dB (`src/radio_noise.h`). 60 s without such a frame and no level is held; the next frame starts a new mean. Under `--hop` it is a mean over the channels visited. Absent for a radio whose driver does not report the field, which is every mac80211 driver (rtw88 included); an out-of-tree driver that does report it may give a constant, so a value that never moves is not a measurement. Only the header's first present word is read: a figure per antenna in a later word, or in a vendor namespace, is not. A `--replay` of a capture that carries the field feeds it. Outside the signature |
| `mon_extra_radios` | additive, JSONL 2.3.0 (2026-11-16, [[multi-radio-sensing]]) — how many `--monitor-iface` radios were named beside the first. `0` is the one-radio run and none of the `mon_*` members below is written. sloth-wifi's record only. In the signature |
| `mon_dup_dropped` | only with `mon_extra_radios` > 0 — frames dropped because an identical frame from a **different** sensor radio had been delivered within 5 ms of capture time, all radios, lifetime. A dropped frame reached no counter, ring, parser or detector. Outside the signature (each radio's count enters as a decade) |
| `mon_dedup_evicted` | only with `mon_extra_radios` > 0 — entries under a second old that the fixed de-duplication table evicted to make room; a duplicate of an evicted frame is delivered, so a non-zero value bounds how many frames may have been seen twice. Signed none/some |
| `mon_rK_iface` | only with `mon_extra_radios` > 0, K = 0 .. `mon_extra_radios` — sensor radio K's interface; K = 0 is `monitor_iface`. A radio that was named has its block whether or not it could be opened |
| `mon_rK_state` | `not_open` (named, could not be opened at start: the reason is `mon_rK_err`), `open`, `running`, `lost` (its reader ended on its own, the device went away; not reopened), `stopped`. In the signature |
| `mon_rK_err` | why it is `not_open` or `lost`: sloth's own line for an absent or non-monitor interface, libpcap's text for a lost one; `""` otherwise |
| `mon_rK_freq` | centre frequency in MHz from the radiotap header of the last frame radio K received (a dropped duplicate included): where the radio is, whoever tuned it. `0` before a frame or when the driver reports none |
| `mon_rK_chan` | the channel radio K's last retune confirmed under `--hop`; `0` without `--hop` or before one. For K = 0 this is `chan_confirmed` |
| `mon_rK_hop_channels` | how many channels of the `--hop` list are radio K's share; `0` not hopping. Signed as zero / non-zero: it moves when a lost radio's channels are dealt out again |
| `mon_rK_frames` | frames radio K delivered to the 802.11 path, lifetime. Outside the signature |
| `mon_rK_dup_dropped` | radio K's share of `mon_dup_dropped`. Signed as its decade (0, 1-9, 10-99, …, a million and more), never the count |
| `mon_rK_retune_failures` | retunes of radio K the platform refused, lifetime; K = 0 is `chan_retune_failures`. Signed none/some |
| `mon_rK_noise_dbm` | additive, JSONL 2.20.0 — radio K's noise floor, defined and omitted as `monitor_noise_dbm`; K = 0 is that same value. Only with `mon_extra_radios` > 0. Outside the signature |
| `evictions` | total observations discarded by a full bounded table, lifetime |
| `evict_alert`, `evict_top_host`, `evict_pnl_client`, `evict_pnl_ssid`, `evict_dhcp_event`, `evict_eap_session`, `evict_device`, `evict_beacon_ap`, `evict_seqnum_client`, `evict_assoc_pair`, `evict_assoc_req`, `evict_wps_session`, `evict_evidence_frame`, `evict_probe_client`, `evict_pm_forge`, `evict_queue_evict`, `evict_iso_sta`, `evict_pcap_cooldown`, `evict_dns_log`, `evict_tls_log`, `evict_quic_log`, `evict_http_log`, `evict_ntp_log`, `evict_icmp_log`, `evict_rf_channel`, `evict_http_flow`, `evict_bgp_session`, `evict_ldap_event`, `evict_kerb_event`, `evict_smb_session`, `evict_ssh_flow`, `evict_rdp_flow`, `evict_snmp_flow`, `evict_mqtt_flow`, `evict_mdns_service`, `evict_nbns_name`, `evict_arp_hist`, `evict_frag_bss`, `evict_frag_sta`, `evict_frag_session`, `evict_frag_assoc`, `evict_frag_mpdu`, `evict_ndp_ra`, `evict_rogue_radius`, `evict_ssdp_device`, `evict_onvif_device`, `evict_smtp_flow`, `evict_eapol_pending`, `evict_deauth_obs`, `evict_deauth_victim`, `evict_rtsp_exchange`, `evict_rtsp_stream`, `evict_lan_role`, `evict_ble_device`, `evict_bredr_lap`, `evict_ble_flood`, `evict_frag_ap_ident`, `evict_probe_latency`, `evict_rtl433`, `evict_probe_hist`, `evict_vdl2` | the same total broken out per table, in `sh_evict_t` order |
| `storage_failures` | total write failures across every on-disk sink, lifetime (#92) — "I detected something but could not persist the evidence", which used to be stderr-only or, for EAPOL, a view-header count nobody piping this stream would ever see |
| `storage_jsonl_failures`, `storage_pcap_failures`, `storage_eapol_failures` | the same total broken out per sink: the `-o` log, per-alert pcap export, and the EAPOL 22000/handshake-pcap export. Since #92 slice 3 the pcap and EAPOL counts also include a failed append to that directory's hashed manifest ([[pcap-export]] §5) — the record of the evidence failed, the evidence itself did not. No new field |
| `pcap_dir_free_mb` | MB free on the filesystem holding `--pcap-dir`, or **-1 for not measured** (no `--pcap-dir`, or `fstatvfs` failed). -1 rather than 0 on purpose: 0 free would read as a full filesystem on every sensor that exports no pcaps, which is most of them (#96) |
| `pcap_dir_free_inodes` | free inodes on that same filesystem, or **-1 for not measured** — which here also covers a filesystem with no fixed inode table (btrfs and most network filesystems report `f_files == 0`, which is not the same as "none left"). **Read this before `pcap_dir_free_mb`, not after.** Before #166 `--pcap-dir` was the only operator-named sink with no cap and no sweep: `alert_pcap_dump()` wrote one file per firing and never removed one. It therefore exhausted *inodes* long before bytes, and inode exhaustion surfaces as `ENOSPC` with free space still showing. Measured on the author's own monitor host, 2026-10-13: 15,919,490 alert pcaps, 77 GB, ~93% of the filesystem's inodes consumed — while `df -h` read 39% used the whole time. A consumer alerting on the MB figure alone would have called that sensor healthy (#96) |
| `scope` | launch-time capture scope (#85): `none` (no `--iface`/`--monitor-only`), `enforced` (every requested interface pinned and still the same interface), `no_capture` (scope requested, no live data-stream worker: no handle, or the capture thread has exited — `capture_exit` says why; before 2026-10-19 a worker that died behind a still-open handle read `enforced`), `degraded` (at least one requested interface failed closed) |
| `scope_not_enforced` | `1` when a scope was requested and `scope` is not `enforced`. This flag means in-scope traffic is not being observed. **It does not mean nothing out of scope was collected.** The allow-list governs the **IP capture stream only**; the 802.11 monitor stream is deliberately outside it (owner decision, 2026-10-04), so `probe_open()` opens whatever monitor radio it discovers at startup regardless of `--iface`, and 802.11 frames from that radio are collected and exported whatever this flag says. The one place the allow-list does reach the radio is an interactive `[m]` retarget, which is refused for an interface outside a non-empty list (#85). A consumer that needs "only these interfaces" must therefore scope the monitor radio out of band — `--monitor-only`, or no monitor-capable adapter present |
| `scope_requested` | allow-list entries (`--iface` names plus the `--monitor-only` radio) |
| `scope_enforced` | of those, how many are still admitting frames |
| `scope_generation` | bumps each time a pinned interface fails closed; a consumer can tell a second failure from a repeat of the first |
| `scope_dropped` | lifetime count of frames refused by the scope boundary itself — an allow-list active but the frame couldn't be attributed to a still-valid pinned interface (#85 wave 8). Authorization failures only (owner decision, 2026-10-19). Distinct from the runtime `[y]` deselect, an operator toggle that doesn't bump this counter with or without an allow-list — a `[y]` on a pinned, still-valid interface refuses its frames uncounted (until 2026-10-19 that case was counted under an allow-list, contrary to this row); a value that keeps climbing on an `enforced` scope means traffic is arriving on an interface the operator did not authorise, not just that some is missing |
| `tuned_count` | how many `--tune` registry knobs are off their shipped default, `0` on a stock run (#82). Since #120 the registry also holds the remaining compile-time detector thresholds and the retention/cadence values behind `--correlate-retain`, `--handshake-retention` and `--db-*`, so those count here too — **additive**: no field changed, more names can appear |
| `mon_bad_clock` | lifetime count of 802.11 frames whose capture timestamp was `<= 0` — the epoch or before it, which no live kernel produces (#92). Nothing is substituted when it happens: every record is stamped from the frame's own capture timestamp, so a broken capture clock produces records carrying that clock rather than a silently corrected one. A climbing value means the timestamps in this stream cannot be trusted for correlation, which is otherwise indistinguishable from a quiet radio |
| `tuned` | the knobs themselves, comma-joined `name=value` in registry order, `""` on a stock run. The count alone would not say *which* rule went quiet, and a raised threshold is indistinguishable from a quiet segment without it. Truncates cleanly if it would exceed the field; see `--tune-list` for the full registry |
| `socket_peer_refused` | lifetime count of data-socket connections closed at accept because their peer already held `socket.max_per_peer` of the 16 client slots (#135). A peer is a uid on `unix:`, an address on `tcp:`, or the one shared bucket for anything the kernel cannot identify. Climbing means one party is trying to take more than its share — a consumer that reconnects without closing, or a local account crowding the listener. `0` when no `--data-socket` is configured. Appended after `tuned`; **additive** |
| `socket_clients` | data-socket clients connected right now, `0..16`; `0` when no `--data-socket` is configured (#135). Read together with the field above: refusals with `socket_clients` well under 16 is one peer at its cap, not a full listener. Enters the change-only signature as itself (it moves only on connect/disconnect); `socket_peer_refused` enters as a none/some band so a refusal loop cannot turn this record into a per-tick firehose — the running count rides the 300 s heartbeat |
| `parse_faults` | lifetime count of parse faults across every kind below (#126) — malformed input reaching sloth's parsers. Appended after `socket_clients`; **additive**. A sibling of `evictions`, never part of it: `evictions` stays the exact sum of the `evict_*` breakout |
| `parse_fault_radiotap_bad`, `parse_fault_dot11_runt`, `parse_fault_ie_overrun`, `parse_fault_rsn_malformed`, `parse_fault_mle_malformed`, `parse_fault_ip_truncated`, `parse_fault_ip_fragment`, `parse_fault_dns_name_bad`, `parse_fault_tls_malformed`, `parse_fault_frame_edge`, `parse_fault_fcs_failed` | the same total broken out per kind, in `sh_parse_fault_t` order. **Not in the change-only signature**: under a beacon flood or an `mdk4` mode-m run these climb on every frame, so they ride the heartbeat and any other transition's line. Some kinds are reserved and not yet measured — see *Parse faults* below before reading a 0 |
| `rss_kb`, `rss_hwm_kb` | this process's resident set and its lifetime peak, kB, from `VmRSS` / `VmHWM` in `/proc/self/status` (#121). Appended after the parse-fault breakout; **additive**. The pair that would have shown the 7.7 GB growth on the production sensor while it was happening rather than from systemd's accounting at stop |
| `sqlite_mem_kb`, `sqlite_mem_hwm_kb` | bytes SQLite's own allocator holds now and at its peak (`sqlite3_memory_used()` / `sqlite3_memory_highwater(0)`), kB. `-1` in a `WITH_SQLITE=0` build. Grows with page cache and prepared statements, not with the alerts DB **file** — a growing DB is a disk question, not this one |
| `malloc_kb` | bytes glibc's allocator has handed out and not had back — `mallinfo2()` `uordblks + hblkhd`, kB. `-1` on a libc without `mallinfo2()` (glibc < 2.33, musl). `rss_kb` well above this is freed-but-retained arena memory (fragmentation); the two climbing together is a live allocation that is never freed |
| `fd_count` | open descriptors in this process now (the sampler's own directory stream excluded). A slope is a handle leak — sockets, pcap dumpers, files on an error branch |
| `resolver_calls` | lifetime `getnameinfo(3)` calls — the one path that loads NSS modules sloth does not control. Stays `0` unless `--allow-active` started the DNS worker |
| `libs` | the parser libraries this process **loaded**, as `pcap: <pcap_lib_version()>; sqlite: <sqlite3_libversion()>`; either reads `none` in a build without it (#142). The loaded library, not the one built against: the distribution patches libpcap and sqlite independently of the sloth binary, so this is what to match against an advisory. Appended last; **additive**. Fixed for the life of the process, so it is outside the change-only signature and rides every line — no record of this type is ever without it |
| `btmon_iface` | the Bluetooth host source: `bluetooth-monitor` under `--bt-monitor`, `replay` for a DLT 254 `--replay` file, `""` when neither is configured — which is what says the zeros below mean "not listening", not "nothing heard" (#144 slice 2). Appended after `libs`; **additive** |
| `btmon_err` | why `--bt-monitor` could not open the channel (no such device, permission, a datalink other than 254), `""` = none |
| `btmon_open` … `btmon_stale_secs` | the per-stream block below, for the HCI monitor worker. `btmon_stats_valid` may stay `0` for the whole run: libpcap's Bluetooth monitor backend need not implement `pcap_stats()`, and `0` there means *not measured*, not *no drops* |
| `ble_controllers` | primary-type controllers **present now**: announced by a NEW_INDEX with type `0x00` (HCI_PRIMARY; AMP controllers are not counted) and not since removed by DEL_INDEX, among up to 8 tracked. A controller already up when sloth started is counted too — the kernel replays the index list to a new monitor socket — and one that resets or is rfkill-toggled is removed and re-announced, so it counts once, not once per announcement |
| `ble_devices` | rows in the BLE advertiser table now |
| `ble_records` | every monitor record offered to the decoder, lifetime. Each lands in exactly one bucket: `ble_index_records`, `ble_adv_reports`, `ble_multi_report_rejected` (always 0 now), `ble_ext_adv_reports`, `ble_ext_adv_undecoded`, `ble_records_ignored`, `ble_records_malformed` or `ble_host_commands`, which therefore sum to it |
| `ble_adv_reports` | LE Advertising Report events (HCI LE Meta event 0x3E, subevent 0x02) decoded, lifetime, every report of each into the table. Counts events: one holding several reports counts once. With `ble_ext_adv_reports`, the `ble` sensor's observation count |
| `ble_multi_report_rejected` | **always 0** since 2026-10-23. It counted LE Advertising Reports with `Num_Reports` > 1, refused whole on the reading that the layout was ambiguous; Core v5.4 Vol 4 Part E §5.2 fixes arrayed parameters as consecutive per-report records, and every report of such an event is now decoded ([[ble]], "Multi-report advertising events are decoded"). The key is kept so an archive's series continues; an event whose `Num_Reports` disagrees with its bytes is `ble_records_malformed` |
| `ble_ext_adv_undecoded` | LE Extended Advertising Report events (subevent 0x0D) that reached no advertiser row: every report in them the tail of an open fragment train. Until the 0x0D decode it counted every 0x0D record; the name is kept so an archive's series continues, and the meaning narrowed with the decode (see [[ble]], "Extended advertising reports") |
| `ble_ext_adv_reports` | LE Extended Advertising Report events with at least one report decoded into the advertiser table, lifetime, Legacy-bit reports included — the observation count of a sensor whose stack scans with the extended commands. Counts events, as `ble_adv_reports` does. Additive (0x0D slice), inserted after `ble_ext_adv_undecoded` |
| `ble_ext_adv_fragments` | middle and last fragments of a fragmented extended advertisement, counted one per report and never walked (their Data starts mid-structure). Not a bucket: an event can hold tails and fresh reports together. For single-report events it equals `ble_ext_adv_undecoded`. Additive |
| `ble_ext_adv_partial` | of `ble_ext_adv_reports`, those decoded from a first fragment (data status incomplete or truncated): the row holds only the AD structures that fragment carried whole. Not a bucket. Additive |
| `ble_ext_trains_evicted` | open fragment trains pushed out of the 16-entry table; that train's later fragments were decoded as fresh reports, so a non-zero value says a mid-structure fragment may have reached the AD walker. Not a bucket. Enters the change-only signature as none/some; the counters above ride the heartbeat. Additive |
| `ble_records_ignored` | records outside the allow-list (ACL and SCO data, every other HCI event and command, MGMT traffic), dropped after reading at most their opcode. Link keys, LTKs and IRKs travel this channel; none of it is read or written anywhere |
| `ble_records_malformed` | allow-listed records whose length does not match their clause, or that were snapped (captured shorter than sent) — never decoded from a prefix |
| `ble_host_commands` | allow-listed host commands read (the scan, advertise and connect commands under `BT_OWN_TRANSMIT` in [[alerts]], their disables, Exit Periodic Inquiry Mode and Reset), lifetime |
| `ble_scan_mode` | `unknown`, `passive` or `active`: the LE scan type the host last set with LE Set Scan Parameters (0x200B) or LE Set Extended Scan Parameters (0x2041). **`unknown` until such a command is seen**, never inferred from the absence of one |
| `ble_scan_filter` | the Scanning_Filter_Policy from the same command: `basic`, `accept_list`, `extended`, `extended_accept_list`, or `unknown` |
| `ble_scan_accept_list` | `1` when that policy limits reports to the controller's Filter Accept List — the scan hears only devices the host already knows, and its silence about anything else is not a quiet room. `0` for an unfiltered policy, `-1` unknown |
| `ble_scan_enabled` | the last LE Set (Extended) Scan Enable: `1`, `0`, or `-1` unknown |
| `ble_own_tx` | `never`, `recent` (within 120 s) or `earlier`: the recency of the newest host command that makes the controller transmit (the list under `BT_OWN_TRANSMIT` in [[alerts]]). Bucketed, not latched. **`never` means no such command has crossed the channel since sloth opened it**, not that the controller is silent: one already advertising or page-scanning before then is not in it (see `ble_own_tx_baseline`). And `earlier` does not mean stopped — read `ble_own_tx_on` |
| `ble_own_tx_kind` | which one it was: `active_scan`, `inquiry`, `periodic_inquiry`, `advertising`, `ext_advertising`, `periodic_advertising`, `le_connect`, `bredr_connect`, `remote_name_request`, `inquiry_page_scan`, or `none` |
| `ble_own_tx_count` | such commands, lifetime |
| `ble_own_tx_secs` | seconds since the last one arrived, host clock; `-1` never. Outside the signature |
| `ble_own_tx_on` | the persistent kinds **on now**, comma-separated in the order above, `""` none: `advertising`, `ext_advertising`, `periodic_advertising`, `inquiry_page_scan`, `periodic_inquiry`, and `active_scan` while an LE scan is enabled under active parameters. Each stays on from its enable to its disable, Reset or DEL_INDEX, however old the enable — as far as commands since sloth opened the channel show |
| `ble_own_tx_asserted` | the kinds `BT_OWN_TRANSMIT` fires for now: on, or the kind's own newest command within 120 s. Same format |
| `ble_own_tx_baseline` | `1` when an HCI Reset has been seen on every tracked controller (and no more than 8 are in use), so `ble_own_tx_on` covers everything the controllers were told; `0` otherwise — then state set before sloth opened the channel may be missing from it. Power-cycling the adapter with sloth running normally gets it to `1` ([[ble]]) |
| `ble_index_records` | NEW_INDEX and DEL_INDEX records, lifetime — the accounting bucket `ble_records` sums over |

The Ubertooth capture stream (`--bt-capture`, #144 slice 3), appended
after the host block. **Every count is a sample**: the dongle hears one
RF channel at a time, and `btcap_sampling` says of how many. Nothing a
record carries is written here verbatim; no BR/EDR address beyond a LAP
exists anywhere in sloth ([[ubertooth]]).

| Field | Meaning |
|-------|---------|
| `btcap_iface` | `ubertooth` under `--bt-capture`, `""` when it is not given — which is what says the zeros below mean "not reading" rather than "nothing heard" |
| `btcap_state` | `off`, `waiting` (no pcap header read yet: not opened yet, or a FIFO with no writer), `streaming`, `eof` (the file ended or the FIFO's writer closed it), `refused` (not classic pcap, or a link type sloth does not read), `error` (open or read failed, or a record length that cannot be real), `stopped` |
| `btcap_err` | why `refused` / `error`, `""` = none. A refused link type reads `link type N refused: want 256 (BLE LL + PHDR), 192 (PPI around 251) or 255 (BR/EDR)`; pcapng reads `pcapng refused: write classic pcap ...` |
| `btcap_dlt` | the link type accepted, `-1` before the header |
| `btcap_refused_dlt` | the link type refused, `-1` none |
| `btcap_sampling` | `1_of_40_channels` for a BLE stream, `1_of_79_channels` for BR/EDR, `""` before the header |
| `btcap_stale_secs` | seconds since a record last arrived, host clock, `-1` never |
| `btcap_recv` | records framed out of the stream, lifetime. Each lands in exactly one of `btcap_drop`, `btcap_crc_bad` (2.7.0), `btcap_adv`, `btcap_scan_req`, `btcap_connect_ind`, `btcap_ext_adv_undecoded`, `btcap_data_pdus`, `btcap_other_pdus`, `btcap_bredr` |
| `btcap_drop` | refused at the pcap edge, malformed (a Length outside its PDU type's range, a short header), an advertisement cut off before its AdvA, or a record over 65535 octets |
| `btcap_truncated` | records whose PDU Length claimed more than was trusted — the record, or the Ubertooth's 50-octet capture limit. Counted beside their own bucket; nothing past the trusted length was read, and such a record's CRC was not there to check (`btcap_crc_unchecked`) |
| `btcap_adv` | advertising PDUs (ADV_IND, ADV_DIRECT_IND, ADV_NONCONN_IND, ADV_SCAN_IND, SCAN_RSP) that reached the device table as `sensor_iface` `ubertooth` |
| `btcap_scan_req` | SCAN_REQ heard: some scanner near the dongle is scanning actively (not sloth — sloth cannot transmit) |
| `btcap_connect_ind` | CONNECT_IND heard: a connection was set up |
| `btcap_ext_adv_undecoded` | ADV_EXT_IND, counted not decoded |
| `btcap_data_pdus` | data-channel PDUs (follow mode), counted, never decoded |
| `btcap_other_pdus` | AUX_CONNECT_RSP and reserved advertising PDU types |
| `btcap_bredr` | DLT 255 baseband packets |
| `btcap_bredr_iac` | of those, an inquiry access code (LAP 0x9E8B00–0x9E8B3F): a device near the dongle is inquiring |
| `btcap_bredr_laps` | rows in the BR/EDR LAP table |
| `btcap_crc_bad` | additive, JSONL 2.7.0 — records on the advertising Access Address whose CRC was there and wrong (Core Specification v5.4 Vol 6 Part B §3.1.1, CRCInit 0x555555): a bit error. **Dropped before anything was decoded**: no advertiser row, no SCAN_REQ or CONNECT_IND count. Its own bucket of `btcap_recv`, never also `btcap_drop` — even when something else is wrong with the record too, because the octets that say so are the suspect ones. The Ubertooth's `-n` mode checks no CRC; sloth does ([[ubertooth]]) |
| `btcap_crc_ok` | additive, JSONL 2.7.0 — records on the advertising Access Address whose CRC was there and right. Beside their own bucket, like `btcap_truncated`. `btcap_crc_bad` / (`btcap_crc_bad` + `btcap_crc_ok`) is the share of checked advertising packets that arrived bit-errored: how far the dongle is from what it hears |
| `btcap_crc_unchecked` | additive, JSONL 2.7.0 — records on the advertising Access Address that end before their 3 CRC octets (cut short, or a Length whose CRC would lie past the Ubertooth's 50 octets). Decoded under the trusted-length rules as before 2.7.0; beside their own bucket. Every record on the advertising Access Address is in exactly one of `btcap_crc_bad`, `btcap_crc_ok` and `btcap_crc_unchecked`; data-channel PDUs and BR/EDR are in none (their CRC is not checked) |

In the change-only signature the stream enters as its state, the link
type accepted or refused, the freshness bucket and none/some bands for
`btcap_drop`, `btcap_truncated` and (2.7.0) `btcap_crc_bad`; the record,
PDU and CRC counters move with every record and ride the emitted line
and the heartbeat instead.

**BLE address-rotation hints** (#156 item 2). Appended after the
`btcap_*` block **only while `--ble-rotation-hints` is on**; a run
without the flag writes none of them (`make replay-check` holds a run
without it to the golden recorded before the feature). Decade bands of
lifetime aggregates, each a string: `"0"`, `"1-9"`, `"10-99"`,
`"100-999"`, `"1000+"`. No address, link, token or digest is written
anywhere ([[ble]]).

| Field | Meaning |
|---|---|
| `ble_rot_hints` | rotation hints committed, payload and timing together, lifetime. Not split: which basis a link had says whether two addresses carried the same token |
| `ble_rot_poisoned` | token digests poisoned: heard on two interleaving addresses (replay, spam, concurrent addresses) or on three addresses first heard inside one 10 s seam (a sequential spray). While the poison list is full, further poisonings are covered by its fail-closed refusal and not counted again |
| `ble_rot_seam_evictions` | seam-table entries (64 per sensor and adapter) dropped on full. Not an `evict_*` field, because that breakout is written on every run |

Only the on/off state enters the change-only signature: a band crossing
does not write a line, so no line's timestamp marks the moment a link
committed; the next heartbeat or other change carries the new band. The
residual, stated: on a quiet sensor, a band moving between two lines
still says some link committed in that interval. What a band cannot say
is which pair, or whether it rested on a token; exact counts could,
matched against the `ble_device` records' `first_seen` (a link commits
10 s after the newer address's first report).

**`--pcap-dir` age sweep** (#166). Appended last, **only while
`--pcap-dir` is set**; a run without it writes none of them (the replay
golden has no `--pcap-dir`).

| Field | Meaning |
|---|---|
| `pcap_retain_days` | the `pcap.retain_days` window in days; **0 = the sweep is off** and alert pcaps are kept forever |
| `pcap_swept` | alert pcaps (and `--pcap-dir` manifests) the sweep has deleted this run |
| `pcap_sweep_errors` | entries the sweep could not honour the window for: unreadable directory, failed stat, a non-regular file at an artifact name (left in place, never followed), a failed unlink. Not a write failure, so not in `storage_pcap_failures` |

The signature takes the two counts as decade bands (0, 1-9, 10-99, …
1M+), not as themselves: a sweep clearing a backlog removes up to 1024
entries a tick, and the raw count would write a line on every one. The
exact counts ride every emitted line and the heartbeat. See
[[retention]] §2d.

**Sensor position** (2026-10-27, [[location]]). Appended, and present
**only** while `--location` or `--gps` is given, so a run with neither
writes exactly what it wrote before (the replay golden has neither).
The position itself is not here; it is on the alerts it stamps.

| Field | Meaning |
|---|---|
| `gps_state` | `fixed` (`--location` alone), `searching` (a `--gps` source with no usable fix, one that reported losing it, or one whose device or gpsd connection went away), `fix` (a fix no older than `gps.max_fix_age_s`), `stale` (the newest fix is older; stamps fall back to `--location`, or to nothing) |
| `gps_src` | `fixed`, `nmea:/dev/ttyACM0` or `gpsd:127.0.0.1:2947` |
| `gps_fix_age_s` | seconds since the newest usable fix arrived, on sloth's monotonic clock (a wall-clock step does not change it), -1 before any |
| `gps_quality` | the newest GGA fix quality (0..8) or gpsd TPV mode (0..3); -1 before any GGA or TPV has said (an RMC or GSA alone leaves it -1) |
| `gps_sats` | satellites in use (GGA, or gpsd `SKY` `uSat`); 0 unknown |
| `gps_hdop` | horizontal dilution of precision, one decimal; 0 unknown (a non-finite, negative or over-20000 HDOP is not recorded) |
| `gps_sentences` | NMEA sentences / gpsd objects parsed, every type |
| `gps_bad_checksum` | NMEA sentences refused for their checksum |
| `gps_parse_errors` | lines refused otherwise: over length, malformed fields, not JSON |
| `gps_reconnects` | open sessions to the serial device / gpsd that were lost (EOF, read error); each is followed by a reopen attempt. A failed open or connect is not counted: a gpsd that was never reachable reads 0 here and says why in `gps_err` |
| `gps_positions_dropped` | device and track samples dropped because their queue was full before the `--db` writer drained it |
| `gps_err` | the reader's last open, read or connect failure; `""` when none |

**GNSS observation** (2026-11-02, [[gnss]]). Appended after `gps_err`
and present only with a `--gps` reader (a `--location` run has no
receiver and writes none of these):

| Field | Meaning |
|---|---|
| `gnss_sats_in_view` | the newest SKY's `nSat` (or its satellite count); 0 unknown |
| `gnss_sats_used` | the newest SKY's `uSat`; 0 unknown |
| `gnss_cn0_mean` | mean C/N0 of the satellites reporting one, dB-Hz, one decimal; 0 none |
| `gnss_time_offset_ms` | the receiver's `time` minus the host's wall clock as the line arrived, milliseconds; **present only once a TPV carried a parseable time**; coarse (serial and gpsd latency, no PPS) |
| `gnss_jam` | u-blox jamming indicator from the newest TPV, 0..255; -1 absent |

Their signature contribution is the offset band, the mean-C/N0 band
and the jam band only, never the counts.

**The sensor's position** (2026-11-06, [[location]]; slothweb's Radar
centre). Appended after the GNSS block (after `gps_err` in a
`--location` run) and present only while a position exists: the stamp
`gps_location_current()` gives the tick, a fresh fix else the fixed
`--location`; a `--gps` run still searching for its first fix writes
none of these:

| Field | Meaning |
|---|---|
| `loc_lat`, `loc_lon` | degrees, five decimals (the alert stamp's `loc` has seven; a metre is enough for a centre) |
| `loc_alt_m` | metres, one decimal; **omitted** when the source gave none |
| `loc_src` | `gps` or `fixed` |

The signature takes `loc_src` and the position's **0.01° cell**
(`floor(lat × 100)`, `floor(lon × 100)`, about 1.1 km; the
`aprs_station` cell), never the figure: a fix wanders metres a second,
and a 17 m fix straddling a finer cell's edge would re-sign this line
several times a minute. The exact figure rides every line written and
the 300 s heartbeat refreshes it. A consumer with no alert to read a
`loc` stamp from (slothweb, until an alert fires) reads the position
here.

**The four decoder blocks below are in `sloth-rf`'s `sensor_health`
only since JSONL 2.0.0** (#216). `sloth-wifi`'s record ends its
flag-gated blocks with the position block above; it has no `adsb_*`,
`aprs_*`, `rtl433_*` or `victron_*` member, whatever the host runs,
and a decoder changing state is not in its change signature. Absent,
not zero: a zero would say "a decoder that is down" about a host whose
decoders are another daemon's. The position block (`gps_*`, `gnss_*`,
`loc_*`) is in both daemons' records: both link the receiver.

**ADS-B decoder** (2026-11-05, #26 slice 1, [[adsb]]). Appended after
the GNSS block, present **only** with `--adsb`:

| Field | Meaning |
|---|---|
| `adsb_state` | `waiting` (no document parsed yet), `live` (the decoder's `now`, or the file's mtime in a document without one, advanced within 10 s), `stale` (it has not for longer: the decoder stopped writing), `error` (the last read or parse failed; clears on the next good document). For `sbs://`, `live` is any line, readsb's heartbeat included, within 130 s, and `stale` none for longer; for `beast://` the same with any frame (readsb's heartbeat is a Mode A/C frame of zeros) |
| `adsb_src` | `file:/run/readsb/aircraft.json`, or `sbs:127.0.0.1:30003` / `sbs:[::1]:30003` for an SBS source, `beast:127.0.0.1:30005` for a Beast one |
| `adsb_age_s` | seconds since the decoder's clock last advanced, on sloth's monotonic clock; -1 never |
| `adsb_last_read` | wall time of the last document parsed, 0 never |
| `adsb_aircraft` | rows in the aircraft table now (at most 256) |
| `adsb_messages` | the decoder's lifetime Mode S message count (its `messages`); for `sbs://`, the MSG lines received; for `beast://`, the Mode S frames taken into the table |
| `adsb_reads` | documents parsed (an unchanged file is not re-read); for `sbs://`, MSG lines parsed; for `beast://`, Mode S frames taken |
| `adsb_read_errors` | opens or reads that failed, not a regular file, over 2 MiB |
| `adsb_parse_errors` | documents refused as malformed (once per distinct file); for `sbs://`, malformed or over-512-byte lines; for `beast://`, garbage runs, unknown frame types and frames cut short |
| `adsb_overflow` | aircraft refused for the 256-row cap: past it in one document, or a new address into a full table |
| `adsb_bad_entries` | `aircraft[]` entries refused: not an object, no or a bad `hex`; for `beast://`, DF11/17/18 frames refused by their CRC |
| `adsb_expired` | rows retired after 60 s unheard |
| `adsb_err` | the last read or parse failure; `""` when none |

The signature takes `adsb_state` and none/some bands of the four
refusal tallies and of `adsb_err`; the age, the counts and the
decoder's message total move every second a decoder writes and are
written, not signed. A decoder going stale is one line; ten live
seconds are none.

**APRS decoder** ([[aprs]], 2026-11-05). Appended after the ADS-B
block, present **only** with `--aprs`:

| Field | Meaning |
|---|---|
| `aprs_state` | `waiting` (the file not read yet, or not there), `live` (the last poll read it; a quiet channel is live), `error` (the last poll failed) |
| `aprs_src` | `file:/var/lib/direwolf/aprs.log` |
| `aprs_missing` | 1 while the path names no file (Dire Wolf creates it with its first packet) |
| `aprs_last_read` | wall time of the last good poll, 0 never |
| `aprs_last_packet` | Dire Wolf's `utime` of the newest packet, 0 none |
| `aprs_stations` | stations in the table now (at most 512) |
| `aprs_bytes`, `aprs_lines`, `aprs_packets` | bytes read, complete non-blank lines (the header too), lines parsed into a packet |
| `aprs_bad_lines` | lines refused: not 22 fields, a quote out of place, a bad channel, utime or callsign, over 1024 bytes |
| `aprs_overflow` | new stations refused for the 512 cap |
| `aprs_expired` | stations retired after 3600 s unheard |
| `aprs_truncations`, `aprs_rotations` | the file shrank under the offset (copytruncate); a new file at the path |
| `aprs_read_errors` | opens or reads that failed, not a regular file |
| `aprs_err` | the last read failure; `""` when none |
| `twin193_since` | additive, JSONL 1.7.0 (#193) — epoch second of the first alert pass counted this session, `0` before one. The `twin193_*` block is field data the owner asked for before revisiting the twin-chain rule, counted for the life of the process and read by no rule, alert, severity or taint ([src/alerts/twin_field.h](../../src/alerts/twin_field.h); [the EVIL_TWIN assessment](alert-assessments/EVIL_TWIN.md)). Outside the change-only signature: the counts ride the heartbeat and any other change's line |
| `twin193_floods` | deauth/disassoc flood episodes, per flooded BSSID: a rising edge of some victim row of that BSSID meeting `DEAUTH_FLOOD`'s condition |
| `twin193_floods_chain` | of those, episodes the twin-chain rule examined: the flooded BSSID beacons a named non-OPEN SSID and the threshold was met within `deauth.twin_window_s` |
| `twin193_named` | of those, episodes the twin-chain rule named (a `twin-chain:` row) |
| `twin193_late_laa` | the background: beacon-table entries that are a locally administered copy of a same-SSID entry first heard `twin.late_arrival_s` or more after it, by the #194 late-arrival test; once per entry, flood or none, any security |
| `twin193_coincide` | the measurement: examined episodes that, on a pass the chain rule had not named them, had a late locally administered copy of the flooded AP's SSID and security with no other twin evidence; once per episode. Read `twin193_coincide / twin193_floods_chain` as the rate #193 asks about |
| `twin193_excl_carrier`, `twin193_excl_faint`, `twin193_excl_sibling`, `twin193_excl_any` | of `twin193_coincide`, how many the existing exclusions would have excused had the late-arrival test admitted the pair: a carrier SSID, a faint half, the sibling test; `any` counts a pair once. `excl_sibling` is `0` by construction at any tuning (a sibling is heard within 10 s, a late arrival at least 30 s after) |
| `aprs_region` | additive, #204 (2026-11-13; the `MINOR` bump this needs is not made here, see Versioning) — **only with `--aprs`**, after the `twin193_*` block and before `db_max_mb`. The APRS region the sensor's position falls in ([[aprs]] § The channel): `north-america`, `iaru-r1`, `australia`, `new-zealand`, `japan`, `brazil`; `unknown` for a position in none of them (no default channel), `none` before any position this run. The position is this tick's `loc_*` (a fresh GPS fix, else `--location`); without one the region last derived this run is held. Only the name is written: no coordinate is copied or kept for it |
| `aprs_region_hz` | that region's APRS channel in Hz (`144390000`, `144800000`, `145175000`, `144575000`, `144640000`, `145570000`); `0` for `unknown` and `none` |
| `aprs_freq_hz` | `--aprs-freq`: the frequency the operator says the decoder is configured for, in Hz; `0` not declared |
| `aprs_freq_mismatch` | `1` when `aprs_freq_hz` and `aprs_region_hz` are both non-zero and more than 6.25 kHz apart (half the narrowest 2 m channel spacing); else `0`. A report, never an action: sloth does not touch the decoder |
| `aprs_silent` | `1` when `aprs_state` is `live` (the log is there and readable), `aprs_silent_after_s` is non-zero, and no packet arrived for that long since `aprs_quiet_since`; else `0`. `aprs_state` stays `live`: the file is fine, the receive chain before it is not |
| `aprs_silent_after_s` | the threshold, `--aprs-silent-hours` × 3600: `21600` (6 h) by default, `0` off |
| `aprs_quiet_since` | when the quiet began: the newest packet's `utime`, or this run's first good read when later (the reader starts at the file's end, so a restart re-arms it); `0` before a read |
| `rules_observable`, `rules_partly`, `rules_blind` | additive, JSONL 2.8.0 (2026-11-23, #242) — how many of **this daemon's** alert kinds read each status of the coverage assessment ([[coverage-assessment]]): the counts of the `coverage` record. Absent until the first derivation (the first system sample), never `0` for "not derived". Outside the change-only signature: a change is announced by `coverage` and the `rule_status` rows, and these ride the heartbeat. Before `intel_pack` |
| `intel_pack` | additive, JSONL 2.6.0 (2026-11-18, #231) — the object `{"version","hash"}` alerts carry (see the `alert` table): the intel-pack snapshot this binary's tables were generated from, the same value from both daemons. A build constant, so outside the change-only signature like `libs` and `jsonl_version`, and on every line. Placed after the last flag-gated block and before `daemon`; `daemon`, `db_max_mb` and `jsonl_version` stay the last three |
| `daemon` | additive, JSONL 1.9.0 (2026-11-15, #213) — **which daemon wrote this record**: `"wifi"` from `sloth-wifi` (the daemon with the capture; `sloth` under its old name), `"rf"` from `sloth-rf` ([ADR 0010](adr/0010-wifi-rf-daemons.md)). The sensor is becoming two processes, each with its own stream, and both write a `sensor_health`; a consumer that reads both needs to know whose capture, whose `db_max_mb` and whose `jsonl_version` a line is about without inferring it from which members are present. A constant for the life of the process, so, like `libs` and `jsonl_version`, it is outside the change-only signature and rides every line. Placed after the last flag-gated block and before `db_max_mb`; `db_max_mb` and `jsonl_version` stay the last two. A record with no `daemon` is from a stream before 1.9.0, when there was one daemon: read it as `"wifi"`. **sloth-rf's record** carries the members a daemon with no capture has something to say in, written by the same functions as `sloth`'s (`src/jsonl_internal.h`): `evictions` and its breakout, `storage_failures` and `storage_jsonl_failures`, `tuned_count` to `libs`, the `gps_*` / `gnss_*` / `loc_*`, `adsb_*`, `aprs_*`, `rtl433_*` and `victron_*` blocks, then `intel_pack` (2.6.0), `daemon`, `db_max_mb`, `jsonl_version`. Every other member of this table (`capture_*`, `monitor_*`, `chan_*`, `hop_*`, `pcap_dir_*`, `storage_pcap_failures`, `storage_eapol_failures`, `scope*`, `btmon_*`, `ble_*`, `btcap_*`, `twin193_*`) is **absent** from it, not zero: a zero would say "a capture that is down" about a host whose capture is the other daemon's. Two members it answers for itself: `libs` reads `pcap: none; …` (it loads no libpcap) and `resolver_calls` is `-1`, not measured (it has no resolver) |
| `db_max_mb` | additive, JSONL 1.7.0 (2026-11-12) — `--db`'s size ceiling, the `db.max_mb` knob (`--db-max-mb`), in MiB: `0` unlimited, `-1` when sloth has no database open (no `--db`, or a build without SQLite). sloth trims observation rows once `page_count × page_size` passes it and never findings. Its own member because `tuned` names a knob only when it is not the default and is cut at 256 bytes, so a consumer could not always tell the default from "not said". In the change-only signature: a tune knob moves only when the operator moves it. Placed before `jsonl_version`, which stays last. slothweb reads it as the limit it draws on sloth.db's size ([[slothweb]]) |
| `jsonl_version` | additive, #185 item 3 — **this stream's contract version**, `MAJOR.MINOR.PATCH`, `2.31.0` today, the same value from both daemons. What a consumer codes against, and not the same thing as sloth's own `SLOTH_VERSION`, which this record does not carry: a release that changes no record leaves this alone, and a record change between releases does not wait for a tag ([ADR 0007](adr/0007-versioning.md)). The last field in the record, after the flag-gated blocks above. Fixed for the life of the process, so — like `libs` — it is outside the change-only signature and rides every line: one record is enough to tell which contract wrote it, with the sensor long gone. The bump rule is under *Versioning* below |

The signature takes `aprs_state`, `aprs_missing` and none/some bands of
the read errors, bad lines, overflow and `aprs_err`; the counts and
times are written, not signed. Since #204 it also takes `aprs_region`,
`aprs_freq_mismatch` and `aprs_silent`, so a decoder going silent or a
declared frequency off the region's channel is a line at once, not at
the next heartbeat; `aprs_quiet_since` moves with every packet and is
written, not signed.

**rtl_433 decoder** ([[rtl433]], #208 slice 1, 2026-11-14, JSONL 1.8.0).
Appended after the APRS block and before `db_max_mb`, present **only**
with `--rtl433`:

| Field | Meaning |
|---|---|
| `rtl433_state` | `waiting` (the file not read yet, or not there), `live` (the last poll read it; a quiet band is live), `error` (the last read failed, or the path is not a regular file) |
| `rtl433_src` | `file:/var/lib/rtl_433/events.jsonl`, cut to the field's width |
| `rtl433_missing` | 1 while the path names no file (rtl_433 creates it with its first decode) |
| `rtl433_last_read` | wall time of the last good poll, 0 never |
| `rtl433_last_msg` | wall time of the newest accepted line, 0 none. The **host's** clock: rtl_433's own `time` is not read (see `rtl433_device`) |
| `rtl433_devices` | `(model, id)` rows in the table now (at most 256) |
| `rtl433_bytes`, `rtl433_lines`, `rtl433_msgs` | bytes read, complete non-blank lines, lines parsed into a message |
| `rtl433_bad_lines` | lines refused, the exact sum of the five `rtl433_rej_*` below |
| `rtl433_rej_oversize` | refused for being longer than 1024 bytes (`RTL433_MAX_LINE`) |
| `rtl433_rej_not_object` | not one JSON object on the line, or bytes after it |
| `rtl433_rej_malformed` | a JSON syntax error inside the object — a line cut mid-write, for one |
| `rtl433_rej_no_model` | no usable `model`: absent, empty, not a string, over 32 bytes, or not printable ASCII |
| `rtl433_rej_no_id` | no usable `id`. DATA_FORMAT.md calls `id` optional and sloth requires it, because the table is keyed `(model, id)` and a line it cannot key would otherwise go under an invented one. A decoder emitting model-only events reads as this counter climbing |
| `rtl433_bad_values` | **optional** fields left absent for being out of range or the wrong JSON type. Never clamped, and never a refusal: the key and the signal metadata on that line are still an observation |
| `rtl433_other_keys` | keys on no list, summed over every line, refused lines included — the measured size of what this slice does not store (the per-model fields: `state`, `code`, `flags`, …). Not a fault. `time` is recognised and skipped, so it is not counted here |
| `rtl433_evicted` | rows dropped from the 256-row table (the least recently heard). The process-wide tally of the same losses is `evict_rtl433` |
| `rtl433_truncations`, `rtl433_rotations` | the file shrank under the offset (copytruncate); a new file at the path |
| `rtl433_read_errors` | opens or reads that failed, or a path that is not a regular file. A **missing** file is not one of these |
| `rtl433_err` | the last read failure; `""` when none |

**Victron, sloth-va's file** ([[victron]], 2026-11-15, carried by
`1.9.0`). Appended after the rtl_433 block and before `daemon` and
`db_max_mb`, present **only** with `--victron`, in sloth-rf's record
(one function, `jsonl_sh_victron()`; in the one binary's too until
2.0.0): `victron_state` (`waiting`, `live`,
`error`, as `rtl433_state`), `victron_src`, `victron_missing`,
`victron_last_read`, `victron_last_rec`, `victron_devices` (address rows,
at most 16), `victron_bytes`, `victron_lines`, `victron_records`,
`victron_bad_lines` (the sum of `victron_rej_oversize`,
`victron_rej_not_object`, `victron_rej_malformed`, `victron_rej_not_victron`
— not `"type":"victron"` or an unknown `source` — and `victron_rej_no_mac`),
`victron_bad_values` (values out of their bound, left absent),
`victron_other_keys` (value names off the allow-list), `victron_table_full`
(records for a 17th address, dropped), `victron_truncations`,
`victron_rotations`, `victron_read_errors`, `victron_err`. Signed as the
rtl433 block is: the state, `missing` and none/some bands; no count.

**VDL Mode 2, dumpvdl2's file** ([[vdl2]], #301 slice 1, 2026-12-31,
JSONL 2.29.0). Appended after the Victron block, present **only** with
`--vdl2`, in sloth-rf's record (`jsonl_sh_vdl2()`):

| Field | Meaning |
|---|---|
| `vdl2_state` | `waiting`, `live`, `error`, as `rtl433_state` |
| `vdl2_src` | `file:/var/lib/dumpvdl2/vdl2.json`, cut to the field's width |
| `vdl2_missing` | 1 while the path names no file |
| `vdl2_last_read`, `vdl2_last_msg` | wall time of the last good poll and of the newest accepted line, 0 none. The **host's** clock: dumpvdl2's `t` is not read |
| `vdl2_stations` | `(address, type)` rows in the table now (at most 512) |
| `vdl2_bytes`, `vdl2_lines`, `vdl2_msgs` | bytes read, complete non-blank lines, lines parsed into a message |
| `vdl2_bad_lines` | lines refused, the exact sum of the six `vdl2_rej_*` below |
| `vdl2_rej_oversize` | longer than 65536 bytes (`VDL2_MAX_LINE`) |
| `vdl2_rej_not_object` | not one JSON object on the line, or bytes after it |
| `vdl2_rej_malformed` | a JSON syntax error, nesting deeper than 64 (`VDL2_MAX_DEPTH`), or a line cut mid-write |
| `vdl2_rej_not_vdl2` | an object with no `vdl2` object in it |
| `vdl2_rej_no_avlc` | `vdl2` with no `avlc` object |
| `vdl2_rej_no_src` | no usable source address: `avlc.src` absent, or its `addr` not six upper-case hex digits, or its `type` not one of dumpvdl2's words |
| `vdl2_bad_values` | optional fields left absent for being out of range or the wrong JSON type (a `nan` level among them). Never clamped, never a refusal |
| `vdl2_other_keys` | keys on no list, at the levels sloth reads. Not a fault |
| `vdl2_payloads` | lines whose `avlc` carried a payload node (ACARS, XID, X.25, …), which is **stepped over and never read**: the measured size of what sloth does not keep |
| `vdl2_evicted` | rows dropped from the 512-row table (the least recently heard); the process-wide tally is `evict_vdl2` |
| `vdl2_truncations`, `vdl2_rotations` | the file shrank under the offset; a new file at the path |
| `vdl2_read_errors` | opens or reads that failed, or a path that is not a regular file. A missing file is not one |
| `vdl2_err` | the last read failure; `""` when none |

Signed as the rtl433 block is: the state, `missing` and none/some bands
of the read errors, bad lines, evictions, bad values, other keys and
`vdl2_err`; no count and no time. There is no per-station record in
this slice.

The signature takes `rtl433_state`, `rtl433_missing` and none/some
bands of the read errors, bad lines, evictions, bad values,
`rtl433_other_keys` and `rtl433_err`; every count and time is written,
not signed. A kerbside sensor hears one parked car's TPMS every few
seconds, so signing a count would make this record the per-tick
firehose the change-only rule exists to prevent.

The change-only signature takes `gps_state`, the fix's age as three
states (never, within `gps.max_fix_age_s`, older), and none/some bands
of the two refusal counters and of `gps_err`: a receiver talking moves
the age, the satellites and the counters every second, and signing
those would write a line a tick. A stale fix crossing the limit is one
line; ten seconds of a fresh fix are none.

The hints are not a census of synchronising advertisers. Payload links
come only from MS-CDP, Apple Handoff and Fast Pair account data, so few
payload links against many timing ones means no documented token was
carried across a change: either no such advertiser was present (most
Android phones, keyboards and tags carry none) or those present
synchronise their payload with their address, as the spec asks.

Per-stream block, with `<s>` being `capture` or `monitor` — and `btmon`
for the Bluetooth host source, whose block is appended after `libs`
(#144 slice 2):
| `<s>_last_frame_ts` | the capture timestamp of the last frame this stream delivered, `0` if none yet. The frame's OWN clock, so it correlates with other records from the same capture (#91) |
| `<s>_stale_secs` | seconds since a frame last **arrived**, on the host clock, or `-1` if none ever has. Measured on the host clock and not derived from `<s>_last_frame_ts` on purpose: an offline replay carries timestamps far from now, so deriving age from the frame clock would report a dead stream for a healthy one. `-1` is not `0` — "never delivered" and "delivered just now" are different claims, and a stream that never started must not read as fresh. The change-only signature carries a bucketed state (never / fresh / stale past 60 s), never the raw seconds, or this record would emit once a second forever |

| Field | Meaning |
|-------|---------|
| `<s>_open` | a pcap handle exists |
| `<s>_running` | the worker thread is dispatching. **`_open` 1 with `_running` 0 is the failure mode this record was added for** — an open handle behind a dead thread |
| `<s>_exit` | why the worker ended: `none` (still running), `stopped` (clean shutdown), `iface_gone`, `perm_lost`, `not_activated`, `error` |
| `<s>_exit_detail` | libpcap's own error text at exit, verbatim, `""` = none. Always read this beside `_exit`: `error` is the honest bucket for wording sloth does not recognise, not a claim that nothing more is known |
| `<s>_stats_valid` | at least one `pcap_stats()` sample has landed; `0` means the counters below are not yet meaningful |
| `<s>_recv`, `<s>_drop`, `<s>_ifdrop` | lifetime packets received, dropped by libpcap's buffer, and dropped by the NIC |
| `<s>_recv_delta`, `<s>_drop_delta`, `<s>_ifdrop_delta` | the same three over the **last tick only** |

The lifetime totals are accumulated by sloth from the per-tick deltas
rather than copied from libpcap. libpcap's counters are 32-bit and a
handle restart zeroes them; a sample lower than the previous one is read
as a reset (the new value becomes that tick's delta) so the exported
total is monotonic and a consumer differencing two samples never sees a
negative rate. A true 2^32 wrap on one handle would under-count by one
wrap period — ~4.3 G packets — and is the deliberate trade for keeping
the common case exact.

**Cadence.** Change-only, on the same cache as the entity snapshots: a
healthy sensor emits one line per 300 s heartbeat, and any degradation
emits immediately. The signature covers liveness, exit reasons,
which `--hop` rotation slots have ever refused a retune, whether any
retune has ever been acknowledged, whether any has failed and the set
of failure reasons seen so far (not the last one: two persistent
refusals with different causes alternate `chan_retune_reason` every
rotation, and signing over it emitted ~160 lines a minute), the cumulative
drop/ifdrop counters and
the eviction total and the five `scope*` state fields, `scope_dropped`
included — a scope boundary starting to refuse frames is exactly the
kind of drop-counter-moving news this heartbeat exists to report
immediately — deliberately **not** `recv` or any of the deltas.
`recv` climbs every tick on a working sensor, so including it would mean
one line per second forever and the suppression would be decorative. A
drop counter moving is genuinely news; a packet counter moving is not.
The parse-fault fields (#126) are outside the signature for the same
reason as `recv`: hostile or broken input moves them every frame.
The process-memory fields (#121: `rss_kb` through `resolver_calls`) are
outside it too, and are sampled only once a line has already been
chosen to go out: rss and malloc drift on every tick of a healthy
sensor and `fd_count` steps on each socket client, so signing over any
of them would emit a line per second. A leak is a slope across
heartbeats, and 300 s is enough to see one at MB/hour. Every one of
them reads `-1` for "not measured", never `0`.

`libs` (#142) is outside it for the opposite reason: it never moves, so
it could never be the change worth a line.

The Bluetooth block (#144 slice 2) signs over the `btmon` liveness and
exit fields, its stale **band** (as for the other two streams), the
`ble_own_tx` bucket, the set of own-transmission kinds ever seen, the
set `ble_own_tx_asserted` names, `ble_own_tx_baseline`,
`ble_scan_mode`, the filter policy, `ble_controllers`, and a none/some
band for each of the rejected, undecoded and malformed counters. Not
the last kind (a stack alternating scan and advertising would flip it
on every command), not `ble_scan_enabled` (BlueZ discovery toggles it
every few seconds), not `ble_own_tx_on` (an active scan the kernel
toggles flips it just as often, while the asserted set holds still
because each re-enable keeps the kind recent), not `ble_own_tx_secs`,
and not the record counts.

The raw `chan_requested` / `chan_confirmed` numbers and the
`chan_retune_failures` count left the signature in #91's close-out.
With `--hop` on, the hopper moves both channel numbers every dwell —
every poll at the default 250 ms — so a healthy hopping sensor emitted
this record once a second; and a radio refusing every retune (EPERM
without `CAP_NET_ADMIN`) failed once per retry, with the same result.
The pair's agreement (`chan_confirmed_ok`) left it in #91's review,
for the same reason in a less obvious shape: a `--hop` list holding one
channel the regdomain or driver will not take (`EINVAL`) is normal, and
each rotation then goes acknowledged, refused, acknowledged again on the
next channel — the bit flips twice a rotation, and signing over it
emitted 97 lines a minute in the test that now pins this. What is news
is a channel that had not refused before starting to (the set of
refusing rotation slots, sticky), the first failure, a change of reason,
and the first acknowledgement ever; those are signed, and the numbers,
`chan_confirmed_ok` and the count ride every emitted line and the
heartbeat. The trade, named: a radio that refused for a while and then
recovered reports the recovery on the next heartbeat, not at once —
"recovered" and "the next channel in a rotation with one bad one" are
the same instantaneous state, and only the second is common.

```json
{"type":"sensor_health","ts":1700000000,"capture_iface":"any","capture_linktype":276,"monitor_only":0,"monitor_iface":"alfa0","monitor_err":"","chan_requested":11,"chan_confirmed":6,"chan_confirmed_ok":0,"chan_retune_failures":2,"chan_retune_last_errno":16,"chan_retune_reason":"EBUSY","hop_channels":3,"hop_visits":41,"hop_frames":9022,"hop_silent_channels":0,"hop_cur_visits":14,"hop_cur_frames":311,"hop_dwell_planned_ms":250,"hop_dwell_measured_ms":1000,"hop_dwell_last_planned_ms":250,"hop_dwell_last_measured_ms":1000,"hop_dwell_worst_overshoot_ms":750,"hop_dwells_completed":40,"capture_open":1,"capture_running":1,"capture_exit":"none","capture_exit_detail":"","capture_stats_valid":1,"capture_recv":184320,"capture_drop":12,"capture_ifdrop":0,"capture_recv_delta":903,"capture_drop_delta":4,"capture_ifdrop_delta":0,"monitor_open":1,"monitor_running":0,"monitor_exit":"iface_gone","monitor_exit_detail":"The interface went down","monitor_stats_valid":1,"monitor_recv":51201,"monitor_drop":0,"monitor_ifdrop":3,"monitor_recv_delta":0,"monitor_drop_delta":0,"monitor_ifdrop_delta":0,"mon_extra_radios":0,"evictions":917,"evict_alert":1,"evict_top_host":0,"evict_pnl_client":0,"evict_pnl_ssid":4,"evict_dhcp_event":0,"evict_eap_session":0,"evict_device":0,"evict_beacon_ap":0,"evict_seqnum_client":0,"evict_assoc_pair":0,"evict_assoc_req":0,"evict_wps_session":0,"evict_evidence_frame":0,"evict_probe_client":0,"evict_pm_forge":0,"evict_queue_evict":0,"evict_dns_log":912,"evict_tls_log":0,"evict_quic_log":0,"evict_http_log":0,"evict_ntp_log":0,"evict_icmp_log":0,"evict_rf_channel":0,"evict_http_flow":0,"evict_pcap_cooldown":0,"evict_bgp_session":0,"evict_ldap_event":0,"evict_kerb_event":0,"evict_smb_session":0,"evict_ssh_flow":0,"evict_rdp_flow":0,"evict_snmp_flow":0,"evict_mqtt_flow":0,"evict_mdns_service":0,"evict_nbns_name":0,"evict_arp_hist":0,"evict_frag_bss":0,"evict_frag_sta":0,"evict_frag_session":0,"evict_frag_assoc":0,"evict_frag_mpdu":0,"evict_ndp_ra":0,"evict_rogue_radius":0,"evict_ssdp_device":0,"evict_onvif_device":0,"evict_smtp_flow":0,"evict_eapol_pending":0,"evict_deauth_obs":0,"evict_deauth_victim":0,"storage_failures":0,"storage_jsonl_failures":0,"storage_pcap_failures":0,"storage_eapol_failures":0,"pcap_dir_free_mb":273408,"pcap_dir_free_inodes":13138050,"scope":"degraded","scope_not_enforced":1,"scope_requested":1,"scope_enforced":0,"scope_generation":1,"scope_dropped":37,"tuned_count":1,"tuned":"ssh.brute_force=25","socket_peer_refused":0,"socket_clients":1,"parse_faults":5,"parse_fault_radiotap_bad":3,"parse_fault_dot11_runt":2,"parse_fault_ie_overrun":0,"parse_fault_rsn_malformed":0,"parse_fault_mle_malformed":0,"parse_fault_ip_truncated":0,"parse_fault_ip_fragment":0,"parse_fault_dns_name_bad":0,"parse_fault_tls_malformed":0,"parse_fault_frame_edge":0,"parse_fault_fcs_failed":0,"rss_kb":48580,"rss_hwm_kb":49124,"sqlite_mem_kb":1310,"sqlite_mem_hwm_kb":1702,"malloc_kb":2911,"fd_count":16,"resolver_calls":0,"libs":"pcap: libpcap version 1.10.6 (with TPACKET_V3); sqlite: 3.53.4","db_max_mb":512,"jsonl_version":"1.7.0"}
```

**The example is abridged between `libs` and `jsonl_version`.** A real
line carries the Bluetooth host block and the Ubertooth block there
unconditionally, and the `ble_rot_*`, `pcap_*`, `gps_*` / `loc_*`,
`gnss_*`, `adsb_*` and `aprs_*` blocks when their flag is given — see
their rows above. `jsonl_version` is genuinely last, which is the one
thing the shape above is faithful about at that end of the record.

**Capture scope (#85).** The `scope*` fields were appended later; every
earlier field keeps its name and position. Under `--iface` /
`--monitor-only` each name is pinned to its interface index before the
capture thread starts, and frames are admitted by index. Once per tick
sloth checks that each pinned index still names the same interface. On
unplug, rename, index reuse or a failed lookup, that pin fails closed
for the rest of the run and `scope` goes to `degraded` on the same
tick. A consumer should alert on `scope_not_enforced` becoming `1`.

Owner decisions recorded 2026-10-19 (#85 close-out, plan in #145):

- **Replug stays failed closed.** An adapter that is unplugged and
  returns under the same name on a new ifindex is not followed; its pin
  stays failed closed until restart. Re-pinning by name mid-run was
  considered and declined.
- **An unresolvable `--iface` name stays a notice.** A name that does
  not resolve at launch is never pinned; sloth names it once on stderr
  and reads `degraded` (or `no_capture`), but startup is not refused
  and the exit code is unchanged.
- **`scope_dropped` counts authorization failures only** — see its row
  above. The code was changed to match the documented contract, not
  the other way round.
- **A dead worker is not enforcing anything.** `scope` follows the same
  liveness as `capture_running`: a capture thread that has exited
  (`perm_lost`, `iface_gone`, any `capture_exit`) reads `no_capture`
  even while its handle is still open.

**What the eviction tally does and does not cover.** Counted — one
`evict_<name>` field each, and this is the whole set: `alert`, `top_host`, `pnl_client`, `pnl_ssid`, `dhcp_event`, `eap_session`, `device`, `beacon_ap`, `seqnum_client`, `assoc_pair`, `assoc_req`, `wps_session`, `evidence_frame`, `probe_client`, `pm_forge`, `queue_evict`, `iso_sta`, `pcap_cooldown`, `dns_log`, `tls_log`, `quic_log`, `http_log`, `ntp_log`, `icmp_log`, `rf_channel`, `http_flow`, `bgp_session`, `ldap_event`, `kerb_event`, `smb_session`, `ssh_flow`, `rdp_flow`, `snmp_flow`, `mqtt_flow`, `mdns_service`, `nbns_name`, `arp_hist`, `frag_bss`, `frag_sta`, `frag_session`, `frag_assoc`, `frag_mpdu`, `ndp_ra`, `rogue_radius`, `ssdp_device`, `onvif_device`, `smtp_flow`, `eapol_pending`, `deauth_obs`, `deauth_victim`, `rtsp_exchange`, `rtsp_stream`, `lan_role`, `ble_device`, `bredr_lap`, `ble_flood`, `frag_ap_ident`, `probe_latency`, `rtl433`, `probe_hist`, `vdl2`. The
device table refuses a new entry rather than evicting an old one —
different mechanism, same meaning. The 802.11 tables (`beacon_ap`,
`seqnum_client`, the two `assoc_*`, `wps_session`) joined after the
first tally shipped, then `evidence_frame` with the #92 raw-frame
evidence ring, then `probe_client` on 2026-10-08, the six `*_log` flow
rings on 2026-10-09, `pm_forge` with the #107 PM-bit forgery detector,
`rf_channel` (the per-channel RF-quality table) plus `http_flow` (the
`#71` request/response pairing table), and `queue_evict` with the #107
queued-frame-release detector on 2026-10-13, then the eleven `stab_t`
tables with #110 on 2026-10-14 — the eight protocol snoopers
(`bgp_session` … `mqtt_flow`), `mdns_service`, `nbns_name` and
`arp_hist`, then on 2026-10-19 the rest of #110 — the five
FragAttacks tables (`frag_bss`, `frag_sta`, `frag_session`,
`frag_assoc`, `frag_mpdu`, after #111 gave them a lock) and the last
hand-written find-or-allocate tables (`ndp_ra`, `rogue_radius`,
`ssdp_device`, `onvif_device`, `smtp_flow`, `eapol_pending`), and
with #143 the two deauth tables (`deauth_obs`, `deauth_victim`), and
with #106 slice B the RTSP observer's connection and stream tables
(`rtsp_exchange`, `rtsp_stream`), and with #155 the router-role table
the camera classifier vetoes from (`lan_role`); the list above is kept in
(`rtsp_exchange`, `rtsp_stream`), and with #144 slice 2 the BLE
advertiser table (`ble_device`), and with #144 slice 3 the BR/EDR LAP
table the Ubertooth stream fills (`bredr_lap`), and with #144 slice 4
the advertising-flood windows (`ble_flood`), and with JSONL 1.6.0
(#187 S3) the probe-response latency tables (`probe_latency`: one
kind for both the 64-slot pending-request ring, where a live request
overwritten unanswered counts, and the 128-row per-BSSID table, where
the oldest row dropped counts); the list above is kept in
step with the build by `tests/test_sensor_health.c ::
test_schema_doc_lists_every_counted_table`.

`evidence_frame` is the one entry whose bound is bytes rather than rows:
the evidence ring retains whole frames in a fixed arena sized from
system RAM, so a run on a busy channel evicts steadily by design and a
rising count is not in itself a fault. See [[ring-buffers]].

**`mdns_service` and `nbns_name` count refusals, not reclaims.** Both
tables are `STAB_REFUSE_AGING` (`src/stab.h`, #110): when full, a new
key is admitted only by reclaiming a row unseen for 3600 s, and
otherwise it is refused. The refusal is the observation that did not
land, so that is what the field counts; a reclaim retires a row
nobody has advertised for an hour and is not counted, the same way
`scan.c`'s TTL expiry is not. Before #110 both tables refused every
new key forever once 64 had been seen, with no field at all — a
sensor that had been up for a day could not learn a new printer and
did not say so. A non-zero value here therefore means the segment is
advertising more than 64 live services or names, not that the
sensor is faulty.

**`frag_session` and `frag_mpdu` count only rows that still meant
something.** A reassembly that completes is retired, and an A-MSDU-flip
record older than `FRAG_MPDU_WINDOW_S` (10 s) is dropped before the
next lookup — a PN is only comparable within one key's lifetime, so
neither could have matched anything. Neither is an eviction. What the
two fields count is an *open* reassembly, or an in-window PN record,
pushed out by a new one: past that point a FragAttacks continuation or
replay for the evicted key is not judged at all. `frag_sta` has the
same shape of cost: an evicted station has lost its witnessed key
install, so its later plaintext frames read as an open network's and
are not reported until it is seen encrypting again.

**`deauth_obs` and `deauth_victim` count pushed-out rows, not aged
ones** (#143). A stream or (BSSID, victim) aggregate silent for
`DEAUTH_AGE_SECS` (60 s of monotonic time) is retired at the next
snapshot and is not counted. What the fields count is a row still
inside that minute pushed out by the 129th distinct identity: its
flood window, duplicate-detection state and cited evidence IDs go
with it, so a flood that rotates through more than 128 transmitter or
victim addresses inside a minute is judged on partial windows. A
non-zero value is that shape on the air, not a sensor fault.

**`rtsp_exchange` and `rtsp_stream` are `STAB_OLDEST`** (#106 slice
B). An evicted `rtsp_exchange` row is a connection whose in-flight
DESCRIBEs are forgotten, so their answers pair with nothing and are
not judged; an evicted `rtsp_stream` row loses its counts, and a later
anonymous answer for that path starts a fresh one. Both key spaces are
the remote side's (client ports, request paths), so a non-zero value
means more than 32 live RTSP connections or paths, not a fault.

**`lan_role` is `STAB_OLDEST`** (#155), 32 rows keyed by the address
seen sending a BOOTREPLY from UDP 67, named in a DHCP option 54, or
answering LAN clients' DNS from UDP 53. The key is a source address
anyone on the segment can forge, so a spray of fake servers churns the
table rather than filling it; an eviction loses that address's
router-role evidence, and a mixed-vendor device it vetoed reads
unclassified again until the role is seen anew.
**`ble_device` is `STAB_OLDEST`** (#144 slice 2), 256 rows keyed by
(sensor kind, sensor iface, address, address type) — the sensor half
since #144 slice 3, so the host controller and an Ubertooth hearing one
advertiser are two rows. An advertiser chooses its own address and a
random one rotates by design, so the key space is the transmitter's: a
non-zero value means more than 256 distinct advertisers since the
oldest row was last heard — a crowded room or an address-rotation
spray — not a fault.

**`bredr_lap` is `STAB_OLDEST`** (#144 slice 3), 64 rows keyed by
the 24-bit LAP an Ubertooth recovered from BR/EDR access codes. The
LAPs on the air are the neighbourhood's, so a non-zero value means
more than 64 piconets were heard on the sampled channel since the
oldest row was last heard; inquiry access codes never take a row.

**`ble_flood` is `STAB_OLDEST`** (#144 slice 4), 32 rows keyed by
(sensor kind, sensor iface, HCI Event_Type, payload family, id,
subtype) — the windows `BLE_ADV_FLOOD` gates on. The keys are whatever
company IDs and first octets the air carries, so a non-zero value means
more than 32 distinct payload keys were heard since the oldest row was
last heard; a key evicted mid-flood starts its window again from zero,
which can delay the alert by a window, never invent one.

**`arp_hist` has a consequence beyond the count.** The ARP-spoof
baseline is `STAB_OLDEST` keyed by IP (previously it too refused new
IPs forever once 256 had been seen). An eviction there forgets the
MAC last bound to that IP, so if the IP reappears with a different
MAC it is recorded as a fresh baseline and **not** reported as
`ARP_SPOOF`. That window exists only while more than 256 distinct IPs
are cycling through the kernel ARP table, which is the case the old
rule handled worst (it was blind to every one of them); a rising
`evict_arp_hist` is the signal that the baseline is churning.

**The six `*_log` entries count something narrower than the rest, and a
consumer has to read them differently.** `dns_log`, `tls_log`,
`quic_log`, `http_log`, `ntp_log` and `icmp_log` are the per-protocol
flow rings — 256 records each, the window the `[d]`/`[t]`/`[h]`-style
views draw from. Each ring's record function hands the record to this
log and to the data socket **before** touching the ring, and
unconditionally, so a flow-ring eviction never means an observation
missing from *this file*: it means the live in-memory view no longer
holds that record. On a busy segment they climb steadily by design,
exactly as `evidence_frame` does. What they answer is whether the
operator's current view of a protocol is the whole recent picture or
only its tail — previously unanswerable, and not the same question
`evictions` answers for a synthesis table.

That also means `evictions`, the sum, now mixes two meanings. A
consumer that wants "observations sloth lost" should sum the non-`*_log`
fields; the total is still the right trigger for "look at this sensor".

**Not** counted: the remaining bounded tables, which LRU-evict or
refuse on full with no field of their own — at least one in each
module named here, and five in `src/action_snoop.c` alone: the
cleartext-credential table, the transit
tracker, the DNS reverse cache, the
beacon-cadence tracker, the action-frame tables, bandwidth, twins
and sensors. That is a list of examples, not an enumeration, and
nothing pins it — only the *counted* list is held to the build by a
test. So the rule to read the tally by is mechanical: a table either
has an `evict_<name>` field or its loss is not measured. Treat
`evictions` as "loss on the instrumented tables", not "all loss": a
counted table sitting at zero means nothing was dropped, while silence
from an uncounted one means nothing is known either way.

**Parse faults (#126).** A frame that fails to parse used to leave no
trace in most of sloth: seventeen hand-written element walks had four
different behaviours on an element whose declared length ran off the
end, and most of them stopped silently. They share one iterator (every walk #126 listed, plus the two 2+2 attribute walks it left — WPS inside `beacon_parse_ies` and WSC in `eap_parse.c` — converted by #127)
(`src/bytes.h`) with one policy — stop and report — and the report is
this tally. The kinds, and this is the whole parse-fault set:
`radiotap_bad`, `dot11_runt`, `ie_overrun`, `rsn_malformed`,
`mle_malformed`, `ip_truncated`, `ip_fragment`, `dns_name_bad`,
`tls_malformed`, `frame_edge`, `fcs_failed`. Measured in this build: `radiotap_bad`, `dot11_runt`, `ie_overrun`, `rsn_malformed`, `mle_malformed`, `ip_truncated`, `ip_fragment`, `frame_edge`, `fcs_failed`. The others are reserved by
the issue that introduced the tally and are wired by the slice that
rewrites those parsers (#131 DNS/TLS); until then
their field is emitted and reads 0 because nothing measures it, not
because nothing failed. The test
`tests/test_sensor_health.c :: test_schema_doc_lists_every_parse_fault_kind`
holds both lists to the build.

- `radiotap_bad` — the monitor stream's radiotap header was refused by
  `radiotap_parse()` (the same refusal `mon_health.parse_rejects`
  counts for the iface view). The IP capture path's own radiotap gate
  is not counted here.
- `dot11_runt` — the monitor stream delivered an 802.11 frame shorter
  than Frame Control + Duration + Address 1 (10 octets).
- `ie_overrun` — an element walk stopped on an element whose declared
  length runs past the end of its region, or on a tail too short to be
  an element header. Walks on the iterator today:
  `beacon_parse_ies()` (beacons, association requests and the
  managed-mode nl80211 scan results); the BSS Transition Management
  Request candidate list; the Channel Switch Announcement action
  frame; the Radio Measurement Request/Report element list and the
  Beacon Request subelements inside it; the association request rate
  walk; the probe-request vendor-IE fingerprint and PHY-tier walks;
  the SSID walk over (re)association and probe responses on the
  monitor stream and the probe-request SSID walk. A malformed probe
  request therefore counts up to three: the SSID, fingerprint and
  PHY-tier walks each cover its element list. Also the KDE walk over an
  unencrypted EAPOL-Key M1's Key Data, and (#127) the two walks over
  2-octet-type / 2-octet-length attributes: the WPS attributes inside a
  beacon's (or association request's, or nl80211 scan result's) WPS
  element, and the WSC attributes of an EAP-WSC message. Neither moves
  a beacon's `fuzz_ie_overruns`, which counts element-level faults
  only. One caveat on WSC: the last fragment of a *fragmented* WSC
  message (MF and LF both clear) cannot be told from an unfragmented
  one without reassembly state, so it is walked, and because it starts
  mid-attribute it usually counts here. WSC messages rarely fragment;
  a steady `ie_overrun` beside WPS traffic is still worth reading as
  malformed input first.
  A one-octet tail after the last element counts in `ie_overrun` but
  not in a beacon's per-BSSID `fuzz_ie_overruns`, which keeps its
  pre-#126 meaning (an element whose length runs off the end) so that
  `MGMT_FUZZ` scores do not move.
- `rsn_malformed` — an RSN element (§9.4.2.24) in a beacon, an
  association request or a managed-mode scan result had a field
  cut off: a Pairwise, AKM or PMKID count that claims more suites than
  the element holds, or an element that ends part-way through a fixed
  field. Decoding keeps the suites before the cut. The same event moves
  that BSSID's `fuzz_truncated_rsn` (#128), so it now reaches
  `MGMT_FUZZ` too; the element itself still tiles its list, so this
  does not count in `ie_overrun`. RSNEs inside a Multi-Link per-STA
  profile are not counted: that reader assumes a fixed prefix that an
  association request does not carry, so a cut there is often the
  prefix and not the frame.
- `mle_malformed` — a Multi-Link element (beacon or association
  request) broke one of its three bounds rules: a Common Info Length
  too small or past the element, a subelement chain that does not tile
  Link Info, or an out-of-range or repeated Link ID — the shapes behind
  CVE-2026-58374 that `MLE_*` alerts already report per MLD. One count
  per element however many rules it broke. A subelement overrun counts
  here and not in `ie_overrun`.
- `ip_truncated` (#132) — an IP packet whose own length field
  disagrees with what arrived, on the IP capture stream
  (`src/capture/capture.c`): an IPv4 Total Length below the header's
  IHL (the row's `info` reads `IPv4 bad len` and nothing past the
  addresses is parsed); an IPv4 Total Length or IPv6 Payload Length
  past the captured bytes when the capture itself was **not** snapped
  (a frame cut by the snaplen is expected to be short and is not
  counted); or an IPv6 extension header that runs past the packet's
  end. The length field only ever shortens what is parsed — trailing
  link-layer padding is dropped, never handed to a payload parser — so
  a lying length cannot widen a read. A length of 0 (BIG TCP / IPv6
  jumbogram) is read as "not stated" and not counted.
- `ip_fragment` (#132) — a non-first IPv4 or IPv6 fragment (Fragment
  Offset != 0). Not malformed: such a fragment carries no transport
  header, sloth does not reassemble, and until #132 its first octets
  were parsed as TCP or UDP and invented ports and records. It is now
  labelled (`info` `IPv4 frag` / `IPv6 frag`) and counted instead. A
  steady figure is normal on a network with a small path MTU; a burst
  of fragments with no first fragment beside it is the shape of
  fragment-overlap evasion and is worth a capture.
- `frame_edge` (#141) — a libpcap record header refused at the pcap
  edge, before any byte of the frame is read, by
  `src/capture/frame_edge.c :: frame_view_init()`: a capture length of
  0, above sloth's 65535-octet snaplen, or above the record's own wire
  length (a header claiming more was copied than existed), or a
  timestamp whose microseconds are outside 0–999999. Both capture
  callbacks count here — the IP stream's `on_packet()` and the monitor
  stream's `on_probe_frame()` — so it is the one kind not tied to a
  single stream. A live kernel does not produce these; a non-zero
  count means a malformed savefile replay or a libpcap behaving
  outside its documented limits, and either is worth knowing before
  trusting the frames that did pass. The radiotap header and the
  802.11 minimum behind it are decided by the same module's
  `frame_view_radiotap()` and still count as `radiotap_bad` /
  `dot11_runt`.
- `fcs_failed` (#178) — the monitor stream's radiotap FLAGS carried
  BADFCS. The frame is still evidence about the channel (counted in
  `rf_quality`, kept in the evidence ring, and it still refreshes the
  stream's freshness clock), but `on_probe_frame()` returns before any
  per-type content parser sees it: no beacon, probe-response,
  association, deauth, authentication or action-frame handling runs,
  because a bit error in a weak frame can read as a plausible SSID,
  address or element and there is no way to tell that content from a
  real one after the fact. `#123` left this choice open on purpose;
  this is where it was made.
an association request's elements are walked by more than one parser,
so one malformed frame can add more than one. Read the tally as "is
malformed input arriving, and roughly how much" — a rising
`ie_overrun` beside a quiet `MGMT_FUZZ` alert is a sensor seeing
malformed frames below the alert's threshold, not a contradiction.

All BSSIDs / MACs are lowercase colon-separated hex (`aa:bb:cc:dd:ee:ff`).
All timestamps are Unix epoch seconds. Rates (`rx_rate`/`tx_rate`) are
bytes/second as float with 2 decimal places.

**Cadence**: one tick per `poll_tick()` call (≈1 Hz). Every active
entry in every table emits a record each tick. When an entry is aged
out of the source table its records simply stop appearing — there is
no explicit "closed" record.

**Order within a tick (changed, #113).** No record's shape or fields
changed; where records sit inside a tick did. `alert`, `alert.create`,
`alert.update` and `alert.resolve` are written inside the alert pass;
the state-snapshot records (connections, twin episodes, then the list
above, `sensor_health` last) are written after it, in the EMIT phase.
Before #113 the state records were written *ahead* of the snapshots and
the alert pass, so each described the previous tick: a beacon, deauth,
probe client, PNL entry, device, top host, sensor or `wifi_merged` row
first appeared one tick after the table held it, and a sensor's first
registration tick never reached the stream. A consumer that keyed on
"the state records precede this tick's alerts" must now read them as
following them. Nothing in this schema promised the old order; a
consumer that groups by `ts` is unaffected.

**Volume**: a typical home network with ~100 ARP entries, ~30 beacons,
~50 connections, ~20 devices, etc., emits on the order of 1 KB/s. The
forwarder's `--type` filter lets consumers subscribe to only the
record types they need.

## Host status and the source inventory (JSONL 1.1.0)

Four record types, written by `src/sys_status.c` (contract and rationale
in `src/sys_status.h`). They say what `sensor_health` does not: **every**
source sloth can read, configured or not; the receiver hardware attached
to the host; and the host's own state — CPU, load, memory, temperatures,
voltages, the firmware's under-voltage alarm.

**New record types, not new `sensor_health` fields.** `sensor_health` is
already the widest record on the stream (about 250 members against
slothweb's 384-member decoder cap, in an 8 KB line), a per-sensor list
has no flat place in it, and slothweb's decoder keeps top-level scalars
only, so an array there would be checked and dropped. One row per entity
is also what `gnss_sat` and `sensor` already do.

**Passive, and narrower than that.** Every figure is the text of a
regular file under `/proc` or `/sys`. No ioctl, no netlink, no device
node opened, no helper executed (`lsusb`, `vcgencmd`); a path outside
those two trees is refused before the platform is asked. A reading the
host does not have is **absent**, never `0`: a VM has no hwmon, a
desktop has no under-voltage alarm.

**Cadence.** The host is sampled every 10 s and one **batch** is written
every 60 s: a `sys_status`, its `sys_sensor` rows, every
`source_status`, every `receiver_hw`, all carrying the same `seq`. This
is a fixed cadence on purpose — the point is a trend, and
`sensor_health`'s 300 s heartbeat is too sparse for one. A batch is also
written at once when a **band gets worse** (`temp_band`, `cpu_band`,
`mem_band`, `disk_band`, `undervolt`, and since 1.2.0
`beacon_recall_overflowed` and `beacon_recall_quiet`, going 0 to 1), never when a figure
moves. A recovery is not written at once: it is in the next minute's
batch. The bands are held as well (a move up is taken at once, a move
down only once the value is clear of the edge by a margin). A reading
that appears or disappears is not a crossing. Together that bounds the
record: a value swinging across an edge adds at most one batch per band
per minute. (Reporting every crossing was tried first. On the build
host two CPU readings ten seconds apart were 43 % and 55 %, either side
of the 50 % edge, and an unscheduled batch went out within the first
72 s of a run; a test toggling the alarm on every sample wrote 13
batches in two minutes that way and writes 3 now.) What it costs: an
alarm shorter than the 10 s
between two samples is not seen at all, and a recovery is up to a
minute late.

A `source_status` row is written on its own, outside a batch, the
moment its `state`, `age_band`, `detail`, `endpoint` or `hw` changes.
Steady state: one batch per minute.

A consumer replaces its tables on a new `seq`: a sensor or a receiver
that is no longer there is simply not in the next batch.

### `sys_status`

One per batch.

| Field | Meaning |
|---|---|
| `seq` | the batch number, from 1, per process |
| `interval_s` | the batch cadence, `60`: a consumer that has seen none for a few of these knows the report has stopped |
| `cpu_pct`, `cpu_iowait_pct` | the busy and the iowait share of all CPUs over the last 10 s sample interval, one decimal, from the `/proc/stat` aggregate line's deltas. iowait is idle time and is reported on its own, not inside `cpu_pct`. Absent on the first sample (one reading is not an interval) and when the counters ran backwards |
| `cpu_band` | `low` (< 50), `busy` (< 80), `high` (< 95), `saturated`; held 5 points on the way down |
| `load1`, `load5`, `load15` | `/proc/loadavg` |
| `mem_total_kb`, `mem_avail_kb` | `/proc/meminfo` `MemTotal`, `MemAvailable` |
| `mem_band` | by the share in use (total minus available): `ok` (< 80 %), `low` (< 90 %), `critical`; held 3 points |
| `uptime_s` | `/proc/uptime`, whole seconds |
| `rss_kb` | sloth's own resident set (`/proc/self/status` `VmRSS`), the same figure `sensor_health` carries, here once a minute so a leak has a slope |
| `disk_for`, `disk_free_mb`, `disk_total_mb`, `disk_band` | the filesystem the output lands on: the `--db` file's directory (`disk_for` `db`), else the `-o` file's (`jsonl`). Bands by the share in use: `ok` (< 85 %), `low` (< 95 %), `critical`; held 2 points. Absent with neither flag. `--pcap-dir`'s filesystem is `sensor_health`'s `pcap_dir_free_mb` |
| `temps` | how many `sys_sensor` rows of class `temp` follow |
| `temp_max_c`, `temp_max_id`, `temp_band` | the hottest sensor, its `id`, and its band: `ok` (< 60 °C), `warm` (< 70), `hot` (< 80), `critical`; held 2 °C. The bands are sloth's, one scale for every board, not a device's trip points |
| `volts` | how many rows of class `volt` follow |
| `undervolt` | `1` when any `inN_lcrit_alarm` reads 1, `0` when none does. On a Raspberry Pi this is the firmware's under-voltage flag (hwmon `rpi_volt`, `in0_lcrit_alarm`). **Absent** on a host with no such alarm node |
| `power` | how many rows of class `power` follow |
| `sources`, `sources_configured`, `sources_ok`, `sources_down` | the source rows that follow (5 from `sloth-wifi`, 5 from sloth-rf: the rows the daemon has, `gnss` in both; 9 from the one binary before 2.0.0), and how many are configured (neither `not_configured` nor `not_installed`), `ok` and `down` |
| `receivers` | the `receiver_hw` rows that follow |
| `beacon_recall_slots`, `beacon_recall_max` | 1.2.0, appended. **`sloth` only**: the six `beacon_recall_*` members are absent (not zero) from sloth-rf's `sys_status`, which has no beacon table to report (#213; `has_recall` in `src/sys_status.c`, set only when a capture side is registered; `tests/test_rf_loop.c`). The memory of BSSIDs the beacon table has dropped (`src/beacon_snoop.c`, "BSSIDs the table has forgotten"), which `EVIL_TWIN`'s late-arrival signal reads to tell a returning AP from a new one: slots in use (a superseded memory still holds its slot until overwritten) of its fixed size, 4096. Sampled with the system, every 10 s |
| `beacon_recall_overflowed` | `1` once a live memory has been overwritten since sloth started (or the table was cleared); from then on "not found" no longer means "never heard". `0` otherwise |
| `beacon_recall_reach_s` | present only when overflowed: how far back the memory now reaches, seconds — the age of the newest memory it overwrote |
| `beacon_recall_quiet` | `1` while the late-arrival signal is **off because of the overflow**: an entry the memory does not know is stamped unsure, not new, until the memory again reaches back 24 h (`BEACON_RECALL_TRUST_S`). Exactly the test the signal itself makes. `0` otherwise |
| `beacon_recall_quiet_s` | present only when quiet: seconds until the signal is on again, if nothing else is overwritten first (a later overwrite moves it out) |
| `gpus` | additive JSONL 2.23.0, **`sloth-wifi --gpu` only**: how many `sys_gpu` records follow in this batch (at most 4). Absent without the flag, and absent when NVML could not count the GPUs this sample: never a 0 for "not asked" |

**Where, and why there.** On `sys_status`, not `sensor_health`: the
slot count is a trend and rides the fixed one-minute batch freely, where
`sensor_health`'s change-only signature would have to leave it out, and
slothweb's Sensor health page already reads this record. The two states
that matter enter the early-batch rule as bands of two, so an overflow
or the start of a quiet spell is written at once, not up to a minute
later.

```json
{"type":"sys_status","ts":1800000060,"seq":2,"interval_s":60,"cpu_pct":15.0,"cpu_iowait_pct":10.0,"cpu_band":"low","load1":0.20,"load5":0.18,"load15":0.12,"mem_total_kb":3884328,"mem_avail_kb":2913246,"mem_band":"ok","uptime_s":350735,"rss_kb":12276,"disk_for":"db","disk_free_mb":21840,"disk_total_mb":29500,"disk_band":"ok","temps":3,"temp_max_c":51.0,"temp_max_id":"hwmon3/temp1","temp_band":"ok","volts":3,"undervolt":0,"power":0,"sources":7,"sources_configured":4,"sources_ok":3,"sources_down":0,"receivers":5,"beacon_recall_slots":4096,"beacon_recall_max":4096,"beacon_recall_overflowed":1,"beacon_recall_reach_s":21600,"beacon_recall_quiet":1,"beacon_recall_quiet_s":64800}
```

### `sys_sensor`

One per temperature, voltage or power-supply reading, per batch.

| Field | Meaning |
|---|---|
| `seq` | its batch |
| `class` | `temp`, `volt` or `power` |
| `id` | where it was read: `thermal_zone0` (`/sys/class/thermal/thermal_zone0/temp`), `hwmon1/temp2` (`/sys/class/hwmon/hwmon1/temp2_input`), `hwmon0/in0`, or a `/sys/class/power_supply` entry's name (`BAT0`) |
| `label` | what the kernel or the device calls it: the zone's `type`; the hwmon `name` plus the channel's `_label` when it has one; the supply's `type`. Device-supplied text, reduced to printable ASCII |
| `c` | `temp`: degrees Celsius, one decimal |
| `v` | `volt` and `power`: volts, three decimals (`inN_input` is millivolts, `voltage_now` microvolts). Absent on an alarm-only channel |
| `alarm` | `volt`: the channel's `inN_lcrit_alarm`, `0` or `1`, when it has one |
| `capacity`, `status` | `power`: percent, and the supply's own word (`Charging`, `Discharging`, `Full`) |

At most 16 temperatures (thermal zones first, then `hwmon0..15`,
`temp1..8`), 16 voltages (`in0..8`) and 4 supplies. A value outside a
physical range (-100 to 250 °C, ±100 V, 0 to 100 %) is treated as not a
reading. A CPU that appears both as a thermal zone and as a hwmon
device is two rows: each named sensor is listed as the kernel names it.

```json
{"type":"sys_sensor","ts":1800000000,"seq":1,"class":"temp","id":"thermal_zone0","label":"cpu-thermal","c":48.3}
{"type":"sys_sensor","ts":1800000000,"seq":1,"class":"volt","id":"hwmon1/in0","label":"rpi_volt","alarm":0}
{"type":"sys_sensor","ts":1800000000,"seq":1,"class":"power","id":"BAT0","label":"Battery","v":12.011,"capacity":87,"status":"Discharging"}
```

### `source_status`

One per source, per batch, and one on its own when the source changes.
Each daemon writes the rows it has (JSONL 2.0.0): `sloth-wifi` writes
`capture`, `monitor`, `btmon`, `btcap` and `gnss`; sloth-rf writes
`gnss`, `adsb`, `aprs`, `rtl433`, `victron` and (2.28.0) `vdl2`. A row a daemon does not
have is absent, never `not_configured`: that would be a claim about
the host that the other daemon may be contradicting. `gnss` is in both,
because both link the receiver (each reports its own reader's state).
Until 2.0.0 the one binary wrote all nine. The names, kinds and the
order below did not change, and a source's slot is still its id.

| `name` | `kind` | Enabled by | `unit` | `count` |
|---|---|---|---|---|
| `capture` | `wifi-monitor` when the IP handle's link type is radiotap, `wifi-managed` when its interface is a wireless one, else `ip-capture` | `--iface` | frames | `capture_recv` |
| `monitor` | `wifi-monitor` | a monitor-mode interface being present | frames | `monitor_recv` |
| `btmon` | `bluetooth` | `--bt-monitor` | records | `ble_records` |
| `btcap` | `bluetooth-sniffer` | `--bt-capture` | records | `btcap_recv` |
| `gnss` | `gnss` | `--gps` | sentences | `gps_sentences` |
| `adsb` | `adsb` | `--adsb` | messages | `adsb_messages` |
| `aprs` | `aprs` | `--aprs` | packets | `aprs_packets` |
| `rtl433` | `sub-ghz` | `--rtl433` | messages | `rtl433_msgs` |
| `victron` | `victron` | `--victron` | records | `victron_records`; `live` is `ok` however quiet (sloth-va writes nothing while the devices are out of range), a file not there yet `stale`, a read error `down` (1.10.0) |
| `vdl2` | `vdl2` | `--vdl2` | messages | `vdl2_msgs`; `live` is `ok` however quiet, a file not there yet `stale`, a read error `down`; its `errors` are the read errors plus the refused lines (2.28.0, sloth-rf only; slot 9) |

| Field | Meaning |
|---|---|
| `seq` | the newest batch (a row written between batches carries the last one's) |
| `name`, `kind`, `flag` | as above; `flag` is the option that enables it |
| `state` | `ok`, `stale`, `down`, `not_configured` or (2.5.0, sloth-rf only) `not_installed`. See below |
| `detail` | the reader's own word and error, never a moving figure: `exit: iface_gone: No such device`, `searching`, `live`, `error: connection refused`, `--location only: a fixed position, no receiver`, `built without libpcap` |
| `endpoint` | the interface, or the source as the command line gave it (`gpsd:127.0.0.1:2947`, `beast:127.0.0.1:30005`); `""` when not configured |
| `hw`, `desc`, `driver` | the `receiver_hw` row this source runs on (its `key`), that row's description and its kernel driver. **Present only where sysfs ties the two**: an interface name under the device, or the tty of an `nmea:/dev/...` source. Never for a TCP endpoint to a decoder, and never for `btmon`, which is every controller's monitor channel: with an RTL-SDR attached and `--adsb beast:...` configured, sloth does not say the one feeds the other |
| `age_s` | seconds since the source last delivered, `-1` never. Absent when not configured or not installed; so are `age_band`, `unit`, `count`, `rate`, `errors` and `reconnects` |
| `age_band` | `never`, `fresh` (≤ 60 s), `stale` (≤ 3600 s), `old` |
| `unit`, `count` | what the source counts and its lifetime total |
| `rate` | `count` per second since this source's previous row, two decimals. Absent on its first row, and when the count ran backwards (a decoder restarted): not measured is not zero |
| `errors` | drops for the pcap streams; malformed records, checksum and parse failures, read errors for the others |
| `reconnects` | `gnss` only |

`state`, named:

- `not_configured` — the command line (or the build) did not enable it.
- `not_installed` (additive, JSONL 2.5.0, 2026-11-18; sloth-rf's `adsb`,
  `aprs` and `rtl433` only) — the command line gave a local decoder
  file, but no SDR was on USB when sloth-rf started, so it trimmed the
  input and reads nothing for it (`src/rf_trim.h`; `--no-sdr-trim` in
  [[cli-reference]]). `endpoint` is the SPEC as given, `detail`
  `not started: no SDR on USB at startup (--no-sdr-trim keeps it)`; no
  measured field. Never judged by `SENSOR_SOURCE_DOWN`, not counted in
  `sys_status`'s `sources_configured`, and fixed for the life of the
  process (an SDR plugged in later needs a restart). A consumer that
  predates 2.5.0 and knows only four states should read it as
  `not_configured`.
- `down` — the handle is not open, the worker exited, or the reader
  reports an error.
- `stale` — open and running, but nothing delivered within 60 s (or
  nothing yet); for `adsb`, the decoder's own clock stopped advancing;
  for `btcap`, `aprs` and `rtl433`, still waiting for the writer or the
  file.
- `ok` — delivering.

Two sources are judged on their own terms. `gnss` is `ok` while the
receiver is talking, fix or no fix: a receiver searching under a roof is
a working source, and `detail` carries the fix state. `aprs` stays `ok`
however long the channel is quiet (a quiet channel is not a fault), and
`rtl433` likewise for a quiet band; `age_band` says how quiet.

```json
{"type":"source_status","ts":1800000060,"seq":2,"name":"monitor","kind":"wifi-monitor","flag":"a monitor-mode interface","state":"ok","detail":"","endpoint":"wlan1mon","hw":"usb:1-1.4","desc":"Realtek RTL8812AU 802.11ac","driver":"rtl88XXau","age_s":0,"age_band":"fresh","unit":"frames","count":184220,"rate":51.30,"errors":0}
{"type":"source_status","ts":1800000060,"seq":2,"name":"aprs","kind":"aprs","flag":"--aprs","state":"not_configured","detail":"","endpoint":""}
{"type":"source_status","ts":1800000060,"seq":2,"name":"rtl433","kind":"sub-ghz","flag":"--rtl433","state":"not_installed","detail":"not started: no SDR on USB at startup (--no-sdr-trim keeps it)","endpoint":"/var/lib/rtl_433/events.jsonl"}
```

### `sys_gpu`

Additive JSONL 2.23.0, **`sloth-wifi --gpu` only** (owner ruling
2026-12-13, "NVML, opt-in flag"). One per NVIDIA GPU, per batch, from
NVML's read-only device queries (`src/platform/linux_nvml.c`): the one
host reading that is not a file under `/proc` or `/sys`, because the
NVIDIA driver puts no use, memory or power figure there. Without the
flag the library is never loaded and no record is written. At most 4.

| Field | Meaning |
|---|---|
| `seq` | its batch |
| `id` | `gpu0`, `gpu1`, ... in NVML's index order |
| `name` | the device's own name string (`nvmlDeviceGetName`). **Device-supplied**: bounded, printable ASCII only |
| `util_pct`, `mem_util_pct` | percent of the last sample period the GPU and its memory were busy (`nvmlDeviceGetUtilizationRates`), 0..100 |
| `mem_total_mb`, `mem_used_mb` | board memory, MiB (`nvmlDeviceGetMemoryInfo`) |
| `temp_c` | the GPU die, whole degrees C (`nvmlDeviceGetTemperature`, `NVML_TEMPERATURE_GPU`) |
| `power_w`, `power_limit_w` | the board's draw and its enforced limit, watts, 1 dp (`nvmlDeviceGetPowerUsage`, `nvmlDeviceGetEnforcedPowerLimit`) |

Each figure NVML does not give, or gives out of range, is absent, never
a 0.

```json
{"type":"sys_gpu","ts":1800000060,"seq":2,"id":"gpu0","name":"Example GPU 3090","util_pct":37,"mem_util_pct":12,"mem_total_mb":24576,"mem_used_mb":9110,"temp_c":61,"power_w":118.3,"power_limit_w":350.0}
```

### `receiver_hw`

One per attached receiver, per batch; rescanned once a minute. At most
16.

| Field | Meaning |
|---|---|
| `seq` | its batch |
| `key` | `usb:<port>` (`usb:1-1.2`, the bus and port path), `net:<iface>` or `bt:<hci>` |
| `kind` | `sdr`, `gnss`, `serial`, `wifi`, `bluetooth`, `bluetooth-sniffer` |
| `bus`, `id` | `usb`, `pci` or `sdio`, and the vendor:device ID; `""` when the kernel does not say |
| `known` | `1` when the ID is in sloth's table |
| `desc` | the table's name for it; `""` when not in the table |
| `vendor`, `product` | the device's own strings (USB `manufacturer` / `product`). **Device-supplied and untrusted**: bounded, printable ASCII only |
| `driver` | the kernel driver bound to it |
| `ifaces` | the interfaces the kernel hung under it, comma-separated: `wlan1,wlan1mon`, `ttyACM0`, `hci0` |

What is listed: a USB device whose ID is in the table
(`sys_usb_table[]`; every ID and name from the USB ID repository,
linux-usb.org `usb.ids` 2024.03.18 and 2026.06.26, or for the SDRplay
RSP1B and RSPdx-R2, which `usb.ids` lacks, systemd's
`hwdb.d/70-software-radio.hwdb`), every wireless network interface,
and every Bluetooth controller. A USB device not in the table is not
listed — this is a receiver inventory, not a USB dump. `serial` is a
USB-serial bridge (PL2303, CP210x, FT232, CH340): GNSS pucks and TNCs
commonly sit behind one, and the ID names the bridge, not what is
behind it, so it is never called a GPS.

**No serial number.** A USB serial number identifies one physical
device for its whole life; this log travels (to a SIEM, into a bundle,
to a colleague), and the port path already tells two identical dongles
apart on this host. sloth does not read the attribute.

```json
{"type":"receiver_hw","ts":1800000000,"seq":1,"key":"usb:1-1.2","kind":"sdr","bus":"usb","id":"0bda:2838","known":1,"desc":"Realtek RTL2838 DVB-T (RTL-SDR)","vendor":"Realtek","product":"RTL2838UHIDIR","driver":"dvb_usb_rtl28xxu","ifaces":""}
{"type":"receiver_hw","ts":1800000000,"seq":1,"key":"net:wlan0","kind":"wifi","bus":"sdio","id":"02d0:a9a6","known":0,"desc":"","vendor":"","product":"","driver":"brcmfmac","ifaces":"wlan0"}
```

## `rule_status` and `coverage` — which rules can fire (JSONL 2.8.0)

The coverage assessment (#242, [[coverage-assessment]]): for each alert
kind the daemon raises, whether its rule can fire in the present
configuration. A quiet site and a blind sensor write the same empty
alert list; these two records are what tells them apart. Both daemons
write them, each for its own kinds (sloth-wifi <!-- count:rules-wifi -->108<!-- /count -->, sloth-rf <!-- count:rules-rf -->7<!-- /count -->;
`SENSOR_SOURCE_DOWN` is in both streams).

Emitted by `cov_live_emit()` (`src/rule_coverage_live.c`) after the
`source_status` rows, from the status derived in the health stage of
the same tick. Change-only, keyed by kind: a row is written when its
`status` or `why` changes, on the 300 s heartbeat, and once for every
kind after a sink opens (the baseline). Nothing before the first system
sample.

### `rule_status`

| Field | Content |
|---|---|
| `ty` | the kind's persisted number, as on `alert` |
| `kind` | the kind's name, the spelling of `include/sloth_alerts.def` (no `ALERT_TYPE_` prefix) |
| `status` | `observable`, `partly` or `blind` |
| `why` | one word, `""` when observable: `no_source`, `source_down`, `no_own_net`, `no_roster`, `no_db`, `band` (all blind); `source_stale`, `fixed_channel`, `hop`, and since #242 item 4 `suppressed` (an open `SENSOR_SUPPRESSED` incident is costing the rule its evidence, [[coverage-assessment]] § 7) (all partly). `drops`, appended for #246, is a finding's `complete_why` word only and never appears here. The list grows by appending; read an unknown word as "not observable, reason not known to this reader" |
| `input` | what the rule reads: `dot11`, `ip`, `host`, `ble_adv`, `ble_hci`, `gnss`, `adsb`, `sys` |

### `coverage`

One record, the summary, written when any figure in it changes and on
the heartbeat.

| Field | Content |
|---|---|
| `daemon` | `"wifi"` or `"rf"` |
| `rules` | kinds this daemon raises |
| `observable`, `partly`, `blind` | how many read each status; they sum to `rules` |
| `radios` | monitor radios open. `0` in sloth-rf's record and with no monitor radio |
| `channels` | channels over all the radios' plans; a radio that is not retuned counts one |
| `hopping` | `1` under `--hop` |
| `bands` | the bands those channels lie in, comma-joined from `2.4`, `5`, `5dfs` (channels 52-64, 100-144), `6`; `""` when not known. Without `--hop` a band is known only for a radio in the radio table that has received a frame |

```jsonl
{"type":"rule_status","ts":1800000001,"ty":18,"kind":"EVIL_TWIN","status":"observable","why":"","input":"dot11"}
{"type":"rule_status","ts":1800000001,"ty":97,"kind":"HANDSHAKE_HARVEST","status":"partly","why":"hop","input":"dot11"}
{"type":"rule_status","ts":1800000001,"ty":81,"kind":"DFS_MASKING","status":"blind","why":"band","input":"dot11"}
{"type":"coverage","ts":1800000001,"daemon":"wifi","rules":96,"observable":24,"partly":37,"blind":35,"radios":1,"channels":11,"hopping":1,"bands":"2.4,5"}
```

What the statuses do not claim is in [[coverage-assessment]] § 5:
`observable` means on the channels the radios visit, and it is a
statement about the sensor, never about the site. These records carry
no address, name or frame content, only the sensor's own configuration
and state.

## `coverage_interval` — what the radios did in the last minute (JSONL 2.9.0)

The per-interval coverage record (#242 item 2, [[coverage-assessment]]
§ 6). `rule_status` says which rules can fire; this says what the sensor
actually did: where its monitor radios were and for how long, what they
heard by frame class, what the capture handles dropped, and which
sources were up at the end. sloth-wifi only; sloth-rf writes none.

A **measurement on a fixed cadence, not a change feed**: one record per
closed interval of 60 s (`COV_IV_MS`, `src/cov_interval.h`, a constant,
not a tunable), whatever it holds, with no signature and no heartbeat. A
partial interval at shutdown is not written. Written by `cov_iv_emit()`
(`src/cov_interval.c`) after the `coverage` record, from the interval
the `coverage_iv` poll stage (after the hop stage) closed. Not written
in a `--replay` run: the file's frames arrive as fast as it reads, so a
minute of host time holds an arbitrary slice of it, and there is no
radio to dwell. A sink opened mid-run gets the next interval, not the
ones closed before it.

| Field | Content |
|---|---|
| `ts` | the interval's end (host wall clock) |
| `seq` | the interval's number in this run, from 1 |
| `start` | its start; `ts - start` is its length in seconds |
| `dur_ms` | its length on the monotonic clock |
| `radio_ms` | the monitor radios' time in it, summed over radios: about `dur_ms` per radio that ran the whole minute. The sum of `bands[].ms`; the sum of `chans[].ms` too, unless `chan_overflow` is non-zero, when it is short by the time of the entries not written |
| `chans` | per radio and channel visited: `radio` (0 the `--monitor-iface` radio, 1.. the further ones), `ch`, `freq_mhz`, `band`, `ms`, `frames`. Under `--hop` the time is the scheduler's own dwell accounting (closed dwells and the open one, start-of-dwell to start-of-next, as `hop_dwell_measured_ms`) and the frames are those it attributed to the channel; a radio that is not retuned has the time it ran on the frequency of its newest frame (`ch` `0`, `band` `unknown` before one). At most 32 entries |
| `chan_overflow` | entries beyond the 32 not written (a re-deal can put one channel on two radios in a minute). Their time is still in `bands` and `radio_ms`, so the shares cover the whole minute and only the per-channel list is short |
| `bands` | per band with time: `band` (`2.4`, `5`, `5dfs` for channels 52-64 and 100-144, `6`, `unknown`), `ms`, `share` of `radio_ms` to three places |
| `frames` | the frames the monitor path recorded in the minute, every radio's after the cross-radio de-duplication, by class: `beacon` (and probe responses), `probe` (requests), `auth`, `assoc` ((re)association requests and responses), `deauth` (and disassociation), `action` (and action no-ack), `ctrl`, `data`, `eapol` (a data frame whose LLC/SNAP EtherType is 0x888E; a Protected one is `data`), `other` (a good frame in none of those: an extension frame, a management subtype no rule reads), `fcs_bad` (radiotap marked the FCS failed; its type is not trusted). Each frame is in one class, so they sum to the frames received |
| `capture_drop`, `capture_ifdrop` | the capture handle's `ps_drop` / `ps_ifdrop` in the minute; **absent** when the handle was not open with a `pcap_stats()` sample at both ends |
| `monitor_drop`, `monitor_ifdrop` | the same for radio 0's handle. The further `--monitor-iface` radios take no `pcap_stats()` sample, so their drops are not measured |
| `sources` | the `source_status` rows at the end, `name` and `state` only; rows `not_configured` left out |

```jsonl
{"type":"coverage_interval","ts":1800000060,"seq":1,"start":1800000000,"dur_ms":60000,"radio_ms":60000,"chans":[{"radio":0,"ch":1,"freq_mhz":2412,"band":"2.4","ms":20000,"frames":200},{"radio":0,"ch":36,"freq_mhz":5180,"band":"5","ms":20000,"frames":200},{"radio":0,"ch":52,"freq_mhz":5260,"band":"5dfs","ms":20000,"frames":200}],"chan_overflow":0,"bands":[{"band":"2.4","ms":20000,"share":0.333},{"band":"5","ms":20000,"share":0.333},{"band":"5dfs","ms":20000,"share":0.333}],"frames":{"beacon":410,"probe":31,"auth":2,"assoc":2,"deauth":0,"action":9,"ctrl":120,"data":24,"eapol":2,"other":0,"fcs_bad":0},"capture_drop":0,"capture_ifdrop":0,"monitor_drop":0,"monitor_ifdrop":0,"sources":[{"name":"capture","state":"ok"},{"name":"monitor","state":"ok"}]}
```

The same figures are a `coverage_intervals` row in sloth.db (schema
v18, [[sqlite-schema]]). The record carries no address, name or frame
content: counts, channels and the sensor's own state.

**Nested members, and what slothweb keeps of them.** `chans`, `bands`,
`frames` and `sources` are containers, against this stream's habit of
flat members (see `sys_status` and `ownership`): `chans` is a list of
up to 32 (radio, channel) entries whose length varies by the minute and
has no flat form, and the other three were kept beside it in the same
shape. slothweb's stream decoder (sloth-mesh `web_jsonl.c`) keeps
top-level scalars only, plus the two containers it flattens (`loc`,
`probe_lat`), so from this line today it keeps `seq`, `start`,
`dur_ms`, `radio_ms`, `chan_overflow` and the four drop counts and
drops the rest unread. The band times and the frame classes are flat
columns of the `coverage_intervals` row (`ms_*`, `f_*`), which is the
path a dashboard reads them by without a decoder change; reading
`chans` or `sources` from the stream needs one on sloth-mesh's side.


## `exposure_summary` — what the designated site reveals (JSONL 2.11.0)

The exposure report (#243, [[exposure-report]]) on the stream: one row
per group of what an outside observer learns about the operator's own
site, the designated networks and rostered devices only. sloth-wifi's
alone; sloth-rf writes none.

Emitted by `exp_emit()` (`src/exposure.c`) after `coverage_interval`.
Change-only, keyed by group: a row is written when its signature
changes, on the 300 s heartbeat, and once for every group after a sink
opens. The signature holds `designated`, `state`, `findings`, `outside`,
`kinds`, `assessed` and the coverage counts and reasons. `evidence`,
`first_seen` and `last_seen` move with every observation of a finding
already counted, so they ride the row and are not signed
(agents/AGENTS.md, change-only emission): a new finding, a new kind, a
changed state or a changed coverage writes a row; more of the same does
not.

**Kinds, counts, words and times only.** A row never carries an address,
a host name, an SSID or a user name, whichever capture the findings came
from: three of the six groups (credentials, self-announcing devices,
device makes) are read from the managed interface or the wire. The row
is not in `sloth.db`, and sloth-mesh's fleet export writes only its own
fixed line types from `sloth.db`, so it does not travel
([[exposure-report]] § Fleet).

| Field | Content |
|---|---|
| `group` | `network_names`, `devices`, `credentials`, `self_announcing`, `weak_lanes`, `setup_mode` |
| `designated` | 1 when the operator designated a network (`--my-ssid`, `--my-bssid`) or rostered a device (`--known-mac`, `--known-macs`); 0 otherwise, and every group then reads `needs_designation` |
| `state` | `needs_designation`; `found` (a finding in scope); with nothing found: `none_observable` (every rule observable), `none_partly` (some rules partly or blind), `not_observable` (every rule blind) or `not_assessed` (no coverage status: before the first sample, or a `--replay` run) |
| `findings` | incidents (distinct alert keys) of the group's kinds in scope, over the alert snapshot |
| `evidence` | their observations, summed: each finding's `observations`, or its `count` when it has no observation recorded, and at least 1; not signed |
| `outside` | findings of the group's kinds that could not be tied to the designation, counted and not described |
| `kinds` | the kinds found in scope, comma-joined in `include/sloth_alerts.def` order, `""` for none |
| `first_seen`, `last_seen` | epoch seconds, the earliest and newest sighting of those findings; absent with no finding; not signed |
| `rules` | how many kinds the group has (`include/sloth_exposure.def`) |
| `assessed` | 1 when the coverage counts below are present |
| `observable`, `partly`, `blind` | the group's kinds by `rule_status`; absent when `assessed` is 0, never 0 for unknown |
| `why` | the reason words of the group's kinds that are not observable, comma-joined in the word list's order, `""` for none; absent when `assessed` is 0 |

```json
{"type":"exposure_summary","ts":1800000000,"group":"setup_mode","designated":1,"state":"found","findings":1,"evidence":4,"outside":1,"kinds":"OPEN_SETUP_AP","first_seen":1800000000,"last_seen":1800000300,"rules":3,"assessed":1,"observable":3,"partly":0,"blind":0,"why":""}
```

## `chain` — the hash chain over the `-o` file (JSONL 2.12.0)

#251, [[record-integrity]]. Written only with `--jsonl-chain N`, and
only to the `-o` file: the data socket never carries one (a client that
joined mid-block could not check it). Both daemons. Off, the file and the
stream are byte for byte what they were (`make replay-check` runs the
replay both ways and compares).

```json
{"type":"chain","ts":1700000000,"v":1,"n":3,"seq":2,"lines":3,"block_sha256":"…64 hex…","prev_sha256":"…64 hex…"}
```

| Field | Content |
|---|---|
| `ts` | wall clock when the block was sealed |
| `v` | 1, the record's own format |
| `n` | the run's `--jsonl-chain N` (1..100000), the same on every record of a segment; `lines` is at most `n`, and the writer never leaves `n` or more lines after a segment's last chain record |
| `seq` | 1 for a segment's genesis, then 2, 3 … |
| `lines` | the lines between the previous chain record and this one; 0 on a genesis |
| `block_sha256` | SHA-256 of those lines' exact bytes, each with its `\n`; on a genesis, of nothing (`e3b0c442…b855`) |
| `prev_sha256` | SHA-256 of the previous chain record's line with its `\n`; on a genesis, 64 zeros |

The member order and spelling are fixed: `sloth --verify` re-renders a
record from its values and refuses one whose bytes differ. A **genesis**
starts each segment, written when the file is opened (each run, as the
file is appended to across runs). A block is sealed after `N` records,
at exit, and when a report is written (so the head a report prints is a
line in the file); a sealed block may hold fewer than `N`. The chain
record is not itself a record of the block it follows; consumers that
do not know the type skip it (sloth-mesh reads the socket, which never
carries it).

## `cue` — passive cueing (JSONL 2.13.0)

#248, [[passive-cueing]]. `sloth-wifi` only, and only under `--cue`
(with `--hop`). One line each time a cue starts, ends or is refused:
a change of one cue's state, so there is no heartbeat. A burst of
identical refusals (same kind, channel and reason) is one line a minute;
`sensor_health`'s `cue_refused` counts every one. No address, SSID or
other identifier of what was heard: the finding's `alert.*` records
carry those, and `incident_id` joins the two.

```json
{"type":"cue","ts":1800000000,"ty":18,"kind":"EVIL_TWIN","state":"started","channel":6,"freq_mhz":2437,"band":"2.4","duration_s":120,"radio":0,"incident_id":"5f0c2a9e41b7d3c8"}
{"type":"cue","ts":1800000001,"ty":1,"kind":"DEAUTH_FLOOD","state":"refused","channel":44,"freq_mhz":5220,"band":"5","duration_s":0,"reason":"share_cap","incident_id":"9a1d…"}
```

| Field | Content |
|---|---|
| `ty`, `kind` | the finding's alert kind: its `ty` and its `sloth_alerts.def` name, one of `EVIL_TWIN`, `KARMA_AP`, `KARMA_PROBE_FORGE`, `DEAUTH_FLOOD`, `PMKID_HARVEST`, `HANDSHAKE_HARVEST` |
| `state` | `started`, `ended` (its 120 s ran out) or `refused` |
| `channel`, `freq_mhz`, `band` | the channel the finding was heard on: the radiotap frequency of the first frame it cites in the evidence ring, its channel number and its band (`2.4`, `5`, `5dfs`, `6`; `unknown` and 0 when the finding names none) |
| `duration_s` | `started`: the planned hold, 120; `ended`: the seconds it was held; `refused`: 0 |
| `radio` | `started` / `ended`: the sensor radio whose share of the `--hop` list holds the channel (0 is `--monitor-iface`'s first) |
| `reason` | `refused` only: `active_cap` (four running), `rate_cap` (eight started in ten minutes), `share_cap` (the cues would pass half the sensor radios' time together, or the holding radio's rotation would pass twice its length), `no_channel` (no cited frame with a frequency), `not_hopped` (no radio's rotation holds the channel), `share_small` (the holding radio's share could hold no cue even with none running anywhere: two channels or fewer, or a single radio of fewer than five at equal dwell). The first three are the limits `SENSOR_SUPPRESSED` counts |
| `incident_id` | the finding's incident, as on its `alert.*` records |

The dwell itself is measured where it always was: the `coverage_interval`
record's per-channel `ms` and `sensor_health`'s `hop_dwell_*` include the
cued dwells; nothing else in the coverage assessment changes.

## `ownership` — the operator's designated networks (JSONL 1.2.0)

Owner ruling 2026-11-11: "export your designated networks from the
sensor". sloth's `--my-ssid` and `--my-bssid` rosters
(`src/ownership.h`) were in neither sloth.db nor the stream, so a
consumer (slothweb's SSID drawer, Probes and WiFi views) could not mark
the operator's networks and had to say it did not know.

One singleton record, written by `src/jsonl.c` `jsonl_emit_ownership()`
through the change-only snapshot cache: on the first tick, at once on
any change, and on the 300 s heartbeat, so a consumer that connects late
has it within five minutes. The rosters are fixed for the life of the
process today (flags only; there is no roster reload and no SIGHUP
handler), so in practice it is the first line and then a heartbeat.

| Field | Meaning |
|---|---|
| `ssids` | how many SSIDs `--my-ssid` designates, `0`..`16` |
| `ssid_0` .. `ssid_15` | each designated SSID, as given, through the stream's string escaping (*Common envelope*): a control byte as `\u00XX`, an octet that is not UTF-8 as `\ufffd`, never the raw byte. Not the `?` mapping observed SSIDs get at ingest: the record carries the designation sloth compares with (`ownership_is_my_ssid()`, exact and case-sensitive), so a designation with a control byte in it matches no stored SSID here or in a consumer that compares as sloth does |
| `bssids` | how many BSSIDs `--my-bssid` designates, `0`..`16` |
| `bssid_0` .. `bssid_15` | each designated BSSID, lower-case `aa:bb:cc:dd:ee:ff` |
| `known_macs` | how many MACs the known-device roster (`--known-mac`, `--known-macs`) holds, `0`..`512`. **The count only**: those addresses are the operator's own devices, and a stream that is forwarded to a SIEM or bundled for a colleague has no need to carry them; what a consumer can use is whether the roster is set (it gates `UNKNOWN_DEVICE`). The sensor's own interface addresses are not here either: they are the `iface` records' |

Flat members rather than arrays because slothweb's decoder keeps
top-level scalars only. An empty roster is still a record (`ssids` 0,
`bssids` 0): "sloth designates none", which a consumer must be able to
tell from "sloth has not said".

```json
{"type":"ownership","ts":1800000000,"ssids":2,"ssid_0":"HomeNet","ssid_1":"a\u0001b","bssids":1,"bssid_0":"aa:bb:cc:dd:ee:0f","known_macs":2}
```

## Credential lures: `karma_suspect`, `harvest_station`, `harvest_chain` (JSONL 1.3.0)

The tables the KARMA and key-harvest rules read, one record per row
(#187, #172), so a consumer can show what a rule counted and not only
that it fired: the `alert` record says "this BSSID, CRIT"; these say
"it answered directed probes for 3 names it never beaconed, to 2
stations". Written by `src/jsonl.c` `jsonl_emit_lures()` after
`ownership` on each pass.

- **Change-only per row**, keyed by its MAC, signed on every count and
  string and never on a timestamp: a row is written when its evidence
  moves and on the 300 s heartbeat.
- **A row that leaves its table** (aged out of the detector's window,
  displaced by its bound, or a station whose unanswered M1s aged to
  none) is written once more as `{"type":...,"ts":...,"bssid"|"sta":...,"state":"gone"}`
  and nothing else, so a consumer drops it rather than holding it to a
  timeout of its own. Every other row carries `"state":"live"`.
- **Nothing is written while a table is empty.** A consumer tells "no
  suspect" from "this sloth does not write these" by `jsonl_version`
  (1.3.0 or later) on `sensor_health`.
- **Counts only.** The stations a forging BSSID answered, the names it
  answered for, and a chain's victims stay in the TUI's `[y]` view and
  the alerts' evidence frames. Member names avoid the credential words
  slothweb holds every name to (`web/src/web_secret.c`): the PMKID KDE
  count is `unanswered_kde`, the deauthentication and disassociation
  frames `disconnects`, the deauth-then-lure flag `lure_chain`.

`karma_suspect`, one per `[y]` row (`s->karma_aps`, `karma_update()`): a
BSSID beaconing `karma.ssid_thresh` or more SSIDs, or answering directed
probes for names it never beaconed. At most 64 (`MAX_KARMA_APS`).

| Field | Meaning |
|---|---|
| `bssid` | the BSSID |
| `ssids` | distinct SSIDs it has beaconed (its beacon history, at most 8) |
| `ie_postures` | distinct security postures (IE fingerprints) behind those SSIDs, `0` when not every SSID has a known one (`karma_ie_distinct_fp()`) |
| `ie_collapsed` | `1` when two or more SSIDs share one posture (`karma_ie_collapsed()`); weak evidence, see `docs/views/karma.md` |
| `forged` | SSIDs it answered a station's directed probe for and never beaconed (`karma_forged_ssids()`) |
| `forge_stations` | distinct stations those answers went to |
| `pnl_best` | the most of its SSIDs any one station's PNL asks for |
| `lure_chain` | `1` for a shared-victim deauth-then-lure chain (`karma_deauth_lure_victim()`) |
| `score` | the `[y]` score (`karma_ap_t.score`) |
| `top_ssid` | the SSID it advertised most recently, through the stream's escaping |
| `tool` | the tool attribution the `KARMA_AP` detail uses, `""` for none: the row's label, then `? provisional` for an UNVERIFIED row. No confidence word since `1.5.0` (#151) |
| `last_seen` | unix seconds, its last beacon |

`harvest_station`, one per soliciting station with an M1 left
unanswered (`s->harvest_sta`, `src/harvest_track.h`). At most 32
(`HARVEST_MAX_STA`).

| Field | Meaning |
|---|---|
| `sta` | the station that sent the association requests |
| `asked` | distinct BSSIDs it sent a (re)association request to in `harvest.window_s` |
| `m1_bssids` | of those, the ones that answered with an M1 |
| `unanswered` | M1s it sent no M2 for |
| `unanswered_kde` | of those, the ones whose M1 carried a PMKID KDE |
| `answered` | BSSIDs it sent an M2 to |
| `dropped` | targets displaced by the per-station bound |
| `first_seen`, `last_seen` | unix seconds |
| `cluster_id` | 1.7.0: the row's cluster, the id its `eapol` records' `harvest_cluster_id` and the `PMKID_HARVEST` detail carry; a new one when the row ages out and returns |
| `qevict` | 1.7.0: of the BSSIDs it asked, those whose (BSSID, this station) pair had a `QUEUE_EVICT` release within `harvest.window_s` (Framing Frames, CVE-2022-47522, in the same exchange as the solicitation); the pair itself is in the alert detail |

`harvest_chain`, one per BSSID whose claimed deauthentications were
followed by a victim's fresh M1/M2 (`s->harvest_chain`). At most 16
(`HARVEST_MAX_CHAIN`).

| Field | Meaning |
|---|---|
| `bssid` | the BSSID the frames were claimed from |
| `victims` | distinct stations knocked off and captured reconnecting (capped at 8) |
| `disconnects` | distinct deauthentication / disassociation frames before them |
| `dropped` | rows' victims or notes displaced by the bounds |
| `first_seen`, `last_seen` | unix seconds |
| `cluster_id` | 1.7.0: the chain's cluster, carried by the M2 that joined each victim and by the `HANDSHAKE_HARVEST` detail |
| `qevict` | 1.7.0: victims whose (this BSSID, victim) pair had a `QUEUE_EVICT` release within `harvest.window_s`; a count, never the victim |

Whether a row crosses its rule's threshold is the rule's to say, with
the thresholds an operator may have tuned: the records carry the counts
and the `alert` records the verdict.

```json
{"type":"karma_suspect","ts":1800000000,"bssid":"02:11:22:33:44:55","state":"live","ssids":1,"ie_postures":1,"ie_collapsed":0,"forged":3,"forge_stations":2,"pnl_best":2,"lure_chain":1,"score":4,"top_ssid":"Cafe","tool":"airbase-ng","last_seen":1799999990}
{"type":"harvest_station","ts":1800000000,"sta":"02:aa:00:00:00:01","state":"live","asked":5,"m1_bssids":4,"unanswered":4,"unanswered_kde":3,"answered":0,"dropped":0,"first_seen":1799999000,"last_seen":1799999900,"cluster_id":7,"qevict":1}
{"type":"harvest_chain","ts":1800000000,"bssid":"0a:bb:00:00:00:09","state":"live","victims":2,"disconnects":6,"dropped":0,"first_seen":1799999500,"last_seen":1799999800,"cluster_id":9,"qevict":1}
{"type":"karma_suspect","ts":1800000060,"bssid":"02:11:22:33:44:55","state":"gone"}
```

## `socket_gap` (socket-only)

```json
{"type":"socket_gap","ts":1700000000,"seq":600,"dropped":77,"dropped_total":77}
```

Written only on `--data-socket`, only to the one connection that lost
records, never to `-o FILE` (the file sink has no queue and never
drops). Added in #93; purely additive — consumers that ignore unknown
`type` values keep working, and a connection that never overflows never
receives one.

| Field | Type | Meaning |
|-------|------|---------|
| `ts` | int | wall-clock time the marker was queued |
| `seq` | int | records offered to this connection before the marker (delivered + dropped); starts at 0 per connection |
| `dropped` | int | records dropped since the previous marker on this connection |
| `dropped_total` | int | records dropped over the life of this connection |

The marker is a record like any other: under `--out-format cef` or
`syslog` it is emitted in that format (`socket_gap` is its CEF
signature / syslog MSGID), and it does not count towards `seq` itself.

## `alert_lifecycle` — preliminary findings, per kind (JSONL 2.15.0)

Written by both daemons (#245, [[alerts]] § Finding lifecycle) when a
preliminary incident of a kind opens, is confirmed or is withdrawn, so
it is change-only by construction; only for a kind on the preliminary
list. Never under `--no-preliminary`, because the record is written on
a preliminary's events alone and no preliminary opens. The counts are since the
process started (`c` in the TUI does not reset them).

```json
{"type":"alert_lifecycle","ts":1700000030,"kind":"PMKID_HARVEST","ty":96,"preliminary":1,"confirmed":1,"withdrawn":0,"median_confirm_ms":30000,"prelim_window_s":900}
```

| Field | Meaning |
|-------|---------|
| `kind`, `ty` | the alert kind, as `title` names it and as `ty` numbers it |
| `preliminary` | preliminary incidents of the kind opened |
| `confirmed` | of those, confirmed |
| `withdrawn` | of those, withdrawn; `withdrawn / preliminary` is the kind's withdrawal rate, the figure the owner reads to take a kind off the list |
| `median_confirm_ms` | the median time from preliminary to confirmed over the kind's last 64 confirmations (the lower median, an observed value); absent until one |
| `prelim_window_s` | the kind's window, from `include/sloth_alert_value.def` |

## `sweep_report` — the end of a sweep (JSONL 2.16.0; resolution counts 2.18.0)

Written by sloth-wifi once, at the end of a `--sweep LABEL` run (#249,
[[sweep-session]]), after the report files. Nothing else writes it, so
a stream without `--sweep` is unchanged. Counts, words and channel
numbers only: the emitters themselves (addresses, SSIDs, names) are in
the report files and the sweep's inventory, never in the stream.

```json
{"type":"sweep_report","ts":1764000600,"label":"boardroom","start":1764000000,"end":1764000600,"minutes":10,"end_why":"pass","baseline_version":2,"ap_new":1,"ap_known":14,"ap_missing":0,"client_new":0,"client_known":3,"client_missing":1,"ble_new":1,"ble_known":6,"ble_missing":0,"client_random":22,"ble_private":31,"client_resolved":2,"client_linked":1,"client_unresolved":19,"ble_resolved":1,"ble_unresolved":30,"channels_planned":38,"channels_swept":36,"not_swept":"2.4:12,2.4:13","bands_not_swept":"6ghz,sub_ghz","radios":1}
```

| Field | Meaning |
|-------|---------|
| `label` | the `--sweep` LABEL, `[A-Za-z0-9._-]` |
| `start`, `end` | wall clock, the loop's start and the sweep's end |
| `minutes` | `--sweep-minutes` |
| `end_why` | `pass` (every radio finished its one pass), `time` (the time given ran out) or `stopped` (q or a signal first) |
| `baseline_version` | the label's accepted baseline: `0` none, `1` (access points only: clients and BLE not compared, their `_known` / `_missing` `0`) or `2` |
| `ap_*`, `client_*`, `ble_*` `_new` / `_known` / `_missing` | emitters by kind and status against the baseline |
| `client_random`, `ble_private` | distinct locally administered client addresses and private BLE addresses heard (resolved or not) |
| `client_resolved`, `ble_resolved` | 2.18.0: of those, the ones the sweep resolved as stable (an association, or heard 15 min or more) and compared by their own address ([[sweep-session]] § 3) |
| `client_linked` | 2.18.0: randomised client addresses linked by a strong sequence-number seam to a universal address heard in the sweep; counted, never a row |
| `client_unresolved`, `ble_unresolved` | 2.18.0: the rest, counted and never compared |
| `channels_planned`, `channels_swept` | the plan's channels (38; 97 with the 6 GHz plan, 2.18.0), and those with time on them |
| `not_swept` | the plan's channels with none, as `band:channel` (`2.4`, `5`, `6`), comma-separated (`""` when all were swept) |
| `bands_not_swept` | `sub_ghz` always, preceded by `2.4ghz` / `5ghz` / `6ghz` when no channel of the band was swept (`6ghz` whenever the plan had no 6 GHz channel; before 2.18.0 it was always there) |
| `radios` | the sensor radios that held a share of the plan |

## `question_status` — the site questions' answers (JSONL 2.17.0)

One row per site question the daemon answers (#244, [[site-questions]]):
the seven defaults of `include/sloth_questions.def`, or the operator's
`--questions` file. Both daemons write it, each for the questions one
of whose alert kinds its rule table raises: with the defaults sloth-wifi
answers all seven and sloth-rf Q6 and Q7.

Emitted by `q_emit()` (`src/questions_live.c`) after `exposure_summary`
in sloth-wifi and after `coverage` in sloth-rf. Change-only, keyed by
`qid`: a row is written when its signature changes, on the 300 s
heartbeat, and once for every question after a sink opens. The
signature holds `status`, `why`, `kinds`, `assessed`, the coverage
counts, `n_alerts`, `found`, `ids` and the question's text.

**Kinds, counts, words and incident ids only**, beside the operator's
own question and decision text. A row never carries an address, a host
name, an SSID or an alert key. Each change is also a row of `sloth.db`'s
`question_status` table (schema v22, [[sqlite-schema]]); sloth-mesh's
fleet export writes only its own fixed line types, so it does not
travel.

| Field | Content |
|---|---|
| `qid` | the question's id: `Q1` .. `Q7` for the defaults, the file's id otherwise |
| `priority` | 1 (most urgent) .. 9 |
| `question`, `decision` | the question and the decision it supports, as written |
| `source` | `defaults` or `file` (`--questions`) |
| `status` | `finding` (an indicator has an open finding: preliminary, confirmed or lapsed); with none: `no_finding` (every indicator observable), `no_finding_partly` (some partly or blind), `not_observable` (every indicator blind) or `not_assessed` (no coverage status: before the first sample, or a `--replay` run) |
| `why` | the first blind indicator's reason word (`rule_status`'s list), else the first partly one's, in `include/sloth_alerts.def` order; `""` when every indicator is observable or nothing is assessed |
| `kinds` | the question's indicators this daemon raises |
| `assessed` | 1 when the coverage counts below are present |
| `observable`, `partly`, `blind` | those indicators by `rule_status`; absent when `assessed` is 0, never 0 for unknown |
| `n_alerts` | open findings on the indicators |
| `found` | the kinds with a finding, comma-joined in `include/sloth_alerts.def` order, `""` for none |
| `ids` | the `incident_id`s of the eight of those findings opened last, newest opened first (`first_seen`, then the id), comma-joined; `""` for none. The order is not the alert snapshot's, which follows the last observation, so a new observation of a finding already counted leaves the row unchanged |

```json
{"type":"question_status","ts":1800000001,"qid":"Q2","priority":1,"question":"Is a device that I do not know on my network?","decision":"Remove the device and change the network key.","source":"defaults","status":"no_finding_partly","why":"no_own_net","kinds":3,"assessed":1,"observable":0,"partly":1,"blind":2,"n_alerts":0,"found":"","ids":""}
```

## `drone` — drones heard by Remote ID (JSONL 2.24.0)

sloth-wifi's, from the drone table (`src/drone.c`, [[remote-id]]): one
line per transmitter whose ASTM F3411 Remote ID it decoded, on BLE or in
a beacon. Change-only per MAC with the heartbeat. Signed: `via`, the
Basic ID (`id_type`, `ua_type`, `uas_id`), `status`, whether a position
is held, and `last_seen` in 10 s buckets. The position and the motion
are written but not signed: a drone in flight moves on every frame, so a
heard drone writes at most one line per 10 s. Every value is what the
frames claimed; nothing in Remote ID is authenticated. sloth.db's
`drones` and `drone_track` hold the same facts ([[sqlite-schema]] v26).

The System message's operator position is **never** in the stream. The
owner's ruling of 2026-12-15 ("Store it, never share"): sloth.db keeps
it, and the data socket reaches every reader it admits. `op_seen` says
only when a System message was last decoded.

| Field | Meaning |
|---|---|
| `mac` | the transmitter's address |
| `via` | bits: 1 BLE, 2 beacon |
| `first_seen`, `last_seen` | epoch seconds |
| `frames` | Remote ID frames decoded |
| `rssi` | dBm of the last frame; absent when unknown |
| `id_type`, `ua_type` | Basic ID codes, raw; absent with no Basic ID |
| `uas_id` | the ID as printable text, serial or CAA registration only; absent otherwise |
| `status` | Location's status code, raw; absent with no Location |
| `lat`, `lon` | degrees, 7 decimals; absent when the message gave none (never `0,0`) |
| `alt_geo_m`, `alt_baro_m` | metres, absent when unknown |
| `height_m`, `height_ref` | metres; `height_ref` 1 over ground, 0 over takeoff |
| `speed_mps`, `track_deg`, `vspeed_mps` | ground speed, direction, climb (up positive) |
| `loc_seen` | when the Location was decoded |
| `op_seen` | when a System message was last decoded; absent if never |

```json
{"type":"drone","ts":1700000010,"mac":"02:00:5e:00:53:01","via":1,"first_seen":1000,"last_seen":1002,"frames":3,"rssi":-57,"id_type":1,"ua_type":1,"uas_id":"TEST0001","status":2,"lat":10.0000000,"lon":-20.5000000,"alt_geo_m":50.5,"alt_baro_m":50.0,"height_m":-5.0,"height_ref":1,"speed_mps":4.25,"track_deg":215,"vspeed_mps":-1.50,"loc_seen":1001,"op_seen":1002}
```

## `bt_packet` — packets off the Ubertooth stream (JSONL 2.26.0, socket-only)

sloth-wifi's, from the live packet log (`src/bt_pkt_log.c`,
[[ubertooth]] § The live packet view): one line per record the
`--bt-capture` stream delivered, each once, oldest first, written on the
poll tick. Event-like, as `packet` is: no signature, no heartbeat.

**Data socket only.** The record is never written to the `-o` file (so
never in its hash chain): its rate is set by the transmitters near the
dongle. With no client connected the packets are not kept for a later
one. More than 256 packets between two ticks lose the oldest; `seq`
shows the gap.

An Ubertooth hears one RF channel at a time (`btcap_channels_of` on
`sensor_health`), so these lines are a sample of the air.

No payload octet is on the line: only what `src/btle_ll.c` and
`src/bredr_bb.c` decoded inside the trusted length. A member is absent
when the packet did not give it; it is never written as `0` or `""`.

| Field | Meaning |
|---|---|
| `ts` | the record's capture time, epoch seconds |
| `seq` | the packet's number in this run, from 1; a gap is packets lost |
| `phy` | `le` or `bredr` |
| `pdu` | LE: the PDU type name (`ADV_IND`, `ADV_DIRECT_IND`, `ADV_NONCONN_IND`, `SCAN_REQ`, `SCAN_RSP`, `CONNECT_IND`, `ADV_SCAN_IND`, `ADV_EXT_IND`, `AUX_CONNECT_RSP`, `RESERVED`), or `DATA` (not the advertising Access Address), `CRC_BAD`, `MALFORMED`. BR/EDR: `BR/EDR`, or `INQUIRY` for an inquiry access code |
| `rf` | RF channel, LE 0..39, BR/EDR 0..78; absent for a PPI record, which carries none |
| `ch` | LE Link Layer channel index 0..39 |
| `rssi` | dBm, only when the capture tool marked the signal valid |
| `crc` | LE, advertising Access Address only: `ok`, `bad`, or `unchecked` (the record ends before its CRC) |
| `len` | LE: the PDU Length as the header claims it; absent for `DATA`, `CRC_BAD`, `MALFORMED` |
| `trunc` | `1` when `len` runs past what the record held; absent otherwise |
| `addr`, `addr_type` | LE: the advertiser's address and `public` / `random` |
| `peer`, `peer_type` | LE: the scanner (`SCAN_REQ`), initiator (`CONNECT_IND`) or target (`ADV_DIRECT_IND`) |
| `aa` | LE `DATA` only: the connection's Access Address, 8 hex digits |
| `name` | LE: the local name from the advertising data, printable ASCII, any other octet `?` |
| `lap` | BR/EDR: the LAP, 6 hex digits. Never a full address: the air does not carry one |

A `CRC_BAD` line has `rf`, `ch`, `rssi` and `crc` only: the other
octets of that packet are not believed.

```json
{"type":"bt_packet","ts":1700000000,"seq":7,"phy":"le","pdu":"ADV_IND","rf":12,"ch":38,"rssi":-61,"crc":"ok","len":15,"addr":"c1:22:33:44:55:66","addr_type":"random","name":"node"}
{"type":"bt_packet","ts":1700000000,"seq":11,"phy":"bredr","pdu":"BR/EDR","rf":39,"rssi":-48,"lap":"123456"}
```

## `eap_session` — EAP outer identity and server certificate facts (JSONL 2.27.0)

sloth-wifi's, from `src/eap_track.c`'s table (the assembler
`src/eap_session.h` defines, [[enterprise-rogue]], #273 weeks 2-3): one
line per live (station, bssid) 802.1X conversation, once an EAP-
Response/Identity or a decoded TLS-in-EAP server certificate has been
seen for it. Change-only with the heartbeat, keyed by `(bssid, sta)`.

The record carries what was observed, never a verdict: no baseline
comparison and no `EAP_CERT_*` name appear on it. `EAP_CERT_CN_MISMATCH`,
`EAP_CERT_SELF_SIGNED` and `EAP_CERT_DEFAULT` (#273 weeks 2-4) are the
rules that compare these same facts against the operator's per-SSID
`eap_baseline` row (or, for `EAP_CERT_DEFAULT`, a cited table of
documented default strings) to fire — the same split the `drone` record
above draws between what a transmitter claimed and the alert that
judges it.

The session's `last_seen` updates on every EAP frame for the pair, so it
is folded into the change-only signature only as a `BLE_JSONL_LIVE_S`
(10 s) bucket, the `drone` record's own rule: an open handshake does not
write a line on every tick, only when something about it actually
changed or a bucket has passed.

| Field | Meaning |
|---|---|
| `bssid`, `sta` | the AP and client addresses the conversation is keyed by |
| `last_seen` | epoch seconds of the last frame fed into this row |
| `outer_identity` | the clear-text EAP-Response/Identity string; absent until one has been observed |
| `outer_leak` | `1` when that identity was not `anonymous`, `anonymous@realm` or a bare `@realm` (a real user name in the clear); absent with `outer_identity` |
| `have_cert` | `1` once a TLS-in-EAP flight reassembled a Certificate message whose leaf decoded; the whole block below is absent without it |
| `cert_sha256` | SHA-256 of the leaf certificate's raw DER, 64 lowercase hex |
| `subject_cn`, `issuer_cn` | the leaf's Subject/Issuer commonName; each absent if the certificate did not carry one |
| `san_dns` | the leaf's `subjectAltName` dNSName entries, up to 8; absent if none |
| `not_before`, `not_after` | the leaf's validity window, epoch seconds; absent if the certificate's Validity field did not parse |
| `self_signed` | `1` when the leaf's Issuer Name and Subject Name are byte-for-byte equal |

```json
{"type":"eap_session","ts":1700000000,"bssid":"de:ad:be:ef:00:01","sta":"12:22:33:44:55:66","last_seen":1000,"outer_identity":"alice@corp.example","outer_leak":1}
{"type":"eap_session","ts":1700000001,"bssid":"de:ad:be:ef:00:01","sta":"12:22:33:44:55:66","last_seen":1001,"have_cert":1,"cert_sha256":"...","subject_cn":"radius.example","issuer_cn":"Test Root CA","self_signed":0}
```

## Versioning

- **One version field, `jsonl_version` on `sensor_health`** (#185 item
  3, [ADR 0007](adr/0007-versioning.md)). `MAJOR.MINOR.PATCH`, `2.31.0`
  today, from `SLOTH_JSONL_VERSION` in `include/sloth.h`, one macro for
  both daemons. It versions
  **this contract**, not the binary: `SLOTH_VERSION` is the tree's
  semantic version and is deliberately not on this stream.

  The bump rule:

  | Part | Bumped when | Whose call |
  |---|---|---|
  | `MINOR` | a record type or a field was added, or an optional field became present in a case where it was absent before | the slice that adds it (`agents/dark-factory.md` §4.1) |
  | `PATCH` | an emitted value was corrected, with no field added, renamed or removed | the slice that corrects it |
  | `MAJOR` | anything non-additive | nobody's, inside this repo: an external-contract break is a stop-and-ask (§4.3), and `tests/test_jsonl.c :: test_jsonl_contract_version_is_a_major_2_semver` pins the `2` so it cannot pass quietly |

  So a consumer pinned to a `MAJOR` series keeps working by
  construction, and `MINOR` is the only part that moves in normal work.
  The one `MAJOR` so far is `2.0.0`, below.
  `tests/test_sensor_health.c ::
  test_schema_doc_states_the_jsonl_contract_version` fails if the macro
  moves and this page does not.

  **Pending bump (2026-11-15), settled the same day.** The
  `victron_device` record, the `victron_*` block on `sensor_health` and
  the `sensor` kind `victron` ([[victron]]) were additive and shipped
  under `1.8.0` until the next slice took `1.9.0`, the way #204's fields
  waited for #208; #213 took it, so they ship under `1.9.0`. A `1.8.0`
  line from a build between the two may carry them.

  **Earlier pending bump, settled.** #204's `aprs_region`, `aprs_region_hz`,
  `aprs_freq_hz`, `aprs_freq_mismatch`, `aprs_silent`,
  `aprs_silent_after_s` and `aprs_quiet_since` fields were a field
  addition whose `MINOR` bump was deferred to whichever slice took
  `1.8.0`; #208 slice 1 took it, so those fields now ship under
  `1.8.0` like the rest of it. A `1.7.0` line from a build between the
  two may still carry them, which is the only reason that reading is
  worth keeping here.

  ### 1.x to 2.0.0 (2026-11-15, #216)

  The sensor became two daemons ([ADR 0010](adr/0010-wifi-rf-daemons.md)),
  and what the SDR decoders and the GNSS records put on the stream
  left the Wi-Fi daemon's stream for sloth-rf's. That is a removal from
  a stream a consumer may be reading, so it is the `MAJOR` the rule
  above reserves; the owner signed it off on 2026-11-15, as
  [ADR 0007](adr/0007-versioning.md) requires. **Nothing was renamed,
  no value changed meaning, and no number was reassigned**: every
  record and member below has the shape it had in `1.10.0`, and is now
  in the other daemon's stream. Both daemons report `2.0.0`.

  | What | In `1.x` | In `2.0.0` |
  |---|---|---|
  | `gnss_fix`, `gnss_sky`, `gnss_sat` records | `sloth`'s stream, with `--gps` | **sloth-rf's stream only**, with its `--gps`. sloth-wifi still links the receiver and writes none of them |
  | `adsb_aircraft` record | `sloth`'s stream, with `--adsb` | **sloth-rf's stream only** |
  | `aprs_station`, `aprs_packet` records | `sloth`'s stream, with `--aprs` | **sloth-rf's stream only** |
  | `rtl433_device` record | `sloth`'s stream, with `--rtl433` | **sloth-rf's stream only** |
  | `victron_device` record | `sloth`'s stream, with `--victron` | **sloth-rf's stream only** |
  | `sensor_health`: `adsb_*`, `aprs_*` (the region, frequency and silence members included), `rtl433_*`, `victron_*` | members of the one record | members of **sloth-rf's** `sensor_health` (`"daemon":"rf"`) only; absent from sloth-wifi's |
  | `sensor_health`: `gps_*`, `gnss_*`, `loc_*` | members of the one record | **both** daemons' records, each from its own reader (owner ruling 2026-11-15) |
  | `sensor_health`: the capture's own members (capture, monitor radio, hop, scope, pcap export, Bluetooth, `twin193_*`) | members of the one record | sloth-wifi's record only, as since `1.9.0` |
  | `sensor_health`: the process's own members: `evictions` and the whole `evict_*` breakout, `storage_failures`, `storage_jsonl_failures`, `tuned_count` through `libs`, `db_max_mb`, `jsonl_version` | members of the one record | **both** daemons' records, each for its own process, as since `1.9.0` (sloth-rf's `sensor_health`, under `daemon`, above) |
  | `sensor_health.evict_rtl433` | the rtl_433 device table's evictions | **still a member of both records, and always `0` from sloth-wifi.** The `evict_*` breakout is one list in `sh_evict_t` order, written whole by both daemons, so sloth-rf's record likewise carries every capture table's member at `0`. This is the one decoder-named member left in sloth-wifi's record: it is not part of the `rtl433_*` block, sloth-wifi links no rtl_433 table to evict from, and the count that moves is in sloth-rf's record (and in its `rtl433_evicted`) |
  | `sensor_health.daemon` | `"wifi"` (or absent before `1.9.0`) | `"wifi"` from sloth-wifi, `"rf"` from sloth-rf; unchanged |
  | `source_status` rows `adsb`, `aprs`, `rtl433`, `victron` | four of `sloth`'s nine rows, `not_configured` when the flag was not given | **sloth-rf's rows only**; absent from sloth-wifi's stream, never `not_configured` there |
  | `source_status` row `gnss` | one of `sloth`'s nine | a row in **both** streams |
  | `source_status` rows `capture`, `monitor`, `btmon`, `btcap` | four of `sloth`'s nine | sloth-wifi's rows only |
  | `sys_status.sources` | `9` | `5` from sloth-wifi, `5` from sloth-rf: the daemon's own rows |
  | `sensor` rows of kind `adsb`, `aprs`, `rtl433`, `victron` | `sloth`'s registry, after the radios and the receiver | **sloth-rf's registry only**, after its receiver |
  | `sensor` row of kind `gps` | `sloth`'s registry | a row in **both** registries |
  | `alert` / `alert.*` of `GNSS_JAMMING`, `GNSS_SPOOF_SUSPECT`, `GNSS_TIME_JUMP`, `GNSS_POSITION_JUMP` | `sloth`'s stream | **sloth-rf's stream only**; sloth-wifi runs none of them |
  | `alert` / `alert.*` of `ADSB_EMERGENCY` | `sloth`'s stream | **sloth-rf's stream only** |
  | `alert` / `alert.*` of `SENSOR_SOURCE_DOWN` | `sloth`'s stream, for any of nine sources | each daemon's stream, for the sources it reports; `srcdown:gnss` can be in both |
  | `alert` / `alert.*` of `SENSOR_UNDERVOLT` | `sloth`'s stream | sloth-wifi's stream only, as since sloth-rf existed |
  | the `loc` stamp on every alert | from the one reader | on each daemon's own alerts, from its own reader |
  | every other record | `sloth`'s stream | sloth-wifi's stream, unchanged |
  | `ty` numbers, `sensor` kind numbers, source slots | one numbering | the same numbering in both streams; a row a daemon lacks is absent, nothing is renumbered |

  **What a consumer does.** One that reads only the Wi-Fi, wired and
  BLE records changes nothing but the `MAJOR` it accepts. One that
  reads any row of the table's "sloth-rf's stream only" lines opens
  sloth-rf's socket (`unix:/run/sloth-rf/sloth-rf.sock`) or file beside
  the first and reads those there; the record is the one it already
  parses. One that reads a `1.x` stream from a sensor that has not
  been upgraded keeps working: such a stream still carries everything
  in the left column, and `jsonl_version` says which it is. slothweb
  does all three ([[slothweb]] § Two daemons, § The RF stream's
  state): it reads `1.x` and `2.x`, says which it is reading, and with
  a `2.x` Wi-Fi stream and no `--rf-socket` says that the RF daemon's
  stream is not configured rather than showing empty tables.

  **The sensor's side of it**: sloth-wifi refuses the six decoder flags
  with exit 2, so a host moves them to sloth-rf at the upgrade
  ([[deployment]] §11.4, `sloth-migrate-rf`). `tests/replay/golden.jsonl`
  changed by exactly this: the four `not_configured` rows gone,
  `sources` 9 to 5, and the version string.

  History: `2.31.0` (2027-01-02, #300) added the object `bp` to `beacon`,
  its last member; no existing field changed, and
  `tests/replay/golden.jsonl` changed by that member and the version
  string only. `2.30.0` (2026-12-31, #301 slice 2, [[vdl2]]) added the
  `vdl2_station` record, sloth-rf's, only with `--vdl2`; no existing
  field changed, and `tests/replay/golden.jsonl` changed by the version
  string only. `2.29.0` (2026-12-31, #301 slice 1, [[vdl2]]) added, all
  additive: the `vdl2_*` block of sloth-rf's `sensor_health`, present
  only with `--vdl2`, and the `sensor` kind `vdl2`. No new record type.
  `tests/replay/golden.jsonl` changed by the version string only.
  `2.28.0` (2026-12-31, #301 slice 1) added `evict_vdl2` among the
  `evict_*` members of every `sensor_health` record (both daemons;
  always 0 in sloth-wifi's) and the `source_status` row `vdl2` in
  sloth-rf's stream, so its `sys_status` `sources` is 6.
  `2.27.0` (2026-12-30, #273 week 5, [[enterprise-rogue]])
  added the `eap_session` record: the outer identity and decoded
  server-certificate facts for a live (station, bssid) 802.1X
  conversation, change-only, carrying only what was observed, never a
  verdict. `2.26.0` (2026-12-28, [[ubertooth]]) added the `bt_packet`
  record, data socket only. `2.22.0` (2026-12-09, [[aprs]] § Slice 4, #254) added
  `tocall`, `path`, `igate`, `msg_kind` with `msg_addressee` and the ten
  `wx_*` weather fields to `aprs_packet`, and sticky `igate` with a
  running `messages` count to `aprs_station`, each written only off the
  `--aprs-agw` AGW socket path (the `--aprs` CSV log never carries any
  of them). `aprs_station_sig()` gained `igate`; `messages` is outside
  it, like the packet count. Both daemons report `2.22.0` (sloth-wifi
  links none of the APRS code and writes neither record). No existing
  field or value changed; `tests/replay/golden.jsonl` changed by the
  version string only, since its fixture carries no `--aprs-agw`
  traffic. `2.21.0` (2026-12-01, #245) turned `--no-preliminary` into what its name says (owner ruling 2026-11-27, superseding #245's acceptance 3, "byte-identical to today"): it drops `alert.preliminary` and `alert_lifecycle` and nothing else, so under it `alert` and every `alert.*` record now carry `state` and `value_period_s`, which were absent, and a finding whose value period passes writes its `alert.update` (`reason` `lapsed`). Without the flag no record, field or value changed; both daemons report `2.21.0`; `tests/replay/golden.jsonl` changed by the version string alone. `2.20.0` (2026-12-01, sloth-mesh#22 part A) added `noise_dbm` to `df_radio`, and `monitor_noise_dbm` and `mon_rK_noise_dbm` to `sensor_health`: the radio's noise floor from radiotap dBm Antenna Noise, each written only while a level is held. `df_radio`'s signature gained held or not and the level's 3 dB band; `sensor_health`'s did not change. sloth-rf's records carry none of them. No existing field or value changed; `tests/replay/golden.jsonl` changed by the version string alone (its frames carry no noise field). `2.19.0` (2026-11-27, owner request for the Probes tab's waterfall, [[sqlite-schema]] v23) appended `evict_probe_hist` to `sensor_health`'s eviction breakout: directed probes `sloth.db`'s `probe_history` did not count because a new (MAC, SSID, 10-minute bucket) key was past `PROBE_HIST_BUCKET_KEYS` (2048) for its bucket or past the table's two buckets' worth (`src/probe_hist.h`). Lifetime, like every `evict_*`, and part of `evictions`; 0 on a run without `--db`, which counts nothing. Both daemons report `2.19.0` (sloth-rf's breakout carries the field at 0). No existing field or value changed; `tests/replay/golden.jsonl` changed by the field and the version string. `2.15.0` to `2.18.0` were built on 2026-11-25 as `2.14.0` to `2.17.0` and renumbered on 2026-11-27 over #255's `2.14.0`, so their dates come before it. `2.18.0` (2026-11-25, #249 follow-up, owner ruling "resolve randomised addresses") added `client_resolved`, `client_linked`, `client_unresolved`, `ble_resolved` and `ble_unresolved` to `sweep_report`, counts only. Both daemons report `2.18.0`. No existing field or value changed; `tests/replay/golden.jsonl` changed by the version string only. `2.17.0` (2026-11-25, #244, [[site-questions]]) added the `question_status` record to both streams: one row per site question the daemon answers, change-only with the heartbeat. Both daemons report `2.17.0`. No existing field or value changed. `tests/replay/golden.jsonl` gained seven `question_status` rows (a `--replay` is not assessed: Q3 `finding` on `CLEARTEXT_CRED` and the preliminary `HANDSHAKE_HARVEST`, Q5 on `CLEARTEXT_CRED`, Q6 on `DEAUTH_FLOOD`, the other four `not_assessed`) and the version string; `tests/replay/normalise.sh` writes a non-empty `ids` as `ID`, and the `--no-preliminary` comparison leaves `question_status` out, since a preliminary finding is an open finding of its question. `2.16.0` (2026-11-25, #249, [[sweep-session]]) added the `sweep_report` record to sloth-wifi's stream, written once at the end of a `--sweep` run and never otherwise. Both daemons report `2.16.0`. No existing field or value changed; `tests/replay/golden.jsonl` changed by the version string only. `2.15.0` (2026-11-25, #245, [[alerts]] § Finding lifecycle) added the `alert.preliminary` record, the `alert_lifecycle` record, `state`, `value_period_s`, `prelim_at`, `confirmed_at` and `withdraw_why` on `alert` and every `alert.*` record, the resolve reason `withdrawn` and the `alert.update` reason `lapsed`. On by default; under `--no-preliminary` none of it is written, and `make replay-check` holds that run byte for byte against `tests/replay/golden.jsonl` with `state` and `value_period_s` taken out. An incident that began preliminary gets its `alert` and `alert.create` at confirmation, not at its first record. No existing field renamed and no value of `reason` changed meaning; `tests/replay/golden.jsonl` gained `state` and `value_period_s` on its alert records and the version string. `2.14.0` (2026-11-27, #255) fixed `wifi_csa_event` and
  `captive_portal_event`: each wrote the frame's own time to the key
  `ts`, which `start_obj()` had already written once for the line's
  emit time, so every emitted line of both types carried a duplicate
  `ts` key. Most parsers resolve a duplicate key last-value-wins and so
  read the emit time where the frame's own time was meant; slothweb's
  decoder instead flags a duplicate key and drops the record, so every
  `wifi_csa_event` and `captive_portal_event` line was lost, not
  misread. The frame's own time now has its own field, `event_ts`,
  additive on both records; `ts` keeps the emit-time meaning every
  other record gives it. The identity key for both records is now
  `event_ts`, not `ts` (`bssid`+`event_ts`, `host`+`event_ts`). No
  other field changed. `tests/replay/golden.jsonl` changed by the
  version string only: a `--replay` run emits neither record type.
  `2.13.0` (2026-11-24, #248, [[passive-cueing]]) added the `cue` record and five `sensor_health` members (`cue_active`, `cue_started`, `cue_refused`, `cue_refused_limit`, `cue_cued_ms`), all written only under `--cue` (and then on every `sensor_health`, monitor interface or not), off by default; the #248 review, before release, added the refusal word `share_small`: without it the stream is unchanged, and `tests/replay/golden.jsonl` changed by the version string only. `SENSOR_SUPPRESSED`'s new key `suppressed:cue` is a value of an existing field. `2.12.0` (2026-11-24, #251, [[record-integrity]]) added the `chain` record, written to the `-o` file only and only with `--jsonl-chain N` (both daemons), and `pcap_sha256` on `alert.*` records beside `pcap_path` under the same flag. With the flag off nothing is written that was not: `tests/replay/golden.jsonl` changed by the version string only, and `make replay-check` runs the replay with `--jsonl-chain 7` and compares it, chain records removed, to the plain run. Both daemons report `2.12.0`. No existing field or value changed. `2.11.0` (2026-11-24, #243, [[exposure-report]]) added the `exposure_summary` record to sloth-wifi's stream: one row per group of what the designated site reveals, change-only with the heartbeat, keyed by group. Kinds, counts, state words and times only. sloth-rf writes none (every grouped kind is sloth-wifi's). Both daemons report `2.11.0`. No existing field or value changed. `tests/replay/golden.jsonl` gained six `exposure_summary` rows (`needs_designation`: the replay designates nothing) and the version string. `2.10.0` (2026-11-23, #246, [[coverage-assessment]] § 9) added five quality fields to `alert` and every `alert.*` record, each omitted while not known: `complete` (`full` or `partial`) with `complete_why` beside `partial`, `latency_ms`, `corroboration` and `src_state`. Evidence about how a finding was observed: no rule fires differently and no `sev`, `key`, `title` or `detail` changed. The `rule_status` reason list gained the word `drops`, which only a finding's `complete_why` carries. Both daemons report `2.10.0`; sloth-rf's findings carry `complete` and `src_state` only (it has no evidence ring). `tests/replay/golden.jsonl` gained `corroboration` 1 on the `DEAUTH_FLOOD` `alert` and `alert.create` (a `--replay` is not assessed, so no other field) and the version string. `2.9.0` (2026-11-23, #242 item 2, [[coverage-assessment]]) added the `coverage_interval` record to sloth-wifi's stream, one a minute: what the monitor radios did in it (time and frames per channel, radio time by band), the frames by class, the drops and the sources at its end. sloth-rf writes none. Both daemons report `2.9.0`. No existing field or value changed. `tests/replay/golden.jsonl` changed by the version string only: a `--replay` run writes no `coverage_interval`. `2.8.0` (2026-11-23, #242, [[coverage-assessment]]) added two records to both streams, `rule_status` and `coverage`, and `rules_observable`, `rules_partly` and `rules_blind` to `sensor_health` before `intel_pack`. Both daemons report `2.8.0`. No existing field or value changed. `tests/replay/golden.jsonl` gained the baseline rows and the three counts, and the version string. `2.7.0` (2026-11-20, #144, [[ubertooth]]) added `btcap_crc_bad`, `btcap_crc_ok` and `btcap_crc_unchecked` to `sloth-wifi`'s `sensor_health`, after `btcap_bredr_laps`, and a none/some band of `btcap_crc_bad` to its signature. A record that fails the BLE CRC was a device row, a PDU count or a `btcap_drop` before; it is now only `btcap_crc_bad`. No field renamed or removed. Both daemons report `2.7.0`. `2.6.0` (2026-11-18, #231, [[pack-schema]]) added `intel_pack`, `{"version","hash"}`, the intel-pack snapshot the build's intelligence tables were generated from: on every `sensor_health` of both daemons (before `daemon`), and on `alert` and every `alert.*` record whose rule consulted one of those tables. Both daemons report `2.6.0`. No existing field or value changed. `2.5.0` (2026-11-18, [[cli-reference]] `--no-sdr-trim`) added the `source_status` state `not_installed`, written by sloth-rf for a file `--adsb`, `--aprs` or `--rtl433` it did not start because no SDR was on USB at its start; `sources_configured` does not count such a row. Both daemons report `2.5.0`. No existing field or value changed. `2.4.0` (2026-11-17, [[direction-finding]]) added `bearing_deg` and `bearing_err_deg` to `wifi_df` and `x_m`, `y_m` to `df_radio`, all four written only when `--df-iface` positions are given as `X,Y`; both daemons report `2.4.0`. No existing field changed. `2.3.0` (2026-11-16, [[multi-radio-sensing]]) added `mon_extra_radios` to sloth-wifi's `sensor_health` and, only when `--monitor-iface` names more than one radio, `mon_dup_dropped`, `mon_dedup_evicted` and the `mon_rK_*` members; both daemons report `2.3.0`. No existing field changed. `2.2.0` (2026-11-16, [[direction-finding]]) added two records to sloth-wifi's stream, `wifi_df` and `df_radio`, written only with `--df-iface`; both daemons report `2.2.0`. No existing record changed. `2.1.0` (2026-11-16, [[victron]]) added three values to `victron_device`, `ac_voltage_v`, `ac_current_a` and `ac_apparent_va` (the inverter record's AC output, banded 1 V, 0.5 A and 10 VA in its signature), in sloth-rf's stream; both daemons report `2.1.0`. No existing field changed. `2.0.0` (2026-11-15, #216) is the table above. `1.10.0` (2026-11-15, [[victron]]) added `services` and
  `values_src` to `victron_device`, both in its signature, and a
  `source_status` row named `victron` (in `sloth`'s stream and
  sloth-rf's alike). No existing field changed. `1.9.0` (2026-11-15, #213) added `daemon` to `sensor_health`
  (`"wifi"` or `"rf"`), for the second daemon of
  [ADR 0010](adr/0010-wifi-rf-daemons.md); additive, and not the
  `2.0.0` that ADR reserved for cutover, when records left the Wi-Fi
  daemon's stream. It also carries the `victron_device` record, the
  `victron_*` block and the `sensor` kind `victron`, whose bump it owns
  per the paragraph above. `1.8.0` (2026-11-14) added the `rtl433_device` record and
  the `rtl433_*` block on `sensor_health`, before `db_max_mb` and only
  with `--rtl433` (#208 slice 1, [[rtl433]]); `evict_rtl433` to the
  eviction breakout; `rtl433` to the `sensor` record's `kind` values and
  a `source_status` row of that name; and carries #204's `aprs_*`
  region, frequency and silence fields, whose bump it owns per the
  paragraph above. No existing field changed. `1.7.0` (2026-11-12) appended `harvest_cluster_id` to
  `eapol`, `cluster_id` and `qevict` to `harvest_station` and
  `harvest_chain`, and `harvest_posture` to `beacon` (absent until
  observed), #172; and the `twin193_*` fields to `sensor_health`
  before `jsonl_version` (#193 field data, counts only); and `db_max_mb`
  to `sensor_health`, before `jsonl_version` (sloth's `db.max_mb`, for
  slothweb's storage limit); no existing field changed. `1.6.0` (2026-11-12) appended the member `probe_lat` to
  `beacon` (#187 S3, probe-response latency per BSSID; absent until a
  pair was measured) and the field `evict_probe_latency` to
  `sensor_health`; no existing field changed. `1.5.0` (2026-11-12) changed a value set, not a field
  (#151, owner decision: one vocabulary reaches the operator). The tool
  attribution, which `karma_suspect`'s `tool` carries and the `KARMA_AP`
  detail prints, was `label/low|med|high[? provisional]` and is now
  `label[? provisional]`: the field-count word mapped onto the verdict
  tiers is `suspected` for every match, so it is stated once, by
  `hw_verdict`. A consumer that split `tool` on `/` gets the whole label.
  `hw_verdict`'s own values are unchanged; a `corroborated-` verdict now
  comes with `sev` 2 on `KARMA_AP` ([[attack-hardware-fingerprints]]).
  MINOR: a value set changed, no field did. `1.4.0` (2026-11-12) added the fields `hw_verdict` and
  `hw_signals` to `alert` and the `alert.*` records (#151, the
  attack-hardware verdict; present only when a verdict exists, so a
  record without one is unchanged). `1.3.0` (2026-11-12) added the record types
  `karma_suspect`, `harvest_station` and `harvest_chain` (#187, #172:
  the KARMA and key-harvest evidence tables); no existing record
  gained, lost or renamed a field. `1.2.0` (2026-11-11) appended the `beacon_recall_*` fields
  to `sys_status` (the forgotten-BSSID memory behind `EVIL_TWIN`'s
  late-arrival signal) and added the record type `ownership` (the
  operator's designated networks); no existing field changed. `1.1.0` (2026-11-11)
  added the record types `sys_status`,
  `sys_sensor`, `source_status` and `receiver_hw`; no existing record
  gained, lost or renamed a field.

  **`1.0.0` is where the declared contract starts, not where the stream
  does.** The records predate the field by many releases; everything
  below this bullet happened before `1.0.0` and is kept because it is
  the history a consumer may still be reading. A `sensor_health` line
  with no `jsonl_version` is from a stream written before this version,
  and says nothing more than that.
- **Fields are append-only**; existing names and semantics don't change.
  `count` on `alert` is the standing example: #98 documented what it had
  always measured (rule evaluations) and added `observations` beside it
  rather than redefining it.
- **One recorded exception, 2026-10-13 (#77).** The four `wps_*`
  vendor-string fields on `beacon` changed from the bytes as received
  to those bytes filtered to printable ASCII. It is listed here rather
  than left to be discovered, because a promise with a silent exception
  is worse than no promise.

  The old behaviour was not a guarantee worth keeping: those attributes
  are chosen by whoever is transmitting, `json_escape` passes bytes
  >= 0x80 through unchanged, so one crafted beacon emitted a JSON
  string that was not valid UTF-8 and a strict parser dropped the whole
  record. The same bytes reached the operator's terminal unfiltered in
  every non-ncurses build. Filtering makes the field conform to the
  format it was always claimed to be in.

  What a consumer loses: a raw byte sequence it could previously have
  stored. If that matters for your pipeline, say so on #77 — the
  alternative is a second field carrying the unfiltered bytes
  base64-encoded, which nobody has asked for.
- **Informational, 2026-10-19 (#138): not a break.** `json_escape`
  now always emits valid UTF-8 (see *Common envelope*). Every value
  that parsed before parses to the same string; what changed is the
  input that used to produce invalid JSON text — an invalid octet is
  now `\ufffd`, and DEL / C1 / U+2028 / U+2029 are `\u`-escaped rather
  than raw. A consumer that stored the raw octets of a non-UTF-8 SSID
  from the log was storing bytes a strict parser rejected; the
  terminal views keep the SSID's octets, and an additive `ssid_hex`
  field carrying them is available on request (not shipped). Separately,
  C0 and DEL in name-class fields are now `?` from ingest, so a
  `qname` that once logged as `"a\u001bb"` now logs as `"a?b"`.
- **Informational, 2026-10-19 (#131): fewer records, no field change.**
  Three inputs that used to produce a record no longer do, because the
  parser that emits them now enforces a rule the spec states:
  `dns` — a name using the reserved label types `01`/`10` (RFC 1035
  §4.1.4; a length octet `0x40`–`0xBF`) is refused instead of being
  read as a 64–191-octet label, by the one shared reader in
  `src/dns_wire.c`; `tls` — a ClientHello whose `legacy_session_id` is
  longer than 32 octets or whose `cipher_suites` list is empty (RFC
  8446 §4.1.2); `http` — a request line whose method is not one of the
  nine in upper case (`get` is not `GET`, RFC 9110 §9.1). Every record
  that is still emitted is byte-identical to before.
- New record types may appear; consumers should ignore unknown
  `type` values gracefully.
- New optional fields may appear on existing records; consumers
  should ignore unknown keys.
- `sev` enum values are guaranteed stable (the 3-tier reclassification
  in commit `21814ec` is the last one; numeric values reused the
  `INFO=0` slot intentionally).

## Reference consumer (Python)

A complete reference consumer ships in
[`examples/consumer/sloth-stream.py`](../../examples/consumer/sloth-stream.py)
(stdlib only, ~270 lines). It exercises every record type listed
above, demonstrates the connect / read / parse / filter / reconnect
loop, and is the first thing to run when validating a deployment:

```sh
python3 examples/consumer/sloth-stream.py unix:/run/sloth/sloth.sock
python3 examples/consumer/sloth-stream.py tcp:127.0.0.1:8765 --type alert
python3 examples/consumer/sloth-stream.py unix:/run/sloth/sloth.sock --raw | jq .
```

The script is the worked example for porting a consumer to any other
language — the structure (small read loop, per-type formatter table,
disconnect → backoff → reconnect) maps directly to Go's `bufio`,
Node's `readline`, etc. See
[`examples/consumer/README.md`](../../examples/consumer/README.md)
for the full feature set.

## Reference SIEM forwarder

For shipping the stream to a SIEM, a sibling reference at
[`examples/forwarder/sloth-forward.py`](../../examples/forwarder/sloth-forward.py)
implements batched, retrying forwarders to:

- **Splunk HEC** — JSON envelopes over HTTPS POST.
- **RFC 5424 syslog** — UDP or TCP.
- **Elasticsearch Bulk API** — NDJSON to `/_bulk`, time-rolled
  indices via strftime patterns (`sloth-events-%Y.%m.%d`),
  `@timestamp` derived from each record's `ts`, basic auth or API
  key. Partial failures (Elastic returns 200 with `errors:true`
  even when individual docs are rejected) surface as batch
  failures so the retry loop sees them.

The sink interface is a two-method class (`name`, `send(batch)`), so
adding Loki / Elasticsearch / Datadog / an in-house collector is ~30
lines. Delivery semantics are deliberately non-durable to match the
data socket's design: failed batches are dropped after retries, with
a stats line to stderr. If you need durability, pair the socket sink
with `-o FILE` and ship the file separately. Full notes in
[`examples/forwarder/README.md`](../../examples/forwarder/README.md).

## iOS Swift consumer sketch

The TCP transport is plain newline-delimited JSON — `Network.framework`
reads it natively:

```swift
import Network
import Foundation

let conn = NWConnection(host: "100.x.x.x", port: 8765, using: .tcp)
var buffer = Data()
conn.start(queue: .main)

func receive() {
    conn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, _, err in
        if let data = data, !data.isEmpty {
            buffer.append(data)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let line = buffer.subdata(in: 0..<nl)
                buffer.removeSubrange(0...nl)
                if let json = try? JSONSerialization.jsonObject(with: line) as? [String: Any] {
                    // dispatch by json["type"] as? String
                }
            }
        }
        if err == nil { receive() }
    }
}
receive()
```

No HTTP, no TLS framing, no length prefix — exactly what `--data-socket
tcp:...` writes.

## Related pages

- [[alerts]] — severity tiers and the `sev` mapping in detail.
- [[ja3-fingerprinting]] — origin of the `ja3` field in `tls` records.
- [[pcap-export]] — sibling forensic output (raw packets, not JSONL).
- [[rf-distance]] — the `est_dist_*` fields: what they rest on and how far to trust them.
