---
name: vdl2
description: VDL Mode 2 (aeronautical VHF data link) — --vdl2 tails the JSON file a local dumpvdl2 decoder already writes; the nested line parser and what it keeps (the AVLC link layer and the burst's radio metadata) and never keeps (the payload, the station name), the bounded (address, type) station table and its eviction tally, the vdl2 sensor, the vdl2 source row and sensor_health's vdl2_* fields, the change-only vdl2_station record and the vdl2_stations table (schema v28). No alert, no view
type: reference
---

# VDL Mode 2 (`--vdl2`)

**Summary**: `--vdl2 SPEC` points sloth-rf at the JSON file a local,
already-running `dumpvdl2` writes (`dumpvdl2 --output
decoded:json:file:path=FILE`): one JSON object per decoded VDL Mode 2
frame, the VHF data link aircraft and ground stations use on the
aeronautical band (136.975 MHz is the common signalling channel).
sloth-rf turns each line into a typed message and keeps one row per
transmitting station, keyed by its 24-bit address and address type:
first and last heard, how many frames, and what the **link layer and the
receiver** said about the last one (frame type, command or response,
frequency, signal and noise level, frequency skew, burst length, octets
corrected by the FEC). It is **receive-only and file-only**: sloth never
opens, tunes or runs the SDR (dumpvdl2 owns it) and uses no network.
**The payload is never read**: ACARS text, registrations, flight ids,
positions, XID parameters and X.25 / CLNP / CPDLC contents are stepped
over and counted, and so is the receiving site's name.

It writes the `vdl2` `sensor` row, the `vdl2` `source_status` row and a
`vdl2_*` block in `sensor_health` (#301 slice 1, JSONL 2.29.0), and one
change-only `vdl2_station` record and one `vdl2_stations` row per
station (slice 2, JSONL 2.30.0, schema v28). No alert rule and no view.

**Sources**: `src/vdl2.h` (the contract, with every JSON name cited to
the dumpvdl2 function that writes it), `src/vdl2.c` (line parser, spec,
station table, bands and signature), `src/capture/vdl2_reader.h`,
`src/capture/vdl2_reader.c` (the tail), `include/sloth.h`
(`vdl2_msg_t`, `vdl2_station_t`, `vdl2_health_t`, `vdl2_reject_t`,
`SENSOR_VDL2`, `VDL2_MAX_STATIONS`), `src/poll_rf.c`
(`vdl2_health_poll()` in the `health_rf` stage, `SENSOR_VDL2` in the
`sensors_rf` stage), `src/sys_status_rf.c` (the `vdl2` row),
`src/jsonl_rf.c` (`jsonl_sh_vdl2()`, `jsonl_emit_vdl2()`), `src/db.c`
(`write_vdl2()`), `src/db_schema.c` (`VDL2_STATIONS_DDL`), `src/rf_flags.c` (the flag's
check), `src/rf_trim.c` (the startup trim), `src/rf_moved.c`
(sloth-wifi's refusal), `src/sensor_health.h` (`SH_EVICT_VDL2`),
`tests/test_vdl2.c`, `tests/fuzz/fuzz_vdl2_line.c` (a libFuzzer smoke
target over the line parser and the table). The format was read from dumpvdl2 at commit
`686e87f2294e` (`src/fmtr-json.c`, `src/avlc.c`, `src/output-file.c`)
and libacars at `88402846bd05` (`libacars/json.c`,
`libacars/libacars.c`); neither is built, linked or run by sloth.

**Last updated**: 2026-12-31 (#301 slice 2: the `vdl2_station` record, the `vdl2_stations` table, the held level band), 2026-12-31 (#301 slice 1 review: `sloth-wifi --vdl2`'s line no longer says the flag moved; where `status` and `cr` come from; the 40-digit number bound; the 64 KiB line bound no longer claimed to hold every line), 2026-12-31 (#301 slice 1: new page).

## Passive, and why reading this file keeps it so

`MISSION.md` §2 allows sloth to read what another program on the same
host has already received. dumpvdl2 is that program: it owns the SDR,
demodulates D8PSK bursts and writes what it decoded. sloth-rf opens the
file read-only, after the privilege drop, and never
writes to it, never signals dumpvdl2 and never opens a device or a
socket for this flag. `--vdl2` takes a path and nothing else: `udp://`,
`zmq://` and every other scheme dumpvdl2 can also write to are refused
with exit 2 (`vdl2_spec_parse()`), so the flag cannot be read as
"connect to the decoder".

VDL Mode 2 is a broadcast medium and the link layer is unencrypted;
receiving it is receiving a radio. What a frame *carries* is another
matter, which is why the next section draws the line where it does.

## Radios, not people: what is kept and what is not

`MISSION.md` §2 rule 6. A station row is a radio: an address, what
kind of station the link layer says it is, and how it was heard.

Kept, per transmitting station (`vdl2_station_t`):

| Kept | From (`dumpvdl2` JSON) | Bound |
|---|---|---|
| address | `vdl2.avlc.src.addr` | exactly six upper-case hex digits (24 bits), as `avlc_addr_format_as_json()` prints `%06X` |
| address type | `vdl2.avlc.src.type` | one of the words in `addrtype_descr[]`: `Aircraft`, `Ground station`, `All stations`, `reserved`; kept as an enum, never as text |
| air / ground status | `vdl2.avlc.src.status` | `Airborne` or `On ground` (`status_ag_descr[]`). dumpvdl2 writes it under `src` on every frame, a ground station's included, from the air/ground bit that rides in the *destination* address field (`avlc_format_json()`) |
| destination address and type | `vdl2.avlc.dst` | as the source |
| command / response | `vdl2.avlc.cr` | `Command` or `Response` (`status_cr_descr[]`), from the bit in the *source* address field |
| frame type | `vdl2.avlc.frame_type` | `I`, `S` or `U` |
| S / U command | `vdl2.avlc.cmd` | a name in `S_cmd[]` or `U_cmd[]`; a `(0xNN)` form dumpvdl2 prints for one it has no name for is kept as "other" |
| frequency | `vdl2.freq` | whole hertz, 108,000,000 to 137,000,000 (a sanity bound, the aeronautical VHF band, not a channel plan: dumpvdl2 decodes whatever channel it is given, and its default is 136,975,000, `CSC_FREQ` in its `src/dumpvdl2.h`) |
| signal, noise level | `vdl2.sig_level`, `vdl2.noise_level` | dBFS, within ±200 |
| frequency skew | `vdl2.freq_skew` | ppm, within ±1000 |
| burst length | `vdl2.burst_len_octets` | 0 to 16384 |
| FEC corrections | `vdl2.octets_corrected_by_fec` | 0 to 16384 |
| first / last heard, frames | the **host's** clock | dumpvdl2's own `t` is not read |

A value that is the wrong JSON type or outside its bound is left
**absent** and counted (`vdl2_bad_values`); it is never clamped, and
the line is still an observation. Text from the file is never stored:
every word is matched against a fixed list and kept as a number, so no
string a transmitter or the decoder chose reaches the table.

Not kept, and never read:

- **The payload**: every object or array inside `avlc` other than `src`
  and `dst` (`acars`, `xid`, `x25` and whatever a later dumpvdl2 adds).
  It is stepped over by depth, without looking at a member name, and
  the line counts once in `vdl2_payloads`. That is where registrations,
  flight ids, free text, positions and airport names are.
- **`vdl2.station`**: the receiving site's name (dumpvdl2's
  `--station-id`). A site label is the operator's to give sloth
  (`--site-label`), not something to copy out of a decoder's file.
- **`vdl2.app`**, **`vdl2.t`**, `idx`, `hdr_bits_fixed`, and the AVLC
  sequence fields `pf`, `poll`, `rseq`, `sseq`: recognised and skipped,
  not counted. (`rseq` and `sseq` are also swapped on I frames in the
  dumpvdl2 commit read: `avlc_format_json()` writes `send_seq` under
  `"rseq"`.)
- **The address-database members** dumpvdl2 adds inside `src` / `dst`
  when built with its aircraft or ground-station databases (`regnr`,
  `typecode`, `opercode`, `manuf`, `model`, `owner`, `airport_code`,
  `location`, `details`; `addrinfo_format_as_json()`): an owner's name
  and a registration are a person's, not a radio's. Skipped, not kept.

Any other key is counted in `vdl2_other_keys`: the measured size of
what this slice does not know about.

## The source

`SPEC` is an absolute path or `file:///path`. Anything else is refused
with exit 2: a relative path, a directory, `file://HOST/…`, another
scheme, or `--vdl2` with `--replay`.

The reader (`src/capture/vdl2_reader.c`) is the rtl_433 reader's shape:
a worker started after the privilege drop that looks at the file about
once a second (`VDL2_POLL_MS`), reads at most 256 KiB a look
(`VDL2_POLL_BYTES`) and hands complete lines to the parser.

- The first look starts at the file's **end**: its history is not
  replayed as if just heard.
- A file that is not there yet is a state (`vdl2_state` `waiting`,
  `vdl2_missing` 1), not a refusal; dumpvdl2 creates it on start.
- A new file at the path (a rename-and-recreate rotation) is read from
  its start; a file that shrank (`copytruncate`) from 0. Both are
  counted (`vdl2_rotations`, `vdl2_truncations`).
- **dumpvdl2's own `rotate=hourly|daily` is not followed.** With it,
  `out_file_open()` writes to `FILE_YYYYMMDD_HH` (the stamp goes before
  the extension), a different name every hour or day, and sloth reads
  the one name it was given. Give dumpvdl2 no `rotate=` and rotate the
  file with `logrotate` (`copytruncate`) instead.
- A path that is not a regular file, or a read that fails, is `error`
  with the reason in `vdl2_err`.

## The line

One JSON object per line, as `out_file_produce_text()` writes it. The
parser (`vdl2_line_parse()`) is locale-free and allocates nothing.

- **64 KiB a line** (`VDL2_MAX_LINE`). A VDL2 burst is at most 2 KiB of
  octets (`MAX_FRAME_LENGTH` is 0x3FFF bits), so 64 KiB is thirty-two
  times the largest burst as octets. dumpvdl2 has no maximum of its
  own: a decoded payload is a tree several times its size, and a
  message reassembled from several frames can be longer still. A longer
  line is refused unread (`vdl2_rej_oversize`) and its frame is not
  seen.
- **Nesting to 64** (`VDL2_MAX_DEPTH`). The payload is skipped by an
  iterative walk with a bit per open bracket, so there is no recursion
  and the stack does not grow with the input; a line nested deeper is
  `vdl2_rej_malformed`. The four levels sloth reads (`{`, `vdl2`,
  `avlc`, `src` / `dst`) are four fixed functions.
- `nan` and `inf`, which libacars' `%f` can print and JSON does not
  allow, are read as a number out of range: the field is absent and
  `vdl2_bad_values` counts it. The line is not refused for it.
- A number is read without `strtod`. One of more than 40 digits is a
  syntax error to this parser (`vdl2_rej_malformed`), not a value out
  of range. libacars prints an integer in at most 20 (`%PRId64`), and
  a `%f` double reaches 41 only above 1e34.
- A duplicate key is last-wins; a duplicate *object* (`vdl2`, `avlc`)
  is read over the first, member by member.

### Refused, by reason

`vdl2_bad_lines` is the exact sum of:

| Counter | The line |
|---|---|
| `vdl2_rej_oversize` | longer than 64 KiB |
| `vdl2_rej_not_object` | not one JSON object, or bytes after it |
| `vdl2_rej_malformed` | a JSON syntax error, nesting over 64, or a line cut mid-write |
| `vdl2_rej_not_vdl2` | an object with no `vdl2` object in it (another program's line) |
| `vdl2_rej_no_avlc` | `vdl2` with no `avlc` object: no link-layer frame to key |
| `vdl2_rej_no_src` | no usable source: `src` absent, or its `addr` or `type` not as above |

## The station table

`VDL2_MAX_STATIONS` (512) rows, keyed `(address, type)`. The type is in
the key because an AVLC address is 27 bits on the air, three of type
and 24 of address, and an aircraft and a ground station may carry the
same 24. When the table is full the least recently heard row is dropped
and counted (`vdl2_evicted`, and `evict_vdl2` in the process-wide
tally): an address is whatever a transmitter puts on the air, so a row
is not worth keeping forever. Rows in memory do not expire by age.

A field is sticky: a later frame that does not carry it leaves the
last value. `cmd` follows `frame_type`, so an I frame after an S frame
does not keep the S frame's command.

`vdl2_station_sig()` is the change signature the record and the
database row use: the key, the first-heard time, the status, the 3 dB
signal band the row **holds** and the 25 kHz channel of the last frame.
The held band moves only when the level is 1.5 dB past the edge of the
band the row has (`vdl2_sig_hold()`), so a transmitter whose level sits
on an edge is not a line per frame. Frame counts, the command, the
destination and the noise, skew and FEC values are left out of it, so a
station heard every few seconds is not a line every few seconds.

## JSONL

`sensor_health` (sloth-rf's, only with `--vdl2`): `vdl2_state`
(`waiting`, `live`, `error`), `vdl2_src`, `vdl2_missing`,
`vdl2_last_read`, `vdl2_last_msg`, `vdl2_stations`, `vdl2_bytes`,
`vdl2_lines`, `vdl2_msgs`, `vdl2_bad_lines` and the six `vdl2_rej_*`,
`vdl2_bad_values`, `vdl2_other_keys`, `vdl2_payloads`, `vdl2_evicted`,
`vdl2_truncations`, `vdl2_rotations`, `vdl2_read_errors`, `vdl2_err`
([[jsonl-schema]]). `evict_vdl2` is on every `sensor_health` record of
both daemons, as every eviction tally is; sloth-wifi's is always 0.

`source_status`: the row `vdl2` (kind `vdl2`, unit `messages`, count
`vdl2_msgs`). `live` is `ok` however quiet, a file not there yet is
`stale`, a read error is `down`, and a row the startup trim took reads
`not_installed`. `SENSOR_SOURCE_DOWN` judges it as it does the other
decoder rows.

`sensor`: one row of kind `vdl2`, name `VDL2 decoder`, its `iface` the
source label.

`vdl2_station` (2.30.0): one line per `(addr, addr_type)` row when its
signature changes, and every 300 s while the row stays. `src`, `addr`
(six lower-case hex digits, as `adsb_aircraft`'s `hex`), `addr_type`,
`first_seen`, `last_seen`, `msgs`, `payloads`, then only when known
`status`, `cr`, `frame_type`, `cmd`, `dst_addr` with `dst_type`,
`freq_hz`, `sig_dbfs`, `noise_dbfs`, `skew_ppm`, `fec_octets`,
`burst_octets`. Each word is one of sloth's own for an enumeration; no
string of the file is copied. No `gone` record.

## The database

`vdl2_stations` in `sloth-rf.db` (schema v28, [[sqlite-schema]]): the
same members, one row per `(addr, addr_type)`, an upsert and never a
history. A row is written when its signature changes, or when it took a
frame and a minute has passed since its last write, so a busy link whose
signature holds costs one row write a minute for each station, and a
station that displaces another in a full table costs its own write only. It is on the entity tier
([[retention]]).

## The startup trim

`--vdl2` is a local decoder's file, so with no SDR on USB at startup it
is not started and its row reads `not_installed`, as `--rtl433`'s does
([[cli-reference]] `--no-sdr-trim`). It is kept when the file was
written in the last 24 hours (`RF_TRIM_FRESH_EVENTS_S`): dumpvdl2
writes only on a decode, and a VDL2 channel away from an airway can be
silent for hours.

## sloth-wifi

`sloth-wifi --vdl2` exits 2 with one line naming `sloth-rf` and
`sloth-migrate-rf`, as for every decoder flag (`src/rf_moved.c`). The
flag was never the single binary's, and its line says so (`is sloth-rf's
flag and was never this daemon's`) where the six moved flags say `since
the split (JSONL 2.0.0)`; it is on that list so that one put in
`/etc/default/sloth` is told where it goes and the same tool moves it. sloth-wifi links none of `src/vdl2.c`
(`check_wifi_no_rf`, pattern `vdl2_[a-z0-9_]+`).

## Fleet sharing

A `vdl2_stations` row is monitor-provenance data (heard over the air by
a receiver on this host) under ADR 0009. sloth itself shares nothing.
sloth-mesh owns the fleet export: a table it has not classified does not
travel, and this one is withheld until the owner rules on it.

## Privacy

A 24-bit aircraft address is a published identifier that maps to a
registration in public registers. sloth keeps the address because it is
the radio's link-layer name, and keeps nothing that says who or where:
no registration, flight id, text or position, and no lookup. Tests use
invented addresses from `D00000`-`DFFFFF`, which no block of ICAO Annex
10 Volume III Table 9-1 covers (`tests/test_vdl2.c` says how that was
checked).

## Pending

slothweb's list of the stations (sloth-mesh). An expiry for the rows in
memory not heard for a long time. Following dumpvdl2's own `rotate=` file names. Whether per-frame-type counters
are worth a column.

## Related pages

- [[rtl433]] — the closest precedent: the same tail, against a decoder's JSON file.
- [[adsb]] — the other aircraft source; an ICAO address there is the same 24 bits.
- [[non-ip-sensors]] — the family roadmap.
- [[jsonl-schema]] — `sensor_health`'s `vdl2_*`, the `vdl2` `source_status` row.
- [[cli-reference]] — `--vdl2`.
- [[deployment]] — `/etc/default/sloth-rf` and the unit's read-only paths.
