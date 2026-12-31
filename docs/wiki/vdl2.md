---
name: vdl2
description: VDL Mode 2 (VHF Data Link) AVLC frames read from a local dumpvdl2 (`--vdl2`, the AVLC station table)
type: reference
---

# VDL Mode 2 (`--vdl2`)

**Summary**: `--vdl2 SPEC` points `sloth-rf` at the JSON a local,
already-running [dumpvdl2](https://github.com/szpajder/dumpvdl2) writes
(`--output decoded:json:file:path=...`), one JSON object per decoded
AVLC frame of VDL Mode 2 - the VHF Data Link aircraft report on
136.650-136.975 MHz. sloth never opens, tunes or runs the SDR; it tails
a file, the same shape as `--aprs` and `--rtl433`. Slice 1 (#301) is the
pure parser, the reader, the station table and the CLI flag; no JSONL
record, no `--db` persistence and no alert rule yet - those are a later
slice.

**Sources**: `src/vdl2.h`, `src/vdl2.c` (line parser, spec parser,
station table), `src/capture/vdl2_reader.{h,c}` (the tailing reader),
`src/rf_flags.c` (the flag's whole-command-line check),
`src/rf/rf_args.c` (the argv entry), `src/sys_status_rf.c` (the
`source_status` row), `tests/test_vdl2.c`.

**Last updated**: 2026-12-31 (#301 slice 1: the parser, reader, station
table, `--vdl2` and the `source_status` row ship; `evict_vdl2` on
`sensor_health`, JSONL 2.28.0).

## Which daemon

`sloth-rf`'s alone, like every SDR-decoder flag since the #216 cutover.
`sloth-wifi` never parsed it (it is new, not moved), so it refuses
`--vdl2` the ordinary way - `unknown argument: --vdl2`, exit 2 - rather
than through the `rf_moved.c` "this flag moved to sloth-rf" message the
six flags that existed before the cutover get. Both read the same way
to the operator: exit 2, nothing started.

## Passive, and why reading this file keeps it so

`dumpvdl2` owns the SDR: it demodulates the 2400-baud D8PSK signal, runs
the AVLC/HDLC framing and FEC, and writes its own JSON. sloth reads that
file with the same tail loop `--rtl433` and `--aprs` use - open, fstat,
read past the last offset, close - and never opens a radio, a USB
device or a network socket for this (MISSION.md §2 is unaffected for
the reason those two flags' pages give). VDL2 is a civil aviation
datalink operating in the clear on a public, internationally allocated
frequency; receiving it needs no permission (MISSION.md §4 rule 4,
"receiving broadcast signals needs no permission").

## The line, and what is kept

One line is `{"vdl2": {...}}` (`la_vdl2_format_json()`,
`szpajder/dumpvdl2` `src/fmtr-json.c`). Stored:

- **`avlc.src` / `avlc.dst`**: each a 6-hex-digit AVLC address
  (`"addr"`) and an address type (`"type"`: `"reserved"`, `"Aircraft"`,
  `"Ground station"`, `"All stations"` - `src/avlc.c`'s
  `addrtype_descr[]`, kept as the free string dumpvdl2 wrote, not
  re-encoded to an enum). `src` alone also carries `"status"`
  (`"Airborne"` / `"On ground"`).
- **`avlc.cr`** (`"Command"` / `"Response"`), **`avlc.frame_type`**
  (`'S'`, `'U'` or `'I'`) and **`avlc.cmd`** (S and U frames only - a
  short name or a hex placeholder for an opcode dumpvdl2 does not name).
- **`freq`** (Hz), **`sig_level`** / **`noise_level`** (dBFS),
  **`freq_skew`** (ppm), **`burst_len_octets`**,
  **`octets_corrected_by_fec`**, **`idx`**.

**Not parsed, by design.** Anything nested below `avlc` - a chained
ACARS, CPDLC, X.25 or XID protocol node dumpvdl2 attaches for an I
frame - is stepped over by depth, never read: slice 1 is the AVLC layer
only. Also not stored: `app` and `station` (every line's own decoder
and receive-site label, present every line, never a transmitter's),
`hdr_bits_fixed` (a per-burst FEC stat), and the S/U/I housekeeping
bits `pf` / `rseq` / `sseq` / `poll`. `t.sec` / `t.usec` (the burst's
own timestamp) is read to confirm the line's shape but not kept: a
station row's `first_seen` / `last_seen` are the host's own clock at
the read, the same choice `--rtl433`'s "time" field documents, for the
same reason - nothing in the file says which clock or time base
dumpvdl2 used.

Every line is hostile: anyone with a VHF transmitter on
136.650-136.975 MHz chooses what the decoder writes, including the
address `"type"` text and a `"cmd"` placeholder string. A row is a
hypothesis about a radio - an AVLC address, aircraft or ground station -
never an identification of a person or a specific airframe (#94's
rule, the same reason the ADS-B and rtl_433 parsers cite it: an ICAO
24-bit address is a radio's key, not a registrant).

### Refused, by reason (`vdl2_rej_*`)

| Reason | When |
|---|---|
| `oversize` | the line is longer than `VDL2_MAX_LINE` (2048 bytes - wider than `--rtl433`'s 1024, since `dumpvdl2` can attach optional aircraft/ground-station database fields to `src`/`dst` ahead of what this parser stores) |
| `not_object` | the line is not one JSON object, or has trailing bytes after it |
| `malformed` | a JSON syntax error anywhere inside the object |
| `no_vdl2_key` | the top-level object has no `"vdl2"` object |
| `no_addr` | `avlc.src.addr` or `avlc.dst.addr` is missing or not 6 uppercase hex digits |

A value present but out of a wide sanity bound (never a spec limit -
`dumpvdl2`'s sources state semantics, not ranges) leaves its field
absent and is counted in `bad_values`, never clamped, and does not by
itself refuse the line: the rest of the frame is still a real
observation.

## The station table

Keyed by AVLC address (6 hex digits), **not** by (model, id) the way
`--rtl433`'s is - VDL2 has one key per the whole protocol. Every usable
frame updates **two** rows, one for `avlc.src.addr` and one for
`avlc.dst.addr`: an address heard only as a destination is still a
station transmitting-capable enough to be addressed, and is worth a
row. `type` and `status` are sticky (a value is replaced only by a line
that carries one); `status` only ever comes from a line where this
address was `src`. 256 rows (`VDL2_MAX_STATIONS`), least-recently-heard
dropped on full (`STAB_OLDEST`, tallied `evict_vdl2`): the key space is
the channel's, not sloth's, so a spray of invented addresses churns the
table and is counted, and can never make sloth allocate or go deaf to a
real station for the rest of the run.

`frame_type`, `cr` and `cmd` are the **frame's** property, not the
station's (one address can be `src` of a `U` frame in one line and
`dst` of an `S` frame in the next), so they are not carried on the
station row. They exist on the per-line `vdl2_msg_t` only, for a future
JSONL record (slice 2) to read directly off the live stream.

## JSONL

None yet. `evict_vdl2` on `sensor_health`'s eviction breakout
(JSONL 2.28.0) is a side effect of building the station table on the
enforced `stab_t` convention (`src/stab.h`, #110), which tallies every
bounded table's losses through one shared, generic field - it is not
the `vdl2` record itself. A `vdl2_frame` and/or `vdl2_station` record,
`sloth-rf.db` persistence (schema 28) and the per-station `vdl2_*` block
the way `--rtl433`'s and `--aprs`'s now are slice 2's (#301).

## Fleet sharing

Not yet exported: there is no JSONL record or `--db` table for
`slothweb`/`sloth-mesh`'s fleet layer to read. When slice 2/3 add one,
classification follows `agents/AGENTS.md`'s "Fleet sharing: monitor
data only" rule the same way ADS-B and APRS do - a civil VHF datalink
received over the air with no local-network provenance reads as monitor
data under that rule, but the owner still rules on it explicitly before
any row travels (#301 slice 3's own scope note).

## Pending

- The literal next steps named in #301: `sloth-rf.db` persistence
  (schema 28 and its migration), the JSONL record(s) and replay golden,
  the `jsonl-schema.md` / `sqlite-schema.md` pages, and the contract
  (slice 2); sloth-mesh's fleet classification and a list view
  (slice 3).
- `--vdl2` is not wired into the startup SDR trim (`src/rf_trim.h`,
  `--no-sdr-trim`) the way `--adsb`, `--aprs` and `--rtl433` are: out of
  #301's own slice-1 list, and a reasonable follow-up rather than a
  silent gap, since `--victron` is not trimmed either and nothing reads
  less correctly for it - the input simply always starts.
- No alert rule. A VDL2-specific detector (forged frames, a ground
  station answering off-band, …) needs its own cited basis and is out
  of scope for a parser-and-table slice.

## Related pages

[[rtl433]], [[aprs]], [[adsb]], [[jsonl-schema]], [[sqlite-schema]],
[[architecture-rf-split]]
