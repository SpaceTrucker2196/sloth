---
name: aprs
description: APRS stations — --aprs tails the packet log a local Dire Wolf decoder already writes, on the APRS channel of the region the GNSS fix is in (144.390 MHz in North America); --aprs-freq and the silent-decoder check; the sample-rate trap that makes an SDRplay front end demodulate hundreds of kHz off the channel while every process reports success (#210), the exact-rate recipe for it (rx_fm -s 25000 -m 1990000, -m being a local rx_tools patch), and sensor B's decode collapse, whose leading inferred cause is a lost digipeater path and not the rate; the CSV parser, the station table and its one-hour expiry, the aprs sensor, sensor_health's aprs_* fields, the aprs_packet and change-only aprs_station records, sloth.db v13's aprs_stations / aprs_packets, and slothweb's APRS tab
type: reference
---

# APRS stations (`--aprs`, `aprs_packet`, `aprs_station`)

**Summary**: `--aprs SPEC` points sloth at the packet log that a local,
already-running Dire Wolf writes (`direwolf -L FILE`): one CSV line per
APRS packet it decoded off the region's APRS channel (144.390 MHz in
North America, 144.800 in IARU Region 1; sloth derives which from its
GNSS position and checks it against the operator's `--aprs-freq`). sloth turns each line into a
typed packet and keeps one row per source callsign heard: last heard,
packets, heard direct or through which digipeater, audio level, the
position, speed, course and altitude it reported, its symbol, comment,
status and system. sloth is **receive-only and file-only**: it never
opens, tunes or talks to the radio, the SDR or Dire Wolf, and uses no
network. It writes an `aprs_packet` record per packet and a change-only
`aprs_station` record per station, keeps both in sloth.db (schema v13)
with `--db`, and slothweb shows them on its APRS tab. It also says
when the decoder has gone **silent** (the log readable, no packet for
6 h by default) and when the declared frequency is not the region's
channel. No TUI view and no alert rule.

**Sources**: `src/aprs.h`, `src/aprs.c` (line parser, spec, station
table, packet ring, cell and signature), `src/capture/aprs_reader.h`,
`src/capture/aprs_reader.c` (the tail), `include/sloth.h`
(`aprs_packet_t`, `aprs_station_t`, `aprs_health_t`, `SENSOR_APRS`),
`src/poll_rf.c` (`aprs_health_poll()` in the `health_rf` stage,
`SENSOR_APRS` in the `sensors_rf` stage), `src/jsonl_rf.c` (`jsonl_emit_aprs()`, the `aprs_*`
appends in `jsonl_emit_sensor_health()`), `src/db.c` (`write_aprs()`),
`src/db_schema.c` (v13; v24 § Slice 4), `src/main.c` (`--aprs`, `--aprs-freq`,
`--aprs-silent-hours`); slothweb
`web/src/web_aprs.c`, `web/src/web_aprshist.c`, `web/src/web_slothdb.c`,
`web/ui/aprs.js`; tests `tests/test_aprs.c`, `tests/test_db.c`,
`tests/fuzz/fuzz_aprs_line.c`, `web/tests/test_aprs.c`; the frame
decoders `src/aprs_ax25.h`, `src/aprs_ax25.c`, `tests/test_aprs_ax25.c`,
`tests/fuzz/fuzz_aprs_ax25.c` (AX.25 2.2, the AGWPE socket interface,
APRS101 ch. 3, 12, 14 and 17); the AGW reader module
`src/capture/aprs_agw_reader.h`, `src/capture/aprs_agw_reader.c`,
`tests/test_aprs_agw_reader.c`; the agw:// source
`src/capture/aprs_agw_source.h`, `src/capture/aprs_agw_source.c`,
`tests/test_aprs_agw_source.c` (slices 3 and 4). Format
references: the Dire Wolf User Guide ("Logging") and `src/log.c`
(wb2osz/direwolf, release 1.7); the APRS Protocol Reference 1.0.1
(APRS101.pdf) for the data type indicators (ch. 5), objects and items
(ch. 11) and the symbol tables (ch. 20, appendix 2). § The sample-rate
trap is from the sensor A and sensor B measurements recorded in #210 (the
sensor B readings from its 2026-11-26 field report, and the
2026-11-28 measurements and log review on that host) — no file in this
repo runs, configures or describes `rx_fm`, so that section cites the
issue and the hosts' own `aprs.service`, not the tree.

**Last updated**: 2026-12-09 (#254 slice 4: § Slice 4, new — `tocall`,
the full digipeater path, `is_igate` (sticky on the station, from
`aprs_info_third_party()`), the positionless weather report's `wx_*`
fields and a message's kind and addressee (never its text or id: owner
ruling 2026-11-30) decoded off the AGW path's UI frame, schema v23 →
v24 (`aprs_stations` gains `is_igate`/`messages`, `aprs_packets` gains
the rest), additive JSONL fields and the contract bump — item 6 of
§ Where it sits against the seven questions named these fields as the
reason for `--aprs-agw`, and this slice is what makes that true);
2026-12-08 (#254 slice 3: § The agw:// source, new —
`--aprs-agw [HOST[:PORT]]` wires the AGW reader to a worker and feeds
each raw frame's source, one heard hop and data-type byte into the
existing station/packet table, through `--allow-active` and refused
under `--strict`; the owner's 2026-12-06 ruling settles AGW over KISS,
recorded in § The frame decoders; item 6 below is answered for what
this slice stores, still open for the tocall, full digipeater path,
igate and weather fields slice 4 adds); 2026-12-02 (#254 slice 2:
§ The AGW reader, new — a receive-only, loopback-only AGW socket
client as a module that nothing calls; `--aprs` is still file-only and
item 6 below still holds; the owner's rulings of 2026-11-30 recorded in
§ The frame decoders); 2026-12-02 (#210, owner rulings 2026-11-28: the recipe
is `rx_fm -s 25000 -m 1990000 | direwolf -r 25000`, 80 x 25000 = exactly
2,000,000 S/s, 24,985 S/s measured out on sensor B; the 24k chain is
kept as "worked, about 1% off" (84 x 24000 = 2,016,000 asked, 2,000,000
delivered, about 4 kHz off the channel), and the sentence that called
2,016,000 the device's native rate is withdrawn; `-m` is a local
rx_tools patch, 2593196, not in upstream `rx_fm`; the gain/AGC
explanation of sensor B's decode collapse is replaced by the 2026-11-08
finding as the leading inferred cause; the collapse is tracked in host
notes only); 2026-11-28 (#254 slice 1: § The frame decoders, new —
pure AX.25 UI, AGW framing and APRS information-field decoders that
nothing calls yet; `--aprs` is still file-only and item 6 below still
holds); 2026-11-28 (#210: sensor B's `-m 2000000 -s 24000` chain
confirmed the sample-rate trap's fix — `/proc/<pid>/io` measured 23,756
samples/s against a declared 24,000 on 2026-11-26, and `rx_fm`'s own log
shows the LO offset and the resample agreeing. But the fix is not the
whole fault: sensor B's decode count collapsed about 2.5 h after the
rate went live and stayed collapsed for six days while the few packets
that do land are stronger than the NESDR ever reported, which points at
a front-end gain/AGC or antenna problem the rate fix does not touch.
This page records the rate fix as resolved and the decode collapse as a
new, separate, open question — it does not say sensor B's chain is
"checked, decoding", because it is not); 2026-11-18 (#210: the sample-rate trap — `rx_fm` derives its fs/4 LO offset from the rate it requested and rotates by a quarter of the rate the device delivered, so an SDRplay host that ignores `-s` demodulates hundreds of kHz off the channel and the pipeline reports success all the way down; how to measure the stdout rate without a second radio, sensor A's host-side workaround and why it is fragile, the open front-end choice. Also: the 144.894 MHz LO in § The channel is no longer presented as evidence of a working chain); 2026-11-15 (#216, the cutover: `--aprs`, `--aprs-freq` and `--aprs-silent-hours` are `sloth-rf`'s alone; `sloth-wifi` refuses them); 2026-11-13 (the positions panel as an ATC-style radar scope centred on the sensor); 2026-11-13 (#204: the APRS region and channel derived from the GNSS position, `--aprs-freq` and its mismatch, the silent decoder after `--aprs-silent-hours` (default 6), the `sensor_health` fields and the APRS tab's notices; the sensor B log sat at 0 bytes from 2026-11-11 with nothing saying so); 2026-11-06 (the Radar tab: stations and, by name, objects and items as entities of their own, kept for the `APRS for` window after their newest packet, with status, comment and a moving one's 24 h trail, from `/api/aprs/tracks`); 2026-11-05 (shipped: the feed, the table, JSONL, sloth.db v13, slothweb's APRS tab and history).

**Which daemon (since the cutover, #216).** The APRS decoder source is **`sloth-rf`'s**:
`--aprs` (with `--aprs-freq` and `--aprs-silent-hours` is its flag, and the reader, the table, the `aprs_station` and `aprs_packet` records,
the `aprs_*` block of `sensor_health`, the `aprs` row of
`source_status` and the `aprs_stations` / `aprs_packets` tables are in its stream and its database
(`/run/sloth-rf/sloth-rf.sock`, `/var/lib/sloth-rf/sloth-rf.db`) and
nowhere else. `sloth-wifi` (the Wi-Fi daemon; `sloth` is a symlink to
it) took this flag until JSONL 2.0.0 and now refuses it with exit 2 and
a line naming `sloth-rf` and `sloth-migrate-rf` ([[deployment]] §11.4,
[[cli-reference]] § Refused); it links none of this code. Where the
rest of this page says "sloth" reads, keeps or writes something, the
daemon is `sloth-rf`. slothweb's tab is fed by `--rf-socket`; against
a 2.x `sloth-wifi` with no `--rf-socket` it says the RF daemon's
stream is not configured ([[slothweb]] § The RF stream's state). An
unsplit `1.x` sensor is still read as before
([ADR 0010](adr/0010-wifi-rf-daemons.md), [[jsonl-schema]] § 1.x to
2.0.0).

The region check reads the sensor's position, which is now
`sloth-rf`'s own reader's: give it `--gps` or `--location` too.

---

## Where it sits against the seven questions

[[non-ip-sensors]] asks every family seven questions:

1. **Observable passively**: what Dire Wolf already decoded off the
   region's APRS channel (below; 144.390 MHz in North America): AX.25 UI frames
   carrying APRS position, status, message, object and telemetry
   reports - the lines in its packet log.
2. **Hardware**: a receiver Dire Wolf demodulates (on the reference
   host an SDRplay through `rx_fm`, `aprs.service`), which the operator
   runs; sloth needs only the file.
3. **State**: `aprs_station_t` keyed by source callsign, a ring of the
   newest `aprs_packet_t`, and `aprs_health_t` (`include/sloth.h`).
4. **View**: slothweb's APRS tab (below); no TUI view.
5. **JSONL / --db**: `aprs_packet` and `aprs_station`, `aprs_*` on
   `sensor_health`, a `sensor` record of kind `aprs`; with `--db`,
   `aprs_stations` and `aprs_packets` (v13).
6. **Out of scope**: transmitting anything (sloth holds no licence and
   no transmit path; Dire Wolf is run receive-only), configuring Dire
   Wolf, KISS (never used), APRS-IS, igating, decoding the radio audio
   itself. **In scope since #254 slice 3, opt-in**: reading Dire Wolf's
   AGW port (`--aprs-agw`, needs `--allow-active`) for the tocall, the
   full digipeater path, igate and weather fields the log does not
   carry - receive-only, one 36-byte registration frame written and
   nothing else (§ The agw:// source, below).
7. **Testing**: hand-written log lines in Dire Wolf's shape with
   invented calls and positions (`tests/test_aprs.c`), temporary files
   for the reader (appends, copytruncate, rename rotation, a file that
   appears later), a libFuzzer harness; no captured log.

## The source

`--aprs /var/lib/direwolf/aprs.log` or
`--aprs file:///var/lib/direwolf/aprs.log`. Only an absolute local path:
a relative path, a directory path, `file://HOST/` and any other scheme
exit 2, as does `--aprs` with `--replay`. The file need not exist when
sloth starts.

Dire Wolf opens its log with `fopen(..., "a")` once, writes one record
per decoded packet as a single `fprintf` and flushes it, and writes the
header line only when it creates the file (with its first packet:
until then there is no file). logrotate's `copytruncate` empties the
same inode in place. So every second (`APRS_POLL_MS`) the reader
(`src/capture/aprs_reader.c`, a worker started after the privilege
drop) opens the path read-only (`O_RDONLY | O_NONBLOCK | O_CLOEXEC`, a
regular file only), `fstat()`s it and keeps (device, inode, offset):

| what it finds | what it does |
|---|---|
| the first look, a file already there | starts at its **end**: what Dire Wolf wrote before this run is not replayed (sloth.db already holds what an earlier run read) |
| a file where the last poll found none | reads it from the start (Dire Wolf just created it) |
| a different inode | a rotation by rename: the new file from the start (`aprs_rotations`) |
| a size below the offset | a truncation (`copytruncate`): from 0 (`aprs_truncations`) |
| more bytes | the new bytes, at most 256 KiB a poll (`APRS_POLL_BYTES`); a partial last line waits for the next poll |

One case the size test cannot see: a truncation followed, before the
next poll (1 s), by Dire Wolf writing past the old offset. The reader
then reads on from the old offset and the packets between 0 and there
are skipped, the next line read may start mid-record and is refused as
bad. On a 1200 bit/s channel that needs more than one second of
packets in the instant logrotate runs; it is accepted, not handled.

A line over 1024 bytes (`APRS_MAX_LINE`) is one bad line, skipped to its
newline. Blank lines (Dire Wolf leaves them between records) and the
header are skipped and are not bad. A missing file is a state
(`waiting`), not an error; an unreadable path or one that is not a
regular file is `error`, counted.

## The channel (#204)

APRS has no single frequency: each region chose one 2 m channel, and a
decoder on another one hears nothing at all. sloth reads a file, so it
cannot see which channel Dire Wolf is on. Instead it derives which
channel it **should** be from where the sensor is, and the operator may
declare which one it **is**.

| region (`aprs_region`) | channel |
|---|---|
| `north-america` | 144.390 MHz |
| `iaru-r1` (Europe, Africa, the Middle East, Russia) | 144.800 MHz |
| `australia` | 145.175 MHz |
| `new-zealand` | 144.575 MHz |
| `japan` | 144.640 MHz |
| `brazil` | 145.570 MHz |
| `unknown` (a position in none of them) | none: sloth names no default |
| `none` (no position this run) | none |

`aprs_region_of()` (`src/aprs.c`) is a pure function over coarse
latitude / longitude rectangles, checked most specific first (New
Zealand, Australia, Japan, Brazil, North America, Region 1). Inside a
region it is right; near a border it is approximate (a point in
Paraguay can read `brazil`, one on Ulleungdo `japan`), and
`tests/test_aprs.c` pins both sides of every edge. The position is the
one every other stamp uses, `s->gps`'s arbitrated `loc_*` (a fresh fix,
else `--location`), read through sloth's own GNSS path, so no gpsd
client tool (`gpspipe`) is needed. Without a position the region last
derived this run is held: a sensor does not change continent between
fixes. **Only the region's name and channel are kept and written,
never the position it came from**; sloth records no location beyond
what `sensor_health`'s `loc_*` already carried.

`--aprs-freq HZ` declares what the decoder is **configured** for, in
Hz. On the reference host that is `APRS_FREQ` in `/etc/default/aprs`
(read by the host's own `aprs.service`, `rx_fm | direwolf`, which is not
in this repo): pass the same number, e.g. `--aprs-freq 144390000`. It
is **not** `rx_fm`'s reported hardware tune: that sits a quarter of the
capture rate `rx_fm` asked for above the target (144.890 MHz for
144.390 on the 2,000,000 S/s recipe below; 144.894 MHz on the older
chain that asked for 2,016,000 S/s), so comparing it would flag a
decoder whose configuration is right. But **an offset LO is not by
itself evidence that the chain works**: #210 (below, § The sample-rate
trap) found `rx_fm` deriving that offset from a rate the device never
delivered and demodulating 246 kHz off the channel on sensor A, and
sensor B's 144.894 MHz reading, taken at the time for a benign fs/4
offset, was the same mismatch in small: about 4 kHz off the channel.
The declared-frequency check is a check of the operator's
*configuration*, not of the receive chain. When both are known and more than 6.25 kHz apart (half the
narrowest 2 m channel spacing) `aprs_freq_mismatch` is 1 and slothweb
says "frequency mismatch". sloth never changes the decoder's frequency
and ships no tool that does: receive-only, file-only, as before.

## The sample-rate trap (#210)

A decoder on the right channel can still demodulate the wrong
frequency, because the front end computed its tuning from a sample rate
the device never gave it. This is written down here because it is
invisible from everything sloth can see: it took sensor A's APRS feed with
no process reporting a fault. Sensor B had the same mismatch in a small
form (about 4 kHz, below); its loss of decodes has another leading
cause (below).

**Symptom.** `aprs_state` is `live`, the log is readable, and no packet
ever arrives — then, six hours in, `aprs_silent` goes to 1 (§ Silent).
Every process in the chain reports success: the SDR opens, `rx_fm`
streams, Dire Wolf reads samples and writes nothing, and logrotate
rotates a 0-byte file. On sensor A (2026-11-14) `rx_fm -d driver=sdrplay …
-f 144.390M -s 22050 | direwolf -r 22050` on an SDRplay RSPdx-R2
decoded nothing while a handheld beside the antenna read S8–S9 on
144.390 MHz, and an NESDR into the same Dire Wolf decoded that same
handheld at level 70–74. Nothing in sloth's health block distinguishes
this from a genuinely quiet channel: sloth reads a file, and the file
was fine.

**Mechanism.** `rx_fm` derives two numbers from the sample rate, and
they stop agreeing the moment the device does not deliver the rate it
was asked for.

- `-s 22050` asks the device for 22050 × 46 = **1,014,300 Hz**
  (`rx_fm`'s fixed ÷46 decimation).
- SoapySDRPlay3 0.5.3 hands back the RSPdx-R2's native **2 MS/s**
  instead. `rx_fm` keeps its ÷46, so its stdout runs at
  2,000,000 ÷ 46 = **43,478 samples/s** (43,520 measured over a short
  window), not 22,050 — and Dire Wolf, told `-r 22050`, reads a stream
  arriving at nearly twice the rate it was declared.
- `rx_fm` offsets the LO by a quarter of the rate it **requested**
  (1,014,300 ÷ 4 = 253.575 kHz, so LO 144.643575 MHz) and then rotates
  the stream down by a quarter of the rate it was **given** (500 kHz).
  What it demodulated was 144.643575 − 0.500 = **144.143575 MHz**, about
  246 kHz below the channel: flat discriminator noise.

Accepting a different rate from the one requested is not an error on
any of these interfaces, so no process in the pipeline has anything to
report. The symptom is silence, not a failure.

**Verifying it, with no second radio.** Measure `rx_fm`'s own output
rate and compare it with the `-s` value it was given.

- Bytes per second off its stdout: `rx_fm … -s 22050 | pv -r >
  /dev/null`, or a byte count over a known interval
  (`timeout 10 rx_fm … 2>/dev/null | wc -c`, divided by 10).
- Samples per second is that divided by the bytes per sample.
  **Establish the divisor before dividing it**: this repo runs no part
  of that pipeline and records no sample format for `rx_fm` anywhere in
  the tree, so take it from the `rx_fm` build in use (`rx_fm --help`)
  and from the format Dire Wolf is told to expect on stdin. The
  reference chain's is 2 (16-bit signed mono), i.e. samples/s =
  bytes/s ÷ 2.
- Or run the test **format-free**: change `-s` and see whether the
  output rate changes with it. A device honouring the request moves in
  proportion; one ignoring it does not move at all.

**Pass condition**: the measured stdout rate is the `-s` value, within
a per cent or so. A rate off by an integer-ish factor is the signature
of this fault — 43,478 / 22,050 ≈ 1.97, which is
2,000,000 / 1,014,300 — and means the device kept its own rate and the
LO offset is wrong by a quarter of the difference. A rate about 1%
off is the same fault in small, not a pass (the 24k chain, below): the
exact test is that `rx_fm`'s factor times `-s` is a rate the device
gives. Where a second
receiver exists (the NESDR above), the other check is to compare what
Dire Wolf reports for one known local transmitter on each: a chain
demodulating the wrong frequency reports no packet at all, not a weak
one.

**The workaround in place on sensor A — host config, not in this repo.**
`aprs.service` since 2026-11-14 (sloth ships no tool that reads or
edits it; § The channel):

    rx_fm … -f 144.636425M -s 22050    # 144.636425 + 0.253575 = 144.890 LO, − 0.500 = 144.390
    direwolf -r 43478                  # 2,000,000 / 46

The handheld decodes at level 71. **It is correct only while both rates
stay exactly as measured.** It compensates with two different rates at
once — the LO offset from the rate `rx_fm` *requests*, the rotation
from the rate the device *delivers* — so a SoapySDRPlay3 that starts
honouring the requested rate, or that picks a different native rate,
moves the demodulated frequency by hundreds of kHz. The failure mode is
again silence rather than an error, and the only thing that would say
so is `aprs_silent`, six hours later. Re-measure the output rate after
any change to the SDR stack.

**The recipe (sensor B's `aprs.service` since 2026-11-28).** Ask for a
capture rate the device delivers exactly, so that the rate `rx_fm`
computes with is the rate it gets:

    rx_fm -d driver=sdrplay -a "Antenna A" -f 144390000 -M fm -s 25000 -m 1990000 -E dc -
    direwolf -r 25000 -t 0 ...

With `-m M`, the lowest capture rate it may ask for, `rx_fm` takes
floor(M / s) + 1 as its capture factor.
`-s 25000 -m 1990000` gives floor(79.6) + 1 = 80, and 80 × 25,000 =
**2,000,000 S/s exactly**, the RSPdx-R2's own rate: the LO goes to
144.890 MHz, the rotation is 500 kHz, and the two agree. Measured
output on sensor B, 2026-11-28: **24,985 samples/s** against a declared
25,000. `-m` is not the capture rate itself: `-s 25000 -m 2000000`
gives a factor of 81 and asks for 2,025,000 S/s, which the device does
not deliver. Pick `-m` just under the multiple wanted, and measure the
output rate (above) after any change.

**`-m` is a local patch.** It is commit 2593196 of the hosts' own
rx_tools tree ("rx_fm: SDRplay capture rate (-m), clean shutdown").
Upstream `rx_fm` has no `-m`. A host without the patch has the other
front ends listed below, or sensor A's workaround above.

**The 24k chain: worked, about 1% off.** Until 2026-11-28 sensor B ran

    rx_fm -d driver=sdrplay -a "Antenna A" -f 144390000 -M fm -s 24000 -m 2000000 -E dc -
    direwolf -r 24000 -t 0 ...

and this page named it the fix. By the rule above its factor is
floor(83.3) + 1 = 84, so `rx_fm` asked for 84 × 24,000 = 2,016,000 S/s
and set the LO 504 kHz up, at 144.894 MHz. Its log line `Sampling at
2016000 S/s` is that request, not what the device did; this page
called 2,016,000 the RSPdx-R2's native rate, and that was wrong. The
device delivered 2,000,000 S/s. The output ran at 2,000,000 ÷ 84 =
23,810 samples/s (**23,756 measured** at Dire Wolf's stdin,
`/proc/<pid>/io` `rchar` over 10 s, 2026-11-26) against a declared
24,000, and the rotation was 500 kHz against an LO offset of 504 kHz:
it demodulated 144.394 MHz, **about 4 kHz above the channel**. That is
inside what the FM demodulator and Dire Wolf tolerate, and the chain
decoded thousands of packets a day in its good period. It is kept here
as "worked, about 1% off", not as the recipe.

**Sensor B's decode collapse is not this fault.** Decodes per day from
its Dire Wolf `-L` logs: 1,767 / 4,845 / 1,526 on 2026-11-06 to 11-08,
then 0 to 222 a day, and 0 to 2 a day from 11-20. The field report of
2026-11-26 saw the last part of that:

| front end | span | packets/day | Dire Wolf level |
|---|---|---|---|
| NESDR (`rtl_fm`) | 2026-11-16 to 11-19 | 182 / 222 / 138 | ~26 |
| RSPdx-R2 (`rx_fm`, 24k chain) | first 2.5 h, 11-19 | 75 (≈30/h) | 73 |
| same, unchanged config | 11-20 to 11-25 | 2 / 1 / 0 / 2 / 0 / 1 | 66–77 |

A review of the host's logs on 2026-11-28 found:

- **Leading inferred cause, not a confirmed one.** Nearly all of the
  good-period decodes came by way of one distant digipeater, and it
  stopped being heard after an unclean power-off and antenna rework at
  sensor B on 2026-11-08. The inference is from the timing: something
  in the antenna path changed that day. No test has confirmed it. The
  later steps in the table line up with the operator's own beacon
  sessions.
- **The rate is ruled out.** The same 24k chain, 4 kHz off, produced
  the good-period decodes.
- **The sweep time-share is ruled out.** `sloth-sdrsweep` takes the
  radio from APRS for about a fifth of the time, and did so through the
  good period as well.
- **It is not AGC.** This page said the collapse looked like a
  front-end gain/AGC or antenna problem. `rx_fm` runs the SDRplay with
  its AGC off.

**Where this stands.** The sample-rate trap, #210's fault, has its
recipe above, and the issue is ready to close (owner ruling,
2026-11-28). The decode collapse is a matter of one host's antenna path
and is tracked in that host's notes only, not in this repo and not in
the issue. The other way out of the trap is a different front end on
SDRplay hosts: SoapySDR + `csdr`, or GNU Radio. Which front end runs on
a sensor, its gain setting and its unit files are the operator's call
and not this repo's
([`agents/dark-factory.md`](../../agents/dark-factory.md) §4.3, actions
outside the repo). sloth never opens, tunes or spawns the decoder —
`grep -rnE 'execv|execl|popen|system\(|fork\(' src/main.c src/aprs.c
src/capture/aprs_reader.c` is empty — it reads the log Dire Wolf
writes, and documents what feeds it.

## Silent

A quiet hour is normal (a fixed station beacons every 10 to 30
minutes), which is why `aprs_state` stays `live` whatever the file
holds. A receive chain that died (an antenna port, a gain setting, a
wrong channel) looks exactly the same, and on 2026-11-13 the reference
host's log had been 0 bytes since the 2026-11-11 rotation with nothing
saying so. So `aprs_silent` is 1 when the state is `live` and no packet
arrived for `--aprs-silent-hours` (default **6**; 0 off, at most 168),
counted from `aprs_quiet_since`: the newest packet's `utime`, or this
run's first good read when that is later. The reader starts at the
file's end, so a restart re-arms the clock rather than inheriting a
silence it did not watch. Six hours is six times the quiet hour the
state already tolerates, long enough that a rural site hearing one
digipeater's half-hourly beacon never trips it, and short enough to
catch a dead chain the same day. A missing file (`waiting`, Dire Wolf
not yet having written its first packet) and an `error` are said by
the state, not by `silent`.

## The parser

`aprs_line_parse()` reads one line as `log_write()` writes it: 22 fields
in the header's order -

    chan,utime,isotime,source,heard,level,error,dti,name,symbol,
    latitude,longitude,speed,course,altitude,frequency,offset,tone,
    system,status,telemetry,comment

The text fields pass through Dire Wolf's `quote_for_csv()`: quoted only
when they hold a `,` or a `"`, an inner `"` doubled, nothing else
escaped. `source` and `heard` are written raw. A line is **refused
whole** (`aprs_bad_lines`) when it is not exactly 22 fields, a quote is
out of place (not closed, bare inside an unquoted field, text after a
closing quote), the channel is not 0..255, `utime` is not an integer in
2000..2100, `source` is not a callsign, or `heard` is present and not a
callsign. A callsign is AX.25's as APRS writes it: 1 to 6 of `[A-Z0-9]`,
then optionally `-` and 1 or 2 of `[A-Z0-9]` (the SSID; APRS-IS admits
letters).

Every other field, present but malformed or out of range, is
**absent**, never clamped: `level` (the leading integer of `50(14/14)`,
Dire Wolf's audio level), `error`, `dti` (exactly one printable byte),
`name` (the object or item name, else the source; printable, at most 9
once trailing spaces go), `symbol` (exactly two printable bytes: table,
code), latitude / longitude (only as a pair inside ±90 / ±180), speed
(knots, 0..2000; log.c converts from mph), course (0..360), altitude
(metres, -1000..100000; log.c converts from feet, so 1234 ft is logged
376.1), and frequency / offset / tone (kept as written when they look
like `%.3f` MHz, `%+d` kHz, `%.1f` Hz or a `D023` DCS code). Numbers are
read with a locale-free digit walk (no `strtod`, no exponent). The free
text - `system` (the sender's software or device, from its destination
or Mic-E code), `status` (Mic-E status), `telemetry`, `comment` - keeps
printable ASCII; any other byte becomes `?`; it is cut at 64 bytes, the
comment at 128.

**What a line can forge.** The comment is free text from anyone with a
transmitter, and Dire Wolf escapes nothing in it but `,` and `"`: a CR
or LF inside one splits its record. A fragment that does not parse is a
bad line. A fragment that does parse cannot be told from a record, so a
sender can make a whole extra line appear: one with a `heard`, `level`
or `chan` of its choosing, which an over-the-air packet cannot set.
APRS itself authenticates nothing, so the source callsign and the
position were never proof of anything; the forgeable part is "heard
direct" and the level. The docs and the page say "as reported".

## The station table

`aprs_feed_packet()` (`src/aprs.c`, one mutex: the reader feeds, the
poll copies) keys stations by `source`, at most 512
(`APRS_MAX_STATIONS`; a new call past it is refused and counted in
`aprs_overflow`, its packet still recorded). The merge is sticky: a
position, with the speed, course and altitude that came with it (absent
ones included), is replaced only by a packet that carries one; the
symbol, comment, status and system only by a non-empty one. `via` is
the newest packet's `heard`; `heard_direct` is set once any packet's
`heard` is the source itself; `best_level` is the highest level heard.
**An object or item** (dti `;` or `)`, APRS101 ch. 11) describes the
thing it names, not its sender: its position, symbol and comment do not
touch the sending station; the `aprs_packet` record and the
`aprs_packets` row carry them (with `name`). Objects are not stations
of their own here.

A station unheard for **3600 s** (`APRS_EXPIRE_S`, on the monotonic
clock: a fixed station beacons every 10 to 30 minutes) is retired once
as "gone"; heard again, it is a new visit with a new `first_seen`.

Every packet also enters a ring of the newest 256 (`APRS_PKT_RING`),
each with a sequence number. The poll copies the ring onto
`sloth_state_t`; the JSONL writer and the sloth.db writer each keep
their own cursor, so each writes every packet once at its own pace
(`--db-interval-secs` included). A sink more than 256 packets behind
loses the oldest; at 1200 bit/s that is a stall of about a minute.

## State

| state | when |
|---|---|
| `none` | no `--aprs` |
| `waiting` | configured, the file not read yet or not there (`aprs_missing` 1) |
| `live` | the last poll read the file (whatever it held: a quiet channel is live) |
| `error` | the last poll failed: unreadable, not a regular file |

The registry's `aprs` sensor is `error` in the error state, `active`
once a packet was parsed, else `present`; it observes the packet count.

## JSONL

`aprs_packet`, one per packet: `src`, `seq`, `chan`, `utime`,
`source`, then each of `heard` (with `direct`), `level`, `error`,
`dti`, `name`, `symbol`, `lat` / `lon` (6 dp), `speed_kt`, `course`,
`alt_m`, `freq`, `offset`, `tone`, `system`, `status`, `telemetry`,
`comment`, `tocall`, `path`, `igate`, `msg_kind` (with `msg_addressee`,
never the text or id), `wx_wind_dir_deg`, `wx_wind_mph`, `wx_gust_mph`,
`wx_temp_f`, `wx_rain_1h_cin`, `wx_rain_24h_cin`, `wx_rain_mid_cin`,
`wx_humidity_pct`, `wx_pressure_dmbar`, `wx_luminosity_wm2` only when
the frame carried it - never a 0 or `""` standing in for absent (§
Slice 4). An event record: the channel's rate bounds it. With no sink
open the cursor still moves, so a consumer that connects later is not
handed old packets.

`aprs_station`, change-only on `aprs_station_sig()`: the call,
`first_seen`, the held 0.01° position cell (about 1.1 km, held until
the position leaves it by 0.001°, about 110 m, so a fixed station's GPS
wander on an edge writes nothing), whether it has a position, the
symbol, `heard_direct` and `igate` (sticky, § Slice 4). Never the
packet count, the message count, last heard, level, via, speed,
course, altitude or comment: each moves with every packet, and every
packet is its own record already - `messages` (§ Slice 4) is present
only when it is non-zero, the same way. Plus the 300 s heartbeat, and
one `"state":"gone"` record on expiry. [[jsonl-schema]] lists the
fields.

`sensor_health` carries `aprs_*` only with `--aprs`: `aprs_state`,
`aprs_src`, `aprs_missing`, `aprs_last_read`, `aprs_last_packet`,
`aprs_stations`, `aprs_bytes`, `aprs_lines`, `aprs_packets`,
`aprs_bad_lines`, `aprs_overflow`, `aprs_expired`, `aprs_truncations`,
`aprs_rotations`, `aprs_read_errors`, `aprs_err`; and, after the
`twin193_*` block (#204), `aprs_region`, `aprs_region_hz`,
`aprs_freq_hz`, `aprs_freq_mismatch`, `aprs_silent`,
`aprs_silent_after_s`, `aprs_quiet_since`. The signature takes the
state, the missing flag, none/some bands of the read errors, bad lines,
overflow and the error text, the region, the mismatch and the silent
flag; the counts and times are written, not signed.

## `--db`: `aprs_stations` and `aprs_packets` (schema v13; v24 § Slice 4)

With `--db` and `--aprs`, `write_aprs()` (`src/db.c`) writes each packet
past its cursor as one `aprs_packets` row (observation tier: `last_seen`
= Dire Wolf's `utime`, source, heard, dti, name, symbol, position,
speed, course, altitude, level, status, comment, and (v24) `tocall`,
`path`, `is_igate`, `msg_kind`, `msg_addressee` and the ten `wx_*`
columns; no key, since one packet is often heard twice in a second,
direct and through a digi) and one upsert of the `aprs_stations`
inventory row for its source (entity tier: earliest first seen, latest
last seen, `visits` - one more each time sloth's own `first_seen` moves
- packets, the newest via, dti, symbol, position and its time, comment,
status and system, whether any packet was heard direct, the best
level, and (v24) sticky `is_igate` and a running `messages` count). An
object's position, symbol and comment stay out of its sender's row;
`is_igate` and `msg_kind` do not, since they describe the sender's own
transmission regardless of what the packet names. The v12 → v13 step is
a stamp; nothing is backfilled. The v23 → v24 step is additive `ALTER
TABLE`s, also backfilling nothing: an existing row's new columns read
at their default, honestly, since no earlier build decoded any of them.
[[sqlite-schema]] has the columns.

## slothweb

The APRS tab (after ADS-B) reads `aprs_packet`, `aprs_station` and the
`aprs_*` block of `sensor_health` off the data socket and keeps them in
memory (`web/src/web_aprs.c`): up to 1024 stations, a gone one kept
30 minutes, a live one with no record for 660 s aged out, each with its
last 32 positions and its last 16 packets (time, type, via, level, the
comment cut to 48). `/api/aprs?limit=` serves the list (live before
gone, the most recently heard first; as many as fit the 64 KB answer,
`cut` when the buffer stopped it) and `/api/aprs?call=` one station
with its track and recent packets. From sloth.db
(`web/src/web_aprshist.c`): `/api/aprs/seen?days=&limit=&offset=&q=`,
the stations heard in the window (100 a page, `q` a callsign prefix of
`[0-9A-Za-z-]`), and `/api/aprs/station?call=&days=`, one station's row
and its packets (oldest first, the newest 400 that fit, `cut` when the
oldest were left out). The page (`web/ui/aprs.js`) draws the decoder's
health line, the station table, a radar scope centred on the sensor's
GNSS position (ATC style, owner request 2026-11-13: range rings, a
bearing rose, a sweep with afterglow, velocity leaders and data blocks;
no map tiles, nothing fetched; the selected station's track solid, its
recorded positions dotted; the fitted north-up plot when there is no
position), a detail panel and the "stations seen" table. The
health line names the region and its channel (or the declared
frequency), and a notice says "silent for Xh" or "frequency mismatch"
when `sensor_health` does. Dire
Wolf's receiver is a passive radio, so all of it is Monitor's and
Hybrid's; under Local the routes check the query and answer
`out_of_scope`. Full description in
sloth-mesh's `README.md`.

**The Radar tab** (2026-11-06) draws APRS on its dome. Its entities are
the stations (by source call) and, as entities of their own, the
**objects and items** (`dti` `;` / `)`, keyed by their name, shown as
`NAME (obj via CALL)`): the `aprs_station` table above folds an object
into its sender, the Radar does not. They come from sloth.db over 24 h
(`/api/aprs/tracks?hours=`, `web/src/web_aprshist.c`, one newest-first
range scan of `aprs_packets` on its `last_seen` index) merged with the
live stations. An entity stays on the dome for the `APRS for` window
(default 1 h) after its newest packet of **any** kind, so an object
that keeps sending status stays, at its last known position, and one
silent for the whole window clears; it carries its newest status and
comment, and a moving one (two 0.001° cells or a speed above 0 in the
24 h) its trail of at most 48 points. [[slothweb]] has the rest.

## Privacy

APRS positions are public broadcasts by licensed amateurs, but a table
of who was heard and from where, kept over months, is still a record of
people's movements, and the receiver's own position follows from what
it hears. The records go to the operator's own sinks only. Tests and
documentation use invented calls (`N0TEST-n`, `N0CALL-n`) and invented
positions, never a station heard on the air.

## The frame decoders (#254 slice 1)

Dire Wolf's log has no destination (the "tocall"), no digipeater path
past one hop, and nothing of a weather report or a message. Those are in
the AX.25 frame, which Dire Wolf gives a client of its AGW socket. The
first slice of #254 is the decoding alone: `src/aprs_ax25.c` and
`src/aprs_ax25.h`, pure functions over bytes the caller already holds.
**Nothing called them at this slice.** There was no socket, no reader,
no `--aprs` scheme, no record and no column; `--aprs` read the file
and only the file, and item 6 of the seven questions above held
unchanged until slice 3 (below) gave `aprs_ax25_ui_decode()` its first
caller.

| Function | Reads | Source |
|---|---|---|
| `aprs_ax25_ui_decode()` | one AX.25 UI frame: destination, source, 0 to 8 digipeaters each with its has-been-repeated bit, the information field | AX.25 2.2 §3.12; APRS101 ch. 3 |
| `aprs_agw_frame_parse()` | one frame off an AGW byte stream: the 36-byte header, `DataLen` little-endian and capped at 4096, the AX.25 offset of a `K` frame | AGWPE socket interface; Dire Wolf 1.7 `server.c` |
| `aprs_agw_build_raw_monitor()` | writes the one frame sloth would ever send: kind `k`, 35 zero bytes | the same |
| `aprs_info_message_decode()` | `:ADDRESSEE:text{id`, ack, rej, bulletin, announcement | APRS101 ch. 14 |
| `aprs_info_weather_decode()` | the positionless `_` weather report, in the units sent | APRS101 ch. 12 |
| `aprs_info_third_party()` | the `}` third-party header: who was carried and by what path | APRS101 ch. 17 |

What they refuse: a frame under 16 bytes or ending before its PID, no
end-of-address bit (or one on the destination), more than eight
digipeaters, a control other than 0x03 or a PID other than 0xf0, an
address that is not a callsign; an AGW `DataLen` over the cap, decided
from the header before any data is waited for. A field that is present
but malformed is absent, never clamped, as in the log parser.

Over the air an igate is a station seen sending a third-party packet;
the `q` constructs that name one exist on APRS-IS only.

**AGW rather than KISS is settled: owner ruling, 2026-12-06** ("sloth
reads Dire Wolf over AGW, not KISS"), confirming the agent's choice of
slice 1. AGW has a distinct registration for received raw frames and
keeps transmit in other frame kinds, for which this tree has no
builder: `tests/test_aprs_ax25.c` walks `src/` and fails if a second
`aprs_agw_build_*` symbol appears. KISS is one pipe to the TNC, where
any data frame written is a transmit request. An AGW `K` frame says a
frame passed through the TNC, not that it was heard: on a host whose
Dire Wolf can transmit, its own frames are reported too.

Not decoded here: positions (Mic-E, compressed, objects and items),
weather that follows a position, APRS 1.1 reply-acks, telemetry. A raw
frame carries none of what the log's `level`, `error` and `system`
columns do.

Tests: `tests/test_aprs_ax25.c`, hand-built frames with invented
callsigns, each refusal seen red under a mutation of its guard;
`tests/fuzz/fuzz_aprs_ax25.c`. No captured session.

Ruled by the owner on 2026-11-30 (#254), all before anything is wired:
the socket supplements the log and does not replace it; an `agw://`
source needs `--allow-active` and is refused under `--strict`; of a
message only the addressee and a count are stored, never its text, and
none goes in fleet output; loopback only; enabling Dire Wolf's AGW port
on a sensor is host configuration with its own OK at the time. AGW
rather than KISS is no longer open, above.

## The AGW reader (#254 slice 2)

`src/capture/aprs_agw_reader.c` is the socket half: a TCP client of
Dire Wolf's AGW port that asks for received raw frames and hands each
`K` frame's AX.25 bytes to a callback. At slice 2 it was a module
nothing called; slice 3 (below) gave it its one caller,
`src/capture/aprs_agw_source.c`, and `tests/test_aprs_agw_reader.c`
now walks `src/` to hold it to exactly that one.

| Property | How it holds |
|---|---|
| Receive-only | One 36-byte frame is written per connection, the `k` registration from `aprs_agw_build_raw_monitor()`, once. The file has one call that writes to a descriptor; the test's server sees those 36 bytes and then the close, and a source check fails on a second writer. |
| Loopback only | The host is a numeric address in 127.0.0.0/8 or `::1`. A name, `0.0.0.0`, `::` and a v4-mapped address are refused at set-up with nothing opened, and the stored address is checked again before every connect. |
| Non-blocking | The caller owns the clock: `aprs_agw_reader_step(reader, mono_ms)` does at most one connect attempt and eight reads, and never sleeps. |
| Hostile stream | Frames are cut with `aprs_agw_frame_parse()`. A partial frame waits for the next read; a `DataLen` over 4096 drops the connection from the header alone. |
| Back-off | A failed connect, a server that closes and a bad stream each wait before the next attempt: 2 s, doubled per failure to 60 s at most, back to 2 s once a whole frame has arrived. |

States: `OFF` (never set up, or closed), `REFUSED` (the host was not
loopback; no step leaves it), `DISCONNECTED`, `CONNECTING`, `CONNECTED`.
Counters, plain fields on the reader and in no record yet: connects
tried, made and failed, disconnects, bad streams, frames, raw frames,
bytes in and out.

Tests: a listener the test opens on 127.0.0.1 with a kernel-picked port,
hand-built frames, invented callsigns. No connection to a Dire Wolf and
no captured session. Each guard was seen red under a mutation, except
the connect timeout (3 s), which loopback cannot produce.

## The agw:// source (#254 slice 3)

`--aprs-agw [HOST[:PORT]]` (default `127.0.0.1:8000`, AGWPE's own)
wires the reader above to a worker,
`src/capture/aprs_agw_source.c`, the way `src/capture/aprs_reader.c`
wires the file tailer: it owns the one `aprs_agw_reader_t`, steps it
every 100 ms on its own thread, and turns each raw AX.25 UI frame its
callback receives into an `aprs_packet_t` fed to `aprs_feed_packet()`
(§ The table, above) — the same entry point the file reader uses, so
an AGW-sourced packet becomes a station row, an `aprs_packet` record
and (with `--db`) an `aprs_packets` row exactly as a log-sourced one
does.

**No new field.** This slice stores only what an AX.25 UI frame gives
that the table already has a column for:

| Column | From |
|---|---|
| `source` | the frame's AX.25 source address |
| `heard` (`via` on the station) | the digipeater nearest the receiver: scanning the path from the far end, the first one whose repeated (H) bit is set, else the source itself (heard direct) |
| `dti` | the information field's first byte, when there is one |
| `chan` | the AGW header's radio port byte |

`level` and `error` are left absent (`-1`): this path carries no Dire
Wolf audio level or decode-error bits. The position, symbol, comment,
system and status fields stay unset — nothing here decodes them (§ The
frame decoders says why that is a later slice, not a bug). § Slice 4,
below, is that later slice for the tocall, digipeater path, igate,
weather and message fields.

**`--aprs-agw` needs `--aprs`** (owner ruling 2026-11-30: the socket
supplements the log, never replaces it) **and `--allow-active`** (it
dials out and writes one 36-byte registration frame, src/observe.h's
one active behaviour this daemon has) — **refused under `--strict`**,
through the same mutual refusal `sloth`'s own `--strict --allow-active`
is (`src/observe.c`). `[HOST[:PORT]]` is parsed by `aprs_agw_spec_parse()`
(`src/aprs.c`); loopback-and-numeric is `aprs_agw_reader_init()`'s to
check, as above, checked again before every connect.

Tests: `tests/test_aprs_agw_source.c`, a loopback listener as
`tests/test_aprs_agw_reader.c`'s, driven through
`aprs_agw_source_step_once()` (the tests' seam, no thread) rather than
the reader's own fd, which is private to this file now. Seen red with
the callback dropping the frame instead of calling
`aprs_feed_packet()`.

## Slice 4: tocall, path, igate, weather, message (#254)

`on_frame()` (`src/capture/aprs_agw_source.c`) decodes three more
things out of the UI frame's information field that § The agw:// source
left unset, each with the pure decoder § The frame decoders already
built and tested, plus the AX.25 header's own destination address and
full digipeater path:

| Field | From | Stored as |
|---|---|---|
| `tocall` | the AX.25 destination address | `aprs_packet_t.tocall`, packet-only |
| `path` | every digipeater address, source order, `*` on one whose H bit says it has repeated the frame | `aprs_packet_t.path`, e.g. `"WIDE1-1*,WIDE2-1"`; packet-only |
| `is_igate` | `aprs_info_third_party()` succeeds (APRS101 ch.17: a third-party header is the only over-the-air evidence that the *sender* is gating RF) | the packet's own flag, and sticky on the station like `heard_direct` |
| the `wx_*` fields | `aprs_info_weather_decode()` succeeds (APRS101 ch.12, positionless report only) | `aprs_packet_t.wx_has` (the `APRS_WX_*` bitmask) plus one field per bit; packet-only, never mirrored onto the station |
| `msg_kind`, `msg_addressee` | `aprs_info_message_decode()` succeeds (APRS101 ch.14) | the packet's own fields, and a running count (`messages`) on the station |

**Never the message text or id.** Owner ruling, 2026-11-30: messages
are addressee and counts only. `aprs_msg_t.text` and `.id` are decoded
(§ The frame decoders) and then simply never copied onto
`aprs_packet_t` — there is no field to put them in, so the guarantee is
the struct layout, not a redaction step that could be skipped.

**`tocall` and `path` are packet-only.** A station's tocall and route
vary packet to packet (a different path home is still the same
station), so neither is mirrored onto `aprs_station_t`, unlike the
sticky `is_igate` or the position/symbol/comment fields § The table
already mirrors.

**The CSV (`--aprs`) path never sets any of these.** Dire Wolf's `-L`
log has no destination address, no path past one hop, and the comment
field carries a weather or message body unparsed, not decoded —
`aprs_line_parse()` leaves every slice-4 field at its `memset` zero on
every line it parses, same as it always has. JSONL and `--db` both omit
or default a field at its zero exactly as any other absent field
already is (`has_pos`, `has_speed`, …).

Tests: `tests/test_aprs_agw_source.c` (`test_tocall_and_path_are_stored`,
`test_third_party_header_sets_igate`,
`test_weather_report_fields_are_stored`,
`test_message_sets_kind_and_addressee_never_text`), each seen red with
its `on_frame()` call removed; `tests/test_aprs.c`
(`test_jsonl_agw_fields`); `tests/test_db.c`
(`test_aprs_tables_written_v24_fields`, the v23 → v24 migration pair).

## Pending

A TUI view; objects and items as rows of their own.

## Related pages

- [[non-ip-sensors]] — the family roadmap and the seven questions.
- [[adsb]] — the ADS-B family, built the same way.
- [[jsonl-schema]] — `aprs_packet`, `aprs_station`, `sensor_health`'s `aprs_*`.
- [[sqlite-schema]] — `aprs_stations`, `aprs_packets` (v13; v24).
- [[cli-reference]] — `--aprs`, `--aprs-freq`, `--aprs-silent-hours`.
- [[gnss]] — the position the region is derived from.
- [[slothweb]] — the APRS tab.
