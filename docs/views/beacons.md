# Beacons  `[b]`

Passive 802.11 beacon sniffer — the APs visible to a monitor-mode iface.

## Protocol

APs send beacon frames periodically (typically every 100 ms) to
advertise their SSID, BSSID, supported rates, security, and other
parameters. The frames are unencrypted (the SSID could be "hidden" /
"cloaked" but that's mostly cosmetic — any associated client reveals
it via probe responses).

## What sloth captures

Per AP: SSID, BSSID (6-byte MAC), signal (dBm), channel, encryption
(`OPEN` / `WEP` / `WPA` / `WPA2` / `WPA3`), beacon interval (ms),
last-seen, frame count.

**Encryption label (#128).** `WPA3` means the RSN element offers an
SAE-family AKM: SAE (8), FT-SAE (9), SAE-EXT-KEY (24) or
FT-SAE-EXT-KEY (25) — one predicate, `RSN_AKM_FAMILY_SAE`, shared with
the `akm_bits` bitmap and the `AKM` column. Before #128 the label tested
only 8 and 9, so a BSS offering SAE-EXT-KEY alone (WPA3 R3, the AKM
Wi-Fi 7 uses) read `WPA2` while its `AKM` column said `SAE-EXT-KEY`.
Rules that rank on the label (`WPA_DOWNGRADE`, the evil-twin
comparison) now rank such a BSS as WPA3. `WPA2` is any other RSN
element, including one with an undefined Version, which is decoded no
further. The RSN element is parsed by `src/rsn_ie.c`, once, for the
beacon path, the managed-mode scan path and the Multi-Link per-STA
profile reader alike; a Pairwise/AKM/PMKID count that overruns the
element keeps the suites that fit and counts in `fuzz_truncated_rsn`.

When the AP advertises a **QBSS Load** element (802.11e, tag 11), sloth
also records its self-reported occupancy: associated **station count**
and **channel utilisation** (0–255, a fraction of 255 — e.g. 128 ≈ 50 %
busy). This is a free congestion signal — no airtime maths, just what
the AP itself is broadcasting — and appears as `qbss_stations` /
`qbss_chan_util` in the `beacon` JSONL record (omitted when the IE is
absent, so consumers can tell "no data" from a genuine zero).

**FCS-clean since #178.** A beacon radiotap marked FCS-failed is no
longer handed to `beacon_parse_frame()` — a bit error in a weak frame
could otherwise read as a plausible SSID and be recorded as a name the
AP actually sent. Before this fix a BSSID could accumulate several
short, mostly non-printable "SSIDs" over time, heaviest on the weakest
signal, each with the same `last_seen` — the signature of bit errors,
not of an AP changing its name. Those rows are not deleted retroactively;
a sloth.db from before this version may still show them.

## WPS vendor-string leakage (#77)

When the AP's WPS IE carries the optional Manufacturer / Model Name /
Model Number / Serial Number attributes (WFA WPS 2.0 §12, IDs
`0x1021`/`0x1023`/`0x1024`/`0x1042`), the detail screen shows a `WPS ID:`
line beneath the `WPS:` state, e.g. `WPS ID: Realtek / RTL8196E (v1.2)
SN:1234567890`. Many SOHO routers and default hostapd/OpenWrt builds
broadcast these in plaintext on every beacon.

This is a passive fingerprinting/TSCM signal, not an attack detector: it
names what the AP says about itself, the same way `Vendor:` does from
the OUI. It needs no attribution to a specific tool to be useful — an
operator doing a sweep can search a site for a serial number, or notice
that a "different" SSID shares a model/serial with an AP they already
know. No signature table, no verdict, nothing unverified: the values
are what the AP said about itself, not an inference drawn from them.
Absent when the WPS IE carries none of these attributes (the common
case) or `WPS:` is `-`.

One transformation is applied on the way in: the four strings are
filtered to printable ASCII (`0x20`..`0x7e`) at the parse boundary, and
bytes outside that range are dropped while the rest of the string is
kept. WFA WPS 2.0 §12 defines all four attributes as ASCII strings, so
nothing conforming is lost — but every byte is chosen by whoever is
transmitting, and in the builds without ncurses (`WITH_NCURSES=0`,
`make embedded`) this line is written with a bare `printf`, where a
control byte would be an escape sequence against the operator's
terminal rather than a glyph. The displayed and logged value can
therefore be shorter than what was on the air, which matters if you are
matching a serial number across two sweeps; a present attribute with no
printable byte reads as absent.

Additive JSONL fields on the `beacon` record: `wps_manufacturer`,
`wps_model_name`, `wps_model_number`, `wps_serial` (all `""` when
absent, and all printable ASCII per the filtering above). Not persisted
to `--db` — like `#60f`'s `phy_confirmed` column,
a new field on an existing SQLite table needs a schema version bump that
invalidates every prior database file, and that cost isn't worth paying
for a display/forensic nuance already visible in the JSONL log.

## WPS Config Methods / Device Password ID — PBC session (#82)

The WPS IE's Config Methods bitmap and Device Password ID attributes
(WFA WPS 2.0 §12, IDs `0x1008`/`0x1012`) are present on nearly every
hostapd-class beacon, not just during an active pairing session: at
rest, Device Password ID reads `0x0000` (Default/PIN); while the AP is
in an active WPS **Push-Button Configuration** session, it changes to
`0x0004`. That transition is the useful part — it names a real,
unauthenticated, physical-proximity pairing window that any device in
range can join, open right now rather than a standing posture.

The detail screen shows `[PBC ACTIVE — open pairing window]` on the
`WPS:` line while the most recent beacon still carries `0x0004`. Unlike
the vendor-string attributes above, this is **not sticky**: it tracks
the live state of the beacon and clears the moment the AP stops
advertising it, the same way `pending_csa_channel` clears when a
Channel Switch Announcement stops repeating. A latched indicator that
never turns off after one real pairing window would be worse than no
indicator. `wifi_assess()` raises a separate HIGH "WPS PBC session
active" finding distinct from the general MED "WPS enabled" line.

Additive JSONL fields on the `beacon` record: `wps_config_methods`
(raw bitmap) and `wps_device_pwd_id` (raw value; `0x0004` = PBC). Both
`0` means "not observed" — a beacon that omits the attribute and one
that sends the literal idle/Default value are indistinguishable, and
read the same way: no active exposure evidenced. Not persisted to
`--db`, same reasoning as the vendor strings above.

The lockout-cycling and PBC thresholds this section once listed as
"left open for want of a citable basis" shipped in `d652502`, on the
owner's written decision of 2026-09-30 and against
`research/cert/vu-723755.md`: `WPS_LOCKOUT_CYCLING`, `WPS_PIN_BRUTE`
and `WPS_PBC_RACE` all fire today, and since 2026-10-20 so do
`WPS_PIXIE_PROBE` and `WPS_PIXIE_LIKELY_SUCCESS` (Bongard 2014). The
weak-RNG vendor watchlist is struck, not open: its only candidate
source names no on-air identifier for any flawed generator, so no row
has a primary source (#145 ruling 2; reasoning in
`research/papers/bongard-pixie-dust-2014.md`).

**Probe responses.** The WSC element of a probe response is now walked
by the same parser as a beacon's (`beacon_note_probe_resp_ies()`), and
merged into the beaconing AP's entry: WPS State, AP Setup Locked (as a
lock transition, through the same ring), the all-zero UUID-E flag and
the Manufacturer / Model / Serial strings that many APs put only in
probe responses. Config Methods and Device Password ID stay
beacon-owned, so a unicast reply between beacons cannot open or close
the live PBC window `WPS_PBC_RACE` reads, and a probe response from a
BSSID with no beacon on file is ignored. The detail screen says how
many probe responses contributed.

## WPS lockout sawtooth (#82)

A WPS PIN brute force against a router that implements lockout leaves a
sawtooth on the air: the AP sets AP Setup Locked (WPS IE attribute
`0x1057`), releases it when its timer expires, and locks again on the
next run of attempts. `beacon_ap_t` keeps the last `WPS_LOCK_RING` (8)
transitions between **known** lock states with the timestamp each was
observed, plus lifetime transition and completed locked→unlocked cycle
counts. A beacon that merely omits the attribute records nothing —
unknown is not a state, so the retained transitions strictly alternate.

`WPS_LOCKOUT_CYCLING` reads that ring and fires at the configured
number of completed cycles inside one hour. The **WPS ACTIVITY** block
on the detail screen renders the same evidence, through the same
function (`wps_lock_cycles_in_window()`), so the number in the alert
and the number on screen cannot drift apart:

```
 ── WPS ACTIVITY ──
  Lock cycles: 6 lifetime   last 1h: 4/2  (WPS_LOCKOUT_CYCLING threshold)
  (4 earlier transitions aged out of the 8-slot ring)
      14m ago  unlocked
      12m ago  LOCKED
       9m ago  unlocked
       7m ago  LOCKED
       4m ago  unlocked
       2m ago  LOCKED
      44s ago  unlocked
      18s ago  LOCKED
```

The window figure is **4**, not 3, and the arithmetic is worth stating
because it is easy to miscount from the timeline above:
`wps_lock_cycles_in_window()` counts every `-> unlocked` transition in
the ring inside the window, not every locked->unlocked *pair*. The
`14m ago unlocked` row counts even though the `LOCKED` that preceded it
has aged out of the 8-slot ring — which is correct, since the AP really
did unlock then, and the pair is only invisible, not absent. A reader
pairing rows by eye gets 3; the code gets 4.


The windowed count is heat-coloured only at or above the rule's floor,
so the colour means "this is what fired" rather than "this AP uses
WPS". The timeline runs oldest first — the sawtooth is a sequence, and
reading it in ring-slot order after a wrap would hand back a newer
transition before an older one. The "aged out" figure comes from the
ring's capacity, not from how many rows were rendered: a terminal too
short to show eight rows must not report the rows it skipped as
evidence sloth lost.

The block appears whenever there is history, even if the AP has since
stopped advertising the WPS IE at all. An AP that drops the IE
mid-attack must not erase what was already observed from the screen.

**What's normal:** no block at all on an AP without WPS; `0 lifetime`
and the "never changes state" line on a WPS AP that has only ever been
heard in one state. An AP that locked once and stayed locked shows one
`LOCKED` row, zero cycles, and no alert — that is a configured posture.

**What's suspicious:** two or more completed cycles in an hour on a
network you own. Benign explanations exist (a guest fat-fingering the
PIN twice in an afternoon; firmware that locks on any failure and
releases in seconds), which is why the rule's threshold is a floor and
the raw timeline is on screen for the operator to judge.

## WPS registration sessions — Pixie Dust (#82)

`WPS_PIN_BRUTE`, `WPS_PBC_RACE`, `WPS_PIXIE_PROBE` and
`WPS_PIXIE_LIKELY_SUCCESS` all read the EAP-WSC session table in
`src/wps_track.c` (one entry per BSSID/station pair). The **WPS
SESSIONS** block on the detail screen is that table for the selected
AP, read through `wps_track_for_bssid()` — a copy taken under the
table's lock, newest activity first:

```
 ── WPS SESSIONS (2) ──
  WSC element also read from 3 probe responses
  02:be:ef:00:00:02  state done  msgs 12345678  cycles 0  last 14s ago
    reached the credentials (M7/M8/Done) 16s ago
    (1 earlier frame not shown)
      22s ago  MSG M2
      21s ago  MSG M3
      ...
      14s ago  Done
  02:be:ef:00:00:01  state M3  msgs 123.....  cycles 0  last 2h ago
    stopped after M3, no M4: quiet 7199s/60s  (Pixie-Dust shape, WPS_PIXIE_PROBE)
       2h ago  MSG M1
       2h ago  MSG M2
       2h ago  MSG M3
```

The `msgs` strip is the session's lifetime M1..M8 union, so a run that
never got past M3 reads as a gap at position 4. The "stopped after M3"
line is `wps_track_m3_abandon()` — the same function both Pixie rules
call — with the live silence against `wps.pixie_silence_s`, heat-coloured
only at or above it. The timeline is the last eight EAP-WSC frames
(op-code, and the Message Type for MSG frames), oldest first; older
frames are counted, not dropped silently. At most four sessions are
listed and the rest counted, so a station spraying sessions cannot push
the rest of the screen off the terminal.

The block appears when the AP advertises WPS or any session exists for
it — an EAP-WSC exchange is evidence of WPS whatever the latest beacon
said.

**What's normal:** no block on an AP without WPS; `(no EAP-WSC
registration heard for this AP)` on most WPS APs; an occasional full
`12345678` run marked "reached the credentials" when a device is
enrolled.

**What's suspicious:** a `123.....` run quiet past the threshold
(`WPS_PIXIE_PROBE`), and worse, a completed run after one
(`WPS_PIXIE_LIKELY_SUCCESS`) — on your own network, rotate the PSK and
turn WPS off. A channel-hopping receiver that left after M3 of a real
enrolment produces the same picture, which is why the rows are on
screen for the operator to judge rather than summarised away.

## IE-ordering fingerprint (#77)

Every beacon's element list is hashed by *identity and order*: the
Element ID of each element, plus the extension ID for tag 255 and the
OUI + OUI type for tag 221, FNV-1a in the order they appear. Element
bodies are not hashed, so renaming the SSID or moving channel leaves it
unchanged; `vendor_ies_hash` already covers vendor-IE bodies.

IEEE 802.11-2020 §9.3.3.2 (Table 9-34) fixes the beacon element order,
but which optional elements a stack emits — and how faithfully it
follows that order — is a property of the software building the frame
(hostapd, a vendor SDK, ESP-IDF, a beacon-spam loop). Element presence
and order as a device fingerprint is the technique of Vanhoef et al.,
*Why MAC Address Randomization is not Enough* (AsiaCCS 2016), applied
there to probe requests; this is the AP-side analogue.

- **Transient elements are skipped**: Channel Switch (37), Quiet (40),
  Extended Channel Switch (60), Channel Switch Wrapper (196) and Quiet
  Channel (198) announce an event for a few beacons on an unchanged AP.
  Hashing them would make every DFS move look like a new stack.
- **A frame that overruns contributes nothing**: a truncated element
  list is a prefix, and its hash would name a stack that does not exist.
  `0` means not decoded; a later `0` never overwrites a real value.
- **The FCS trailer is not an element** (#122, pinned by #123): on a
  driver that delivers the FCS (radiotap FLAGS `0x10` — ath9k, rt2800
  in monitor mode) the last four octets used to be walked as one more
  element, which overran on almost every beacon. That raised
  `fuzz_ie_overruns` on healthy air — `MGMT_FUZZ`'s input — and, by the
  rule above, suppressed `ie_order_hash`. Both entry points now strip
  the trailer before parsing; on those drivers the counter stays at 0
  and the order hash is populated.
- **Latest non-zero wins** per BSSID, same as `vendor_ies_hash`.

This is an observable, not a verdict. There is no table of known stack
hashes behind it — those are empirical facts about firmware that need a
capture to establish (see [`tool-fingerprints.md`](../wiki/tool-fingerprints.md)).
What it supports today is comparison: two BSSIDs claiming different
vendors but emitting the same element order, or a known AP whose order
changes mid-session.

Additive JSONL fields on the `beacon` record: `ie_order_hash`,
`ie_order_count` (elements that entered the hash). Monitor-mode only
and not persisted to `--db`, the same placement as `vendor_ies_hash`.
The detail screen shows it under `STACK MEASUREMENTS` (see below).

## Beacon TBTT jitter (#77)

How tightly an AP holds its own beacon schedule, measured on the AP's
clock rather than on ours.

Per IEEE 802.11-2020 §11.1.3 an AP schedules beacons at TBTTs that are
exact multiples of its Beacon Interval (in TU, §9.4.1.3; 1 TU = 1024
µs), and sets the beacon body's Timestamp field to its own TSF timer
value at transmission (frame body order 1, §9.3.3.2; field §9.4.1.10).
So for two beacons from one BSSID, the residual between the observed
TSF delta and the nearest whole multiple of the beacon interval is the
AP's medium-access deferral — how long it had to wait for a clear
medium past its scheduled TBTT.

Measuring from the transmitter's timestamp rather than from our
receive time is the whole point: the figure survives a receiver with no
radiotap TSFT, a hopping radio that hears the BSSID in bursts, and
dropped frames. A receive-clock jitter measure survives none of those.

- **First beacon from a BSSID** establishes the baseline and is not a
  sample; a residual needs two timestamps.
- **A delta that is an exact multiple** of the interval is a real
  sample with residual 0, not a frame to skip. A well-behaved AP on an
  idle channel genuinely does read 0.
- **Two frames landing on the same TBTT** (a retransmission, the same
  beacon captured twice) mean no interval elapsed — no sample, and the
  baseline is not moved by the duplicate.
- **No beacon interval** (absent or 0) means nothing to normalise
  against, so no sample.
- **The baseline is discarded** when the TSF runs backwards, when the
  AP changes its Beacon Interval, or when the delta implies an absence
  longer than `BEACON_AGE_SECS` (300 s). All three say the timer
  changed rather than the schedule — an AP reboot, or another radio
  adopting the BSSID — and samples taken against the old timer describe
  a different clock. `tbtt_jitter_resets` counts these; it is itself a
  signal, since a BSSID whose TSF keeps restarting is not one AP.
- **The accumulator decays** rather than saturating: at 1024 samples
  the count and both sums halve, which leaves the mean and mean-square
  intact while bounding the sums, so a long-lived AP reports a rolling
  figure instead of freezing on its first 1024 beacons.

The published quantity is the standard deviation. The mean residual is
offset by the unknown deferral of whichever beacon happened to
establish the baseline, so it is diagnostic only — the offset cancels
in the stddev, which is what makes the stddev meaningful at all.

**No threshold ships with this.** The issue quotes "real APs hold ±2
TU, Marauder-class firmware jitters 8-40 TU"; no source for those
numbers could be verified here, and `agents/AGENTS.md` requires a
detector to cite what it detects from. The measurement is
spec-grounded, the attribution is not, so only the measurement lands —
no alert rule, no list-view column, no signature table. What it supports today
is comparison: an AP whose jitter changes mid-session, or a BSSID whose
scheduling discipline does not match the gear it claims to be.

Additive JSONL fields on the `beacon` record: `tbtt_jitter_us`
(stddev in µs, 0 when fewer than 2 samples), `tbtt_jitter_samples`,
`tbtt_jitter_resets`. The sample count is what keeps a `0` stddev from
reading as "perfectly scheduled" when it really means "not enough
beacons yet". Monitor-mode only — the managed-mode nl80211 path is
handed an IE blob with no frame and so has no timestamp — and not
persisted to `--db` for the same reason as the WPS strings above: a
new column bumps the schema and invalidates every prior database file.

### On the detail screen

Both measurements render on the `[b]` detail screen (Enter on a row),
in a `STACK MEASUREMENTS` block below `CAPTURED HANDSHAKES`. The screen
does not scroll, so the block is drawn only when it and the back hint
both fit; otherwise it is dropped and the hint gains `(taller terminal
shows stack measurements)`. Neither field ever prints a bare `0`,
because a zero means something different for each:

```
 ── STACK MEASUREMENTS (no threshold until a capture backs one) ──
  IE order:    0x1a2b3c4d  (14 elements; JSONL ie_order_hash 439041101)
  TBTT jitter: 312 us stddev over 48 samples
  TBTT basis:  2 baseline resets (TSF back / BI change / gap)
```

- `ie_order_hash` `0` renders as `not decoded (no elements, or the
  frame overran)`. The decimal form beside the hex is the value the
  JSONL record carries, so the screen and a log can be matched.
- With fewer than `TBTT_JITTER_MIN_SAMPLES` (2) residuals the jitter
  renders as `not measured (n/2 samples; monitor mode only, needs
  consecutive beacons)`. The first beacon only sets the baseline, so an
  AP heard once reads `0/2`. With two or more residuals, `0 us` is
  printed and is a real reading.
- The reset clause appears only when `tbtt_jitter_resets` is non-zero,
  and is labelled `baseline reset(s) (TSF back / BI change / gap)`
  because it counts all three causes, not only a TSF restart.

The block draws no verdict and no colour heat. The capture-gated
follow-up (known-stack hash table, jitter threshold, verdict layer) is
written up in
[`attack-hardware-fingerprints.md`](../wiki/attack-hardware-fingerprints.md).

## Beacon Protection (BIGTK/MME) state (#300)

A one-line surface, on the `[b]` detail screen right below `MFP`, over
state `src/beacon_snoop.c` already learns per BSSID from the beacon's
own cleartext Extended Capabilities bit 84 ("Beacon Protection
Enabled", IEEE 802.11-2020 Table 9-153) and Management MIC Element
(§9.4.2.90: Key ID, BIPN, MIC — must be the frame's last element):

```
  MFP:         REQUIRED
  Beacon prot: PROTECTED  (BIGTK/MME, MIC-16)
```

Three states, no colour heat — a capability, not a finding:

- `off` — the BSSID has never shown a qualifying beacon (bit 84 set,
  with a valid, last-element MME).
- `capable  (N/M consecutive beacons)` — the latest beacon has bit 84
  set, but the BSSID has not yet reached `bp.consec_mme` (default 5)
  consecutive qualifying beacons. One non-qualifying beacon resets `N`
  to 0.
- `PROTECTED  (BIGTK/MME, MIC-8|16)` — reached the threshold. **Sticky**:
  once a BSSID reaches `PROTECTED` it is never demoted back to `off` or
  `capable` by this line, even if a later beacon drops the bit or the
  MME — demoting here would erase the very baseline a stripped beacon is
  compared with. `- not in its beacons now` follows when the protection
  was lost (no protected beacon for 10 s).

Three rules read the state (`docs/views/alerts.md`): `BCN_PROT_FORGED`,
`BCN_PROT_REPLAY` and `BCN_PROT_DOWNGRADE`. `src/bcn_prot.h` says how an
odd beacon is judged without the key. The list shows the state in the
[`BP` column](#the-bp-column), the `beacon` JSONL record carries it as `bp`,
and the [exposure report](../wiki/exposure-report.md) counts the access
points of your own networks without it. An event record and the SQLite
columns are not built (#300).

## Regulatory claims — `REG` column and `REGULATORY` block (#101)

What the AP *claims* about its regulatory envelope: the Country (tag 7),
Power Constraint (32) and TPC Report (35) elements of IEEE 802.11-2020
§9.4.2.8/13/16, and on 6 GHz the HE 6 GHz Operation Information's
Regulatory Info subfield (802.11ax-2021 §9.4.2.249) and the Transmit
Power Envelope (tag 195, §9.4.2.161). Retained per BSSID and sticky: a
beacon that omits an element keeps the last one heard. Nothing here is
a verdict on legality — that needs the regulatory table, a separate
slice.

The list's `REG` column is the compact form. Every other column is
fixed, so `REG` takes what is left of the terminal (4 to 28 cells) and
adds tokens in priority order while they fit. Below 136 columns there is
not room for its 4-cell floor and it is not drawn at all, rather than
wrapping rows that fit without it; the detail screen carries every
claim in full at any width.

| Token | Meaning |
|---|---|
| `US`, `US/I`, `US/O`, `US/X`, `US/T`, `US/?` | Country code and environment: any, indoor, outdoor, non-country entity, Annex E table number, undefined octet. Bytes outside `[A-Za-z0-9]` print as `?` |
| `--` | regulatory elements arrived, but no Country element |
| `MAL` | some regulatory element from this BSSID was malformed (heat-coloured — the one token that is itself a signal) |
| `6G:IN` / `6G:SP` / `6G:Rn` | 6 GHz Regulatory Info: Indoor AP, Standard Power AP, reserved value n |
| `TPCn` | TPC Report transmit power, dBm |
| `PCn` | Power Constraint, dB |
| `TPEn` | n Transmit Power Envelope entries |
| `-` | nothing regulatory ever parsed |

The detail screen (Enter) adds a `REGULATORY` block below `CAPTURED
HANDSHAKES`, drawn only for an AP that sent a regulatory element and
only when it and the back hint fit (the screen does not scroll):

```
 ── REGULATORY (claimed by the AP; observation, not an alert) ──
  Country:     US  indoor (0x49), 1 triplet
  Power:       no Power Constraint   TPC Report 0 dBm
  6 GHz info:  Regulatory Info 0 (Indoor AP)
  TPE:         reg_client_eirp_psd -1.0 dBm/MHz
  Power delta: heard -20 dBm vs TPC Report 0.0 dBm: apparent loss 20.0 dB
               26.7 dB stronger than the claim allows at 1 m (FSPL 1 m @ 5180 MHz: 46.7 dB)
  Assumes free-space loss and 0 dBi antennas; distance unknown, so never an alert.
```

**The power delta is an observation, not an alert** (owner ruling,
plan #145). It compares the most recent signal reading with the power
the AP claims — the TPC Report first, because §9.4.2.16 makes that the
power the frame was sent at; else the default-category local EIRP TPE,
which is only a ceiling. Apparent loss is claim minus reading; free-
space loss at 1 m is `20 log10(f_MHz) - 27.55`. A positive excess means
the AP was heard stronger than a transmitter at the claimed power
could produce at a metre in free space. That needs antenna gain, the
sensor within a metre, or a claim that is not true — and the sensor
cannot tell which, because it knows neither the distance nor the
antennas. Only an excess above 10 dB (`REG_OBS_EXCESS_MARGIN_DB`) is
highlighted as "stronger than the claim allows": §9.4.2.16 allows the
TPC Report value a ±5 dB tolerance, and an adapter's few dBi of receive
gain and its RSSI calibration move the reading by the rest. A smaller
positive excess is printed uncoloured, as "n dB over the 1 m figure,
within the 10 dB margin". A regulatory-client or PSD envelope is never used as the
claim: it bounds the clients, or a per-MHz density, not the AP's own
power.

The TPE row lists each entry's first value (20 MHz for EIRP, the first
subchannel for PSD) while it fits the terminal and ends with `+n more`;
every value is in the `wifi_regulatory` JSONL record
([jsonl-schema](../wiki/jsonl-schema.md)).


## View

```
 SSID                    BSSID               Sig   Ch  Enc    Pairwise   posture   AKM         BP    WPS  Vendor     PHY       REG             Last
 home_5g                 c8:0a:a9:1b:2c:3d   -42   36  WPA3   CCMP       REQ       SAE         on    -    Apple      Wi-Fi 6   US/I TPC17 PC3  2s
 corp-wifi               00:11:22:33:44:55   -55    6  WPA3   CCMP       WPA2+3    SAE,PSK     off   -    Cisco      Wi-Fi 6   US              1s
 legacy-net              de:ad:be:ef:00:01   -60   11  WPA2   CCMP       WPA1+RSN  PSK         off   ON   ?          Wi-Fi 4   -               4s
 (hidden)                d8:5d:4c:5e:6f:70   -71    6  WPA2   CCMP       cap       PSK         cap   -    ?          Wi-Fi 5   -               9s
```

Below the full width, rows are cut at the screen edge rather than wrapped (#150): at the 100-column minimum the table ends after `AKM`, so BP, WPS, Vendor, PHY, REG and Last are not shown. A cut row ends with `›`; widen the terminal, or open the detail screen, for the hidden columns.

SSID names are coloured via the same hash-palette as Probe — same SSID
gets the same colour wherever it appears.

### The `BP` column

Beacon protection (#300), the state the detail screen gives in full:

| Shown | Meaning |
|---|---|
| `on` | protected: `bp.consec_mme` protected beacons in a row were heard |
| `lost` | was protected, and its beacons are not now (heat-coloured) |
| `mme` | protected beacons heard, too few in a row to say `on` |
| `cap` | announced in the beacon, but no protected beacon heard |
| `off` | not announced; most access points |

### The `posture` column

This column used to show MFP alone (`REQ` / `cap` / `-`). It still does
when the AP's posture is clean — but when the AP advertises a **weaker
lane beside its primary one** the column names that instead, heat-
coloured, because that is the finding (#62):

| Shown | Meaning |
|---|---|
| `WPA1+RSN` | a legacy WPA1 IE beside the RSN IE — TKIP still on offer |
| `WPA2+3` | PSK and SAE both in the AKM list — WPA3 transition mode |
| `OWE-tr` | an OWE BSS with a paired open companion BSS |
| `MFP-opt` | SAE with MFP capable-but-not-required — the Dragonblood primitive |
| `REQ` / `cap` / `-` | no downgrade lane; the MFP state as before |

Worst-first when several apply — the column has room for one, and an AP
still offering TKIP is a bigger problem than one whose MFP is merely
optional. The `[v]` Alerts view carries one `WPA_DOWNGRADE` alert per
lane, so nothing is lost by the column showing only the worst.

**None of these is an attack.** Each is a configuration the AP is
broadcasting about itself, and each is the prerequisite an attacker
needs: CVE-2023-52424 (SSID Confusion) and the Dragonblood family both
depend on the AP having offered the weak lane in the first place.

## What's normal

- Stable neighbour APs with consistent signal +/- a few dB.
- Beacon interval of 100 ms (= 102.4 ms, the standard).
- WPA2 / WPA3 encryption.

## Channel width (#66)

The `Ch` column shows the primary channel and the **operating width**:
`36/80` is a very different amount of spectrum from `36`. `80+`
means 80+80 MHz non-contiguous.

Until the operation IEs were decoded sloth treated every AP as 20 MHz,
which makes any airtime or occupancy answer wrong by up to a factor of
sixteen. Width comes from HT Operation (tag 61), VHT Operation (tag
192), HE Operation (255 ext 36) and EHT Operation (255 ext 106) — the
*operation* IEs, which say what the BSS is doing, as opposed to the
*capability* IEs, which say what the radio could do.

Two distinctions the parser is careful about, because both are easy to
get wrong in the direction that overstates:

- **40 MHz needs both** the HT width bit *and* a non-zero secondary
  channel offset. The width bit alone means "may use more than 20".
- **160 MHz and 80+80 are different.** Two 80 MHz segments whose centres
  are 8 apart are one contiguous 160; further apart is genuinely
  non-contiguous. Reporting the second as the first overstates
  contiguous spectrum by a factor of two.

A blank width means no operation IE was decoded — which is not the same
as 20 MHz, and the JSONL `operating_width` is `0` rather than `20` for
exactly that reason.

### The durable 6 GHz channel fix

The beacon channel used to come from the DS Parameter Set (tag 3),
which **much 6 GHz and HE gear omits entirely**. HE Operation's 6 GHz
Operation Info carries the authoritative primary channel, and it now
wins when both are present. The JSONL record carries `channel_source`
so a wrong channel is attributable rather than mysterious.

That same field is what makes the AP detail panel's `(5 GHz)` /
`(6 GHz)` label correct rather than a guess (#91): 5 GHz and 6 GHz
channel numbers overlap (37, 149, …), so the number by itself cannot
say which band. `ap_band_label()` treats `channel_source ==
CH_SRC_HE_6GHZ` as decisive — that subfield only exists on a 6 GHz
BSS — and only falls back to the ordinary numeric range otherwise. The
`[m]` Channel view's `Band` column and the `channel_summary` JSONL
record's `band` field call the same function, so none of the three can
disagree about one AP's band.

## Pending channel switches (#63)

When an AP is announcing a **Channel Switch**, the `PHY` cell is
replaced by `CSA>N` — the channel it is moving to — heat-coloured while
the switch is in flight. It is transient and the more urgent fact; the
PHY tier will still be there after the AP has moved.

A legitimate switch is DFS doing its job: the AP heard radar, it has to
leave, and it tells its clients where it is going. The abuse cases are
in `ALERT_TYPE_CSA_ABUSE` — a forged transmitter, several distinct
targets in a minute, or a destination channel that happens to host a
known rogue. Clients honour CSA, which is what makes it a quieter
alternative to a deauth flood, and it works on firmware that ignores
deauth entirely.

## RRM surveys (#61)

A footer line appears when 802.11k **Beacon Requests** have been seen:

```
 RRM surveys: 7 targeted requests in the last 300s, 3 reported back
```

A Beacon Request asks a client to scan and report what it can hear —
BSSIDs, channels, RSSIs. The client obliges, because that is what
802.11k is for. It is also how an AP enumerates the airspace *through
someone else's radio*, from a position its own antenna cannot reach,
and the report that comes back is precisely the input needed to build a
convincing evil twin.

The distinction the footer draws is between **targeted** requests (which
name a specific SSID in a subelement) and broadcast ones (which do not).
Only the first is a signal. `ALERT_TYPE_RRM_SURVEY_ABUSE` fires when the
asker has been heard beaconing *something* but has never advertised the
SSID it is asking about — a legitimate AP asks about its own networks.

The "has been heard beaconing something" half is the `--hop` guard: on a
channel-hopping sensor the AP inventory is a sample, so a BSSID we have
never heard tells us nothing about what it does or does not advertise.

## What's suspicious

- **A heat-coloured `posture` cell.** See the table above. A migration
  window is a legitimate reason to run WPA3 transition mode; a posture
  that has been there for weeks is a compliance finding. sloth reports
  the live state — "this AP is *currently* offering a downgrade path" —
  and leaves the duration judgement to the operator, since the AP table
  does not persist across runs unless `--db` is on.

- **Twin SSID** with different BSSID and stronger signal than the real
  AP — classic [evil-twin
  attack](https://en.wikipedia.org/wiki/Evil_twin_(wireless_networks)).
  An attacker is impersonating a network the target trusts so they
  associate to it instead.
- **OPEN encryption on a network that should be secured** — see also
  [karma attack](https://en.wikipedia.org/wiki/MAC_filtering#KARMA).
- **WEP** still in use. WEP has been broken since 2001.
- **Excessive beacon interval drift** — usually noise but could
  indicate a rogue AP with cheap/buggy firmware.
- **Hundreds of APs appearing at once** — see
  [mdk3 beacon flood](https://github.com/aircrack-ng/mdk4). Used to
  hide a real attack in noise.
- **Sudden signal jump** (an existing SSID's signal goes from -80 to
  -40) — someone planted a copy of your network closer to the target.

## Distance estimate (2026-10-26)

The `Dist (est)` column, right of `Sig`, and the `dist` text on the
detail page's Signal line with its interval and power source. The
column is planned by width so AKM is never pushed off screen: the full
cell from 113 columns, the short `~27m↘` from 107, and none below - at
the 100-column minimum the estimate is on the detail page only. An **estimate from signal strength**: walls and reflections dominate,
and it is not a location. The median of the row's last 8 RSSI samples
goes through ITU-R P.1238's indoor log-distance model; the cell reads
`~27m bldg ↘` — metres, band (`imm` < 1 m, `near` 1–3, `room` 3–10,
`bldg` 10–30, `far` > 30) and trend (↘ approaching, → steady, ↗
leaving, blank until enough samples); `-` is no estimate (an RSSI of 0
is no sample, never 1 m). The typical indoor error is a factor of two,
five when a body or a wall is in the way. No alert rule reads it. Model,
sources and knobs: `docs/wiki/rf-distance.md`.

The AP's power is the one thing a beacon can state: a TPC Report
(`Ptx … tpc`) is used first, then the Country element's ceiling less
any Power Constraint (`ceiling` — an upper bound, so the distance is
one too and the band may read one farther), else an assumed 20 dBm. A
ceiling above 20 dBm is not used (US 2.4 GHz allows 30, which would
place every AP 2.3x too far), and none is used on 6 GHz, whose limit is
the Transmit Power Envelope's. `--my-bssid` with `--tune
rf.ref_dist_dm=N` calibrates the band from the operator's own AP at
N/10 m (`cal`).

## See also

- Parser: [`src/beacon_snoop.c`](../../src/beacon_snoop.c).
- Probe-side counterpart: [`probe.md`](probe.md).
- Deauth-flood prelude: [`deauth.md`](deauth.md) (attackers often
  knock clients off the real AP to force them onto the evil twin).
