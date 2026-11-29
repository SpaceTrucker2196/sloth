---
name: probe-features
description: The per-burst probe-request feature record (#229 slice A1) — element extractor, burst aggregator, keyed SSID digests, pair distances and the three cannot-link rules; built, tested and wired to nothing
type: reference
---

# Probe features

**Summary**: A probe request's element list says which model and OS build sent it. `src/probe_feature.c` turns the probe requests of one address into one record per burst, and compares two records as numbers. It is the first slice of #229 (grouping addresses that may be one radio across MAC rotation). **Nothing calls it.** There is no switch, no file, no log, no record in the JSONL or `sloth.db`, and neither daemon links a symbol of it. No address has been grouped by it and none can be.

**Sources**: `include/probe_feature.h`, `src/probe_feature.c`, `tests/test_probe_feature.c`, `tests/fuzz/fuzz_probe_feature.c`, `src/siphash.h`, `src/bytes.h`, `include/seqnum_track.h`, issue #229 (sections 5.1, 5.2, 7 and the owner rulings of 2026-11-25), IEEE 802.11-2020 clause 9.4.2, Wi-Fi Simple Configuration 2.0 section 12 (as cited by `src/eap_parse.h`).

**Last updated**: 2026-11-28 (new page; #229 phase 1, slice A1).

---

## Limits on use — read first

The limits of [[mac-randomisation]] apply here unchanged, and one more:

- A result is evidence that two addresses are a **possible same
  radio**. No other wording is used, in the code, in a record or in a
  view.
- Element content identifies a **model and OS build**, not one radio.
  Two phones of one model send the same elements. A distance of zero
  means "the same build", which a room of one popular phone satisfies
  many times over.
- **Every input is attacker-supplied.** A tool can copy another
  radio's elements to look like it, or change its own to look like
  two. No distance here may exonerate an address or suppress an alert.
- The record is about a **radio**, never a person (`MISSION.md` §2
  rule 6).

## What is built, and what is not

| | State |
|---|---|
| Element extractor, burst aggregator, pair distances, cannot-link rules | built, `src/probe_feature.c` |
| Unit tests, hand-built element lists, no capture | `tests/test_probe_feature.c` |
| Fuzz target | `tests/fuzz/fuzz_probe_feature.c` |
| A call from the capture path (`src/capture/probe.c`) | **not built** |
| `--probe-feature-log` or any other switch | **not built** |
| Any file, JSONL record, `sloth.db` table or contract change | **not built** |
| A score, a model, a grouping, a view column | **not built** (#229 phases 3 to 5) |

A test (`test_nothing_calls_the_module`) walks `src/` and `include/`
and fails if any file but the module's own two names it. The slice that
wires it removes that test on purpose.

**Held for the owner before the next slice** (the switch, the writer
and the call): the address form in the log (real or keyed digest),
whether any run outside a shielded bench is allowed before the legal
opinion the owner's ruling of 2026-11-25 requires, the log's retention
limit, and its line format. The code cannot tell a bench from the
field: a log switched on anywhere records every probing radio in
range.

## The four parts

All state is in structs the caller owns. No allocation, no globals, no
clock: time is the frame's capture timestamp in microseconds, because a
burst is 100 ms wide and `sloth_wall()` counts seconds.

| Function | Does |
|---|---|
| `pfeat_ie_extract()` | one probe request's element list to a `pfeat_ie_t`, and its SSID to a keyed digest |
| `pfeat_agg_init()`, `_observe()`, `_hop()`, `_flush()` | frames to bursts, keyed by (address, band) |
| `pfeat_pair()` | two bursts to distances; no score, no verdict |
| `pfeat_span_add()`, `pfeat_cannot_link()` | two addresses to three rule results, outside any score |

### The element record

Kept, in the order heard: every Element ID (for ID 255, the Element ID
Extension), and the body bits of Supported Rates (1), Extended
Supported Rates (50), HT Capabilities (45), VHT Capabilities (191), HE
Capabilities (255/35), EHT Capabilities (255/108), Extended
Capabilities (127) and up to eight Vendor Specific elements (221: OUI,
type, the first 32 body octets, and an unkeyed hash of the whole body
so that a difference past octet 32 is still seen).

**Masked**, each for a stated reason, and nothing else:

| Field | Source | Why |
|---|---|---|
| SSID body | IEEE 802.11-2020 9.4.2.2 | it is the network asked for, not the radio; see the digests below |
| DSSS Parameter Set, Current Channel | 9.4.2.4 | the channel the frame went out on: a new value for each channel of one scan |
| WPS Association State (0x1002), Configuration Error (0x1009), Device Password ID (0x1012) | WSC 2.0 section 12 | the state of a registration in progress, not the build |

**Not masked**: every other vendor body (Apple, Microsoft, Broadcom,
the Wi-Fi Alliance's P2P and the rest) and every capability element.
#229 asks for "known variable fields masked" and gives no list; none
was invented. A field in one of those that changes from scan to scan
reads as distance, and phase 3 has to measure that before any
threshold is set.

**The WPS text attributes are in the record.** Device Name,
Manufacturer and Model are part of the WPS body and are neither masked
nor digested, and a device name can name its owner. The record is
memory-only in this slice. Whatever writes it must decide that first.

**Rejected whole**, leaving a zeroed record: an element that overruns
the list; SSID over 32 octets; Supported Rates of 0 or more than 8;
DSSS Parameter Set not 1; HT Capabilities not 26; VHT Capabilities not
12; an empty Extended Rates or Extended Capabilities; Element ID 255
with no extension octet; a vendor element shorter than its OUI; a WPS
element whose attributes do not fill it exactly; a second copy of any
single-instance element. One bad element rejects the frame, because
nothing after a lying length can be trusted (`src/bytes.h`).

### Directed SSIDs

A directed probe's SSID is held only as a SipHash-2-4 digest under a
key the caller supplies for the run (`src/siphash.h`, the method #156
set for BLE). The record holds no SSID octets; a test scans the burst
record and the aggregator for any four consecutive octets of the SSID
it fed in. A digest means nothing under another key, so two runs, or
two sensors, cannot be joined on it. Inside one run it is a stable
value for one SSID, which is what makes set overlap possible and is
also why it is not anonymous.

The wildcard (zero-length) SSID is counted and not digested. A burst
keeps up to eight distinct digests and flags the ninth.

### Bursts

A burst is the frames of one address in one band inside 100 ms of its
first frame (`PFEAT_BURST_US`). The record keeps the first frame's
elements, whether a later frame's differed (`ie_varied`), up to 16
frames (offset, channel, interface, signal, sequence number), the
count of all frames, and the first and last sequence numbers.

A frame from the same address outside the window closes the burst. A
burst no later frame closes is closed only by `pfeat_agg_flush(now)`,
which the caller must run from its tick and once at shutdown with
`UINT64_MAX`.

`partial` says why a burst may be missing frames:

| Bit | Meaning |
|---|---|
| `PFEAT_PART_HOP_TAIL` | the receiver that heard it retuned (`pfeat_agg_hop()`) while its window was open |
| `PFEAT_PART_HOP_HEAD` | its first frame came within 100 ms of that receiver's retune: its start may be unheard |
| `PFEAT_PART_EVICTED` | 32 bursts were open and this was the oldest; closed early to make room |

A zeroed aggregator is **off**: `pfeat_agg_observe()` returns
`PFEAT_OFF` and parses, digests and stores nothing until
`pfeat_agg_init()` is called with a key. The call site a later slice
adds is in a file the test build leaves out, so this is where "off
builds no record" is tested.

### Pair distances

`pfeat_pair()` gives numbers, each group with a validity flag:

| Group | Valid when | Value |
|---|---|---|
| Element distance | both bursts are in **one band** | differing bits in the seven capability elements and in the vendor bodies, elements only one side has, whether the tag order differs, and a lower-bound flag when anything was truncated |
| Burst shape | both whole, two or more frames each | mean difference of the inter-frame gaps, difference in frame count |
| SSID digests | either has one, neither set truncated | digests in common, digests in union |
| Seam | the bursts do not overlap in time | the silence between them |
| Sequence step | with the seam | forward distance modulo 4096 |

**No comparison across bands.** A radio sends different elements on
2.4 and 5 GHz, so a cross-band element distance would measure the band.
The result there is "not compared", not zero.

The sequence step is a number and nothing more. Current iOS and
Android randomise the counter ([[mac-randomisation]] § What this
misses), so on a new phone it says nothing.

### The three cannot-link rules

Kept apart from the distances on purpose (#229 section 5.2): a rule is
not a feature that a later score may outvote. Each is its own 0/1
result and each alone forbids the link. A 0 means "this rule does not
forbid it", never "linked".

| Rule | Fires when |
|---|---|
| `interleaved` | the two addresses' spans overlap: one was heard between two frames of the other (#94's exclusivity rule) |
| `capability` | both bursts are in one band and do not advertise the same set of HT, VHT, HE and EHT capability elements |
| `no_seam` | there is no order in which one address stopped before the other started with at most 30 s between (`PFEAT_SEAM_MAX_US`, equal to #94's `SEQNUM_CORR_DT_MAX_S`) |

`capability_checked` is 0 when the capability rule could not be
evaluated (other bands, or elements that varied inside a burst). That
is not a pass. With an unset span, or a burst that is not of its
span's address, every rule reads 1: no evidence is cannot-link.

**Chosen in the build, not ruled by the owner:** the capability rule
compares which of the four PHY capability elements are present, not
their content. Bit-exact content as a hard rule would forbid a link
over any field that changes between scans, and no source read for #229
says which do. Content difference is in the distance instead.

## What this cannot do

- Tell two radios of one model apart. Nothing here uses signal level
  or co-presence, and #229 says that is where any real separation has
  to come from.
- See a burst whole on a hopping receiver. `partial` marks the cuts it
  knows of, from retunes the caller reports; a burst begun on a
  channel nobody was on is simply shorter.
- Say anything about parsers in the field. The tests are element lists
  built from the standard, not captures. No phone's probe request has
  been through this code.
- Give a false-pair rate. #229's gate 2 (below #94's 2.927 %) needs a
  score, which is phase 3.

## Related pages

- [[mac-randomisation]] — the sequence-number primitive, its limits on
  use, and the calibration figure #229's gate 2 is measured against.
- [[retention]] — the random-address purge that #229's grouping is
  named in.
- [[wifi-sigint]]
