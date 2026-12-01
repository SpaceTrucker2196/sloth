---
name: sweep-session
description: sloth --sweep LABEL --sweep-minutes N. A time-limited sweep of a room or site, every 2.4 and 5 GHz channel once for an equal time, and a report of every emitter heard against the label's accepted baseline, with what was not swept
type: reference
---

# Sweep session

**Summary**: `sloth --sweep LABEL --sweep-minutes N --hop [--sweep-dir DIR] [--sweep-group NAME]` runs the preflight, then visits every 20 MHz channel of 2.4 and 5 GHz (and of 6 GHz when a sensor radio can tune it) once, each for an equal share of N minutes, while the BLE source (if one is given) listens throughout. At the end it writes a report of every emitter heard (access points, Wi-Fi clients, BLE advertisers) as **new**, **known** or **missing** against the label's accepted baseline, unknown emitters first and strongest first, cameras, setup-mode devices and hidden-name access points in their own section, the coverage statement (what was swept, for how long, and what was not) and the limits of a sweep. It adds no detector: it packages the inventory sloth already keeps. Receive-only, like every other part of sloth (MISSION §2): only sloth's own monitor radio is retuned, and nothing is transmitted.

**Status**: #249, 2026-11-25 (the record since JSONL 2.16.0, its resolution counts since 2.18.0). Built in sloth: the flags, the in-process preflight, the sweep plan, the inventory, the comparison, the reports, the `sweep_report` record, the baseline file (snapshot v2) and `--sweep-group`, the directory shared with slothweb (owner ruling 2026-11-25, § 5). The Accept button is slothweb's (sloth-mesh, built 2026-12-01: `POST /api/sweep/accept`, behind its write-path ACL, refused to agents and under `--web-read-only`; off without its `--sweep-dir`). A fleet export withholds the `sweep:LABEL` session label. No PDF (no report export exists).

**Sources**: issue #249 (from #241 item 14) and its owner rulings of 2026-11-25; FM 2-0 (17 May 2004) 11-18, page 11-5 (technical surveillance countermeasures: keeping sensitive and restricted areas "clear of any adversary intelligence-placed active or passive electronic sensing, or eavesdropping or collection devices") and chapter 9, 9-4, page 9-2 (Unintentional Radiation Intelligence, a MASINT subdiscipline), both checked against the manual's text in the #249 review; IEEE 802.11-2020 §11.1.3.2 (dot11BeaconPeriod, the dwell floor); Bluetooth Core v5.4 Vol 6 Part B §1.3.2 (BLE address kinds); IEEE 802-2014 §8.2 (the locally administered bit); `research/papers/randomised-address-resolution.md` (resolving randomised addresses); `src/sweep.h`, `src/sweep.c` (inventory, compare), `src/sweep_cov.c` (coverage), `src/sweep_report.c` (reports, record), `src/sweep_run.h`, `src/sweep_run.c` (the run, the files), `src/wifi_chanhop.c` (`chanhop_init_sweep()`), `src/wifi_snapshot.c` (format v2, `wifi_snapshot_read()`), `src/main.c` (the flags); `tests/test_sweep.c`.

**Last updated**: 2026-12-01 (#249: the Accept button built in sloth-mesh), 2026-11-25 (#249 follow-up, owner ruling: the 6 GHz plan when a sensor radio can tune the band, § 2), 2026-11-25 (#249 follow-up, owner ruling: randomised addresses resolved as stable by `assoc` or `persistent` and compared by address, `seqnum` links counted, JSONL 2.18.0, § 3), 2026-11-25 (#249 follow-up, owner ruling: `--sweep-group`, the directory shared with slothweb, 0640 outputs, the operator's setup, § 5), 2026-11-25 (#249 review: the FM 2-0 citations checked against the manual; an unreadable baseline is refused before the preflight; the exit status; the refusals under `make replay-check`), 2026-11-25 (#249: the page).

---

## 1. Running one

```
sloth --sweep boardroom --sweep-minutes 10 --hop --monitor-iface wlan1 \
      --bt-monitor --db /var/lib/sloth/sloth.db --headless
```

- `--hop` is required (the sweep is a hop plan) and `--cue` is refused: cueing lengthens one channel's dwell on a finding ([[passive-cueing]]), and a sweep gives every channel the same time.
- `--replay` is refused (no radio), and so are the offline commands (`--preflight`, `--handoff`, `--verify`, `--interference-report`).
- The sweep directory is `--sweep-dir DIR`, or the `--db` file's directory. It must exist. With `--sweep-group NAME` it must be the group's shared directory (§ 5), checked before anything opens.
- The `--preflight` checks ([[preflight]]) run in process first; the page goes to stderr and a `fail` exits `2` before anything is opened or a session starts. A warning does not stop the sweep.
- The `--db` session is labelled `sweep:LABEL`.
- A label baseline that is there and cannot be read (not a regular file, not readable) exits `2` before the preflight, like the refusals above. A sweep that did not start, or did not write its inventory or a report, exits `1`; one that wrote them exits `0`. `tests/replay/sweep_cli.sh` (run by `make replay-check`) holds every refusal above to exit `2` with nothing left in the sweep directory.
- Do not run a sweep on a host whose radios a live sensor service is using: the two would compete for the same radios.

The run stops when every radio has finished its one pass, when the time given runs out, or on `q` / a signal; the report says which (`pass`, `time`, `stopped`).

## 2. The plan

`chanhop_init_sweep()`: 2.4 GHz channels 1-13 and 5 GHz 36-64, 100-144 and 149-165 at 20 MHz, 38 channels, and, when a sensor radio can tune 6 GHz, the band's 59 20 MHz channels 1-233 (5955-7115 MHz), 97 in all, DFS channels included (the radio only listens; a driver that will not tune one refuses the retune, and the channel is reported as not swept with its refusal). Each channel gets the same dwell, N minutes / 38, rounded down to the poll interval (a dwell only ends at a poll, so a plan that is not a multiple of it would run long on every channel and the pass would outrun the time) and never under 1024 ms, ten beacon intervals of the default 100 TU. Activity does not move it and no cue applies. With several `--monitor-iface` radios the list is dealt between them ([[multi-radio-sensing]]) and each spreads the whole time over its share.

**6 GHz** (owner ruling 2026-11-25): the plan holds the band when a sensor radio can tune it, read from the radio's wiphy with the same read-only `NL80211_CMD_GET_WIPHY` the preflight reads its modes with (`linux_wifi_iface_bands()`: a band counts when one of its frequencies is not disabled by the regulatory domain; `sweep_iface_six()`). The named `--monitor-iface` radios are asked when the plan is made; a radio 0 found by discovery is asked once it is open, and the plan is remade then (one stderr line says so). With several radios the 6 GHz channels go only to the radios that can tune them ([[multi-radio-sensing]]). Every 20 MHz channel, preferred scanning channel or not: a device that is not an AP's primary on a PSC is still on one of them. The dwell is the same equal share, so a 6 GHz plan gives each channel about 40 % of the time a 38-channel plan does; on a short sweep the 1024 ms floor wins sooner and the report lists the channels not reached. With no radio that can tune 6 GHz, or bands that cannot be read, the plan is the 38 and the report names 6 GHz as not swept, saying why. Sub-GHz is never swept (owner ruling 2026-11-25: Wi-Fi and BLE only).

## 3. What is compared

The inventory is kept for the whole sweep, merged from the state's tables once a poll, so an access point heard on the first channel is still in it at the end though the beacon table ages it out after five minutes.

| kind | source | kept per label | counted only |
|---|---|---|---|
| access point | beacon table (monitor radio) | every BSSID | — |
| Wi-Fi client | probing clients, (re)association requests and responses | universal addresses; locally administered ones once resolved | locally administered addresses not resolved |
| BLE advertiser | the HCI monitor channel or an Ubertooth | public and static random addresses; private ones once resolved | private addresses not resolved, anonymous reports |

The BLE row is the owner's ruling of 2026-11-25; the client row applies the same reasoning to Wi-Fi. A counted address is never new or known: a phone's rotated address would otherwise be new at every sweep. The counts are distinct addresses, to 3072; past that the report says "at least".

**Resolving randomised addresses** (owner ruling 2026-11-25, `src/sweep.h`, [research/papers/randomised-address-resolution.md](../../research/papers/randomised-address-resolution.md)). A randomised address is compared, by its own address, once the passive evidence says that address is stable; the rest stay counted. Never are two addresses merged into one baseline identity, because a wrong merge would hide a new device behind a known one: a device is known only when the very same address is in the baseline.

| method | evidence | confidence |
|---|---|---|
| `assoc` | a locally administered client address in a (re)association exchange: the address a client joins with is per network (Android's persistent randomisation, Apple's fixed or slowly rotating private address) | 60 |
| `persistent` | a locally administered client address, or a resolvable or non-resolvable private BLE address, heard over at least 900 s of the sweep (BLE: longer than Core v5.4's recommended 15-min private address change) | 40 |
| `seqnum` (linked) | a randomised probe address whose sequence numbers continue, strongly (`seqnum_corr_is_strong()`), into a universal client address of the sweep: counted as linked to that device, never a row; no status changes | the seam's own |

The confidences are ordinal judgements, not measured rates. IE fingerprints and probed SSID lists are not used (they name a model, or a person's network history), nor are the BLE rotation hints (#156: per-run keys and one named consumer). A resolved row in the baseline stores the address, the channel, the vendor where there is one, the method and the confidence: monitor data, nothing the fleet rule forbids. A baseline written before resolution (no `# resolved` line) is not compared for resolved rows: they are listed as new and the report says so. A resolved baseline row heard in this sweep only as a count (too briefly to resolve again) is not missing. The planted device on a fixed locally administered address is the case this serves: it associates, or it stays on the air, so it is resolved and reported as new. The noise runs the other way: a phone on a rotating private address can be new at one sweep and missing at the next.

Each emitter is **new** (not in the baseline), **known**, or, for a baseline row not heard, **missing**. A baseline that holds no clients or BLE (a v1 snapshot) leaves those kinds "not compared". With no accepted baseline every emitter is new.

The cameras / setup mode / hidden names section flags: an address in a camera vendor's own block (a mixed-vendor block is not enough, [[camera-detection]]), a camera vendor's setup SSID, an open `OPEN_SETUP_AP` finding on the BSSID, and an access point whose beacon carried no SSID.

## 4. The report

Files in the sweep directory, all `0600` (`0640` in the group with `--sweep-group`, § 5), the three per-sweep ones created `O_EXCL` (a sweep never replaces another's record):

| file | what |
|---|---|
| `sweep-LABEL.<UTC start>.tsv` | this sweep's inventory, a snapshot v2 file ([[wifi-sigint-techniques]] § snapshot format) |
| `sweep-LABEL.<UTC start>.md` | the report |
| `sweep-LABEL.<UTC start>.json` | the same as JSON |
| `sweep-LABEL.baseline.tsv` | the label's accepted baseline; read, never written by sloth (slothweb's accept writes it) |

The report holds: the start, end, time given and why it ended; the baseline (path and version, or none); counts by kind and status; the new, known and missing tables (kind, address, SSID / name / vendor escaped as the snapshot escapes them, best signal, channel, and for a known access point whose channel or encryption moved, the baseline's); the cameras / setup / hidden section; the coverage statement: every channel of the plan with its measured time (the scheduler's own start-of-dwell to start-of-next accounting), visits, refused retunes, frames and whether it was swept, the channels not swept and the bands not swept (sub-GHz always; 6 GHz when no 6 GHz channel was swept, with whether it was in the plan; 2.4 or 5 GHz when no channel of it was swept); whether the monitor radio and the BLE source were up at the end; and the limits:

- A sweep finds devices that transmit during the sweep in the bands the radios cover. It does not find a device that is off, that stores and sends later, or that uses a wire.
- Each channel is heard for its dwell only.
- 6 GHz is swept only when a sensor radio can tune it; sub-GHz is not swept.
- A device that does not advertise is not found over BLE.
- A randomised address is compared only when resolved as stable, by its own address; the rest are counted.

The report says nothing about detecting electronics from unintentional radiation: that is research, and it needs a bench measurement with `sloth-rf` before any report makes a claim about it.

One `sweep_report` JSONL record ([[jsonl-schema]]) is written at the end: counts, words and channel numbers, no address, SSID or name.

## 5. Accepting a baseline

A sweep never changes the baseline. Accepting one makes its inventory file the label's `sweep-LABEL.baseline.tsv`, and the next sweep with the label compares against it. The owner's ruling (2026-11-25) puts that behind an **Accept** button in slothweb (sloth-mesh), a write route behind its write-path ACL that an agent is refused: slothweb reads the `sweep_report` record, offers the sweep, and on Accept reads the sweep's inventory from the sweep directory and writes the label's baseline beside it (a temporary file in the same directory, then a rename over the baseline; a baseline that is a symlink or not a regular file is refused). Without slothweb, accepting is still a copy of the sweep's `.tsv` over the baseline.

### The shared group (operator setup)

sloth and slothweb both run as `sloth` on the reference host today, but neither may rely on that: the sweep directory is shared through a group, `--sweep-group NAME` on the sweep and slothweb's own `--sweep-dir DIR --sweep-group NAME`. The setup is the operator's and nothing here performs it:

```
groupadd --system sloth-sweep
usermod -aG sloth-sweep sloth                       # the account the sweep runs as
usermod -aG sloth-sweep <slothweb's account>        # when it is another one
install -d -o sloth -g sloth-sweep -m 2770 /var/lib/sloth-sweep
# or, for an existing directory:
chgrp sloth-sweep /var/lib/sloth-sweep && chmod 2770 /var/lib/sloth-sweep
```

A directory outside `/var/lib/sloth`, which slothweb's unit holds read-only on purpose. In slothweb's unit (a drop-in, `systemctl edit slothweb`), `SupplementaryGroups=sloth-sweep` and `ReadWritePaths=-/var/lib/sloth-sweep`, with `--sweep-dir /var/lib/sloth-sweep --sweep-group sloth-sweep` on its command line (sloth-mesh's README, "Sweep"); a sweep run by hand as `sloth` (`sudo -u sloth`, which applies the account's groups) then passes `--sweep-dir /var/lib/sloth-sweep --sweep-group sloth-sweep`.

What sloth holds the directory to with `--sweep-group` (`src/sweep_run.h`, `sweep_dir_check()`): a real directory (a symlink is refused), owned by the account sloth runs as or root, in the group, mode exactly `2770` or `0770`. `2770` is the one to use: setgid makes every file created in it the group's without the creating account having to be a member. The inventory and the two reports are created `0640`, in the group (`fchown` when the directory did not give it, which needs membership), `O_EXCL` and `O_NOFOLLOW` against the directory's descriptor, which is checked again at the end. The baseline is read only if it is a regular file with one link and no bit for other, owned by sloth's account or in the group (slothweb's account writes it `0640`); a symlink is refused, not followed.

A sweep started as root with `--user sloth` drops every supplementary group (`src/privdrop.c`), so the dropped process is not in the group: with `2770` its files still take the group, but it cannot read a baseline slothweb's account wrote unless that account is `sloth`. Run the sweep as `sloth` instead.

The baseline file is outside sloth.db, so the #239 random-address purge never touches it ([[retention]] § 2e). Since the resolution ruling it holds the randomised addresses the sweep resolved as stable (§ 3), with their method and confidence, and only the counts of the rest.

## Related pages

- [[cli-reference]] — `--sweep`, `--sweep-minutes`, `--sweep-dir`, `--sweep-group`.
- [[preflight]] — the checks a sweep runs first.
- [[wifi-sigint-techniques]] — the snapshot file, v2.
- [[passive-cueing]] — why `--cue` is refused.
- [[multi-radio-sensing]] — how the plan is dealt between radios.
- [[retention]] — § 2e, the baseline's retention.
- [[jsonl-schema]] — `sweep_report`.
