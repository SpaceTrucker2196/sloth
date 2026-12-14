# sloth — agent instructions

Repo-local rules for any coding agent (Claude Code, Copilot, Codex).
Build/infra runbook lives in `agents/FACTORY.md`; charter in the root
`MISSION.md`. This folder is plaintext and public — it was git-crypt
encrypted until 2026-07-28; see the root `CLAUDE.md` for why that was
dropped.

## What sloth is

An open, **receive-only** tool for RF signals intelligence — Citizen
SIGINT (`MISSION.md` §1): it lets a private citizen see and understand
the radio spectrum around them (Wi-Fi, Bluetooth/BLE, ADS-B, APRS,
GNSS, SDR sweeps) and the host network, for Linux, written in C99.
It reports radios, not people (`MISSION.md` §2 rule 6).
It never injects a frame onto a network it monitors — the one absolute
in `MISSION.md` §2; every other network-using behaviour is opt-in and
announced. It reads `/proc`, `/sys`, netlink (rtnetlink / nl80211 / INET_DIAG) and a
pcap stream, then surfaces what it sees through <!-- count:views -->38<!-- /count --> ncurses views
(`VIEW_COUNT`; `sloth-wifi`'s, `sloth-rf` is headless), <!-- count:rules -->105<!-- /count --> alert rules (one per `ALERT_TYPE_*`;
`sloth-wifi` raises <!-- count:rules-wifi -->100<!-- /count --> of the kinds, `sloth-rf` <!-- count:rules-rf -->7<!-- /count --> of them, `SENSOR_SOURCE_DOWN`
both), an embedded
threat-intel matcher whose shipped IOC list is **synthetic demo data**,
optional per-alert pcap dumps, and an optional JSONL forensic log.

Two daemons from one tree since #211 (ADR 0010): `sloth-wifi`, the
Wi-Fi / LAN / BLE monitor (`sloth` is a symlink to it, kept with no end
date), and
`sloth-rf`, the headless reader for the SDR decoders' output (ADS-B,
APRS, rtl_433, Victron) and GNSS. Both link `libsloth_core.a`; an `nm`
gate (`check_rf_no_capture`) keeps capture, 802.11 and BLE-capture code
out of `sloth-rf`, and its mirror `check_wifi_no_rf` keeps the decoders,
their records and the GNSS / ADS-B rules out of `sloth-wifi` (a name
list: `src/db.c`'s RF table writers link into both and are off in
`sloth-wifi` at run time). `sloth-wifi` refuses the decoder flags with
exit 2 since #216; the stream is JSONL 2.21.0 (2.0.0 at the cutover). Test binary `sloth_test`.

slothweb, the browser dashboard over both daemons, is not in this tree
since #235 (Stage 4 of #184): it lives in **sloth-mesh**, a private
repository with its own `agents/AGENTS.md`, suite, gate, CI and
`make install` / `make install-service`. It builds against sloth's
**contract** (`make contract`: `libsloth-wire.a`, `schema.sql`,
`palette.json`, the alert knowledge bundle, the golden fixtures and
`parity/`; `docs/wiki/contract.md`), never against this tree's source,
and CI's `mesh-against-contract` job builds and tests sloth-mesh against
every commit's contract. sloth is public and sloth-mesh is private:
never copy sloth-mesh code into this tree. A change here that sloth-mesh
needs to see goes into the contract, additively.

## Architecture

- `include/sloth.h` — central header: shared structs, the `view_t` enum.
- `src/main.c` — CLI, signal handlers, main poll loop.
- `src/rf/main.c`, `rf_args.c`, `platform_rf.c` — the `sloth-rf` daemon:
  its argv parser, loop and two-function platform table. Its decoder
  flags are validated in `src/rf_flags.c`; what both daemons share is
  in `src/gnss_flags.c` and `src/daemon_start.c`. `src/rf_side.c` is
  sloth-rf's side as data (the mirror of `capture_side.c`),
  `src/sys_status_rf.c` its four decoder source rows, and
  `src/rf_moved.c` the refusal `sloth-wifi` prints for a moved flag.
- `src/poll_core.c`, `poll.c`, `poll_gnss.c`, `poll_rf.c` — the poll
  stages and the per-daemon stage tables (`g_poll_wifi`, `g_poll_rf`).
- `src/tui.c` + `tui.h` — ncurses rendering, colour pair init, key
  polling. ANSI fallback when built without ncurses.
- `src/platform/linux*.c` — Linux backends (rtnetlink, nl80211, /proc
  readers, INET_DIAG).
- `src/capture/capture.c` — libpcap thread; dispatches per-protocol
  parsers (decode_ipv4/v6 → TCP/UDP → DNS/TLS/HTTP/QUIC/NTP/ICMP).
- `src/{dns,tls,quic,http,ntp,icmp}_log.c` — ring buffers + per-record
  snapshot.
- `src/{alerts,beacon_detect,devices,threat_intel,filter,jsonl,alert_pcap,
  top_hosts,ip_color,ip_owner}.c` — synthesis + export. The JSONL
  writer is three files: `jsonl_core.c` (sink, dedup, the shared
  `sensor_health` blocks), `jsonl_rf.c` (the RF and GNSS records) and
  `jsonl.c` (the capture's records). The alert rule table is selected
  by the daemon (`alerts_set_table()`; `rules_table.c`,
  `rules_table_rf.c`).
- `src/views/*.c` — one file per VIEW_* (`sloth-wifi`'s; the ADS-B view
  was removed at #216). The dashboard composites
  several panels into one grid.
- `src/md5.c` — embedded MD5 for JA3 (verified against RFC 1321 vectors).
- `tests/` — unit tests, fake platform, scenarios. For the assertion
  count, run `make test` and read the last line; this file deliberately
  does not carry the number, because the three copies of it that used to
  live in `agents/` all sat three thousand assertions stale while this
  same file was telling readers never to quote a recalled count.
- `docs/views/*.md` — per-view deep dives. Linked from README tables.

## Discipline

- **Tests must pass.** `make test` returns 0. Never commit a red test.
  **Any assertion count you report is measured, never recalled** — build
  the parent and the shipped tree and quote both. A wrong count is worse
  than no count, because it makes the rest of the report unverifiable
  (see agents/converge.md step 8 for the case that established this).
- **Builds must be warning-clean — the whole matrix, not just `make`.**
  `make`, `make WITH_NCURSES=0`, `make WITH_PCAP=0`, `make WITH_WIFI=0`,
  `make WITH_SQLITE=0` and `make embedded` each produce no warnings.
  Treat any new warning as a failed build. Checking only the default
  build is how #99 happened: two helpers in `src/views/wifi.c` sat
  outside the `WITH_WIFI` guard and warned for an unknown number of
  releases, because no gate ever compiled that variant.
  **CI enforces this** (`.github/workflows/ci.yml`): it builds all six
  with `EXTRA_CFLAGS=-Werror`, so a warning fails the run rather than
  depending on someone remembering to look. Run them locally anyway —
  finding it after the push is slower, not safer.
  **Objects are per config** since #115 (`build/<cfg>/`, with flag
  stamps), so the old "`make clean` between configs" rule is no longer
  load-bearing. It is still cheap insurance before quoting a matrix
  result, and the six-config loops in this repo's history do it.

  **The whole build surface, every slice, is `make gate`**
  (`tools/gate.sh`): the six configs above; `make test` and
  `make test-capture-path` plain, under
  `EXTRA_CFLAGS="-Werror -fsanitize=address,undefined
  -fno-omit-frame-pointer -fno-sanitize-recover=all"` and under
  `-fsanitize=thread`; `make deploy-test` (and with other
  shellcheck versions via `GATE_SHELLCHECKS`; CI has 0.9); `make
  replay-check`; `make contract-check`; `make fuzz FUZZ_SECONDS=1`;
  `make cppcheck`; and
  `docs-counts` plus `research-index` leaving the tree clean. **Run the
  script, never a hand-picked subset:** the one time a slice's gate left
  `make fuzz` out, a fuzz harness that no longer linked reached CI
  (93f8c38, 2026-10-26). The sanitized capture-path run is the one that
  caught a 900-byte stack over-read in a test helper on 2026-10-15 after
  every other local gate was green. Source lists are derived since #115
  - a new `src/*.c` goes once in the group it belongs to (`RF_SRCS`,
  `GNSS_SRCS`, otherwise `CORE_BASE_SRCS`; since #212
  `CORE_COMMON_SRCS` is their union and an addition to it is
  discarded), and tests and fuzz harnesses are picked up by wildcard.

  What the script does that a loop in a shell did not, each from a run
  that went wrong (its header comment has the dates): one run per tree
  (two at once `make clean` each other's objects and neither result
  means anything); refuse a `TMPDIR` under 1.5 GB (the suite builds a
  900,000-row database there); print the toolchain first (an `apt
  upgrade` mid-run swapped gcc, glibc and libpcap and broke four
  configs); `make clean` before every sanitized step (a build-time
  generator left over from a plain build never ran instrumented
  locally; CI found a leak and a `qsort(NULL)` in one); keep every
  step's log and print the FAIL lines under a red step.

  **When the owner says to skip local gates and lean on CI** (asked on
  2026-11-02 when four slices were gating at once on one machine), the
  per-slice minimum is the build with `-Werror`, `make test`,
  `make cppcheck` and a clean `docs-counts` (and `make contract` when
  the slice touches what the contract carries); CI is the full matrix; one `make gate` on `main` at the
  end. Say which of the two you ran when you quote a result.

  **The host's toolchain can be newer than CI's.** CI's Ubuntu 24.04
  has libpcap 1.10, SQLite 3.45 and shellcheck 0.9; the reference host
  had libpcap 1.11 (which marks `pcap_set_*` and `pcap_setfilter`
  `warn_unused_result`, so `(void)` does not silence them, 9a5c52c),
  SQLite 3.53 and shellcheck 0.11 (sensor A has no shellcheck at all as of
  2026-11-16, so CI's is the first lint of a shell edit made there). A warning that appears only on one
  side is still real on that side; the car box will be the newer one.

- **A test that measures wall-clock time against a real budget scales
  it under the sanitizers.** slothweb's 250 ms read budget was right
  for slothweb and wrong for a TSan build on a loaded host, where a
  correct read answered 503 in some runs and not others (2026-11-01;
  the seam that fixed it is sloth-mesh's now). A test's own time bound
  scales with the sanitizer (4 under ASan, 8 under TSan); a test that
  needs a budget to expire uses one far below the scaled value. A
  timing assertion with no sanitizer scale is a flake waiting for a busy
  machine, and a flake teaches people to rerun instead of read.
- **Views and alert kinds are X-macro lists** since #117:
  `include/sloth_views.def` and `include/sloth_alerts.def` generate the
  enums, labels, dispatch, key switch and name/technique tables. Edit
  the `.def`, then run `make docs-counts` so the prose counts follow.
- **Hand-crafted protocol tests.** Parsers are tested with raw byte
  arrays built from first principles per RFC. Don't write circular
  tests (parser feeding its own output back).
- **No pcap fixtures.** The same rule, stated for the 802.11 detector
  work because it keeps getting re-argued: detector tests are annotated
  `uint8_t` arrays built per the relevant IEEE clause, not captures from
  a lab rig. Precedent is `tests/test_beacon_snoop.c` (#33) and
  `tests/test_action_snoop.c` (#59); `tests/` holds zero `.pcap` files
  and should stay that way. Hand-built frames reach the truncated,
  malformed and adversarial cases a capture can't, and need no radio.
  The gap that leaves is real and worth stating: they prove the parser
  against the spec, not against what `mdk4` or `bettercap` actually put
  on the air. A capture is a later *integration* layer on top, never a
  substitute. The `needs-pcap-fixture` label means exactly that —
  wanted as follow-up validation, not blocking.
- **No mocks of real-data interfaces.** The fake platform in
  `tests/fake_platform.c` lives there for a reason.
- **Per-view docs follow the template** in `docs/views/README.md`:
  protocol → what sloth captures → text mockup → normal → suspicious →
  see-also.
- **Detectors cite their sources.** Every alert rule names what it is
  detecting *from*: the CVE, the CERT advisory, the MITRE technique, the
  IEEE clause, or the paper. Not decoration — a behavioural threshold
  with no cited basis is indistinguishable from a guess, and the
  operator deciding whether to act on a CRIT needs to know which it is.
  In practice that means the rule table row in `docs/views/alerts.md`
  and the `alert_technique()` entry, plus a wiki page for anything with
  a non-obvious mechanism.

  The habit has been followed since the first detector batch without
  ever being written down here, which is why `#73` proposed enforcing
  it. Enforcement should follow documentation, so it was documented
  first: a new detector with no cited basis is incomplete, the same way
  an untested one is.

  **Enforced since #73's content pass.**
  `tests/test_research_corpus.c :: test_every_citable_alert_kind_is_cited`
  fails when an `ALERT_TYPE_*` with a MITRE technique has no document in
  `research/**.md` naming it. Adding a detector therefore means adding
  its source, in the same change, or the suite goes red and names the
  kind in its output.

  The exception is deliberate and narrow, and it has two forms. The
  first is a rule reporting sloth's **own operational state** rather
  than an adversary: `ALERT_TYPE_NO_MONITOR_MODE` and, since #144 slice
  2, `ALERT_TYPE_BT_OWN_TRANSMIT` (the host's own Bluetooth controller
  seen transmitting). There is no CVE, advisory or clause to cite for
  either, so they are excluded from the coverage count rather than
  treated as gaps. The set is pinned by
  `tests/test_research_corpus.c :: test_own_state_kinds_are_named`;
  trust that test, not this sentence, for the current list.

  The second arrived with #80 and is **not** the same thing: a finding
  that has a real, citable basis but no honest *ATT&CK technique*,
  because what it reports is a posture or an exposure and not an
  adversary's behaviour. `ALERT_TYPE_OPEN_SETUP_AP` (#80),
  `ALERT_TYPE_CAM_WS_DISCOVERY` (#106),
  `ALERT_TYPE_SURV_CLOUD_SNI` (#105),
  `ALERT_TYPE_TPC_ABSENT_HIGH_BAND` (#101) and
  `ALERT_TYPE_CAM_SETUP_SSID` (#106) are the five today — and this
  sentence has already said "the three" twice while the set grew, so
  **do not trust the count here**: the list in the test below is the
  authority, and it is the thing that fails. (Two other kinds,
  `ALERT_TYPE_ATTACK_PATH` and `ALERT_TYPE_WEAK_TLS`, also return `""`
  and are on neither list; they predate this rule and are a third,
  undocumented shape. Someone should decide which form they are.) These
  are *not* excused the citation — the rule here is about the source,
  not the technique, so each is named explicitly in
  `tests/test_research_corpus.c ::
  test_uncitable_kinds_with_a_real_basis_are_still_cited`, which asserts
  both that the technique is empty and that a corpus document cites the
  kind. A new rule in that position belongs on that list.

  So: if you want the exemption because there is no ATT&CK ID, say which
  form and add the list entry. If you want it because there is no
  source, the detector needs a source, not an exemption.

  Adding a document: `docs/wiki/research-corpus.md`. One source may back
  several kinds — group by source, not by alert.

- **A test that asserts absence is worthless until it has been seen to
  fail.** "X does not happen" passes identically when the test
  exercises nothing, so mutate the guard or revert the fix, watch the
  new assertion go red, then restore — and only then write the comment
  claiming coverage. Three tests in one session on 2026-10-13 were
  green for the wrong reason; agents/converge.md step 5 has them. Where
  a case provably cannot be isolated, the comment says that instead of
  claiming the case.

- **Test helpers are code, and the sanitiser treats them as code.**
  Size a frame buffer to the frame actually built, not to a round
  number: `memset(f, 0, 64 + payload_len)` over a `uint8_t f[64]` is a
  stack overflow that ASan will fail the suite for, and it is the test
  that is wrong, not the gate.

- **Every schema bump ships its migration** (owner ruling 2026-10-21).
  A `DB_SCHEMA_VERSION` change carries, in the same commit, the step from
  the previous version: additive (columns or tables with defaults), never
  rewriting a recorded value in place, one `BEGIN IMMEDIATE` transaction,
  and a test on a file built at the previous version including the
  failure that leaves it unchanged. Only a file from a newer build is
  refused. See `src/db.h` and `docs/wiki/sqlite-schema.md`.

- **Change-only emission must bucket its continuous values.** The JSONL
  writer suppresses a record whose signature is unchanged, so putting a
  raw monotonically-moving value — a seconds-since counter, a byte
  total — into that signature defeats the suppression and turns a
  change feed into a once-per-second firehose. Quantise first:
  `stale_secs` enters the `sensor_health` signature as the three-state
  `stale_state()` bucket, not as itself. Heartbeat is what guarantees
  liveness; the signature's job is to encode *meaningful* change.

## Working beside another session

Two sessions pushed to `main` in parallel through 2026-10-27 to
2026-11-02 (this one and a fork). What kept it from costing more than it
did, written down so it is the default next time:

- **One pusher at a time, and say so.** Agree an order, hold until the
  other's slice is on `main`, send the SHA the moment it lands; a push
  that lands under someone's gate costs them the whole gate again. A fix
  for a red `main` is the one exception, announced.
- **One module file per slice** where slices meet in the same file:
  each with its own namespace and one call from the shared caller.
  Agree the seams before either builds; the merge is then a line, not
  an afternoon. (Learnt on slothweb's page, sloth-mesh's since #235.)
- **Shared stores are sequenced, not merged.** Two slices that each bump
  sloth.db's `DB_SCHEMA_VERSION` become n then n+1 in push order, each
  with its migration and a test on the other's file (slothweb.db is
  sloth-mesh's, held the same way there). Say which store a slice
  touches when you announce it.
- **Hand work across the seam by lists, in writing.** The 208 vendors
  one session researched for the other travelled as a message with the
  exact format, path, file names and the registry-spelling pitfalls;
  the receiver committed through the sender's generator and tests.
- **The host is shared.** Only one session deploys or restarts the
  services at a time; the other asks. Check `ps -o pid,ppid` before
  calling two same-named processes two runs: a script's `$(...)`
  subshells carry the parent's command line, and a valid gate run was
  killed for that on 2026-11-02.
- **Quotas are per session.** The web-search allowance (200 a session)
  ran out in one while the other had it to spare; research moved
  sessions rather than waiting for a reset.

## Cost and concurrency (lessons of 2026-11-02/03)

The owner's standing rules, and what they cost to learn:

- **Fewest agents that do the job.** A build/review/fix workflow cost
  2.2-2.7M subagent tokens per slice set (GNSS, BLE tab, issues wave 1,
  #171). Default shape: **one builder, then one reviewer that fixes what
  it confirms** - no per-finding judge agents, no parallel lens fan-out.
  Small fixes, merges and conflict resolution are done inline, not by
  an agent. Ask before more.
- **One workflow at a time, agents sequential, one background shell,
  `make -j2`** (owner, 2026-11-03). The host is the live sensor.
- **Test only what the change touches** per slice (the minimum in
  Discipline above); CI is the matrix. Install on the host right after
  the push; if CI goes red, fix, push, reinstall.
- **Check the design against live data before building.** The first BLE
  waterfall design used advertising channels; an HCI report carries no
  channel (every host row is -1), so it would have drawn nothing. A
  two-minute look at the records saved a full slice.

Integration traps that turned CI or the suite red after green slices:

- **Additive record fields change `tests/replay/golden.jsonl`.** Run
  `make replay-check` whenever a JSONL record gains a field; regenerate
  with `make replay-golden` in the same commit (7052c71).
- **Assessments cite `rule_file` lines.** Any edit to
  `src/alerts/rules_*.c` shifts them; repoint each to its rule
  function's definition line before pushing (8caf61e).
- **slothweb's detail audit (sloth-mesh's `tests/test_alertfmt.c`) only
  follows plain variables** in an alert's detail `snprintf` in
  `src/alerts/`. Bind helper results (`count_bucket()`, band helpers) to
  a variable first; sloth-mesh names it in `web_alert_detail_audited[]`.
- **Doc `**Last updated**` lines conflict on every parallel merge.**
  Merge by keeping both entries, newest first.
- **A red fuzz run on an unrelated commit is still a real bug.** CI's
  30 s fuzz found a pre-existing over-read in slothweb's `web_pcap.c`
  (c3a2bf7).
- **Tests that pin single lines miss mutations of the lines around
  them; pin whole functions** (#171 V1 review).

## Conventions

- **Commit messages.** Imperative subject line, blank line, optional
  body explaining the *why*. End with the `Co-Authored-By` trailer.
- **Branches.** Work on `main`. No long-running feature branches.
- **Pushes.** Push after each green commit. The user reviews on GitHub.
- **`git add` specific files.** **Never** `git add -A` or `git add .`.
  A local `wifi-sigint/` directory must never be staged or pushed.

## Wiki — keep it complete and synced

`docs/wiki/` is the **complete information source for sloth** and the
single source of truth. The [GitHub wiki](https://github.com/SpaceTrucker2196/sloth/wiki)
is a render of it, published by `.github/workflows/wiki-sync.yml` on every
push to `main` that touches `docs/wiki/**` (script:
`.github/scripts/wiki_sync.sh`). Never hand-edit the GitHub wiki — it is
overwritten. Full mechanism: `docs/wiki/wiki-maintenance.md`.

- **A behaviour change updates the wiki in the same change**, the same way
  a code change ships with its test. Concretely:
  - new or changed CLI flag / keybinding → `docs/wiki/cli-reference.md`;
  - new view → `docs/wiki/views-catalog.md` (plus the per-view doc the
    "add a view" checklist already demands);
  - new alert → `docs/wiki/alerts.md` (plus the `research/` citation
    enforced by `tests/test_research_corpus.c`);
  - new Wi-Fi vulnerability class or 802.11 generation →
    `docs/wiki/wifi-state-of-the-art.md` (the repo's living Wi-Fi radar);
  - any new concept page → link it from `docs/wiki/index.md` and append a
    line to `docs/wiki/log.md`.
- **Page format** (`docs/CLAUDE.md`): `**Summary**`, `**Sources**`,
  `**Last updated**`, content, then `## Related pages`.
- Editing anything under `agents/` scores +40 on the risk gate
  (`agents/FACTORY.md` §10.3). Editing `docs/wiki/` does not — wiki
  updates are meant to ride along with the change they document, not to
  be gated.

## UI conventions

- Terminal **backgrounds are disabled** — rows render on the terminal
  default. Don't reintroduce row tints without asking. One sanctioned
  exception (owner-requested, 2026-08-10): rows sourced from the
  passive monitor radio render on dark grey (`CP_MON_ROW*`, xterm 236)
  wherever the 802.11 stream interleaves with the IP capture, so the
  operator can tell per row which interface heard what.
- **IP palette = Fallout phosphor**: 8 hash-derived colours orbiting
  the project's teal phosphor base. Same IP → same colour everywhere.
  IPs appearing in ≥2 dashboard sources render **bold**.
- **SSIDs** use the same 8-colour palette via a separate hash.
- **Brand colourisation** in hostnames: `google` → G-o-o-g-l-e in
  blue/red/yellow/blue/green/red (logo); `firefox` → orange;
  `cloudflare` → red; `example.org` → grey. Case-insensitive substring
  matches (`tui_brand_addstr`).
- **Box-drawing**: panel titles use `── name ──` (U+2500). `->` is `→`
  (U+2192). Reserved macros `G_VERT`, `G_TL/TR/BL/BR` are available for
  future framing.
- **Sparklines** are heat-graded by level (cool phosphor → peak red)
  with `_` for zero / missing samples. They stretch to fill any width.
- **Dashboard layout** is a 7-band tile filling the terminal:
  iface (height = iface_count), conn + top-hosts (= 2H), packets (= 2H),
  three 3-panel rows at H each, dns/icmp at H. Min terminal 100×33.

## Fleet sharing: monitor data only (owner hard rule, 2026-11-12)

**Share what sloth heard in monitor mode. Never share what it learned
through the joined network or the wire.**

The owner's words: "when sloth shares data include the local host name
and also only share passively monitored data, do not share information
on the local wifi network the client is connected to via authenticated
wifi. only share monitor data by a hard rule in the agent instructions.
local network data should only be stored on local clients on the local
network." Asked the same day whether the joined network's own APs and
stations may travel: "yes anything that is thru monitor mode is game";
and "upgrade together". [ADR 0009](../docs/wiki/adr/0009-fleet-monitor-only.md)
supersedes ADR 0008's "full fidelity". This is a hard rule: no issue,
converge run or review may relax it; only the owner can.

The rule is **provenance, not subject**:

- **Share everything heard in monitor mode**: the monitor radio, the
  BLE receivers, the GNSS receiver, the ADS-B SDR. The joined network's
  APs and stations as heard over the air, probes for its SSIDs, and a
  device the LAN also knows (with its over-the-air members only) all
  travel; so do `--my-ssid` / `--my-bssid` (`own_net`) and the monitor
  radios' addresses (`own_macs`).
- **Never share what came through the managed (authenticated)
  interface or the wire**: ARP, DHCP, mDNS, NBNS, DNS, HTTP, TLS, flows,
  IP addresses, host names, the managed card's scan and station dump,
  the managed card's own MAC, the host's own interfaces and the roster
  as device rows. A row known only that way never travels.
- **Fail closed.** A field whose provenance is unknown does not travel;
  a new alert type is withheld until classified; a radio whose role
  cannot be read is not named.
- **Every export names its host** (`hostname`) and states the rule
  (`share_rule`).
- **The importer refuses what the rule forbids**, from any peer.

Enforcement points (change them only with the owner). They are
slothweb's, so they live in **sloth-mesh** since #235 (its
`agents/AGENTS.md` carries this rule word for word, and its paths are
those below without the old `web/` prefix); the rule itself stays here
and binds every repository: the allow-list
and the device test in `src/web_fleetshare.c`
(`web_fleet_share_alerts[]`, `web_fleet_share_dev()`,
`web_fleet_share_refuses()`); the export's Monitor-scope device read and
row writers in `src/web_fleet.c` (`xp_dev()`, `xp_ap()`,
`xp_alert()`, `xp_verdict()`, `xp_header()`); the monitor-radio test
`own_is_monitor()` / `web_fleet_read_own()`; the importer's
`check_line()` / `put_line()` and the one-time `web_fleet_purge()`.
Tests that must stay green and whose absence assertions were each seen
red under a mutation: `tests/test_fleetshare.c` (every
`sloth_alerts.def` row classified, the device test, the importer's rule
shape by shape) and `tests/test_fleet.c`
(`test_export_monitor_only`, `test_read_own`,
`test_ingest_refuses_forbidden`, `test_purge_once`,
`test_purge_v2_repulls`). A change that makes one of them pass by
weakening it breaks the rule.

**Amendment, notification lanes (owner, 2026-11-25, confirmed
explicitly; sloth-mesh#18).** The rule above binds the fleet's export
and import, which are unchanged. It does not bind slothweb's alert
delivery lanes: any alert type may notify, the joined network's and the
wire's included, with a fixed body (type, severity, site label, time);
the alert's title (its SSID) and address go out only on a lane the
owner switched for extras, for every type alike. Each lane that leaves
the host is opt-in and announced. Enforcement point: sloth-mesh's
`web_notify_body()` (`src/web_notify.c`) and `tests/test_notify.c`;
[ADR 0009](../docs/wiki/adr/0009-fleet-monitor-only.md), amendment.

## Hard "don't"s

- Don't run destructive git ops (`reset --hard`, `push --force`, branch
  delete) without explicit user authorisation.
- Don't add new files at repo root; everything has a home (`src/`,
  `tests/`, `docs/`, `include/`; slothweb, which had `web/` here by the
  owner's ruling of 2026-10-19 on #102, is sloth-mesh's since #235).
- Don't stage `wifi-sigint/`, `sloth`, `sloth-wifi`, `sloth-rf`, or
  `sloth_test`.
- Don't reintroduce coloured row backgrounds (deliberately removed).
- Don't bypass git hooks (`--no-verify` etc.) unless explicitly asked.
- Don't push directly to a branch other than `main` without asking.

## How to add a new view

1. Add one `X(ID, label, key, slug)` line to `include/sloth_views.def`
   (its position is the tab order); the enum, `VIEW_COUNT`, the label,
   the `tui.c` dispatch and the `main.c` key case are generated from it.
2. Add state fields (ring buffer + count + sel) on `sloth_state_t` only
   if the view needs a snapshot; prefer an accessor on the module.
3. Add the data type / log entry struct.
4. Create `src/views/<name>.c` + `.h` with `view_<name>_draw` and
   `view_<name>_key`. Add the `.c` once to its source group (`CORE_BASE_SRCS`, or
   `GNSS_SRCS` / `RF_SRCS` for a view of those families).
5. If the view has any *view-local* action bound to a letter that the
   global switch already uses, add a claim in `src/view_route.c ::
   view_claims_key()` and cover it in `tests/test_state.c` (#13).
6. Run `make docs-counts`.
7. Write a `tests/test_<name>.c` with at least: empty-state,
   populated-state render, nav, and any protocol-specific parse tests.
8. Write a `docs/views/<name>.md` and link it from `README.md` and
    `docs/views/README.md`.
9. The full build surface (Discipline, above) before committing.

## How to add an alert rule

1. Add one `X(NAME, "NAME", "T1xxx")` line to `include/sloth_alerts.def`
   (empty technique only under the documented exceptions), then
   `make docs-counts`.
2. Write a `rule_<name>(state, now)` function in the domain file under
   `src/alerts/` (`rules_wired.c`, `rules_wifi_mgmt.c`, `rules_twin.c`,
   `rules_enterprise.c`, `rules_mle.c`) that calls `fire(...)`; build its
   key with the `akey_*` builder (#112), never `snprintf` of a remote
   string.
3. Add its row to `src/alerts/rules_table.c` (an RF-side rule goes in
   `src/alerts/rules_table_rf.c` instead, and a new RF symbol family
   goes on the Makefile's `WIFI_FORBID_DEF_PATTERNS`) — the table order is the
   run order, and `test_rule_order_dependencies` pins the pairs that
   matter.
4. If the alert has a known target IP, pass `match_ip` + `match_port`
   to `fire()` so per-alert pcap export works.
5. Add a row to the rule table in `docs/views/alerts.md`.
6. Test: seed state that should trigger the rule, run `alerts_update`,
   assert `find_alert(type) >= 0`.

## Style

- Terse, technical, no marketing language in code or docs.
- Comments explain *why*, never *what* (the code shows what).
- C99 only. No GNU extensions unless gated and explained.
- Variable column widths in views should flex with panel width — fixed
  widths are a smell.
- Errors at boundaries only (user input, syscalls, parsing). Trust
  internal code.

## When you don't know

- Read `docs/views/<view>.md` for protocol context.
- Read the existing `tests/test_<x>.c` for the canonical usage of `<x>`.
- The platform vtable (`platform_ops_t` in `sloth.h`) is the seam to
  the kernel; views must never call platform ops directly — they read
  from `sloth_state_t`.

## Token / Cost Ledger

The owner bills from `LEDGER.md` (exact, never estimated). After every
substantive commit: run `~/.claude/billing/ledger.py --append --summary
"<desc>"`, then commit `LEDGER.md` as its own `chore(ledger): <sha>`
commit. Never hand-author, estimate, or rewrite rows (append-only); if
the script can't produce a row, stop and surface it. See
`ledger.py --help` for flags (`--dry-run`, `--commit <sha>`).

Energy (optional, read-only): `~/.claude/billing/ledger.py --energy-total` estimates the rough datacenter kWh behind the whole ledger; `--energy` adds a per-row estimate. Order-of-magnitude only.
