# Wiki log

Append-only record of wiki operations. Newest entries at the bottom.

---

## 2026-05-25 — Initial ingest (priming the wiki)

**Source**: `docs/views/*.md` (24 per-view docs) + `docs/views/README.md` + repo-root `CLAUDE.md`.

**Created pages**:

- [sloth.md](sloth.md) — top-level project overview.
- [architecture.md](architecture.md) — code-tree layout and seams.
- [views-catalog.md](views-catalog.md) — keybinding map for all 35 views.
- [dashboard.md](dashboard.md) — seven-band composite layout.
- [alerts.md](alerts.md) — alert engine + the six rules.
- [ja3-fingerprinting.md](ja3-fingerprinting.md) — TLS ClientHello fingerprinting primitive.
- [threat-intel.md](threat-intel.md) — embedded IOC matcher.
- [beacon-detection.md](beacon-detection.md) — periodicity detector for C2.
- [wifi-sigint.md](wifi-sigint.md) — overview of the v1.1 SIGINT view set.
- [mac-randomisation.md](mac-randomisation.md) — 802.11 seqnum deanonymisation.
- [ip-palette.md](ip-palette.md) — colour conventions and TUI rules.
- [platform-vtable.md](platform-vtable.md) — the kernel seam.
- [pcap-export.md](pcap-export.md) — three pcap-export paths.
- [attack-map.md](attack-map.md) — threat-to-view map.
- [index.md](index.md) — table of contents.

**Notes**:

- Source view docs in `docs/views/` left untouched (treated as
  immutable per `docs/CLAUDE.md`).
- Wiki pages cross-link concept-to-concept with `[[wiki-link]]` and
  point back to source docs with normal relative links
  (`../views/foo.md`).
- No per-view 1:1 mirror page — `views-catalog.md` plus the concept
  pages cover the synthesis-level material; the per-view docs remain
  the source of truth for protocol-level detail.

---

## 2026-05-25 — Mission §4 amendment: read-only local data socket

**Source**: `MISSION.md` §4 ("out of scope" list).

**Change**: replaced the blanket "no REST API or remote-control
surface" bullet with a stricter two-paragraph rule. The hard ban now
targets **control** surfaces specifically (no command channel, no RPC,
no remote configuration, no plugin loader, no shell-out). A
**read-only local data socket** (UNIX domain or `127.0.0.1`) that
mirrors the JSONL stream is now explicitly **in scope** as a
`tail -f`-style consumer hook for local SIEM forwarders.

**Why**: JSONL files are clunky for in-process tooling and force
filesystem polling. A read-only socket gives downstream tools a clean
hookup without ever giving sloth the ability to be told what to do.
The mission's passive-only spirit is preserved — there are no verbs
on the socket; you can only read.

**Not implemented yet**: this amendment opens the door. The socket
itself is future work — needs a `--data-socket PATH` flag, a writer
loop in `src/jsonl.c` (or a new `src/data_socket.c`), and a connection
test in the test suite.

---

## 2026-05-26 — Mutation-testing wiki page

**Source**: GitHub issue #4 ("Add a mutation-testing harness to
validate the test oracle"), `.github/scripts/mutate.py`,
`agents/dark-factory.md` §3.3.

**Created pages**:

- [mutation-testing.md](mutation-testing.md) — operator reference,
  how to read the report, what to do with each surviving mutant
  (real gap / equivalent mutant / dead code), implementation notes
  (force-rebuild, sandbox isolation), target priorities.

**Index updates**: added a "Factory infrastructure" section under
[[index]] holding the new page.

**Why**: closes the loop the dark-factory pattern doc opens — §3.3
states "if the test suite is 'yeah it mostly catches things,' you
are still at Level 3 — the human is the actual oracle." `make mutate`
is the mechanical check that the suite is stronger than that.
Baseline kill-rate for `src/alerts.c` lives in `PROGRESS.md`.

---

## 2026-07-02 — Version check-in architecture page

**Source**: issue #18 request for an automated version check-in and update
plan; `include/sloth.h`, `src/main.c`, `src/event_wake.c`,
`src/data_socket.c`, `README.md`, `RELEASE_v1.4.0.md`, `SECURITY.md`.

**Created pages**:

- [version-checkin.md](version-checkin.md) — architecture recommendation
  for periodic release checks, a separate staged self-update path, safety
  boundaries, implementation phases, and open questions.

**Index updates**: added [[version-checkin]] under "UI and infrastructure"
in [[index]].

**Why**: the issue explicitly asked for plan and architecture rather than
product code. The new page records a concrete design that fits sloth's
existing non-blocking main loop and passive-tool constraints, while still
laying out how a future source-download/build/install workflow could be
added with minimal interruption.

---

## 2026-07-02 — Version check-in phases 1-3 landed

**Source**: [[version-checkin]] recommendation; commits landing
`src/version.{c,h}`, `src/updater.{c,h}`, `examples/updater/`,
`SECURITY.md` rewrite.

**Created pages**:

- [manifest-format.md](manifest-format.md) — JSON schema for the
  manifest file that `--check-manifest` consumes.

**Index updates**: added [[manifest-format]] under "UI and infrastructure"
in [[index]].

**Doc updates**: [[version-checkin]] rewrote its "Recommended
implementation phases" section to mark phases 1–3 as landed and
phases 4–5 as deferred. `SECURITY.md` replaced its GitHub template with
a real supported-version policy, vulnerability reporting instructions,
and a pointer to `MISSION.md` for the passive-only guarantee.

**Why**: the design was already logged as an architecture proposal; this
entry records the first-code landing so a future reader can see when the
policy → module → checker sequence actually shipped and where the
follow-up phases are still open.

---

## 2026-07-14 — ICMP-tunnel detector (#40) JSONL field

**Source**: issue #40; commit adding `ALERT_TYPE_ICMP_TUNNEL` and the
`icmp_log_entry_t.payload_len` field.

**Doc updates**: [[jsonl-schema]] `icmp` record gained the additive
`plen` integer (payload bytes past the ICMP header) — the signal the new
`ICMP_TUNNEL` rule keys on. Additive per the schema-stability contract;
older records simply omit it.

**Index updates**: none (no new page).

**Why**: the JSONL schema is a downstream contract (MISSION §3), so a new
emitted field is logged even though it rode in on a detector change
rather than a dedicated schema revision.

## 2026-07-18 — Change-only snapshot emission (#42)

**Source**: issue #42 (log volume); commit adding a change cache to
`src/jsonl.c` that suppresses re-emission of unchanged snapshot rows.

**Doc updates**: [[jsonl-schema]] "State snapshot record types" gained a
**Change-only emission** paragraph. Rows are now written only when new,
changed, or `JSONL_HEARTBEAT_SECS` (300 s) stale — no schema/field change,
purely an emission-cadence change. `pnl_client` and `seqnum_client` are
converted first (≈45 % of production volume was unchanged rows); other
snapshot types follow the same pattern later.

**Index updates**: none (no new page).

**Why**: the emission cadence is part of the downstream JSONL contract —
consumers that assumed one row per entity per tick need to know the stream
is now change-driven with a 5-minute heartbeat floor, even though the
per-row fields are unchanged.

## 2026-07-28 — Data-socket clients get a change-cache baseline (#47)

**Source**: issue #47 (field report from a production appliance);
commit resetting the #42 change cache when `data_socket_tick()` accepts
a client.

**Doc updates**: [[jsonl-schema]] "Change-only emission" gained a
paragraph covering the data-socket case. Before this, the cache reset on
file-sink (re)open only, so a socket client connecting mid-run saw only
entities that changed *after* it connected — steady-state rows stayed
invisible to it until their next 5-minute heartbeat. The reset now also
fires per accept.

**Index updates**: none (no new page).

**Why**: same reason as the #42 entry — emission cadence is part of the
downstream contract. A consumer that reconnects needs to know it will be
re-synced with a full baseline rather than having to wait out a
heartbeat, since that determines whether reconnect is a viable re-sync
strategy at all.

## 2026-07-28 — UX personas + wifi-surveyor suite (and its first fix, #51)

**Source**: a request for a UX test persona simulating a WiFi security
survey; commit adding `docs/personas/`, and #51 which the suite's own
scoring turned up.

**Doc updates**: new `docs/personas/` tree — a README defining the
verdict scheme and `wifi-surveyor.md`, an eleven-scenario suite scored
against the tree. [[index]] gained a Reference entry pointing at it.
No wiki page was modified; the suite cites `docs/views/*` and `src/*`
as sources the same way a wiki page does, but it carries *results*, so
it is a fixture rather than a concept page.

**Index updates**: [[index]] § Reference.

**Why**: `make test` proves the parsers do what they say; it cannot say
whether what they say is what the operator needed. The suite is the
inspection step for that second question, and it earned its keep
immediately — scoring S2.1 surfaced that the evil-twin rule reports a
cross-vendor range extender as a CRIT rogue AP, which shipped as #51.
S2.1 is rescored `WRONG` → `PARTIAL`; the residual case (APs that emit
no 802.11k Neighbor Reports) is documented in the scenario rather than
closed.

## 2026-07-28 — Operator-designated networks (#52)

**Source**: issue #52, itself raised by scoring the [wifi-surveyor
persona suite](../personas/wifi-surveyor.md) scenarios S4.1 / S4.2;
commit adding `src/ownership.c` and the `MY_NET_RECON` rule.

**Doc updates**: `docs/views/alerts.md` gained a `MY_NET_RECON` row and
severity-scoping notes on `DEAUTH_FLOOD` / `AUTH_FLOOD`. README gained a
"Designating your own network" section. The persona suite rescored S4.1
`FAIL` → `PASS` and S4.2 `PARTIAL` → `PASS`, closing Q4.

**Index updates**: none (no new page).

**Why**: this is sloth's first **operator-supplied context** input —
previously the tool took observations and display preferences only,
never an assertion about the world. Worth recording as an architectural
first: the known-device roster (G4 in the persona doc) is the same shape
and should extend `ownership.c` rather than introduce a second
mechanism. The passive guarantee is untouched — a designation is a
label, and nothing is transmitted.

## 2026-07-28 — SQLite sink (#42) schema reference

**Source**: issue #42; commits 61700b5 (schema v1 + state bucket),
01dc317 (protocol flows), ec4a9b7 (event bucket), 78305dc (retention +
size ceiling), 376ab88 (KARMA / rogue-RADIUS evidence).

**Doc updates**: new [[sqlite-schema]] page — why the sink exists
against the measured 38 GB/day, the 38-table layout by tier, the upsert
semantics that make the file trustworthy, retention tiers, the MISSION
§2 guardrails and what "identifier versus secret" means in practice,
plus query recipes. README gained `--db` sections covering the flags.

**Index updates**: [[index]] § Reference, next to [[jsonl-schema]].

**Why**: the sink is a second durable contract alongside the JSONL
schema, and the parts a reader most needs are the ones not visible in
the DDL — that `assocs.source` is strongest-first so a naive MAX
silently downgrades confirmed handshakes; that detector evidence sits in
the finding tier so it cannot expire before the alert it justifies; that
SNMP community strings are deliberately absent even though the wire
format emits them; and the `auto_vacuum` caveat for files created before
that pragma landed.

## 2026-07-28 — Survey sessions and schema v2 (#56)

**Source**: issue #56 (persona S5.2); commit adding the `sessions`
table, `db_new_since()`, and a *New since last survey* report section.

**Doc updates**: [[sqlite-schema]] gained a **Survey sessions** section
and a rewritten schema-version note; the page is retitled schema v2 /
40 tables. README gained the repeat-survey paragraph. The persona suite
rescored S5.2 `PARTIAL` → `PASS`.

**Index updates**: none.

**Why**: the version note is the part worth recording. v2 exists
because `probe_clients.presence` (#53) added a *column* to an existing
table without a bump — and `CREATE TABLE IF NOT EXISTS` cannot apply
that, so v1 files failed on a confusing SQL error instead of the clear
version message. The rule is now written down: new tables are safe
without a bump, new columns on existing tables are not. The version
check also moved ahead of schema application so the clear message wins.

## 2026-07-28 — Headless operation and the poll-loop spin (#50)

**Source**: issue #50; commit adding `--headless`, `--no-color` /
`NO_COLOR`, and the `tui_poll_key` tty guard.

**Doc updates**: [[ip-palette]] gained a **Colour policy and headless
operation** section covering the split between "no colour" and "no
drawing". README gained a Headless operation section including the
spin-fix note. The persona suite's S1.3 caveat is removed.

**Index updates**: none.

**Why**: the issue as filed was about escape sequences in the journal,
and the fix for that is `--headless`. But measuring it turned up a
larger defect behind the same symptom: with stdin at EOF (systemd,
`< /dev/null`) `select()` reported stdin readable every time, so the
refresh interval never applied and the loop spun — ~76 000 redraws in
two seconds against an intended ~10, burning a core as well as flooding
the journal. Recorded here because the fix (`isatty` guard in
`tui_poll_key`) benefits interactive and `--no-color` runs too, not
only `--headless`, and a future reader tracing the flag will otherwise
miss why the guard exists.

## 2026-09-07 — FragAttacks tracker view (#75 slice 5)

**Source**: issue #75; commit adding `VIEW_FRAGATTACK` / `[c]`,
`src/views/fragattack.c`, `frag_snapshot()`.

**Doc updates**: [[fragattacks]] gained a **The view** section and its
intro/CVE-count corrected from "six" to "eight of twelve, seven
detectors" — stale since slice 4 landed and only now noticed while
touching the page. New per-view doc
[`docs/views/fragattack.md`](../views/fragattack.md).

**Index updates**: [[fragattacks]] bullet updated to mention the view
and the corrected count.

**Why**: seven detectors had been shipping since slice 1 with no
operator-visible surface short of grepping alert history. The view adds
no new data source — it mirrors `src/fragattack.c`'s existing per-BSS
counters — and deliberately adds no SQLite table or evidence blob,
since `src/alert_pcap.c` already carries better forensic evidence than
a truncated blob would. `[c]` is the key because `[f]` went to #73's
Research view first and was, by the time slice 5 landed, the only
letter still free in the global switch.

---

## 2026-09-15 — WPS vendor-string leakage (#77 slice)

**Source**: issue #77 ("Attack-hardware fingerprint layer"); the
buildable-without-hardware slice of it. `src/beacon_snoop.c`,
`src/beacon_snoop.h`, `include/sloth.h`, `src/jsonl.c`,
`src/views/beacon.c`.

**Doc updates**: [`docs/views/beacons.md`](../views/beacons.md) gained a
"WPS vendor-string leakage (#77)" section. [[jsonl-schema]]'s `beacon`
row gained the four new additive fields.

**Why**: #77 asked for a curated attack-hardware fingerprint corpus
(specific Cisco/Aruba/Ubiquiti/MikroTik stacks, Pineapple/Marauder/
eaphammer captures) and a pcap-fixture test plan — both blocked, the
first on "empirical fact about a binary" grounds `tool_fingerprint.c`
already documents, the second on `agents/AGENTS.md`'s no-pcap-fixtures
rule. The one bullet in the issue that needed neither — WPS Manufacturer/
Model Name/Model Number/Serial Number attribute parsing — is spec-defined
(WFA WPS 2.0 §12) and hand-testable from TLV bytes like every other
parser in this file. Shipped that slice only; see the issue-77 triage
comment for the rest.

---

## 2026-09-15 — Beacon IE-ordering fingerprint (#77 slice)

**Source**: issue #77, bullet 1 ("Beacon IE ordering fingerprint") — the
observable half. `src/beacon_snoop.c`, `include/sloth.h`, `src/jsonl.c`.

**Doc updates**: [`docs/views/beacons.md`](../views/beacons.md) gained an
"IE-ordering fingerprint (#77)" section. [[jsonl-schema]]'s `beacon` row
gained `ie_order_hash` / `ie_order_count`. [[tool-fingerprints]]'
"Adding a tool" asks captures to record the new hash.

**Why**: the bullet asks for an IE-order hash per BSSID matched against a
curated table of vendor stacks. The hash is spec-shaped (IEEE 802.11-2020
§9.3.3.2 fixes element order; Vanhoef et al., AsiaCCS 2016, established
presence/order as a device fingerprint) and hand-testable; the table is
not — it needs captures from each stack, the same wall
`tool_fingerprint.c` documents. Shipped the hash as a plain observable;
no signature field, no verdict. It also gives the "vendor-IE consistency
drift" follow-up something to compare.

---

## 2026-09-18 — Beacon TBTT jitter observable (#77 slice)

**Source**: issue #77, bullet 2 ("Beacon interval jitter") — the
observable half. `src/beacon_snoop.{c,h}`, `include/sloth.h`,
`src/jsonl.c`.

**Doc updates**: [`docs/views/beacons.md`](../views/beacons.md) gained a
"Beacon TBTT jitter (#77)" section. [[jsonl-schema]]'s `beacon` row
gained `tbtt_jitter_us` / `tbtt_jitter_samples` / `tbtt_jitter_resets`.

**Why**: the bullet asks for a rolling stddev of beacon inter-arrival
per BSSID. Measured from the receiver it would be worthless here — no
radiotap TSFT is guaranteed, the radio hops, and frames are lost. The
beacon body already carries the answer: IEEE 802.11-2020 §11.1.3
schedules TBTTs at whole multiples of the Beacon Interval and
§9.3.3.2 order 1 / §9.4.1.10 puts the transmitter's own TSF in every
beacon, so the residual against the nearest multiple is the AP's own
medium-access deferral on the AP's clock. The timestamp field was
previously not parsed at all — `beacon_parse` skipped bytes 24-31.

Shipped as measurement only. The issue's "8-40 TU = Marauder" figure
has no source that could be verified here, and `agents/AGENTS.md`
requires detectors to cite theirs; the measurement is spec-grounded,
the attribution is not. No alert rule, no TUI row, no signature row in
`tool_fingerprint.c`, and no `--db` column (a schema bump invalidates
every prior database file — the `phy_confirmed`/#60f precedent).

## 2026-09-21 — Data-socket record framing under backpressure (#93)

**Source**: issue #93 (external CISO/GRC review, finding F11).
`src/data_socket.{c,h}`, `tests/test_data_socket.c`.

**Doc updates**: [[jsonl-schema]] "Backpressure" became "Delivery:
whole records or none", with the overflow / stall / error table, the
loss-detection rule, and the EOF-fragment rule under "Framing"; new
`socket_gap` (socket-only) record section. README `--data-socket`
bullet, `docs/streaming.html`, `examples/consumer/README.md` and the
`sloth-stream.py` docstring said a slow client "loses lines"; they now
describe the queue.

**Index updates**: none (no new page).

**Why**: the writer sent the payload and its `\n` as two `send()`
calls and kept no state between them. An `EAGAIN` on the delimiter
left the client connected with no record of the missing byte, so the
next record was glued on — `{"a":1}{"b":2}\n`, which no JSONL parser
accepts. It also read `errno` after a *positive* short write, where
errno is stale, and could keep a client with half a record on the wire.
Each client now owns a queue of complete `payload\n` spans written from
a byte offset; short writes and `EINTR` retry, `EAGAIN` waits for the
next emit or tick, anything else closes. Overflow (512 KiB) drops only
whole records not yet started, and a client that accepts no bytes for
30 s is closed — a reader that stops can hold a TCP window shut without
ever producing `EPIPE`, so waiting for one is not a policy.

The loss signal is a new record type rather than a field on every
record: a per-connection `seq` on each line would give each client a
different byte stream and add a field that has no meaning in `-o FILE`.
`socket_gap` appears only after an actual drop, only on that
connection, so the schema change is additive and a healthy consumer
never sees it.

## 2026-09-22 — Private export files and reported write failures (#87)

**Source**: issue #87 (external CISO/GRC review, finding F05).
`src/secure_file.{c,h}` (new), `src/eapol_log.c`, `src/alert_pcap.c`,
`src/jsonl.c`, `src/db.c`, `src/pcap_write.c`, `src/main.c`,
`src/views/eapol.c`; tests in `test_eapol_log.c`, `test_alert_pcap.c`,
`test_jsonl.c`, `test_db.c`, `test_pcap_write.c`.

**Doc updates**: [[pcap-export]] gained "Permissions and failures" and
lost two stale claims (per-alert hits never appended to one file, and
`pcap_write.c` never handled all three paths). [[jsonl-schema]],
[[sqlite-schema]] and [[posture-report]] state the 0600 rule and the
refusal behaviour. `docs/views/eapol.md` gained "Export handling"; the
README Output section a file-permissions paragraph, and the `--db`
example now reads the 0600 file with `sudo`.

**Index updates**: none (no new page).

**Why**: the EAPOL directory was `mkdir(…, 0755)` and every file a plain
`fopen()`, so under the usual 022 umask a fresh PMKID export was
world-readable; SQLite likewise creates `0644 & ~umask` and copies that
to the WAL. Directory creation and most write errors were ignored. Now
dirs are 0700 and files 0600 by descriptor (`O_NOFOLLOW|O_CLOEXEC`,
relative to a directory fd validated once at startup), and an existing
path is validated and refused — never `chmod`ed — when it is a symlink,
foreign-owned, multiply linked, or group/other accessible. Each artifact
has a deliberate create mode: `eapol.22000` and `-o` append; handshake
pcaps are atomically replaced; alert and Packets-view pcaps are
exclusive with a numeric suffix; reports are validated then truncated.
Failures print once to stderr and are counted (EAPOL view shows it).

**Not done here** (owner decision): a separate opt-in for collecting
crackable material with a short default retention, and an explicit
group-sharing policy. Today a group bit is simply refused.

## 2026-09-23 — EAPOL handshake attempts and the 22000 message pair (#97)

**Source**: issue #97 (external CISO/GRC review, technical appendix T12
and T13). `include/eapol_log.h`, `include/sloth.h`,
`include/assoc_track.h`, `src/eapol_log.c`, `src/jsonl.c`; tests in
`test_eapol_log.c`.

**Doc updates**: [[jsonl-schema]] `eapol` record gained three additive
fields — `handshake_progress`, `replay_counter_ok`, `assoc_evidence` —
and the row now says what `handshake_complete` does and does not mean.
`docs/views/eapol.md` gained "Attempts, not flags" and "Message-pair
byte"; `docs/views/assoc.md`'s evidence table now names M3 rather than
"M2 with prior M1" as the EAPOL source.

**Index updates**: none (no new page).

**Why**: the pending record was keyed `(BSSID, STA)` with `m1_seen` /
`m2_seen`, no replay counter and no age bound, so a cached M1 paired
with any later M2 — across associations and across rekeys — and a new
M1 left the previous attempt's M2 and PMKID underneath it. That pair
was then handed to `assoc_observe(ASSOC_SRC_EAPOL, …)`, calling a
half-exchange an association. The record now holds one bounded
*attempt*: M1 and M2 pair only on equal Key Replay Counters
(802.11-2020 §12.7.2) within `EAPOL_PAIR_WINDOW_S`, a new M1 discards
everything that depended on the old ANonce, message role must agree
with frame direction, and association promotion moved to M3 — the AP
installing a key, which is the first point the authenticator commits.

The export's trailing message-pair byte was the literal `02`, which is
hashcat's M2+M3 category; sloth builds M1+M2 with the EAPOL blob from
M2, which is `00`. It is now derived by `eapol_message_pair()` from the
pair kind plus whether the replay counters were actually compared, so
bit 7 ("not replaycount checked") reflects what the tool did.

**Not done here**: validating the export against `hcxpcapngtool` and
confirming a known-key fixture cracks. There is no owned capture on the
build host and MISSION §2.2 forbids sloth running a cracker, so the
bit values are asserted against hashcat's published table and the
offline lab validation stays open on #97.

## 2026-09-23 — Alert incident lifecycle (#98)

**Source**: issue #98 (external CISO/GRC review, technical appendix
T14). `src/alerts.c`, `src/jsonl.{c,h}`, `include/sloth.h`; tests in
`test_alerts.c` and `test_data_socket.c`.

**Doc updates**: [[jsonl-schema]] gained the `alert.create` /
`alert.update` / `alert.escalate` / `alert.resolve` section (field
table, the material-change predicate, the resolve rule and its
reasons), `incident_id` on the `alert` record, and a plain statement of
what `count` measures; the common-envelope `type` row and the
versioning section were updated. `docs/views/alerts.md` gained an
"Incident lifecycle" section and a counter/timestamp table, and the
lines describing the engine, the `n` column and the `c` key were
corrected — they described emit-on-new-key-only behaviour.
`docs/streaming.html` gained an `alert.escalate` card and the "the
`alert` record is written only when the key is new" note.
`examples/consumer/README.md` and `sloth-stream.py` gained a lifecycle
section, a formatter for the four new types, and the warning that
`--type alert` alone never sees an escalation.

**Index updates**: none (no new page).

**Why**: `fire()` bumped `count`, refreshed the timestamp, replaced
detail and severity, then returned early when the key already existed —
and `jsonl_emit_alert()` ran only for new keys. A WARN→CRIT escalation
therefore changed sloth's engine and emitted nothing, so a consumer
paging on CRIT only ever held the WARN record written when the key was
created. `count` had the matching problem in the other direction: it
incremented on every evaluation tick of a retained condition, measuring
rule polls while being presented as an occurrence count.

An incident — one continuous run of a dedup key — now opens with
`alert.create`, carries one `incident_id` through every escalate and
update, and closes with exactly one `alert.resolve`. What is emitted is
a *material* change: any severity move (never throttled, in either
direction), or a changed `detail` at most once per 60 s. An evaluation
that re-renders identical evidence emits nothing, so a condition held
across 100 polls is one create and silence — and `observations` counts
only the evaluations whose evidence moved, beside `evaluations` (and
the unchanged `count`) for the rule ticks.

Resolve keys on `last_evaluated`, not `last_observed`, after 300 s: a
rule that stops firing is one whose evidence aged out of the source
ring, whereas a standing condition re-renders the same detail forever
and keying on observation would resolve and immediately re-create it
every five minutes. 300 s matches `JSONL_HEARTBEAT_SECS`. Durations run
on `CLOCK_MONOTONIC` through the #88 seam in `src/flood_window.c`;
every exported timestamp stays wall clock, because those are evidence.
A resolved incident stays in the TUI — the operator's history is not
the stream's business — but is evicted first under `MAX_ALERTS`
pressure, and an evicted live incident is resolved on the way out.

Everything is additive: four new record types, one new field on
`alert`, no field removed or repurposed. The `--db` `alerts` table is
untouched and `DB_SCHEMA_VERSION` stays 4.

**Not done here**: the issue's fourth Fix bullet ("revisit dedup keys
per F06/F07") and its third regression ("two distinct twin pairs under
one SSID: two incidents"). F06 was already done in #88; F07 is issue
#89 and still open, and `rule_evil_twin` still keys on `twin:<ssid>`,
so the two pairs merge before the lifecycle layer sees them. The layer
never merges across keys and will report two incidents the moment the
key distinguishes them; `test_lifecycle_two_twin_pairs_one_ssid_still_merge_see_89`
pins the current behaviour so #89 flips it deliberately.

## 2026-09-23 — Sensor health: capture-worker exits, pcap drops, table evictions (#91 slices 2-3)

**Source**: issue #91 (external CISO/GRC review, F09), slices 2 and 3 of
a 4-slice plan; slice 1 (requested-vs-confirmed channel) shipped in
`509fa71`. `src/capture/capture.{c,h}`, `src/capture/probe.{c,h}`,
`src/sensor_health.{c,h}` (new), `src/jsonl.{c,h}`, `src/views/iface.c`,
`src/main.c`, `include/sloth.h`; tests in `test_capture.c`,
`test_sensor_health.c` (new), `test_state.c` and `test_jsonl.c`.

**Doc updates**: [[jsonl-schema]] gained the `sensor_health` record —
table row, full field list, the per-stream block, the monotonic-total
rule, the change-only signature and an explicit statement of which
tables the eviction tally does and does not cover.
`docs/views/interfaces.md` gained a "Sensor health strip" section with
the three liveness words, the exit-reason table, and the same coverage
caveat; the slice-1 section's forward reference to slices 2-4 was
replaced by it. `examples/consumer/README.md` and `sloth-stream.py`
gained a `sensor_health` section, a formatter, and the note that it is
the one record type a *silent* sensor still emits.

**Index updates**: none (no new page).

**Why**: "healthy with no detections" and "not observing" were the same
observation. Three separate paths produced it. Both capture workers loop
on `pcap_dispatch()` and `break` on a negative return, then simply
returned — the pcap handle stayed open, `capture_is_open()` kept saying
yes, and the tables stopped growing. On a channel-hopping radio an empty
dwell is *normal*, so a dead monitor thread was indistinguishable from a
quiet channel indefinitely. `pcap_stats()` was never called at all, so
NIC and libpcap buffer drops were invisible. And every bounded table
discards observations when full, silently, so a sensor at max occupancy
and a sensor on an empty segment produced the same empty delta.

Each worker now classifies why it stopped — `stopped` (requested),
`iface_gone`, `perm_lost`, `not_activated`, `error` — and publishes the
verdict with libpcap's raw text beside it. The classification is pure
(`capture_classify_exit()`, above the `WITH_PCAP` guard like
`capture_activate_failed()` before it), so it is unit-tested from
hand-written return codes and error strings with no handle and no radio.
A requested stop wins over any error text, because `pcap_breakloop()`
makes the pending dispatch fail and reporting that as a fault would cry
wolf on every clean shutdown. `PCAP_ERROR` is split by case-insensitive
substring on libpcap's wording, which is not a kernel contract — an
unrecognised message degrades to `error` rather than being guessed into
a bucket, and `_exit_detail` carries the raw string so a consumer is
never left with only sloth's classification.

Liveness is `run_flag && exit_reason == none`, deliberately a
conjunction: a dead worker leaves the run flag *set*, because it broke
out of its loop rather than being asked to stop. `_open` 1 with
`_running` 0 is exactly the failure that used to be invisible.

`pcap_stats()` is polled once per tick. Sloth accumulates its own
lifetime totals from the per-tick deltas rather than echoing libpcap's
32-bit counters: a sample below the previous one is read as a counter
reset (the new value becomes the delta), so the exported total is
monotonic and a consumer differencing two samples never sees a negative
rate. A true 2^32 wrap would under-count by one wrap period — the
deliberate trade for keeping the common case exact. The first sample is
taken as both total and first delta rather than discarded as a baseline,
because the startup window is where an undersized buffer drops hardest.

`sensor_health` is the stream's only singleton record: one line per tick
about the collector, not one per table row. It has to be, since the
whole point is to say something when no other record exists. It is
change-only on the shared snapshot cache, but the signature covers
liveness, exit reasons, the channel pair, retune failures, the
cumulative drop counters and the eviction total — and deliberately not
`recv` or any delta. `recv` climbs every tick on a working sensor, so
signing over it would mean a line per second forever and the suppression
would be decorative. A drop counter moving is news; a packet counter
moving is not. Healthy sensors emit one line per 300 s heartbeat.

The TUI strip in the interface view follows the same rule in the other
direction: everything after the two liveness words is a fault and
appears only when non-zero, so a healthy sensor renders exactly
`health: cap up  mon up`. A strip that printed `drop 0  evict 0` every
second would train the operator to stop reading it.

Everything is additive — one new record type, no existing record, field
or name touched, `DB_SCHEMA_VERSION` unchanged (MISSION §4.3).

**Scope decision, flagged**: the eviction tally covers alerts, top
hosts, PNL clients, per-client PNL SSIDs, DHCP events, 802.1X EAP
sessions and the device table (which refuses a new entry rather than
evicting an old one — different mechanism, same meaning). It does
**not** cover the probe-client, beacon, seqnum, assoc or per-protocol
flow rings. The counted set is the one whose modules are in `TEST_SRCS`,
so every wired call site has a test that drives the real table past its
cap; the probe-client ring's eviction site lives in `src/capture/probe.c`,
which is compiled only under `WITH_PCAP` and is not in the test build, so
instrumenting it would have shipped untested wiring. Which tables are
covered is stated in both docs rather than left implicit, because a
tally that silently omits a table reads as "no loss" when it means "not
measured".

**Not done here**: slice 4 (benchmarking sequence correlation and
PNL-union at max occupancy) is out of scope for this change. The
issue's remaining hardware-dependent items stay open and are not
faked — the measured adapter/driver/kernel/band/width support matrix,
and comparing hopping against an independent reference receiver, both
need a radio this build host does not have. The dwell-servicing gap
(configured dwell != measured dwell, since dwell is only serviced when
the poll loop runs) and the monitor-specific frame counter tied to the
confirmed frequency are also untouched; the RF dwell heuristic still
attributes activity via `s->pkt_total`, the general capture counter.

---

## 2026-09-24 — #89 slice 1: evil-twin trust anchors removed

**Source**: issue #89 (external CISO/GRC review, F07), slice 1 of 3 per
the Captain's answers recorded on the issue 2026-09-24. Code:
`src/alerts.{c,h}`, `src/twins.c`, `src/views/{twins,beacon}.c`,
`src/jsonl.c`, `include/sloth.h`.

**Updated pages**:

- [alerts.md](alerts.md) — new "Severity vs confidence (#89)" section:
  the two axes, why most rules omit confidence, the two removed trust
  anchors, and the canonical pair-key shape.
- [jsonl-schema.md](jsonl-schema.md) — additive `confidence` on `alert`
  and the `alert.*` lifecycle records; additive `attributed` +
  `confidence` on `twin_episode`; the `real_bssid` / `twin_bssid`
  meanings now depend on `attributed`; canonical dedup-key note.
- [../views/alerts.md](../views/alerts.md) — `EVIL_TWIN` rule-table row.
- [../views/twins.md](../views/twins.md) — "Which half is the impostor"
  ranking, `?` glyph, Conf column, A/B headings.

**What changed in the detector**:

Three things, all removals of something the code treated as proof:

1. **An 802.11k neighbour report is no longer a suppressor.** It was an
   unauthenticated frame with veto power: an attacker advertising the AP
   it impersonated erased the finding. Now a confidence deduction that
   can demote a soft-signal severity and nothing more — a hard signal
   (attacker-tool OUI, BTM steer) is immune, so the attacker gets no
   severity lever.
2. **A matching vendor OUI is no longer a suppressor.** Three bytes the
   attacker writes. A same-OUI pair whose vendor-IE fingerprints
   contradict each other now fires; a same-OUI pair with no other signal
   stays quiet because it carries no evidence, which is a different fact
   from being trusted.
3. **RSSI no longer names the impostor.** It is a fact about distance,
   and in the commonest case it is backwards — the operator's own AP is
   the closest radio in the room. Unattributed pairs are ordered
   canonically and flagged `?`.

Plus: severity split from confidence (5..95 %, never 100), and the
canonical pair key so two candidate pairs under one SSID both survive.
The key shares #98's dedup/incident machinery rather than forking a
second scheme — it flips #98's own
`test_lifecycle_two_twin_pairs_one_ssid_*` assertion, which that issue
left pinned to the broken count with a note naming #89.

**Out of scope, deliberately**: the JSON inventory file, the
`--my-ssid`/`--my-bssid` flag merge and the inventory content hash are
slice 2; the UI separation of over-the-air impersonator vs neighbouring
AP vs wired-attached rogue is slice 3. `site` is left empty rather than
derived from an observed SSID or BSSID — the Captain's constraint on the
issue, and the exact defect class this slice removes.

**Not done here**: `attributed` and `confidence` are not persisted to the
`--db` `twin_episodes` table. That needs a `DB_SCHEMA_VERSION` bump and
a migration, which is more than this slice warrants; the canonical
BSSID ordering does however fix a real defect in that table's primary
key `(ssid, real_bssid, twin_bssid)`, which previously swapped — and so
inserted a duplicate row — whenever the pair's two RSSIs crossed.

---

## 2026-09-25 — `KARMA_AP` severity/confidence split (#90)

**Updated pages**: [alerts.md](alerts.md), [tool-fingerprints.md](tool-fingerprints.md).

`KARMA_AP` fired CRIT unconditionally once one BSSID beaconed ≥3
distinct SSIDs — a long-lived AP that legitimately renamed itself a
few times over a session scored the same as an active PineAP lure.
Applied the same severity/confidence split #89 gave `EVIL_TWIN`:

- Bare SSID count is now a WARN candidate (`- candidate,
  uncorroborated` in the detail); CRIT requires PNL overlap (the
  actual PineAP Beacon-Response mechanism), a shared-victim
  deauth-then-lure chain, or a verified tool signature match.
- **Deauth-then-lure now requires a shared victim.** The prior check
  (`karma_deauth_active()`, both in `src/alerts.c` and duplicated in
  `src/karma_detect.c`) fired on *any* recent flood anywhere in range,
  crediting every KARMA candidate with an unrelated victim's bad luck.
  `karma_deauth_lure_victim()` (`src/karma_detect.c`, shared by both
  callers) now requires a station deauthed off a *different* BSSID
  whose PNL asks for one of this candidate's SSIDs, or who has since
  associated with it.
- `tool_fingerprint_match()` gained an `unverified` out-param so a
  caller can tell a genuinely thin match from one the existing
  confidence cap was silently capping. The alert detail marks an
  UNVERIFIED match with a trailing `?`, matching the `[11?]`
  unconfirmed-retune convention #91 introduced in the interface view.
- PMKID observation stays informational only — it never escalated
  severity, and the fix makes that explicit in code comments: a
  legitimate 802.11r/PMK-caching exchange also produces one.

Additive-only: `confidence` reuses #89's `fire_conf()` engine plumbing
and JSONL field; no alert type id renamed, no `DB_SCHEMA_VERSION` bump
(`karma_candidates.score` keeps its column, just a corrected input to
the same formula).

---

## 2026-09-25 — approved-inventory trust anchor (#89 slice 2)

**Created page**: [inventory.md](inventory.md).
**Updated pages**: [index.md](index.md), [alerts.md](alerts.md),
[jsonl-schema.md](jsonl-schema.md),
[../views/alerts.md](../views/alerts.md),
[../views/twins.md](../views/twins.md).

Slice 1 removed three false trust anchors from the evil-twin rules and
left the detector with none at all: it could say "these two radios
disagree" and never "that one is not mine". This slice adds the anchor —
the operator's own `--inventory` JSON, the only trust input in the
family that does not arrive over the air.

- **Loader** (`src/inventory.c`): hand-rolled recursive descent, no new
  dependency. The tree had no JSON *parser* — `jsonl.c`/`formatter.c`
  only write and `updater.c`'s `scan_str_field` is a flat key scanner
  that cannot express `networks[].bssids[]` and would match `"ssid"`
  inside a string value. **All-or-nothing**: malformed JSON, wrong
  types, over-size, duplicate SSIDs/BSSIDs, bad MACs, control bytes,
  a NUL, deep nesting and `\u` each fail with a reason and a byte
  offset, loading nothing; a failed load leaves a previously valid
  inventory in force. `--inventory` exits non-zero rather than starting
  without the anchor the operator asked for.
- **Detection**: `INV_MISMATCH` is `+50` positive evidence and **hard**,
  so a spoofed 802.11k neighbour claim cannot erase it and a same-OUI
  clone becomes visible. `INV_APPROVED` on both halves makes the pair a
  non-candidate — a sole suppressor, deliberately: what #89 removed were
  suppressors sourced from frames the attacker writes, and the test is
  whether the adversary can reach the input. The weak/strong branch
  demotes an approved pair to WARN instead of silencing it, because a
  downgrade lane under one SSID is a finding whoever owns the radios.
- **Unconfigured is unchanged.** Pinned by
  `test_no_inventory_keeps_slice1_behaviour` — an operator who never
  writes a file must not silently lose detection.
- **Flag merge**: `--my-ssid` / `--my-bssid` (#52) are **unioned** with
  the file, never intersected. Adding a flag must not be able to
  manufacture a rogue out of the operator's own AP.
- **`site` is configuration only** (owner decision, 2026-09-25): `--site`
  or the file's `site` field, nothing else, flag wins, order-independent.
  No `site_source` field — there is no second source. A site derived
  from the uplink would re-key the canonical pair key on every roam and
  fragment one impersonator into several incidents.
- **Identity is the content hash**: 16 hex chars of SHA-256 over the
  file's bytes, stamped into every alert and export that consulted it as
  the additive `inventory` JSONL field. Emitted only by rules that
  actually read it. The `version` string is a label — two files may both
  claim one.
- `security_profile` is parsed, validated and displayed but **not**
  matched against the observed cipher: that needs a normalisation table
  between operator vocabulary and beacon-derived `enc` strings, and a
  wrong row in it alerts on the operator's own APs.

Additive JSONL only; no `DB_SCHEMA_VERSION` bump. Slice 3 (UI separation
of impersonator / neighbour / wired-attached, plus the controller
correlation hook) remains open.

---

## 2026-09-25 — Strict observation becomes the default (#84 slice 2)

**Updated pages**: [dashboard.md](dashboard.md), plus
[`docs/views/dns.md`](../views/dns.md),
[`docs/views/dashboard.md`](../views/dashboard.md) and the README.

Slice 1 built the seam — `dns_lookup_cached()` for names sloth already
observed, `dns_resolve()` as the single choke point for active reverse
resolution — and deliberately changed nothing that flowed through it.
This slice decides the policy, on the Captain's written instruction
recorded on the issue: **strict observation is the default.**

- `dns_resolver_set_enabled()` defaults **off**
  (`DNS_RESOLVER_DEFAULT_ENABLED`). `test_resolver_enabled_by_default`
  inverted to `test_resolver_disabled_by_default`; that assertion
  existed precisely to make this flip arrive as a deliberate edit
  rather than as drift, and this is that edit.
- **The worker thread is gated.** `dns_init()` no longer creates the
  resolver thread unconditionally. Since the worker owns the only
  `getnameinfo(3)` call in the tree, a strict run cannot resolve even by
  accident — "the DNS worker is never started" is now a property of the
  process, not a branch taken per lookup. It also no longer starts a
  *second* worker when called twice, which two test suites do.
- **The two remaining ungated callers are routed.** The UDP/443 QUIC
  decoder (v4 and v6) called `dns_resolve()` on the capture thread for
  every packet, consulting no toggle — a cold cache turned capture
  itself into a reverse-DNS generator. It now calls
  `capture_quic_hostname()`, which is passive unconditionally.
  `top_hosts_update()` resolved on every poll regardless of the `[n]`
  names/numeric toggle; it now follows it, so the two gates compose.
- **Flags.** `--allow-active` opts in and prints exactly one stderr line
  naming what it enabled. `--strict` is an accepted no-op that *locks*
  the guarantee for the run; the lock lives in `src/dns.c`, not in the
  argv parser, so it is a cross-module invariant. A command line
  carrying both is refused in either order rather than silently
  resolved in favour of one.

**Not done here**: the nl80211 scan-trigger limiter and the
telemetry/Avahi profile are slice 3, and the README positioning rewrite
is sequenced after the profile is verified on real hardware. Both halves
of the DNS lookup API still return a shared static buffer documented
main-thread-only while the capture thread reaches the decoder path —
that race predates #84 and was not touched inside a behaviour flip.

---

## 2026-09-25 — data-socket exposure guard (#86, transport half)

**Created page**: [data-socket-exposure.md](data-socket-exposure.md).
**Updated pages**: [index.md](index.md), [../streaming.html](../streaming.html),
[../../README.md](../../README.md), [../../examples/README.md](../../examples/README.md).

The Captain's decision on #86 (2026-09-25) was **no crypto in sloth** —
in-process TLS/mTLS and bearer tokens are rejected, the design is parked
in #100, and the transport stays local. This slice makes "no remote
exposure by default" technically true rather than merely conventional,
and writes down the boundary that replaces the crypto.

- **Remote-bind guard.** A `tcp:` spec outside `127.0.0.0/8` — including
  the `0.0.0.0` wildcard — is refused unless
  `--data-socket-allow-remote` is passed; the refusal names the flag and
  offers the `ssh -L` one-liner. With the flag, the bind proceeds and
  warns, naming address, port, and the fact that the stream is
  unauthenticated and unencrypted. The check runs **before `socket()`**,
  so a bind nobody opted into never reaches the kernel.
- **Loopback is the whole `/8`, not `127.0.0.1`.** `127.0.0.2` is
  equally unreachable off-host and an operator using one must not start
  needing a flag. Classification is done on the address `inet_pton()`
  parsed, not on the string, and `unix:` is unaffected in both
  directions. No working configuration changed.
- **`unix:` sockets are now created 0600.** They were created at the
  process umask — `0755` on a default `0022` host, i.e.
  world-connectable. The page states that 0600 plus the uid-ownership
  check from `f2bf0b5` is kernel-enforced peer authentication, which was
  not true until this commit: the mode is now forced with `umask` across
  the `bind()` (not `chmod()` after it, which leaves the socket
  listening at the looser mode first). This is the recommended
  deployment and the page says so plainly rather than burying it.
- **The three supported remote paths, with commands that run**:
  `ssh -N -L 8765:127.0.0.1:8765 user@sensor`; the new mutual-TLS
  stunnel templates; and `examples/forwarder/sloth-forward.py`, which
  connects as a *local* client and pushes outbound to HEC / syslog /
  Elasticsearch / Loki / Datadog / webhook — so nothing listens remotely
  on the sensor at all.
- **`examples/stunnel/`** ships sensor- and reader-side configs with
  `verify = 2` on both ends, because one-sided TLS protects this stream
  from a passive listener and not at all from an active one. The README
  leads with the `accept`/`connect` swap, the one error that fails open.
  **No systemd unit ships** — `FACTORY.md` §7 keeps deployment under
  operator control, so the unit is an inline example on the wiki page
  instead, matching the forwarder README's precedent.

The page is explicit about the one thing sloth cannot assert about
itself: whether this closes an external reviewer's "remotely exposed"
finding is the reviewer's sign-off. The auth/TLS half of #86 stays open.

---

## 2026-09-25 — Correlation honesty: what the evidence supports (#94)

**Source**: external CISO/GRC review (Todd Luther, 2026-09), issue #94.
The finding is not a missing feature — it is that two outputs stated
conclusions their evidence does not support, and both produce records
that could be quoted in a personnel investigation or used to point at a
person in a room.

**Doc updates**: [mac-randomisation.md](mac-randomisation.md) rewritten
around the limits on use, the seven acceptance requirements, the measured
false-pair rate, and the configuration; `alerts.md` gained
*Corroboration before intent* and *Records are not conclusions about
people*; `jsonl-schema.md` documents the seven additive
`seqnum_correlation` fields; `retention.md` gained §3b for the two
in-memory correlation horizons; `docs/views/seqnum.md` and the
`MY_NET_RECON` row in `docs/views/alerts.md` rewritten.

**Sequence correlation.** The pre-#94 rule minimised **absolute** modular
distance over the cross product of two 8-entry trails and accepted any
pair inside a flat 64-seqnum / 30-second window, with nothing expiring
anywhere, then labelled the result `LIKELY SAME DEVICE`. Five checks now
gate a pair, and each removes a class of false pair rather than tuning a
threshold:

- **freshness** — both addresses heard within `--correlate-retain`
  (default 300 s) of *now*. Without it two trails that were once close
  kept producing current suggestions for the life of the process.
- **ordering + exclusivity** — the earlier address must be finished
  before the later one starts. One radio holds one address at a time, so
  interleaved transmissions are two radios however close their counters
  sit. This is the check that does most of the work in a dense room.
- **direction** — the counter advanced *forward* by 1…64. Absolute
  distance cannot separate +5 from −5, and only one of those is a
  rotation. Zero is excluded: a repeated value is a duplicate, and
  duplicates are the commonest coincidence there is.
- **continuity** — each trail runs forward on its own before it is
  extrapolated across the seam.
- **a score above the floor**, replacing the categorical verdict.

**Measured, not estimated.** The issue offered scale intuition —
129/4096 differences inside modular distance 64, ≈ 3.15 % per comparison
for two independent uniform 12-bit values. That is an estimate about a
model; real trails are dependent. `test_dense_environment_false_pair_rate`
builds 64 independent radios over only 512 counter positions, each in its
own non-overlapping slot, and prints the rate on every `make test`:
**472/2016 = 23.413 % before, 59/2016 = 2.927 % after**, top score 80 %.
The test asserts a bound set *from* the measurement (< 4 %), so it fails
if the rule is ever loosened, and does not encode the estimate.

**The score is a ranking, not a probability.** Stated plainly in the
docs because it is the one thing a reader will get wrong: how often a
reported pair is really one radio depends on the base rate of rotations,
which sloth cannot observe. In a room of sixty randomising handsets and
no rotations, every accepted pair is wrong whatever it scores. This is
also why the heat-red "possible rotation" row is **structural** as well
as numeric — it requires exactly one randomised address, the shape
rotation actually produces, because coincidences reach the same numeric
band and no number derived from the same evidence can separate them.

**`MY_NET_RECON`.** Uncorroborated it is now LOW at 25 % confidence and
says `probed for designated network … uncorroborated`; the word
*reconnaissance* requires positive corroboration (sustained probing, or a
PNL naming two or more designated networks). A randomised MAC does not
corroborate — it describes the handset population — and neither does the
*absence* of an observed association, because an incomplete capture is
the benign case the rule exists to respect. Three exonerations:
designated association, the `--known-mac` roster, and association by a
seqnum-correlated sibling address — which closes the randomised-probe /
real-association case where exact-MAC matching accused a device that was
on the network the whole time.

**Deliberate test change.** `test_my_net_recon_fires_for_unassociated_client`
pinned `ALERT_SEV_WARN` for the bare observation while the rule's own
comment conceded "a former guest's phone produces it honestly". That
assertion was pinning the over-claim, not guarding a regression, so it
was rewritten as
`test_my_net_recon_uncorroborated_is_low_and_unqualified` rather than
worked around.

**Configurable, with a stated purpose.** `--no-correlate` and
`--correlate-retain SECS`, announced at startup so an operator does not
have to read the source to learn the capability is on. Purpose: keep
device counts, alert dedup and transit passes from being inflated by MAC
rotation — not to build a movement history.

**Flagged decision (taken on a default, not an answer).** Triage asked
whether "rename outputs" meant display text only or also the JSONL alert
type ids, and the question was never answered. Proceeded on the stated
default: **human-readable text changed, type ids kept**. `MY_NET_RECON`
and every other id is untouched, because renaming one is a non-additive
schema break under MISSION §4.3 and would reach the sloth-ios consumer.
Everything new is an added field. No `DB_SCHEMA_VERSION` bump.

---

## 2026-09-25 — #84 slice 3: scan trigger, discovery and the positioning rewrite

**Source**: issue #84 (external CISO/GRC review, Todd Luther, 2026-09),
slice 3 of 3. Slices 1–2 built the passive/active split in the resolver
and made strict observation the default.

**What changed.**

- **`src/observe.{c,h}`** is new and small: one owner for the run's
  observation policy. The strict lock moved out of `src/dns.c`, which
  held it in slice 2 when the resolver was the only active path worth
  gating. The nl80211 scan trigger and the Avahi carve-out both have to
  honour the same lock and neither can depend on the DNS module, so the
  policy is now its own object every subsystem asks. `dns.c` keeps only
  the resolver's own enable bit and delegates the lock.
- **The nl80211 scan trigger is gated and instrumented.**
  `trigger_scan_async()` used to fire `NL80211_CMD_TRIGGER_SCAN` from the
  ordinary poll loop, unconditionally. The decision, the rate limiter and
  the message construction are now split into
  `linux_wifi_prepare_scan_trigger()`, which returns 0 when policy or the
  limiter refuses. Under the default profile — and, locked, under
  `--strict` — **zero requests are built**, and no socket is opened
  either. Counting at the builder rather than at `sendto(2)` is the
  point: a request that was built and then dropped is still a request the
  code was willing to make.
- **The scan-trigger rate limiter is genuinely per-interface.** It was a
  single function-static `time_t` shared by every interface behind a
  comment claiming per-interface limiting, so the first radio
  `find_wlan_ifaces()` enumerated consumed the whole budget and the rest
  were triggered only when it happened to be quiet. Fixed rather than
  documented as global: the enumeration order is fixed, so "global" does
  not mean fair, it means one radio is preferred and the others starve —
  and a monitor radio alongside an uplink is the deployment sloth
  targets. `find_wlan_ifaces()` caps at 8, so an 8-slot table gives every
  enumerated radio its own slot with no allocation.
- **`--strict` suppresses mDNS discovery**, enforced inside
  `discovery_publish()` rather than at the call site. sloth still
  transmits nothing itself, but avahi-daemon announcing on its behalf is
  the host's presence on the wire.
- **README positioning rewritten**, which the issue sequences last. The
  old headline claim — "never injects packets, never scans, never
  modifies kernel state" — was the thing under review and is gone. What
  replaces it says only what the code enforces, names the two active
  behaviours in a table, and states plainly what has *not* been proven
  (over-the-air validation with an independent receiver).

**Deliberate asymmetry, flagged.** The scan trigger is off by *default*;
discovery is suppressed only under the explicit `--strict` lock. The
Captain's written decision of 2026-09-25 names the resolver and the scan
trigger, not discovery, and the carve-out already requires a routable
`--data-socket` bind plus `--data-socket-allow-remote` — two explicit
operator acts — so it cannot fire on a default run at all. Silently
dropping it would break sloth-ios discovery for a deployment that asked
for it.

**Not touched.** `MISSION.md` §2/§3 and `agents/AGENTS.md` still carry
the older "never scans, never modifies kernel state" phrasing. The
charter is the Captain's to author (§4.3) and `agents/` is a high-signal
surface, so the inconsistency is surfaced on the issue rather than
edited here.

---

## 2026-09-26 — #89 slice 3: impersonator / neighbour / wired separation

**Source**: issue #89 fix list, final bullet — *"Distinguish in the UI:
over-the-air impersonator vs. neighboring AP vs. unauthorized AP
attached to the wired network. RF alone cannot establish wired
attachment; leave a hook for controller/switch/DHCP correlation."*

**Updated pages**:

- [jsonl-schema.md](jsonl-schema.md) — additive `ap_class` and
  `wired_attachment` on the `alert`, `alert.*` and `twin_episode`
  records, plus a note on why they are two axes and why a missing
  `wired_attachment` must be rendered as unknown rather than as "not
  attached".
- [../views/twins.md](../views/twins.md) — the category table, the new
  `Class` / `Wired` columns and legend, and the reasoning for keeping
  wired attachment off the class enum entirely.

**Notes**:

- **Two of the three categories are decidable, one is not, and that
  asymmetry is the whole slice.** `ap_class` (`impostor` / `neighbor` /
  `declared` / unknown) comes from RF plus the approved inventory,
  because impersonation is an over-the-air behaviour. Wired attachment
  is not observable from any frame — a Pineapple on an LTE uplink and a
  rogue bridged onto the access VLAN beacon identically — so it is a
  separate field that no rule in `src/alerts.c` can set, defaulting to
  unknown and rendering as `?`.
- **The hook** is `src/wired_attach.h`: one in-process registration
  slot for a future switch CAM / controller / DHCP correlator. Not a
  plugin loader (no dlopen, no path), not a control surface (nothing
  reaches it from the network or the CLI), and registering a correlator
  grants it no permission to transmit — MISSION §2 applies to it like
  anything else. One slot, no stacking: two correlators disagreeing is
  an unresolved question, not a vote.
- **Classification is a label, never a gate.** No class suppresses an
  episode, moves a severity or changes a confidence; with no inventory
  configured an operator sees exactly what they saw before, plus two
  columns reading `?`. A classifier that could silence a finding would
  be a new sole suppressor — the bug class #89 exists to remove.
- **`ALERT_DETAIL_LEN` 256 → 320.** The same-security twin detail was
  calibrated to land at exactly 255 bytes worst case, so appending
  ` [class=… wired=…]` pushed it over and `-Wformat-truncation` caught
  it. Grown rather than trading a field away, because the field that
  would have been truncated is `wired=?` — the one statement that stops
  a reader assuming sloth checked the wire.

## 2026-09-26 — #86 slice 3: data-socket examples use /run

**Source**: issue #86 — the documented `unix:` socket examples should
model the deployment `data-socket-exposure.md` recommends, not a path
another local user controls.

**Updated pages**:

- [../quickstart.html](../quickstart.html),
  [../index.html](../index.html) and
  [../views/interfaces.md](../views/interfaces.md) — `unix:` examples
  now spell `/run/sloth.sock` (was `/tmp/sloth.sock`, and `/var/run`
  in the interfaces doc).

**Notes**:

- **Why `/run`.** `/tmp` is world-writable, so anyone can create the
  path before sloth starts. `init_unix()` already refuses a non-socket
  or foreign-owned path (f2bf0b5), which turns a plant into a denial
  of service rather than a hijack, but examples are what people copy.
  `/run` is root-owned and is what the refusal hint names.
- **Not done yet.** `README.md`, `docs/streaming.html`,
  [jsonl-schema.md](jsonl-schema.md) and the `examples/consumer` and
  `examples/forwarder` READMEs still show `/tmp/sloth.sock`. They are
  the next sweep. The `RELEASE_v1.*.md` notes are historical and stay.
- **Known rough edge.** The forwarder examples connect without `sudo`,
  and a 0600 socket that root creates refuses any other uid. This was
  true before with `/tmp` too, and `data-socket-exposure.md` §5 has the
  same shape. It needs a sudo or group note in a later pass.

---

## 2026-09-26 — #96: docs-consistency test for version and counts

**Source**: issue #96 — README, SECURITY and help text state the
version, view count and alert-rule count, and each has drifted from the
build before.

**Updated pages**:

- `../../SECURITY.md` — the archived row of the supported-versions
  table reads "every tag before the newest" (was "v1.8.0 and below",
  which left v1.8.1 in no row once it was tagged).
- `tests/test_docs_consistency.c` (new) — compares claims in
  `README.md`, `SECURITY.md`, the help card and `print_usage()` with
  `SLOTH_VERSION`, `VIEW_COUNT` and `ALERT_TYPE_COUNT`.

**Notes**:

- **Fixed grammar, no model.** Counts come from a closed word pattern:
  `<N> [live|passive|ncurses|alert]* views|rules`. README must yield
  its known claims, so a reword that slips past the grammar fails
  instead of passing silently.
- **Coupling.** SECURITY.md may name only `SLOTH_VERSION`. The commit
  that bumps the version must edit SECURITY.md in the same commit.
- **Limits.** Counts written as words ("six alert rules") are not
  read. The help-card check only catches a count or version later
  hard-coded into `help.c`.
- **Out of scope.** `MISSION.md` and `agents/` are not checked. The
  "9304 assertions" figure in `agents/AGENTS.md` and README is stale
  (10712 now) and is left for the owner.

## 2026-09-26 — #95: test suite under ASan and UBSan in CI

**Source**: issue #95 — parsers read bytes off the air and the wire; a
unit test that passes while reading past its buffer is a false green.
#83's EAPOL-Key over-read was only confirmed by a manual ASan run.

**Updated pages**:

- `.github/workflows/ci.yml` — new blocking `sanitize` job runs
  `make test` with `-fsanitize=address,undefined
  -fno-sanitize-recover=all` and leak detection on.
- `tests/test_tls_log.c` — the JA4 extension-reorder test swapped two
  extensions with an overlapping `memcpy`; both copies now read from
  the pristine fixture. Same bytes, same assertions.

**Notes**:

- **One finding, in a test.** The overlapping `memcpy` was the only
  sanitizer report across 10712 assertions; nothing in `src/`.
- **Fix, don't suppress.** Zero leaks, so no `tests/lsan.supp`. A
  future third-party entry needs a reason per line and never covers
  sloth's own allocations.
- **Coverage limit.** Only `sloth_test` is instrumented, and it is
  built without `WITH_PCAP`/`WITH_NCURSES`: pcap capture paths, ncurses
  rendering and the `sloth` binary are not sanitized.
- **Out of scope.** `agents/AGENTS.md` still describes CI as the
  six-variant `-Werror` build only; left for the owner.

## 2026-09-26 — #86: mDNS discovery uses the data-socket exposure classifier

**Source**: issue #86 — `discovery_routable_tcp_port()` kept its own
copy of "is this spec routable" and had drifted from the bind guard in
`src/data_socket.c`.

**Updated pages**:

- `src/discovery.c` — routable now means
  `data_socket_spec_is_remote() == 1`; the port comes from the new
  `data_socket_spec_tcp_port()`.
- `src/data_socket.{c,h}` — `data_socket_spec_tcp_port()` exported,
  built on the binder's strict `parse_host_port()`.
- `src/discovery.h` — comment no longer describes a 127.0.0.1-only rule.
- `tests/test_discovery.c` — 5 tests, 20 assertions.

**Notes**:

- **The bug.** Only 127.0.0.1 counted as loopback, so
  `tcp:127.0.0.2:8765` bound without `--data-socket-allow-remote` and
  was then advertised over mDNS as a LAN service. `atoi()` read
  `8765x` as 8765 where the binder rejects the spec.
- **One classifier.** The advertisement can now only describe what the
  exposure guard allowed. #84's `--strict` gate in `discovery_publish()`
  is unchanged.
- **Still advertised.** `0.0.0.0` binds every interface and needs
  `--data-socket-allow-remote`; now pinned by a test.
- **Limits.** `data_socket_spec_tcp_port()` has no direct tests in
  `tests/test_data_socket.c`, and duplicates the parse sequence in
  `data_socket_spec_is_remote()`. Both are follow-ups.

## 2026-09-26 — #95: evil-twin taint table locked against the probe thread

**Source**: issue #95 — `g_taint` in `src/alerts.c` was written on the
main loop and read from the probe thread (via `eapol_log.c` writing a
.22000 line) with nothing ordering the accesses.

**Updated pages**:

- `src/alerts.c` — `g_taint_mu` guards mark, query and clear; eviction
  body is `taint_mark_locked()`.
- `src/alerts.h` — thread-safety contract documented;
  `EVIL_TWIN_TAINT_MAX` exported.
- `tests/test_alerts.c` — concurrent mark/query test, 16 assertions.

**Notes**:

- **Leaf lock.** Nothing but memcmp/memcpy runs under `g_taint_mu` and
  `time()` is read before locking, so taking it under `eapol_log.c`'s
  `g_mu` cannot deadlock.
- **Red signal is TSan.** With the locks stubbed a TSan run reports 2
  races; without TSan the new test only catches the race by chance.
  CI gains a reliable signal when the #95 TSan slice lands.
- **Limits.** The post-join capacity check runs on a cleared table, and
  the leaf-lock invariant is documented, not mechanically enforced.

## 2026-09-26 — #84: --strict doc claims corrected to match code

**Source**: issue #84 — README and the data-socket exposure page
claimed `--strict` blocks `--hop` and closes every on-wire path. The
code gates only `--allow-active` and the mDNS advertisement.

**Updated pages**:

- `README.md` — WiFi SIGINT usage: `--strict` refuses `--allow-active`
  only; `--hop` is the separate MISSION §2 carve-out. `--strict` and
  `--data-socket` bullets name a routable data socket as a remaining
  path.
- `docs/wiki/data-socket-exposure.md` — `--strict` suppresses the
  advertisement, not an opted-in routable listener.

**Notes**:

- **Owner decision open.** Whether `--strict` should also refuse
  `--hop` or a routable socket is left to the owner; the docs describe
  today's behaviour.
- **Limits.** `sloth --help` in `src/main.c` still over-claims and
  needs a code slice. The README "exactly two behaviours" paragraph
  predates this change and omits `--hop` and the routable socket.

## 2026-09-26 — #87: export permission contract documented

**Source**: issue #87 — the permission hardening shipped a fixed
on-disk contract, but only the EAPOL page described it and its closing
line read like guidance on group access while triage Q3 is still open.

**Updated pages**:

- `docs/wiki/retention.md` — new §4.1: per-artifact creation mode
  (0600 files, 0700 directories, independent of umask), write strategy
  and refusal behaviour. `--snapshot-out` added to §4 and to §6 known
  gaps as not covered (plain fopen).
- `docs/views/eapol.md` — sudo/group line replaced with current
  behaviour: no group mode, gid not checked, a group-accessible
  existing path is refused and left unchanged.

**Notes**:

- **Behaviour, not policy.** Both pages say what the code does and
  point to #87 Q3; SECURITY.md is untouched.
- **Scoped claims.** SQLite side files are lstat-checked by path, not
  pinned to a descriptor. "Refused, not repaired" covers append and
  truncate targets and directories only; EXCL artifacts step to `_N`
  and the per-handshake pcap is replaced by rename.
- **Limits.** The main `--db` is reopened by path after its check.
  `--snapshot-out` ignores write errors after open. §6 still says a
  failed write disables the sink, which #87/#92 changed to
  count-and-retry.

## 2026-09-26 — #95: RF quality counters locked against the probe thread

**Source**: issue #95 — `g_ch`/`g_n` in `src/rf_quality.c` were written
by `rf_quality_observe()` on the probe thread for every monitor-mode
frame and read by the poll loop's snapshot with nothing ordering the
accesses.

**Updated pages**:

- `src/rf_quality.c` — `g_mu` guards observe, retry/badFCS pct,
  is_degraded, snapshot and clear; `roll_if_stale()` runs only under
  it; pct body is `pct_locked()`.
- `src/rf_quality.h` — thread-safety contract documented.
- `tests/test_rf_quality.c` — concurrent observe/snapshot test, 13
  assertions.

**Notes**:

- **Leaf lock, table-wide.** Eviction rewrites a slot's identity, so
  per-slot locks would still need a table lock; critical sections are
  at most a 64-entry scan. Snapshot holds the lock for the whole pass
  so each row is self-consistent.
- **Red signal is TSan.** With the locks stubbed TSan reports races
  (exit 66); a plain build caught the tear 1 of 3 runs. CI gains a
  reliable signal when the #95 TSan slice lands.
- **Limits.** The reader checks `is_degraded` only for false positives
  on clean channels. `rf_quality_snapshot()` still writes
  `s->channels[]` unlocked, so callers must own `sloth_state_t` (true
  today: poll loop only).

## 2026-09-26 — #82: EAP-WSC decoder (WPS M1–M8 inside EAP Expanded Type)

**Source**: issue #82. Its PIN-brute and Pixie-Dust asks were declined in
triage because sloth had no EAP-WSC decode path. This slice adds that
path as a stateless parser.

**Updated pages**:

- `src/eap_parse.c`, `src/eap_parse.h` — `eap_wsc_parse()` and
  `wsc_msg_name()`: RFC 3748 §5.7 Expanded Type 254 gated on WFA SMI
  0x00372A / vendor-type 1 (WSC 2.0 §7.7); Op-Code, MF/LF flags,
  Message Length; §12 TLV walk for Message Type 0x1022, UUID-E 0x1047,
  MAC 0x1020, bounded by EAP Length. `eap_type_name(254)` now returns
  "Expanded".
- `tests/test_eap_parse.c` — 9 hand-built-frame tests (+155
  assertions).

**Notes**:

- **Fragments.** Middle fragments are skipped because their body starts
  mid-value. A final fragment (MF and LF clear) looks the same as an
  unfragmented message, so it is walked. Its msg_type is untrusted
  until the session layer reassembles.
- **Tolerance.** Fixed-size attributes with the wrong length are
  ignored. Duplicate TLVs resolve last-wins. Op-Code and Message Type
  are not cross-checked. Each is a job for the session layer.
- **Naming.** 0x1020 is the generic MAC Address attribute and is the
  Enrollee MAC only in M1, so the field is `mac`.
- **Not yet wired.** Nothing calls it at runtime. The wave-7 WPS session
  table is the first caller, and wave-11 fuzzing targets it.

## 2026-09-26 — #92: EAPOL handshake pcap carries original capture timestamps

**Source**: issue #92. The per-handshake pcap stamped every record with
the processing time (`time(NULL)`) and a zero `ts_usec`, so a capture
backlog shifted it and M1..M4 of one exchange collapsed into the same
second.

**Updated pages**:

- `include/eapol_log.h`, `src/eapol_log.c` — `eapol_observe_dot11()`
  takes `(ts_sec, ts_usec)` from the pcap header; `pending_t` stores
  per-message usec; `write_handshake_pcap()` writes both. The
  `eapol_observe_dot11_at()` seam from #97 is folded in and removed.
- `src/capture/probe.c` — `on_probe_frame` passes `hdr->ts` through.
- `tests/test_eapol_log.c` — 3 hand-built-frame tests that read back the
  written record headers (+19 assertions). `tests/test_alerts.c` and
  `tests/test_fragattack.c` get one-line signature updates.

**Notes**:

- **One clock for EAPOL.** The pairing window, event ts, LRU
  `last_seen` and the `eap_track` rogue-RADIUS session stamps now use
  capture time. Live capture is the same wall-clock domain, so no
  comparison crosses domains.
- **Clamp.** A `ts_usec` outside 0..999999 is stored as 0. Probe never
  enables nanosecond precision; if it ever does, the pcap magic must
  change to 0xa1b23c4d and the clamp revisited.
- **Open.** `frag_observe()` still takes `time(NULL)` for the same
  frame. That is left for a later #92 slice or the wave-4 stop-flags
  edit of probe.c.

---

## 2026-09-26 — #95: DNS lookups return into a caller-owned buffer

**Source**: issue #95. `dns_lookup_cached()` and `dns_resolve()`
returned a pointer into one static `g_result`. The capture thread
(`capture_quic_hostname()`) read it while the main thread
(`dns_resolve()` for top_hosts and the packet detail pane) could be
overwriting it, so a QUIC log record could carry a torn hostname. This
closes the race the #84 entry above left under "Not done here".

**Updated pages**:

- `src/dns.c`, `src/dns.h` — all three lookups take `(ip, buf, sz)`;
  the name, or a copy of ip on a miss, is copied under `g_mu`,
  truncated and NUL-terminated. `g_result` removed. `DNS_NAME_MAX`
  (256) added and used for the cache host field.
- `src/top_hosts.c`, `src/views/packets.c`, `src/capture/capture.[ch]`
  — callers pass their own buffer; `capture_quic_hostname()` gains
  `(buf, sz)`.
- `tests/test_dns.c` — held-at-once, miss, truncation, NULL/0 buffer
  and a two-thread lookup-vs-resolve test (+35 assertions with
  `tests/test_top_hosts.c`). Snoop and capture tests moved to the new
  signature.

**Notes**:

- **Contract.** NULL buf or `sz == 0` returns ip and writes nothing;
  every other path returns buf. `dns_lookup()` is kept on the same
  signature so the compatibility spelling cannot bring back a static
  buffer.
- **top_hosts** resolves into a `hostname[64]`-sized temporary, keeping
  the old 63-character truncation.
- **Race gate.** The two-thread test is probabilistic; the
  held-at-once test is the deterministic proof. Reliable detection of
  a regression depends on the TSan CI slice.
- **Open.** `dns_fmt_addr` is not covered by the "any thread" note in
  `dns.h`; it is main-thread only today.

## 2026-09-27 — #86: data-socket listener and client fds are close-on-exec

**Source**: commit `d3170da`, issue #86 (last item on the fix list).

sloth keeps the data socket open for its whole life. Without
`FD_CLOEXEC`, any child it exec()s inherits the listener and every live
client, so that child can `accept()` on, or read, the unauthenticated
JSONL stream.

**Updated pages**:

- `src/data_socket.c`: on Linux the listener comes from
  `ds_socket()` with `SOCK_CLOEXEC|SOCK_NONBLOCK`, and clients come
  from `accept_cloexec()` (`accept4()` with the same flags), so the
  flag is set atomically. `_GNU_SOURCE` is defined for this file only,
  and only under `__linux__`. Other targets set `fcntl(F_SETFD,
  FD_CLOEXEC)` after the call, check it, and close the fd if it fails.
- `src/data_socket.h`: one test-hook comment. Passing NULL to
  `data_socket_test_set_accept_fn()` now restores the close-on-exec
  wrapper, not plain `accept`.
- `tests/test_data_socket.c`: three tests (+12 assertions) check
  `fcntl(F_GETFD) & FD_CLOEXEC` on the UNIX listener, the loopback TCP
  listener and two accepted clients.

**Notes**:

- **Coverage gap.** Reverting only the static `g_accept_fn` initializer
  to `accept` stays green, because earlier tests pass NULL first. The
  initial default has no coverage that is independent of test order.
- ~~**Open.** The liveness-probe socket in `unix_path_removable()` is
  still not close-on-exec.~~ **Closed 2026-10-05**: it is created
  close-on-exec with the module's other sockets, and the "every fd this
  module owns" comment is now true rather than aspirational. The entry
  is struck rather than deleted — a changelog that quietly loses its own
  open items stops being a record of what was outstanding when.
- **Open.** A docs sweep for `unix:/tmp/sloth.sock` is outstanding in
  README.md, docs/streaming.html, docs/wiki/jsonl-schema.md and
  examples/{consumer,forwarder}/README.md. Authenticated remote
  delivery is tracked in #100.

## 2026-09-27 — #95: worker stop flags behind a mutex (C99)

**Source**: commit `9bfb808`, issue #95.

The capture, probe and DNS workers were stopped through a plain `int`
flag. It was written on one thread and read on another with no
synchronisation, which is a data race in C99. Stop paths also checked
the flag and cleared it in two separate steps, so two stoppers running
at once could both `pthread_join` the same thread, which is undefined
behaviour.

**Changes**:

- `src/capture/capture.{c,h}`: new `capture_run_flag_t` (a mutex plus
  an int) with `get`, `set` and `take`. `take()` clears the flag and
  returns its old value atomically. It is defined outside `WITH_PCAP`
  so the tests can run it under TSan without libpcap.
- `src/capture/probe.c`: uses the same helper. `probe_set_iface()` now
  clears the flag when `pthread_create` fails.
- `src/dns.c`: the flag stays under `g_mu`, because the condvar needs
  it. The worker reads it only while holding the lock, and
  `dns_cleanup` checks and clears it in one step.
- `src/main.c`: `g_quit` is `volatile sig_atomic_t`.
- Tests (+16 assertions): the flag contract, a polling worker stopped
  mid-loop, concurrent `take()`, and concurrent `dns_cleanup()`.

**Notes**:

- **Open.** SIGINT and SIGTERM can be delivered to worker threads, so
  the C99 guarantee for `g_quit` formally covers only a handler on the
  same thread. Blocking them with `pthread_sigmask` is a follow-up.
- **Open.** Start and stop are not safe to run concurrently, because
  the flag is set before `pthread_create`. Only the main thread starts
  and stops workers today.
- **Coverage gap.** The exclusivity test catches a `take()` written as
  a get followed by a set only by chance. The new spin loops have no
  timeout. The pcap worker loops themselves are not tested.

## 2026-09-27 — #90: tool-signature provenance exported per alert

**Source**: commit `ef7db0d`, issue #90.

A KARMA_AP alert that named a tool (ESP32 Marauder, WiFi Pineapple)
said so only in free-text detail. A JSONL consumer could not tell which
signature row matched, which revision of it, or that every shipped row
is research-derived and has never been validated against a capture.

**Changes**:

- `src/tool_fingerprint.{c,h}`: each row has a stable `id` and a
  `version`. The shipped rows are `esp32-marauder-01` and
  `pineapple-mk7-01`, version `research-2026-09-04`. Ids are never
  reused or renamed; a capture that replaces a row keeps its id and
  moves its version. `tool_fingerprint_match_row()` returns the
  winning row, and the older matchers wrap it.
- `include/sloth.h`, `src/alerts.c`: `alert_t` carries `sig_id`,
  `sig_version`, `sig_evidence` and `sig_validated`. They are stamped
  in `fire_inv` and refreshed on every evaluation, so a match that
  disappears mid-incident stops being exported.
- `src/jsonl.c`: alert and lifecycle records emit `signature_id`,
  `signature_version`, `validated` (JSON boolean) and
  `signature_evidence`, and omit all four when nothing matched.
  Additive: no schema-version bump, no CLI change.
- `src/karma_detect.{c,h}`, `src/views/karma.c`: `karma_tool_match()`
  builds the observation for both the rule and the [y] view, and
  `tool_attribution_format()` renders it. An unverified match reads
  `[ESP32 Marauder/med? provisional]` in both places.
- Docs: `jsonl-schema.md` (new fields; `confidence` is also emitted by
  KARMA_AP and MY_NET_RECON), `alerts.md`, `karma.md`,
  `tool-fingerprints.md`.
- Tests (+95 assertions), including a data-socket test that pushes
  every unverified row through the real rule, engine and socket.

**Notes**:

- **Owner questions.** `research-2026-09-04` or the literal
  `unversioned` for unverified rows? Is a JSON boolean right for
  `validated`, given the rest of the schema uses 0/1 ints?
- **Open.** A matched [y] row runs to about 122 columns and wraps on
  the 100-column minimum terminal; the attribution should be truncated
  to the remaining width. The second legend line is not counted in the
  page budget (`LINES - 5`), so a full list clips it.
- **Open.** The explicit PMKID_OBSERVED /
  BEHAVIOR_CONSISTENT_WITH_ACTIVE_COLLECTION / CONFIRMED_ATTACK states.

## 2026-09-27 — #85: capture allow-list pinned by ifindex, scope state reported

**Source**: commit `7da4b15`, issue #85.

`--iface` and `--monitor-only` were enforced by matching interface
names through a cache. A rename, delete or ifindex reuse could make a
stale name authorise traffic from the wrong interface, and nothing told
the operator when the requested scope was no longer being observed.

**Changes**:

- `src/capture/capture.{c,h}`: `capture_policy_pin()` pins the
  allow-list to (ifindex, name) pairs before the worker starts. A frame
  is admitted only when its SLL2 ingress index matches a valid pin.
  `capture_scope_poll()` revalidates each pin every tick. On delete,
  rename, reuse or lookup failure it clears the pin (sticky) and bumps
  a generation counter under `g_mu`. `capture_scope_state()` returns
  none, enforced, no_capture or degraded.
- `src/jsonl.c`: sensor_health appends `scope`, `scope_not_enforced`,
  `scope_requested`, `scope_enforced` and `scope_generation`, all in
  the change-only signature. Additive.
- `src/views/iface.c`: the health strip shows `scope degraded N/M` or
  `scope no-capture` only when something is wrong.
- Docs: `jsonl-schema.md`, `docs/views/interfaces.md`;
  `examples/consumer/sloth-stream.py`.
- Tests (+101 assertions), using a seeded interface table that changes
  between ticks and hand-built SLL2 headers.

**Notes**:

- **Owner question.** When an adapter is unplugged and returns under
  the same name with a new ifindex, should it stay failed closed until
  restart (what ships), or be re-pinned by name mid-run?
- **Open.** A transient `if_indextoname()` failure also fails a pin
  closed for the rest of the run. It shows as `scope degraded`.
- **Open.** An ifindex reused between two ticks is admitted until the
  next revalidation (documented). A dead worker with a live handle
  reads `enforced`. [m] can still retarget the probe radio under
  `--monitor-only`.
- **Deferred.** The `out_of_scope_dropped` counter (wave 8).

## 2026-09-27 — #95: blocking cppcheck job, and the bug its first pass found

**Source**: commit `154079c`, issue #95.

The sanitizer jobs only see code the suite executes. A static pass over
all of `src/` and `research/` catches defects on paths no test drives.

**Changes**:

- `.github/workflows/ci.yml`: new `cppcheck` job on ubuntu-24.04. A
  guard step fails unless the binary is exactly 2.13.0. Default Linux
  configuration only (the -D set mirrors `make`); warning, portability,
  performance and information classes plus errors; any unlisted finding
  fails the run.
- `tests/cppcheck.supp`: 23 `id:file` entries, each with its reason.
  An entry that stops matching an analysed file fails the job
  (unmatchedSuppression).
- `src/views/alerts.c`: the alert detail panel printed last_seen as
  "First seen": two `localtime()` results shared one static struct tm.
  Now `localtime_r` into stack storage. New test in
  `tests/test_alerts.c` (+6 assertions), red before the fix.
- `src/capture/capture.c`: `%u` → `%d` for an int protocol number.
- `src/http_log.c`: dropped a redundant `e &&` guard that the next
  statement contradicted.

**Notes**:

- **Owner question.** Convert the 10 main-thread `localtime()`/`gmtime()`
  sites to `localtime_r()` and drop their suppressions?
- **Owner question.** Add a second cppcheck pass for the embedded
  configuration, so WITH_*=0 paths are analysed?
- **Open.** An `id:file` entry hides a new same-id finding in the same
  file; an entry for a renamed or deleted file is not reported stale.
  Both are stated in the list header.
- **Open.** `src/pcap_write.c:30` dereferences a `localtime()` result
  without a NULL check (pre-existing; cppcheck does not flag it).
- **Not done.** clang-tidy.

## 2026-09-28 — #85 wave 8: out-of-scope drop counter

**Source**: issue #85, deferred from the wave-5 slice above.

The scope boundary could fail an individual frame silently: a pin
rejection or an unattributable frame under an active allow-list left no
trace beyond the drop itself. `scope`/`scope_enforced`/`scope_generation`
say whether the boundary is intact, not whether it is being tested.

**Changes**:

- `src/capture/capture.{c,h}`: `capture_frame_in_scope()` now bumps a
  module-local lifetime counter whenever an active allow-list refuses a
  frame — an unattributable ifindex, a non-SLL2/short frame that can't
  carry one, or an ifindex with no valid pin. The unrelated runtime `[y]`
  deselect (unrestricted stream) does not touch it — that's an operator
  toggle, not an authorization failure. New accessor
  `capture_out_of_scope_dropped()` plus a test-only reset.
- `src/jsonl.c`: sensor_health appends `scope_dropped`, in the
  change-only signature alongside the other `scope*` fields — a scope
  boundary starting to refuse frames is exactly the kind of news that
  heartbeat already treats as urgent. Additive.
- Docs: `jsonl-schema.md` (field table, sample record, cadence note);
  `examples/consumer/sloth-stream.py` surfaces it as a fault-only line.
- Tests (+9 assertions): counts distinct rejection reasons, stays at
  zero for admitted frames, for unrestricted "can't-tell" frames, and
  for the runtime deselect; reset zeroes it; the JSONL field reflects
  the accessor. Three mutations (drop the `restricted` guard on each of
  the two capture.c increment sites; hardcode the emitted field to 0)
  each turned one test red, reverted.

**Notes**:

- **Open**, same as the parent slice: the residual window where an
  ifindex reused between ticks is admitted until the next
  revalidation — those frames are not scope-boundary refusals and
  correctly don't count here.

## 2026-09-30 — Complete-reference build + GitHub wiki sync (#103)

Seven new concept pages turn the wiki into the complete information
source for sloth:

- `what-sloth-does.md` — one-screen map: surfaces, 35 views, 61 alerts,
  outputs, the passive line.
- `how-wifi-works.md` — 802.11 reference: bands/channels, the three frame
  classes, discover→auth→assoc→key, security generations, roaming, MAC
  randomisation, each tied to the sloth view that sees it.
- `monitor-mode.md` — the four NIC modes, what monitor mode gathers that
  managed/promiscuous cannot, how to enable it (external), the limits.
- `where-exploits-happen.md` — attack surface mapped to the join sequence
  and to each `ALERT_TYPE_*` detector.
- `wifi-sigint-techniques.md` — six passive collection techniques, each
  mapped to a view, with the tradecraft/policy limits (incl. #94).
- `cli-reference.md` — authoritative flags/args/keybindings/env/exit
  codes from `src/main.c` and `src/view_labels.c`.
- `wifi-state-of-the-art.md` — living Wi-Fi radar (Wi-Fi 7 MLO, Wi-Fi 8 /
  802.11bn schedule, WPA3/Dragonblood, FragAttacks, SSID confusion),
  web-sourced items dated and linked.
- `wiki-maintenance.md` — source-of-truth + sync mechanism + the standing
  agent duty.

Sync infrastructure so agents keep the wiki updated automatically:
`.github/scripts/wiki_sync.sh` renders `docs/wiki/` into `sloth.wiki.git`
(index→Home, strips front matter, rewrites relative links, generates
`_Sidebar`/`_Footer`, deletes removed pages); `.github/workflows/
wiki-sync.yml` runs it on every push to main touching `docs/wiki/**`.

Repo instructions updated: `docs/CLAUDE.md`, `agents/AGENTS.md` (new
"Wiki" duty section), `README.md` (wiki = complete reference). `index.md`
gained a "Read this first" section linking all seven.

---

## 2026-10-01 — `--collect-handshakes` + `--handshake-retention` (#87)

**Source**: the owner's written decision on issue #87 (2026-09-30):
crackable material is gated behind an opt-in, off by default, with a
7-day default retention sweep at startup and daily.

**Updated pages**:

- `cli-reference.md` — the two new flags in the output group,
  `--eapol-dir` marked as requiring the opt-in, the synopsis group list,
  and exit code `2` extended with both new refusals.
- `retention.md` — new **§2c** "Handshake exports: the opt-in and its
  sweep": what is swept, when, the whole-file-by-mtime granularity limit
  on `eapol.22000`, the never-follow-a-symlink rule, and the limit that
  retention needs a live opted-in collection. §4's "no retention"
  table rows for the EAPOL artifacts corrected to 7 days, §4.1's
  directory row noting the gate is checked before the directory is
  created, and two new entries in §6 Known gaps.
- `what-sloth-does.md`, `pcap-export.md`, `monitor-mode.md`,
  `evil-twin-reproducer.md` — `--eapol-dir` now names the opt-in, and
  every runnable command line that would have exited `2` was corrected.

Also outside `docs/wiki/`: `README.md` (output section, DB retention
paragraph, the quickstart command, the EAPOL view row) and
`docs/views/eapol.md` (§ Export handling).

**Not changed**: `MISSION.md` §2.2 already frames the 22000 export as
material the *operator* cracks, never sloth; the gate narrows what
reaches disk and needed no mission change.

## 2026-10-04 — operator-tunable detector thresholds (#82)

The owner accepted #82's WPS rate thresholds "each behind a config
knob" on 2026-09-30, and nothing could satisfy it: every behavioural
threshold in `src/alerts.c` was a `#define`, and sloth had exactly one
`getenv` (`NO_COLOR`). Owner decision 2026-10-04 settled the surface as
one repeatable flag over a named registry rather than ~20 flags.

- `src/tune.{c,h}` — 23-row registry, indexed by a `tune_id_t` so the
  detector hot path is an array index and not a string compare. Each row
  carries a name, the shipped default, a range and a unit. Bounds
  exclude only values that make a rule meaningless (a count under 1, a
  zero-length window), not values an operator might legitimately want.
- `--tune NAME=VALUE` (repeatable) and `--tune-list`. An unknown name, a
  non-integer, a missing value or an out-of-range number **exits 2**.
  That is the design point, not strictness for its own sake: a knob the
  operator believes they set but did not is worse than no knob, because
  the run looks tuned and behaves stock.
- `src/alerts.c` and `src/karma_detect.h` — the 22 `#define`s and
  `KARMA_SSID_THRESH` now expand to `tune_val(...)`. Every use site is
  unchanged, so any site that needed a compile-time constant would have
  failed the build rather than silently changing meaning.
- `sensor_health` gains `tuned_count` and `tuned` (additive), and the
  Interfaces health strip gains a fault-only `tuned N/M` token. A raised
  threshold can silence a detector, so a quiet sensor and a detuned one
  must not look alike — to a consumer or to the operator at the
  terminal.
- `tests/test_tune.c` — 15 cases. The weight is on the rejections:
  unknown name, prefix-of-a-real-name (`ssh.brute` must not match
  `ssh.brute_force`), out-of-range at both ends, every malformed spec
  shape, and that nothing moves on any rejection. Also that the spec
  array still matches the enum order, since a reordering would remap one
  rule's threshold onto another's value with every test still green.

**Deliberately not tunable**: the `RECON_CONF_*` confidence weights.
Those decide what a corroborator is *worth*, not when a rule fires;
retuning them rewrites what a confidence percentage means in the export,
which is #89/#90 territory and not an operator dial.

**Not changed**: `MISSION.md`. A threshold is an observation parameter,
not a rule of engagement — nothing here lets sloth transmit, scan or
write kernel state.

## 2026-10-05 — #86: finish the `/run/sloth.sock` docs sweep

**Source**: the open item recorded under the 2026-09-27 `#86` entry above.

**Changed pages**: [jsonl-schema.md](jsonl-schema.md) (2 lines). The rest
of the sweep is outside `docs/wiki/`: `README.md`, `docs/streaming.html`,
`examples/consumer/README.md`, `examples/consumer/sloth-stream.py`,
`examples/forwarder/README.md`, `examples/forwarder/sloth-forward.py` —
45 lines in all, every one a `unix:/tmp/sloth.sock` in a copyable example.

**Why**: `/tmp` is world-writable, so any local user can pre-plant the
socket path. Since `f2bf0b5` `init_unix()` refuses a path that is not a
socket or is owned by another uid, which makes a plant a denial of
service rather than a hijack — but an example an operator copies should
not model a path somebody else controls. Slice 3 (`6d5b024`) moved
`docs/quickstart.html`, `docs/index.html` and `docs/views/interfaces.md`
and deferred these; four of the files carried both spellings at once.

**Closes the open item** from the 2026-09-27 entry. `git grep
"tmp/sloth.sock"` now matches only `RELEASE_v1.*.md`, `METRICS.md` and
the historical lines in this log, all of which are records of what was
true at the time and stay as they are.

**Notes**:

- Docs only — no code, CLI, JSONL or schema change. `/run/` and `/tmp/`
  are the same width, so no example's column alignment moved.
- **Open.** The consumer and forwarder examples still run without
  `sudo`, and a root-created 0600 socket refuses a different uid, so
  they likely fail with EACCES as written. Unchanged by this sweep and
  pre-existing with `/tmp`; same shape as data-socket-exposure.md §5.

## 2026-10-05 — the two threshold mechanisms reconciled (#82)

Two sessions answered the same owner decision ("each behind a config
knob") in parallel and both landed: `d652502` added three explicit flags
with module statics behind them, `4206fe7` added the generic `--tune`
registry. `main` carried two idioms for one job.

- `src/tune.{c,h}` gains `wps.pin_brute_cycles`, `wps.lockout_cycles`
  and `wps.pbc_concurrent`, plus `tune_set_id()` for setting a knob by
  id. Their `lo` is 1, not the 2 used by the other counts, because these
  three inherit the validation `alerts_set_wps_*` already published —
  widening a shipped CLI contract is the break this reconciliation
  exists to avoid.
- `src/alerts.c` drops the three statics; the setters and accessors now
  read and write the registry. Signatures and the documented 1/0 return
  are unchanged, so `--wps-pin-brute-cycles` and friends behave exactly
  as shipped.

**The bug this closed, which was not merely tidiness.** A threshold
moved through the old statics reached no export: `--wps-pin-brute-cycles
900` silenced `WPS_PIN_BRUTE` while `sensor_health` still read
`tuned_count` 0 and the health strip showed nothing. That is precisely
the "a detuned sensor must not look like a quiet one" confusion `tuned`
was added to resolve, and the flags bypassed it. Either spelling is now
recorded.

5 new cases (+35 assertions): defaults agree with the `WPS_*` macros and
the accessors; both spellings reach one value with last-writer-wins; the
flag path reaches `tuned`; the published 1/0 and reject-zero-or-less
contract still holds at the boundary; `tune_set_id()` rejects a bad id
and an out-of-range value without moving anything. Verified by mutation:
making `tune_set_id()` accept without recording turns all five red, plus
`test_wps_pbc_threshold_is_configurable` from the original slice — so the
reroute is load-bearing for the earlier coverage too.

## 2026-10-06 — `CAM_WS_DISCOVERY`: ONVIF cameras over WS-Discovery (#106 slice 1)

New passive parser `src/onvif_discovery.c` reads UDP/3702 (multicast
239.255.255.250 / ff02::c) — the OASIS WS-Discovery 1.1 multicast
protocol an ONVIF camera uses to announce itself (Hello on join, Bye on
leave, ProbeMatches/ResolveMatches answering a Probe/Resolve sloth
merely overheard). Nothing here is transmitted by sloth: every field
read (`EndpointReference`, `Types`, `Scopes`, `XAddrs`) was already put
on the wire, unauthenticated, by the device itself.

New `ALERT_TYPE_CAM_WS_DISCOVERY` (WARN, alert count 65 → 66), fired
once per distinct camera (`Types` naming a `NetworkVideoTransmitter`),
keyed by its `EndpointReference` UUID so a DHCP lease change doesn't
split one camera into two alerts. `alert_technique()` returns `""` —
same reasoning as `ALERT_TYPE_OPEN_SETUP_AP` (#80): this is the
camera's own exposure, not an adversary enumerating it, so ATT&CK T1046
(Network Service Discovery) would claim an active step sloth did not
take. Cited in `research/papers/ws-discovery-onvif.md`.

This is slice 1 of #106 — the signal picked first because it needs no
watchlist, no OUI table and no owner decision: the ONVIF scope grammar
is fully specified, so the frames are hand-buildable without a capture.
The remaining signals (mDNS/SSDP camera service types, default-credential
RTSP/HTTP, setup-mode SoftAP) are later slices on the same issue, gated
on open questions recorded there.

---

## 2026-10-07 — bounded raw 802.11 evidence ring (#92)

**Updated**: [ring-buffers.md](ring-buffers.md) — new "The evidence ring
is bounded by bytes, not by rows" variation;
[jsonl-schema.md](jsonl-schema.md) — `evict_evidence_frame` added to the
`sensor_health` eviction tally (the field list, the counted-set prose
that `tests/test_sensor_health.c ::
test_schema_doc_lists_every_counted_table` holds to the enum, and the
worked example line).

`src/evidence_ring.c` retains whole captured frames — radiotap included
— addressed by a monotonic event ID rather than by a flow. The gap it
closes: `alert_pcap_dump()` selects supporting packets by `match_ip`, so
the detections with no IP (evil twin, deauth flood, KARMA) shipped with
zero frames behind them, and the general packet ring could not stand in
because it keeps `min(caplen, 64)` bytes.

Documented as a ring-buffer *variation* rather than a page of its own:
it is the same bounded-history idea with four deviations (byte arena
plus metadata ring, RAM-scaled sizing, ID-keyed lookup, counted
eviction), and the per-record fidelity contract belongs beside the code
in `src/evidence_ring.h` where a future reader of the struct will be.

Memory-only, which is what lets it land while the question of what the
on-disk exporter may write is still open on #92: full frames include
EAPOL/PMKID material, and #87 gates *writing* that to disk. Evidence
filenames, exclusive creation, the hashed manifest and the
`storage_error` event remain unshipped — later slices, all of which
touch a file.

---

## 2026-10-08 — MLD MAC collision detector (#104 slice 4)

New `ALERT_TYPE_MLD_MAC_COLLISION` (CRIT, T1669): the same (MLD MAC,
link_id) pair reported with two different affiliated addresses.
IEEE 802.11be §9.4.2.312 ties one `link_id` to one stable hardware
address for the association's life; `mle_observe()` now counts a
later conflicting binding rather than merging it into the roster.
New research page
[802.11be-9.4.2.312-mld-identity.md](../../research/ieee/802.11be-9.4.2.312-mld-identity.md).
Alert count 68 → 69, synced across `MISSION.md`, `README.md`,
`agents/AGENTS.md`, `index.md`, `sloth.md`, `what-sloth-does.md`,
`attack-map.md`.

## 2026-10-10 — `[m]` Channel: 6 GHz no longer reads as 5 GHz (#91)

5 GHz and 6 GHz channel numbers overlap (37, 149, …), so the two
`band_for()` copies in `src/views/beacon.c` and `src/views/channel.c`
could not tell them apart — both guessed purely from the channel
*number*, and a 6 GHz AP on a number inside the 32-177 range (most of
the common ones) was labelled `5 GHz`. `docs/views/channel.md`'s own
mockup already showed channel 37 as `6GHz`, which the code could not
actually produce.

New shared `ap_band_label(channel, channel_source)` (`src/beacon_snoop.c`,
declared in `sloth.h`) checks `channel_source == CH_SRC_HE_6GHZ` first —
that subfield of the HE Operation element exists only on a 6 GHz BSS, so
it settles the question regardless of the number — and only falls back
to the numeric 2.4/5 GHz ranges otherwise. The old, unreachable 181-233
"6 GHz" branch (no real channel number is ever that) is dropped rather
than carried forward. `channel_summary_t` gained a `channel_source`
field, promoted to `CH_SRC_HE_6GHZ` and never un-set once any
contributing AP reports it, so the `[m]` Channel view's aggregated rows
get the same fix. New additive JSONL field `channel_summary.band`
(`docs/wiki/jsonl-schema.md`), so a log consumer and the TUI read the
same band for the same row.

Known, accepted gap left for a later slice: `channel_summary_t` is
still keyed by channel number alone, so a 5 GHz and a 6 GHz AP sharing
a number are still one row, not two — correctly labelled now, but still
one row's worth of `ap_count`/`Top SSID` for two different frequencies.

## 2026-10-13 — #87: --snapshot-out routed through the private-file helper

**Source**: issue #87 — `--snapshot-out` was the one created artifact
still written with a plain `fopen(path, "w")`: mode `0666 & ~umask`
(0644 under the usual 022), a symlink at the final component followed,
whatever already sat at the path neither validated nor left alone. Its
eight `fprintf`s and its `fclose` were unchecked and the function
returned 0 unconditionally, so `src/main.c` announced a truncated or
failed write as "site snapshot -> FILE". This is what retires the
"ignores write errors after open" limit recorded in the 2026-09-26
#87 entry above.

`src/wifi_snapshot.c` now opens through `sfile_fopen(AT_FDCWD, path,
SFILE_TRUNC, …)` — the same treatment `--report` already gets, because
a snapshot is an inventory of every AP in range with its security
posture. `SFILE_TRUNC` validates before it truncates, so a refused file
is left byte-for-byte intact. `sfile_fclose` folds in `ferror`, the
flush and the close, which is why the individual `fprintf`s stay
unchecked. A new `wifi_snapshot_error()` accessor carries the reason to
the caller, copying `jsonl`'s shape; no mutex, since the snapshot is
written once at shutdown on the main thread. `EXCL` was deliberately
not used: re-pointing `--snapshot-out` at last visit's file is the
documented repeat-survey workflow.

**Updated pages**:

- `docs/wiki/retention.md` — §4.1 table row for `--snapshot-out`
  rewritten to the real behaviour (0600, validated then truncated,
  snapshot skipped and the old file left as it was); the §4.1 preamble
  clause claiming one export bypasses the checks removed; the §6
  known-gap bullet deleted; "as of 1.8.2" and **Last updated** brought
  to 1.8.4.
- `docs/wiki/cli-reference.md` — the `--snapshot-out` row now states the
  on-disk contract, in the same words as the `-o` row, because the
  flag's behaviour on an existing file changed.

**Notes**:

- **User-visible on upgrade.** A `site-a.txt` written 0644 by an earlier
  sloth is now refused and left alone until the operator `chmod 600`s
  it — the same migration step c588ba9 imposed for `--db` and
  `--report`. Belongs in release notes.
- **Scope.** `wifi_snapshot_diff()` is untouched: a baseline the
  operator names is read, not created, and cd4d4c0 scoped #87's fix
  list to created artifacts. The §4 retention column is untouched —
  `--snapshot-out` still has no retention; permissions and retention
  are different axes.
- **Still open on #87, owner-only.** Q3, whether a group mode should
  exist for these artifacts (retention.md §4.1 still answers it with
  "nothing here answers it", deliberately), and the f8fd5e8 decision-4
  gap: retention for material left by a run that is no longer
  collecting.

---

## 2026-10-13 — #96: the `!persist` badge documented, and its blind spot

**Source**: issue #96 (docs that mislead an evaluator). The wave-6 slice
shipped `src/persist_health.c` and both tab-bar renderers but paid none
of the wiki duty `agents/AGENTS.md` attaches to a behaviour change: the
literal `!persist` appeared nowhere under `docs/`, `README.md`,
`MISSION.md`, `SECURITY.md` or `agents/`, and `retention.md` §6 still
told the reader the opposite of what the code now does.

**Updated pages**:

- `docs/wiki/cli-reference.md` — new top-level `## Status badges`
  section (placed after the keybinding block, before the environment
  variables, because a tab-bar indicator is not a keybinding): the
  literal badge form, failing-sinks-only, the fixed sink order, a
  worked example, the shared accessors that stop it disagreeing with
  `sensor_health.storage_failures`, and where it is not drawn.
  `**Summary**` and `**Sources**` widened to match — the page used to
  promise only flags, keys, environment variables and exit codes.
- `docs/wiki/retention.md` — §6's first known-gap bullet split in two.
  The visible cannot-persist state is now described as shipped; the
  capacity half is restated against the code: no free-space precheck,
  nothing ENOSPC-specific, and no sink that disables itself. The old
  wording ("the sink disables itself with one stderr line", "not
  implemented as of 1.8.2") was false on both counts.

**Notes**:

- **Found while verifying, not briefed.** Under ncurses the badge is
  *not* visible on the startup view: `tui_draw()` returns early for
  `VIEW_DASH` so the dashboard owns the whole screen and no tab bar is
  drawn, and `src/main.c` starts there. The ANSI fallback draws the bar
  everywhere. The wave-6 claim that a failing export is visible from
  every view holds only for the fallback front end. Documented as a
  caveat on both pages rather than implied away; the fix is a layout
  decision inside the dashboard tile and belongs in its own slice.
- **No sink disables itself** — checked all three. `sfile_fail()`
  increments a counter and latches one stderr line; JSONL `clearerr()`s
  deliberately, and the pcap and EAPOL paths open a fresh file per
  export, so there is no disabled state to enter.
- **Pinned by the build.** `test_persist_badge_documented` in
  `tests/test_docs_consistency.c` renders a badge from a seeded
  `persist_health_t` and requires `cli-reference.md` to contain the
  prefix and every sink token the formatter emits, so renaming a token
  in `src/persist_health.c` fails the suite and names the page.
## 2026-10-13 — the WPS lockout sawtooth is inspectable (#82)

**Pages touched:** `alerts.md` (a paragraph under *Tunable thresholds*
naming where `WPS_LOCKOUT_CYCLING`'s evidence is readable, and the
`Last updated` bump). `docs/views/beacons.md` is source material under
`docs/CLAUDE.md`, but the same change adds its
`## WPS lockout sawtooth (#82)` section, because the block is a
behaviour change to that view.

**Why.** `WPS_LOCKOUT_CYCLING` has fired since `d652502` and names a
cycle count in its detail string, but nothing in the TUI read the
transition ring — the only consumer of lock state outside `src/alerts.c`
was the scalar `wps_locked`. The WARN was a number the operator could
not inspect anywhere. The detail screen now renders the ring, and it
calls the rule's own `wps_lock_cycles_in_window()` rather than counting
the ring a second time, so the two figures are one number by
construction and not by review.

**Also corrected:** the `beacons.md` paragraph that still listed the
lockout-cycling and PBC thresholds as "left open for want of a citable
basis". They shipped in `d652502`; the weak-RNG vendor watchlist is what
is actually still open.

**Not done.** No new alert kind, no new view, no `VIEW_COUNT` change, no
JSONL or schema change. The WPS session table is still not
state-resident, so no session/opcode timeline is on screen; the
probe-response path still parses only the SSID tag.
## 2026-10-13 — #91: eviction tally covers rf_channel and http_flow

**Source**: issue #91. Two more bounded synthesis tables reach the
`sensor_health` tally: `src/rf_quality.c`'s per-channel RF-quality rows
(`MAX_RF_CHANNELS` 64, LRU on stalest `last_seen`) and
`src/http_log.c`'s request/response pairing slots (`HTTP_FLOW_MAX` 64,
LRU on oldest `ts`). Both LRU-evicted silently, so an operator could
not tell a channel sloth had stopped measuring, or a response that
shipped without its host and path, from an absence of either.

**Updated pages**:

- `docs/wiki/jsonl-schema.md` — `evict_rf_channel` and
  `evict_http_flow` added to the counted list and the sample record
  (appended, so no earlier field moves). The "**Not** counted"
  paragraph rewritten: it claimed the HTTP pairing table was "the one
  bounded table left without a field", which was wrong by more than
  twenty tables, and it is replaced with a named sample of those plus
  the mechanical rule (a field or it is not measured).
- `docs/views/interfaces.md` — same two corrections to the `evict`
  strip section.

**Notes**:

- `src/sensor_health.h`'s coverage paragraph carried the same false
  completeness claim ("every bounded synthesis table in sloth") and is
  corrected in the same change. Only the *counted* list is pinned to
  the build by a test; the uncounted side is prose and had drifted.
## 2026-10-13 — CLI surface gated against the reference (#103)

**Source**: `src/main.c` (argv loop, `handle_key`), `src/view_labels.c`,
`docs/wiki/cli-reference.md`.

**Changed pages**:

- [cli-reference.md](cli-reference.md) — Summary now says the flag list
  and the view-key table are checked by `make test`, and names what the
  check does not cover.
- [wiki-maintenance.md](wiki-maintenance.md) — the enforcement bullet now
  lists what `make test` actually fails on, and what is still rule-only.

**Notes**:

- The new guard is `tests/test_docs_consistency.c`, suite "CLI surface
  vs. wiki reference (#103)": five walks, each with a measured floor so a
  broken scanner cannot pass vacuously. Long options both directions
  (parser → page, page → parser), view keys page-ward, and the switch's
  key set against `view_labels[]`.
- **Nothing was out of sync when it landed.** All 44 long options and all
  34 view keys already matched. The guard exists because the hand check
  that found that does not run again — and the number the #103 triage
  comment quoted for it ("37 of them") was stale by seven options within
  two weeks.
- **What it does not catch**, stated so nobody over-trusts it: whether a
  documented flag's *description* is right (that is the advisory
  [[docs-drift-judge]]); which view a key is documented against, since
  the page's names are longer than the `view_labels[]` ones; short
  options; and the `print_usage()`/parser gap — `--no-colour` and
  `--help` are parsed and have no usage line.
## 2026-10-13 — #85: unresolved allow-list names are announced at launch

**Source**: issue #85. An `--iface`/`--monitor-only` name that does not
resolve at launch is not pinned, so `capture_frame_in_scope()` refuses
every frame arriving on it. That is the fail-closed behaviour the issue
asked for, but the startup verdict is computed from the *requested*
names (`capture_scope_verdict()` over `iface_allowed_count`), so it
returned `ENFORCED` and printed nothing even when zero names resolved.
The only reports of the real state were the Interfaces view's `scope
degraded e/r` strip and `sensor_health`'s `scope` fields — so a
headless sensor, or an interactive one sitting on the dashboard,
collected no IP traffic and said nothing about why.
`docs/views/interfaces.md` already claimed "Neither case is silent";
this makes that sentence true.

`capture_policy_unpinned()` is the pure part: allow-listed names with
no valid pin, counted and named. Matched by name rather than by pin
index so the operator reads back what they typed, and read from the
live `valid` bits, so it stays honest after a mid-run fail-closed
instead of describing only launch. `capture_scope_notice()` is the
gate, and it is the reason this is not two counts compared inline in
`main.c`: with no pcap handle `capture_run()` returns before it pins
anything, so every requested name reads unpinned and an ungated notice
would print "none of the requested interfaces could be resolved" under
the truthful `capture unavailable` line, blaming the resolver for the
handle's absence. `capture_open == 0` is therefore silent
unconditionally. Both sit above the `WITH_PCAP` guard so the test build
drives them without libpcap; `main.c` only prints.

**Not a refusal.** The exit code is unchanged. Not pinning a name
already suspends that interface's collection, and continuing on a
degraded scope is the decision already taken in `cda85c5` for a
capture that could not be opened at all. Changing that default is the
owner's call.

**Scoped to the IP capture stream**, not "no traffic": the 802.11
monitor radio is outside the `--iface` allow-list per the 2026-10-04
ruling (`bc316f5`), and a broader claim would reintroduce the false
boundary statement that ruling removed.

**Still open on #85** — unchanged: the replug policy question (a
replugged adapter stays failed closed until restart), the
`scope_dropped`-vs-`[y]`-deselect contract discrepancy, and the
`cli-reference.md` exit-code mismatch for the scope refusal (doc says
`2`, `src/main.c` returns `1`). All three are owner decisions.
## 2026-10-13 — `SURV_CLOUD_SNI`: surveillance-vendor cloud endpoints (#105 family B)

New `src/vendor_watchlist.{c,h}` — an embedded table of surveillance
platform service domains (`evidence.com`, `axon.com`, `flocksafety.com`)
with a label-boundary suffix matcher, the same semantics
`src/threat_intel.c` uses for IOC domains. Embedded rather than the
`data/surveillance_vendors.csv` with SIGHUP reload that #105 specifies:
that is an architecture-contract decision (MISSION.md §3 embeds the IOC
list on purpose) with no owner answer in the thread, so this ships the
table the way `src/wifi_oui_attacker.c` ships its OUI tables and leaves
the question open.

New `ALERT_TYPE_SURV_CLOUD_SNI` (WARN, alert count 70 → 71), fired when
a TLS SNI already in `s->tls_log` matches the table. Keyed
`surv-sni:<vendor>:<endpoint-ip>` — on the peer address rather than the
hostname, so a per-session upload host does not split one dock into an
alert per connection. `alert_technique()` returns `""`, third after
`OPEN_SETUP_AP` (#80) and `CAM_WS_DISCOVERY` (#106): T1041 and
T1567.002 describe an attacker moving data out, and a body camera
uploading to its own vendor is the system working as designed. Cited in
`research/papers/surveillance-vendor-endpoints.md`.

**Pages changed**:

- `docs/wiki/alerts.md` — `SURV_CLOUD_SNI` in the WARN tier list plus a
  new "Surveillance-vendor endpoints (#105)" section stating what a hit
  does not establish.
- `docs/wiki/sloth.md`, `docs/wiki/what-sloth-does.md`,
  `docs/wiki/attack-map.md`, `docs/wiki/index.md` — alert count 70 → 71
  (gated by `tests/test_docs_consistency.c`).

**Notes**:

- **The rule claims less than the issue asks for.** #105's success
  criterion is "is there a Flock on my street right now". A TLS SNI
  cannot answer that: a Flock camera uplinks over cellular and never
  touches a monitored LAN, so a `flocksafety.com` hit is a host on this
  network *using* the platform. The detector also cannot separate a
  docked camera uploading from a browser tab on the vendor's portal,
  and the alert detail says so rather than implying a device was found.
- **`axon.com` is a known broad row.** It is Axon's marketing site as
  well as the evidence platform's migration destination, so reading a
  product page fires the rule. Narrowing it would mean guessing at
  upload subdomains Axon has not published — a row that matches nothing
  real while still labelling whatever it does hit.
- **Still open on #105, owner-only.** Signal family A (OUI and SSID
  watchlists) is gated on the MISSION.md §2.4 reading for a
  third-party street-side device, and on whether the medium/low
  confidence tiers fire at all. The CSV/SIGHUP storage question, the
  surveillance inventory/JSONL fields, `VIEW_SURVEILLANCE`, the
  cross-signal CRIT and `SURV_DHCP_VENDOR` (which also needs DHCP
  option 60/61 parsing that does not exist) are all untouched.
## 2026-10-13 — evidence-ring citations reach the alert (#92)

**Pages touched**: [pcap-export.md](pcap-export.md) (new §4).

The 2026-10-07 entry landed the ring; the code comment at the retain
site said the event ID was dropped because "nothing records IDs on an
alert yet". That is now wired for one detector family: `on_probe_frame()`
keeps the event ID `evidence_ring_note()` returns, stamps it on the
parsed deauth frame, `deauth_victim_t` carries up to 8 per (BSSID,
victim) aggregate, and `rule_deauth_flood()` hands them to the alert
engine as `alert_t.evidence_ids[]`. A deauth flood has no IP to export
on, so this is the first route from a wireless alert back to its frames.

**Wiki debt cleared.** The ring reached `ring-buffers.md` (as a
bounded-by-bytes variation) and `jsonl-schema.md` (the eviction tally)
on 2026-10-07, but `pcap-export.md` — the page an operator reads to find
out how sloth keeps frames — had zero evidence content, and the exporter
had none anywhere. §4 now covers the ring, the RAM-scaled budget, the
ID-keyed retrieval contract, which alerts cite frames, why the *newest*
IDs rather than the first, and what is still unwired.

**Notes**:

- §4 states what is still unwired rather than implying completeness:
  nothing writes evidence frames to disk (`evidence_export.c` has no
  production caller), the IDs appear in no JSONL record and no `--db`
  column, and there is no evidence namer, manifest or `storage_error`
  event.
- It also records a defect the page's own "partial files are removed"
  claim would otherwise paper over: `evidence_export.c`'s three failure
  paths only `close(fd)`, leaving a zero-length or truncated file under
  its final name, contrary to the promise in `evidence_export.h`.
- No new `ALERT_TYPE_*`, so no `research/` citation and no rule-count
  change; `alerts.md` and the count gates are untouched.
## 2026-10-13 — `TPC_ABSENT_HIGH_BAND`: the regulatory envelope stops being inert (#101 slice 3)

**Updated**: [wifi-sigint.md](wifi-sigint.md) — the "Regulatory elements"
section is now slices 1-3, its "Still inert past storage" paragraph is
corrected (it claimed no alert type, which is no longer true), and a new
"The first finding drawn from it (slice 3)" subsection states the rule,
its four deliberate scope limits and the one corroborator that is not
available yet.

New `ALERT_TYPE_TPC_ABSENT_HIGH_BAND` (WARN, alert count 70 → 71), the
first rule to read the per-BSSID regulatory envelope slices 1-2
retained. It fires when a BSS the operator designated (`--my-bssid` /
`--my-ssid`), operating in 5 GHz, has advertised neither a Power
Constraint element (tag 32) nor a TPC Report element (tag 35) in any
beacon heard from it — IEEE 802.11-2020 §11.8 makes those two how an AP
publishes a local transmit-power ceiling, so an AP sending neither has
published none. Cited in
`research/ieee/802.11-2020-11.8-spectrum-management.md`.

`alert_technique()` returns `""`, the third rule in that position after
`OPEN_SETUP_AP` (#80) and `CAM_WS_DISCOVERY` (#106): this reports
non-compliance by the operator's own equipment, and T1557.004 — the
technique #101 proposed — would assert impersonation from a
configuration gap whose likeliest cause is a stripped hostapd build.
`agents/AGENTS.md` had described that `""` exemption as covering
`NO_MONITOR_MODE` alone, which has been false since #80; the sentence
now names both forms and the three kinds in the second one.

Chosen as the slice because it is the only one of #101's five rules that
needs neither the regulatory table (owner question 3, still open) nor a
path-loss model (owner question 2, still open) nor a new field on
`beacon_ap_t`. 6 GHz is excluded on purpose: there the power limit rides
the Transmit Power Envelope element (tag 195), which sloth does not
parse, so the absence of 32/35 would be the wrong element missing.

---
## 2026-10-13 — `CAM_SETUP_SSID`: camera setup-mode SoftAP (#106 slice 2)

New `ALERT_TYPE_CAM_SETUP_SSID` (WARN, alert count 70 → 71). `#80`'s
`OPEN_SETUP_AP` answers "an open SoftAP exists", which is equally true
of a printer, a vacuum and a camera. This answers the sentence `#106`
asks for — *a Hikvision camera is still in setup mode* — because the
device class changes what the operator does next: a camera never joined
to a WLAN was also never taken through the password change its
first-boot wizard performs.

Four prefixes, each sourced to the vendor's own onboarding
documentation: `HAP_` (Hikvision), `DAP-` (Dahua, and Amcrest as its
OEM), `EZVIZ_` (Hikvision's consumer brand), `Tapo_Cam_` (TP-Link).
`Reolink-`, `WyzeCam`, `Arlo_`, `Verkada-`, `UVC-`, `Lorex_`, `Swann-`,
`Blink-` and substring matches on `CCTV`/`surveil` were **left out
rather than guessed** — the reasons are in
`research/papers/camera-setup-softap.md`.

The design decision worth recording: the rule is **not gated on OPEN**,
unlike `OPEN_SETUP_AP`. Hikvision's `HAP_` AP and EZVIZ's AP-mode
network are WPA-protected, and the key is printed on the device label —
the last 8 characters of the serial, or the verification code. An OPEN
gate would therefore have made the issue's own headline case
undetectable. The rule reports provisioning *state* and puts the
encryption in the detail (`OPEN, unauthenticated`, `enc WPA2`, or
`enc unknown` when the beacon row never filled `enc`, which is not read
as open) rather than deciding for the operator.

`alert_technique()` returns `""`, the third rule in that position after
`OPEN_SETUP_AP` and `CAM_WS_DISCOVERY`: nobody has to be present for
this to fire. Whether `agents/AGENTS.md` should widen its `""` exemption
from "sloth's own operational state" to cover observed-device exposure
is still the owner's open question, recorded at `src/alerts.c`'s
`OPEN_SETUP_AP` case and untouched here.

Pages touched: [alerts.md](alerts.md) (new "Exposure rules" subsection),
plus the 70 → 71 count in [index.md](index.md), [sloth.md](sloth.md),
[what-sloth-does.md](what-sloth-does.md) and
[attack-map.md](attack-map.md).
## 2026-10-13 — #90: the PNL escalator wants one station, not the union

**Source**: issue #90, next slice. `src/karma_detect.{c,h}`,
`src/alerts.{c,h}`, `src/views/karma.c`, `include/sloth.h`.

**Updated pages**: [alerts.md](alerts.md), `docs/views/alerts.md`,
`docs/views/karma.md`.

The issue's third problem bullet was the one statement in the body that
was never stale: PNL overlap was measured against the **union** of
every nearby client's preferred-network list, and `KARMA_AP` escalated
to CRIT on `overlap > 0`. One SSID of a benign multi-VAP AP landing in
one passer-by's remembered list produced a CRIT — and common names
("Starbucks", a carrier hotspot) land there constantly.

**Changes**:

- `karma_pnl_client_hits()` is the new corroborating measure: the
  largest number of a candidate's advertised SSIDs found in a *single*
  station's PNL, plus that station's MAC. PineAP Beacon Response
  answers one station's probes for its whole remembered list, so that
  shape — not a union hit — is the attack's own signature.
- `KARMA_PNL_CORROB_MIN` = 2 gates the `KARMA_AP` CRIT, the
  `KARMA_W_PNL_OVERLAP` confidence weight, and the `[y]` view's `+2`
  score bonus. One rule, both surfaces, stated once in the helper's
  contract — the alert and the ranked table cannot disagree about one
  BSSID.
- The union count is now **reported only**: it stays in the detail
  (`, N in client PNLs`), stays in the `[y]` PNL column, and still
  feeds the J% denominator. When a station does corroborate, the detail
  names it (`, 3 in client PNLs (2 on 02:aa:bb:cc:dd:ee)`) so the
  operator can open `[k]` instead of trusting a count.
- The duplicate union loop is gone. `karma_pnl_union_hits()` replaces
  both the `static pnl_overlap` in `src/karma_detect.c` and the
  behaviourally identical `static karma_pnl_overlap` in `src/alerts.c`
  — the consolidation slice 1 did for the deauth helper, finally done
  for this one.
- The deauth-then-lure chain still accepts **one** PNL hit, and both
  the code comment and `docs/views/karma.md` now say why: the flood has
  already tied that station to the candidate, so the PNL entry only has
  to name a network the candidate is answering. `tests/test_karma.c ::
  test_deauth_chain` pins the asymmetry.

No new alert type, no `ALERT_TYPE_*` count change, no JSONL field, no
CLI change, no `DB_SCHEMA_VERSION` bump — `karma_candidates.score`
keeps its column with a corrected input, and `pnl_overlap` keeps its
column with its existing meaning.

**Notes**:

- **Flagged (§4.2).** `KARMA_PNL_CORROB_MIN` = 2 is a judgement call,
  same shape as the `KARMA_W_*` weights: it is the smallest count that
  cannot be a single coincidence. Deliberately not tunable —
  `KARMA_SSID_THRESH` is the knob that moves candidate volume.
- **Not done.** The three explicit states (`PMKID_OBSERVED` /
  `BEHAVIOR_CONSISTENT_WITH_ACTIVE_COLLECTION` / `CONFIRMED_ATTACK`)
  as a first-class exported field, which still waits on the owner's
  ruling about whether a never-transmitting passive sensor may claim
  `CONFIRMED_ATTACK`. The `[y]` row overflowing the documented
  100-column minimum when it carries a tool attribution, and the
  legend clipped by the `LINES - 5` page budget, are also still open;
  this change kept the rewritten legend line at 97 columns and added a
  test asserting it fits 100, but did not fix the budget itself.
- **Not done.** The J% column is still computed, rendered, persisted
  and then ignored by the severity gate. A Jaccard-based escalator is
  the obvious next narrowing and is deliberately out of this slice.
## 2026-10-13 — Queued-frame release detector (#107 shape B)

**Pages touched**:

- `docs/wiki/wifi-state-of-the-art.md` — Framing Frames
  (CVE-2022-47522) gains an entry. The class had shipped a detector
  (`PM_FORGE`, shape A) with no entry on the radar page, which
  `CLAUDE.md` requires per vulnerability class; this is the change that
  makes it a two-shape detector, so the entry covers both and states
  which third shape is structurally undetectable passively.
- `docs/wiki/alerts.md` — `QUEUE_EVICT` added to the
  "corroboration before intent" section. It is the first rule where the
  *observable itself* is indistinguishable from ordinary behaviour, so
  the doctrine decides the whole severity ladder rather than just the
  wording.
- `docs/wiki/jsonl-schema.md` — `evict_queue_evict` joins the
  per-table eviction tally (additive; gated by
  `tests/test_sensor_health.c :: test_schema_doc_lists_every_counted_table`).
- `docs/wiki/index.md`, `docs/wiki/attack-map.md`,
  `docs/wiki/what-sloth-does.md`, `docs/wiki/sloth.md` — 70 → 71 alert
  rules, gated by `tests/test_docs_consistency.c`.

**Notes**:

- **Ownership deliberately does not escalate this rule on its own**,
  which is a departure from `PM_FORGE` and is written down in both the
  rule comment and the `docs/views/alerts.md` row. A downlink burst
  after a roam is the most common event on an operator's own network.
- **Shape C is not coming**, barring an owner decision to ship an
  open-network-only detector: the A-MSDU inner-subframe headers the
  comparison needs are inside the encrypted body on any protected BSS.

## 2026-10-14 — alert-engine eviction is fair between rules (#96)

`evict_oldest()` kept preferring resolved incidents, but among live ones
it now evicts the oldest entry of whichever `ALERT_TYPE_*` holds the
**most** slots instead of the oldest entry overall.

Written because the same defect was found and fixed three separate times
in one session, each time inside the rule that happened to trip it:

- **#105** — `SURV_CLOUD_SNI` keyed on an endpoint address *the remote
  side chooses*, so ordinary CDN rotation turned 200 rows from one
  benign host into 127 incidents and filled the ring.
- **#107** — `QUEUE_EVICT`'s `release_count` was unbounded in time, so
  one roam fired forever and 128 roams saturated the ring.
- **#96** — 128 `BEACONING` tracks re-firing every tick churned the ring
  continuously, and because a reused slot is memset (clearing
  `pcap_dumped`), that churn is what wrote 16.1M duplicate pcaps.

Each fix bounded one rule's cardinality. None stopped the *next* rule
doing the same thing, because the engine had no notion of fairness at
all — a grep for a per-type budget across ~200 `ALERT_TYPE_*` references
found nothing. The shared resource is 128 slots; the policy belonged
there, not in each of 75 detectors.

Deliberately not a quota. With ~75 types and 128 slots an equal share is
one or two each, and most types hold nothing most of the time, so a hard
cap would idle most of the ring. Evicting the greediest type is
work-conserving: one rule may hold all 128 slots unopposed and gives one
back the moment another rule fires, so a quiet rule that keeps firing
converges on a fair share. The guarantee is not a reserved slot per
rule — it is that no rule can hold the ring against another
indefinitely.

Three tests in `tests/test_alerts.c`, each mutation-proved against a
distinct mutation: reverting to globally-oldest reddens the two
starvation tests, and introducing a real per-type cap reddens all three
(the third exists to pin the *absence* of a cap).

The change also broke two pcap-cooldown tests, in the way a correct
change should: their harness flooded `PORT_SCAN` until the lone
`THREAT_IP` entry was evicted, and under fairness a rule holding one
slot is the last thing evicted, so the flood can no longer reach it.
The harness moved to the other route to the same slot reuse — let the
incident **expire**, since `fire()` only treats a key as seen while its
entry is live — rather than the policy bending to the test. Expiry is
also the more faithful route: it is what actually recycled slots in the
field, 300 s at a time.

Pages: [[alerts]], [[retention]], `docs/views/alerts.md`.

## 2026-10-14 — +HTC/Order misread as HT Control on non-QoS data frames (#95)

`dot11_data_header_len()` added four bytes for an HT Control field
whenever the +HTC/Order bit was set in a data frame's Frame Control.
That bit has two unrelated meanings (IEEE 802.11-2020 §9.2.4.1.10), and
HT Control is present only in **QoS Data and Management** frames
(§9.2.4.6). In a non-QoS data frame the bit is the StrictlyOrdered
service class and no field follows it, so the header is the plain 24.

Four bytes of skew on one attacker-chosen bit, with three consequences,
all of them the "invents data" failure `src/dot11_data.c` is written to
avoid:

- **Detector evasion.** `first_frag_ethertype()` found no `AA AA 03` at
  the shifted offset and returned −1; its caller reads −1 as nothing to
  see (`if (et < 0 || et == ETHERTYPE_EAPOL) return;`), so a plaintext
  unicast frame with that bit set walked past `FRAG_PLAINTEXT`
  (CVE-2020-26140 / -26143) unrecorded.
- **Invented evidence.** `dot11_ccmp_pn()` read the CCMP header four
  bytes late and returned a PN assembled from payload bytes — precisely
  what that function already refuses to do for a WEP/TKIP IV.
- **Invented EtherType.** `dot11_data_payload()` read LLC/SNAP from
  mid-payload: usually `NOT_SNAP` and a dropped frame, but `AA AA 03`
  occurring there yields an EtherType and payload offset invented from
  the middle of the packet.

**Why the existing gates could not have caught it.** Every offset stayed
in bounds, so there is no memory error for ASan/UBSan or the four fuzz
targets to find — this is a semantic misparse, and #95's own fuzzing
work would not have reached it. A pcap fixture would not have either:
`fragattacks.py` does not set that bit, so its frames parse correctly
under the bug. It was found by reading the clause against the code,
which is the one method none of the automated gates implement.

`tests/test_dot11_data.c` had asserted 28 for this case since #72 and
the code agreed, so the suite was green on a shared wrong belief — the
test was the thing that had to change, with the IEEE clause as the
authority. Mutation-proved in both directions: restoring `if (order)`
reddens the two parser tests and the detector test; removing the
HT Control addition entirely reddens the QoS tests.

Also consolidated the A-MSDU presence check. It existed in three copies
with **two different bounds** — `dot11_data_payload()` guarded with
`qos_off + 1 < len`, `dot11_amsdu_present()` with `qos_off >= len` — so
a frame carrying exactly one byte of QoS Control was "A-MSDU present" to
one and uninspected by the other. Both refused the frame, so nothing was
misparsed, but two bounds for one field is how a divergence arrives. All
three sites now call the helper.

Pages: [[fragattacks]].

## 2026-10-14 — three more management parsers read their bodies at a fixed 24 (#95)

Follow-on to the +HTC/Order entry above, and the reason that one was
worth generalising: the same clause was being got wrong in three more
parsers, and each had its own hardcoded offset.

A management frame with the +HTC/Order bit set carries a 4-octet HT
Control field between Sequence Control and the body (IEEE 802.11-2020
§9.2.4.1.10, §9.3.3.2), so the body starts at 28, not 24.
`src/deauth_snoop.c` handled that correctly and cited the clause while
doing it. The other three did not:

| parser | hardcoded | what the skew did |
|---|---|---|
| `src/action_snoop.c` | 24 | Category read out of HT Control, matching no `ACTION_CAT_*` — so **CSA, RRM and BTM all declined the frame silently**. Spoofed channel-switch and forced-roam detection, evaded by one bit. |
| `src/assoc_track.c` | 24 | Capability, Listen Interval and the whole IE list read 4 octets early, so the SSID and the RSN "ask" that feed the WPA-downgrade delta and the PNL/KARMA correlation came from the wrong place. |
| `src/beacon_snoop.c` | 36 (24 + 12 fixed) | Beacon interval out of HT Control, Privacy bit out of the Timestamp, IE walk started inside the Timestamp — SSID, channel, RSN, TSF and the vendor / IE-order fingerprints all wrong. |

The offset now lives in one place, `dot11_mgmt_hdr_len()`, and all four
parsers call it — including `deauth_snoop.c`, which gave up its correct
local copy so that there is nothing left to diverge from. Note the
contrast with the data-frame function beside it: for a management frame
the bit means +HTC outright, with none of the QoS-subtype condition the
data case needs, which is exactly the kind of difference that invites
four hand-rolled copies.

**Why nothing caught this.** `action_parse_category()` rejects a frame
whose Frame Control byte 0 is not `0xD0`, but the +HTC bit is in byte
**1**, so the guard never excluded the frames being mis-read. Every
offset stayed in bounds, so the sanitiser and fuzz jobs were blind to it
for the same reason as the data-frame case. And `deauth_snoop.c` had a
test for exactly this (`test_parse_htc_shifts_body`) — it just never
generalised to its three siblings. Mutating the shared helper back to a
fixed 24 reddens all six new tests *and* that pre-existing deauth test,
which is the cleanest statement of the asymmetry: one parser had both
the code and the test, three had neither.

Pages: [[fragattacks]] for the data-frame half.

### Addendum, same day — two more sites, and the gate that caught it

`src/capture/probe.c` had the same hardcoded offset twice, and it is the
file where it matters most for the Wi-Fi detectors:

- **Probe requests** walked the IEs from 24, so a probe request with
  +HTC set contributed **no SSID to the preferred-network list** — and
  the PNL is what the KARMA correlation is built on.
- **Probe / (Re)Association responses** read the status code and the IE
  list from 24, so `beacon_reveal_hidden_ssid()`, `assoc_observe()` and
  the queue-eviction session note all received the wrong bytes.

Both now call `dot11_mgmt_hdr_len()`. Covered by
`test_probe_request_pnl_survives_the_htc_bit` in the capture-path suite,
driven through the real `pcap_dispatch` seam, and mutation-proved.

**The gate gap this exposed is worth more than the fix.** The first
version of the management-header change passed `make test`,
`make test-capture-path` and all six `-Werror` configs locally, and then
**failed CI** — `make fuzz` could not link `fuzz_deauth_parse` or
`fuzz_beacon_parse_ies`, because each fuzz target keeps a hand-written
source list and `deauth_snoop.c` and `beacon_snoop.c` had just gained a
dependency on `dot11_data.c`. The narrow link is deliberate (it is what
puts the fuzzer's redzoned buffer directly under the parser), so the
hand-kept list is the price, and it rots silently.

Separately, `src/capture/probe.c` is in `CAPTURE_PATH_SRCS` but **not**
in `TEST_SRCS`, so `make test` cannot report even a compile error in it
— a `hdr` name collision there was visible only to
`make test-capture-path`.

`agents/AGENTS.md` now says both: six configs are not the whole build
surface, and `make fuzz FUZZ_SECONDS=1` plus `make test-capture-path`
belong in the local gate run after touching any module they link.

## 2026-10-14 — MISSION.md §2 rule 1 rewritten: one absolute, not four exceptions (#84, unblocks #102)

Applied today under the operator's explicit authorisation; the text is
the final draft posted on #84 on 2026-10-06, unchanged except for the
attribution line. The charter is never the agent's to change on its own
(`agents/dark-factory.md` §4.3), and the permission layer had refused
the edit twice before — correctly.

Rule 1 used to say sloth never injects, never scans, never resolves a
host it had not already seen, and never modifies network or host state,
then listed two "narrow exceptions". Those absolutes were not kept:
`--hop` (#22) retunes the receiver, a routable `--data-socket` (#29)
publishes an mDNS service file, `--allow-active` (#84) sends a
reverse-DNS query and asks the kernel to scan, and opening a capture
handle sets **promiscuous mode behind no flag at all** — the fourth was
never in the document. Four is where exceptions have become the rule.

The owner's ruling, verbatim: *"as long as sloth's sensors are not
injecting it's fine to have optional services that use the network."*
So the line is drawn where it can be held. **No injection** — never
crafting and sending a frame onto a network sloth is monitoring — is the
one absolute, with no flag, build option or mode that turns it off.
Optional services may use the network from the host over paths the
operator configured. Two properties still hold and are what "passive"
is now worth: sloth never puts an interface into monitor mode, and every
network-using service is opt-in and announced (`--allow-active` prints
what it enabled; `--strict` locks it all off). Promiscuous mode is
stated as the one write that is neither, because it is inherent to
capturing. Rule 2 (no active key recovery) is untouched.

Shipped behaviour does **not** change: `--hop`, `--allow-active` and
discovery stay off by default. What changes is that keeping them off is
now convention rather than charter.

Moved in lockstep, since each restated the retired wording:
`agents/AGENTS.md` (the one-line summary), [[what-sloth-does]] (summary
and "What it never does"), [[sloth]], [[non-ip-sensors]], and
`.github/scripts/docs_drift_prompt.md` — which would otherwise have
instructed the drift reviewer to enforce a sentence the charter no
longer contains. `README.md` and [[monitor-mode]] claim only that sloth
never injects over the air, which remains true, and stand.

#102 (slothweb) was held against the old text, which forbade a local
HTTP surface; it is no longer charter-blocked.

## 2026-10-14 — `make mutate` had been aborting since #73 (#108)

The sandbox copied a hand-kept tuple of directories; `TEST_SRCS` outgrew it
at #73 and every run since aborted at "baseline not green". Fixed by
deriving the sandbox from `git ls-files`, pinned by a recipe test. First
real run: baseline green, 1,392 sites, one sampled mutant survived at
`alerts.c:2201` (`g_arp_hist`, → #110). Details: [[mutation-testing]].

## 2026-10-14 — fragattack gets its mutex; the packet ring becomes a snapshot (#111)

Architecture slice S3, the one the 2026-10 review called "the one known
data race". `src/fragattack.c` had zero `pthread_mutex` calls while
`frag_observe()` / `frag_note_association()` ran on the probe thread
and `frag_snapshot()` / `rule_fragattack()` on main. Separately, the
wired packet ring on `sloth_state_t` was written by the capture thread
under `capture.c`'s *private* `g_mu` and read lock-free by seven
main-thread modules — a lock no reader could take.

Shipped: one module mutex in `fragattack.c` (every entry point takes
it and calls a `*_locked()` body) plus `frag_bss_copy()`, which
`rule_fragattack()` now uses instead of a pointer into the live table;
a private ring in `capture.c` with `capture_ring_snapshot()` called
first in `poll_data()`, head/count/total semantics unchanged so no
reader moved. `capture_test_dispatch()` seeds the ring from the
caller's state and snapshots back, so the capture-path suite's
`sloth_state_t` stays premise and result.

Proof is ThreadSanitizer, as the issue specified: the two concurrent
tests pass with the locks deleted (single writer, no lost update) and
the TSan build of each binary goes red on the same mutation.

Pages: [[ring-buffers]] (new variation section), [[architecture]]
(capture-pipeline seam, state paragraph), [[fragattacks]] (new
Threading section, Testing addendum). `README.md`'s data-flow
paragraph gained one sentence.

---

## 2026-10-14 — One clock seam; taint TTL read the wrong clock (#109)

**Source**: `src/sloth_clock.{h,c}`, `src/flood_window.h`, `src/alerts.c`,
`tests/test_clock_seam.c`, `tests/test_alerts.c`.

**Change**: `sloth_wall()` / `sloth_mono_ms()` / `sloth_clock_test_set()`
are now the single clock seam; the #88 `flood_*` names in
`flood_window.h` forward to it until their last caller migrates.
`evil_twin_bssid_is_tainted()` read `time(NULL)` while the mark was
stamped through the seam, so under a test clock the taint never matched
and an NTP step mis-aged the TTL in production; both sites now read
`sloth_wall()`. `alert_pcap`, `dns`, `cleartext_creds`, `top_hosts`,
`seqnum_track` and `assoc_track` moved off `time(NULL)` in the same
commit; `tests/test_clock_seam.c` scrapes the migrated files and fails
on a regression. Remaining direct sites (snoopers, jsonl, main, views,
capture, probe, beacon/deauth snoop) migrate in later slices.

**Pages**: [[architecture]] (new "Clock seam" bullet), [[alerts]],
[[jsonl-schema]] (seam location).

---

## 2026-10-14 — File-write hardening: the two secure_file bypasses, NOFOLLOW pinned, reentrant clock (#134)

`src/secure_file.c` (#87) is where every root write is meant to go, and
a sweep in the 2026-10 architecture review found the writes that did
not. Closed in one slice, each with a test seen red under the mutation
the issue named before it was committed green.

- **`discovery_publish()` followed symlinks.** `fopen(out, "w")` on
  `/etc/avahi/services/sloth.service` as root, no owner check, truncated
  whatever a planted link pointed at (CWE-59, CWE-367). Now:
  `sfile_system_dir()` pins the directory (new; root- *or* euid-owned,
  not group/other-writable, `O_DIRECTORY|O_NOFOLLOW`, never created),
  `O_EXCL` temp inside it, `fsync`, `fchmod 0644` (deliberate: avahi
  reads it; content is hostname + port), `renameat` over the final
  name, `unlinkat` through the held fd on unpublish. Test plants the
  name as a symlink to a sentinel; sentinel survives, link replaced by
  a regular 0644 file. Mutation: fopen writer restored → sentinel
  overwritten → red. The existing publish tests moved from `mkstemp` in
  `/tmp` to a private `mkdtemp`, because a `1777` directory is now
  refused by design and a test asserting that was added.
- **`sfile_open(dirfd, name)` took any name.** `eapol_export_create()`
  passed the evidence-export name straight through, so `"../x"` would
  have left the pinned directory the day a TUI prompt or the socket
  supplied one (CWE-22). A real dirfd now refuses empty, `.`, `..` and
  any `/` with `EINVAL`; `AT_FDCWD` operator paths keep their slashes.
  Mutation: guard disabled → `../escape` created in the parent → red,
  through both `sfile_open()` and `evidence_export_pcap()`.
- **`SQLITE_OPEN_NOFOLLOW` was `#ifdef`-optional.** On sqlite < 3.31 it
  compiled away silently and the advisory side-file checks in
  `db_prepare_private()` stood alone against a TOCTOU they cannot win.
  `src/db.c` and `research/query.c` now `#error` below 3.31.0 and pass
  the flag unconditionally; `rq_open()` gained it.
- **`alert_pcap.c` used `localtime()`**, the last writer still on the
  non-reentrant clock (CWE-663); `localtime_r`, as `pcap_write.c` has
  since #95.
- **`w` in Packets writes to the working directory**, documented rather
  than changed: no flag, no directory check; the shipped unit should pin
  `WorkingDirectory=` (X6).

Pages: [[pcap-export]] (CWD note, bare-name rule, `localtime_r`),
[[data-socket-exposure]] (how the service file is written),
[[sqlite-schema]] (the compile-time pin). New `tests/test_secure_file.c`.

One correction to the issue text: the manual packet export is bound to
`w` in the Packets view (`src/views/packets.c`), not `[p]`, which is the
NTP view switch; `src/pcap_write.c` is the right file either way.

## 2026-10-14 — one bounded keyed table (`stab_t`) replaces eight copied evictors and three refuse-forever tables (#110)

**Source**: `src/stab.{h,c}`, `src/{bgp,ldap,kerb,smb,ssh,rdp,snmp,mqtt,mdns,nbns}_snoop.c`,
`src/alerts.c` (ARP-spoof history), `src/sensor_health.{h,c}`, `tests/test_stab.c`.

**Updated pages**:

- [ring-buffers.md](ring-buffers.md) — new section *Keyed tables: `stab_t`*: the three
  policies, which table uses which, and why the tie-break is not an equivalent mutant.
- [jsonl-schema.md](jsonl-schema.md) — eleven `evict_*` fields appended
  (`bgp_session` … `arp_hist`); the uncounted list loses the eight snoopers plus mDNS and
  NBNS; two new paragraphs on what `mdns_service`/`nbns_name` count (refusals, not
  reclaims) and on the `arp_hist` baseline consequence.

**Notes**:

- Before this, `g_arp_hist`, the mDNS service table and the NBNS name table refused every
  new key for the life of the process once full. mDNS/NBNS are now `STAB_REFUSE_AGING`
  (3600 s) and the ARP baseline is `STAB_OLDEST`; all eleven tables reach the tally.
- `test_arp_spoof_history_overflow_safe` had encoded the refuse-forever rule as its
  premise, and its "overflow" IP carried MAC `01:…` — multicast bit set — so the rule
  skipped it before the guard it claimed to kill. Replaced by
  `test_arp_spoof_history_full_evicts_oldest_and_tallies` with a unicast MAC.
- mDNS `instance[64]` was looked up with a full-length `strcmp` against a truncated copy, so
  a >63-char instance name created a new row per packet; `key_eq` now compares on the
  stored width.
- The FragAttacks tables stay on their own idiom until the locking slice (S3) lands.

## 2026-10-14 — `make install` + a shipped hardened systemd unit (#139)

New page [[deployment]]; linked from the index under "UI and
infrastructure". [[data-socket-exposure]] §5.4 no longer says "no
systemd unit ships in-tree", because one now does. `agents/FACTORY.md`
§7 still says "no template shipped" — that file is batched in another
slice and was not edited here, so until that lands §7 is the stale one
and this page is the authority.

What shipped, all under `packaging/` (AGENTS.md forbids new files at the
repo root only): `systemd/sloth-sensor.service`,
`systemd/sloth.sysusers.conf`, `bin/sloth-monitor-up` (copied verbatim
from `/usr/local/sbin` on the reference sensor, where it had lived
outside the repo since 2026-09-26) and `default/sloth`. `make install`
now also places the helper and `research.db`, honours `DESTDIR`, and a
new `make install-service` puts the unit, the sysusers fragment and the
defaults file (with `install -b`) in place. Make never calls `useradd`;
`systemd-sysusers` does.

The unit runs as `User=sloth` with `AmbientCapabilities=CAP_NET_RAW
CAP_NET_ADMIN` and an equal bounding set, `ProtectSystem=strict`, state
in `StateDirectory=sloth`, the data socket on a `unix:` path under
`RuntimeDirectory=sloth`, and a `@system-service` syscall filter minus
`@privileged @resources`. `systemd-analyze security --offline` scores it
1.6 (systemd 261); recorded on the page, not gated. This removes uid 0
from the process with no code change; the in-process drop (X7) is
defence in depth on top.

`tests/test_unit_file.c` scans the shipped files. Each assertion of
absence was mutated red before it was claimed, with the inverse edit
restoring green each time (`grep -c` proved presence both ways):

- `User=sloth` → `User=root` (the mutation the issue names):
  `test_unit_runs_as_the_sloth_account` red.
- `AF_INET` appended to `RestrictAddressFamilies=` on the `unix:`
  profile: `test_unit_flag_pairs_are_consistent` red.
- `--eapol-dir /var/lib/sloth/eapol` added to `ExecStart` without
  `--collect-handshakes`: `test_unit_flag_pairs_are_consistent` red.
- `CAP_SYS_ADMIN` appended to `CapabilityBoundingSet=`:
  `test_unit_capabilities_are_exactly_the_two` red.
- `ExecStart` pointed back at `/home/<user>/Projects/sloth/sloth`:
  `test_unit_executes_installed_paths_only` red (two assertions: the
  raw `/home/` scan and the `/usr/local/bin/sloth` prefix).
- `useradd -r sloth` inserted as the first `install-service` recipe:
  `test_makefile_install_targets` red.

One deviation from the issue text: `packaging/default/sloth` ships
`SLOTH_ARGS=--site-label sloth-sensor` with `--my-ssid`/`--my-bssid`
shown as a commented example, not the reference site's real SSID and
BSSID. Those are operator data; the migration recipe on the page tells
the operator to edit the file, and the test asserts the real SSID is
not in the shipped copy.

## 2026-10-14 — Action frames honour the Protected bit; Beacon Request mode read from octet 9 (#124)

[[action-frames]] gains a section on what the Protected Frame bit
means for every detector on that page, and [[jsonl-schema]] carries a
contract note on `rrm_beacon_request.measurement_mode`.

Two defects in `src/action_snoop.c`. **B:** `action_parse_category()`
never checked FC B14, so on a PMF link it read PN0 of the CCMP header
as the category: `SA_QUERY_FLOOD` was nearly blind where SA Query
exists and could fire from a 1/256 PN0 coincidence; the CSA, RRM and
BTM parsers ran on ciphertext when PN0/PN1 lined up. The parser now
returns `ACTION_PARSE_PROTECTED` (-2) before reading the body,
`action_observe()` tallies the frame under `action_protected_count()`
and stops, and the `[a]` deauth view shows the tally as `protected
action: N` beside the BTM count (`docs/views/deauth.md`). **C:** the
Beacon Request Measurement Mode was read from element octet 11 (BSSID
octet 1, `0xff` on every wildcard request) instead of octet 9
(§9.4.2.20.7); `measurement_mode` values before this date are not
modes.

The tests had not caught B because `build_action(..., protect=1, ...)`
wrote a plaintext category into a Protected frame. That flag is gone
from both `tests/test_action_snoop.c` and `tests/test_alerts.c`; the
protected form is now built by a CCMP-header helper that cannot be
given a category, with PN0 chosen to look like SA Query or WNM. Six
protected-frame tests and one mode test, each mutation-proved. The
`docs/views/alerts.md` `SA_QUERY_FLOOD` row carries the scope note:
unprotected SA Query only, which on a non-PMF BSS is itself a finding.
No length heuristic for protected SA Query in this slice.

## 2026-10-14 — Threat model page: assets, adversaries, trust boundaries (#133)

New page [threat-model.md](threat-model.md): the five assets
(A1 captured third-party data, A2 sensor host, A3 operator decision
surface, A4 downstream parsers, A5 build/provenance), the four
adversaries (ADV-1 on-air/on-wire, ADV-2 local unprivileged account,
ADV-3 operator-supplied files, ADV-4 upstream compromise), the seven
trust boundaries (TB-1 pcap edge through TB-7 build/CI) with what is
enforced and what is known unchecked at each, and the finding → boundary
map for the 2026-10 architecture review with a CWE, a status and an
owning Track X slice per row. Every security issue from here on cites
the IDs instead of restating the model. Linked from `index.md` under
"Start here".

Re-verifying the issue body against the tree moved five map rows from
"finding" to "closed" or "narrowed" before the page was written: the
`discovery.c` `fopen` and the `eapol_log.c` name passthrough (#134), the
`NOFOLLOW` `#ifdef` (#134, now a compile-time floor), `alert_pcap.c`'s
`localtime()` (#134, `localtime_r`), and the unit executing the build
tree (#139). The page records the tree as it is dated, not as the issue
described it; cited line numbers in the issue (`capture.c:1115`,
`probe.c:268`) had drifted by a few lines and the page names the
functions instead. Two facts the issue did not state were checked and
added: no `sqlite3_db_config()` call exists anywhere in `src/` or
`research/`, and the data-socket stall timer runs only while bytes are
queued, so an idle peer is held indefinitely.

No code in this slice; `test_docs_consistency` is the gate (wikilinks,
relative links, index reachability, counts).

---

## 2026-10-14 — Data-socket hygiene: per-peer slot cap, idle timeout, loopback-TCP notice (#135)

**Source**: `src/data_socket.c`, `src/data_socket.h`, `src/tune.c`,
`src/tune.h`, `src/jsonl.c`, `src/main.c`, `tests/test_data_socket.c`,
`tests/test_tune.c`.

**Updated pages**:

- [data-socket-exposure.md](data-socket-exposure.md) — new §4.1 "Slots
  and idle": who counts as a peer (`SO_PEERCRED` uid on `unix:`,
  `getpeername` address on `tcp:`, one shared capped bucket for the
  unidentifiable), what happens over the cap, the idle rule and why 900 s
  is three heartbeats, what the cap does **not** guarantee, and the new
  loopback-TCP start-up notice. The page also gained the
  Summary / Sources / Last-updated header it had been missing.
- [cli-reference.md](cli-reference.md) — the `--tune` row names
  `socket.max_per_peer` (4, 1..16) and `socket.idle_secs` (900, 0 =
  never); the `--data-socket` row names the notice.
- [jsonl-schema.md](jsonl-schema.md) — `sensor_health` gains
  `socket_peer_refused` and `socket_clients`, appended after `tuned`;
  example line updated.

**Notes**:

Before this slice `MAX_CLIENTS 16` was the only limit on the data
socket, and the 30 s stall timer ran only while a client held queued
bytes, so one peer could take every slot and a client sloth never wrote
to kept its slot for the life of the process (CWE-770). The cap is
decided at `accept()` from what the kernel vouches for; an
unidentifiable peer is capped, never exempt. No default changed: the
bare-flag `tcp:127.0.0.1:8765` is announced as readable by every local
account (CWE-306) and left for #136's ruling.

Four mutations, each applied with `sed`, proven present with `grep -c`,
run red, reverted with the inverse `sed`, proven absent, run green:

- `peer_slots(&peer) >= cap` → `>`: `test_per_peer_cap_refuses_the_extra_connection`,
  `test_per_peer_cap_default_is_four`, `test_per_peer_cap_frees_with_the_slot`,
  `test_unknown_peers_share_one_capped_bucket` red (12 assertions).
- `c->off < c->len &&` re-added to the idle condition:
  `test_idle_client_is_closed_with_nothing_queued`,
  `test_idle_clock_restarts_on_delivery` red.
- `peer.kind != DS_PEER_UNKNOWN &&` gating the cap (unknown = unlimited):
  `test_unknown_peers_share_one_capped_bucket` red, and only it.
- `idle > 0 &&` removed (no off switch): `test_idle_zero_disables_the_rule` red.

One existing test's premise expired: `test_tick_caps_at_max_clients`
feeds dup'd listener fds through the accept seam, which are all
"unknown" and so now stop at the per-peer cap of 4. It pins the
*global* guard, so it opens `socket.max_per_peer` to 16 and its claim
stands; the unknown-bucket cap has its own test. The two clock-seam
stall tests now install the injected clock *before* the accept, because
with an idle rule a client stamped from the real monotonic clock on a
seconds-old CI host would read as idle on the first injected tick
(#109's lesson).

## 2026-10-14 — Decode each 802.11 frame once: `dot11_frame_t` view, `tests/frame_build.h`, EAPOL +HTC fix (#122)

**Why.** ~12 observers re-derived type/subtype/flags/header length/
Protected/addresses from the raw `(dot11, len)` pair, and
`src/dot11_data.c` was an opt-in helper rather than a choke point. The
three +HTC fixes of 2026-10-14 (#95) were one instance of the class;
`src/eapol_log.c` still carried a seventh copy of the header formula
that added HT Control for every data frame with the Order bit set, so a
non-QoS StrictlyOrdered EAPOL frame (§9.2.4.1.10) had its LLC header
read four bytes late and the handshake was silently missed. Every
offset stayed in bounds; ASan/UBSan and the fuzz targets are
structurally blind to this class.

**What landed.**

- `src/dot11_frame.{h,c}` — `dot11_frame_decode()` fills a
  `dot11_frame_t`: type/subtype/flags, `has_qos` / `has_htc` /
  `has_addr4` (the §9.2.4.1.10 rule lives here and nowhere else),
  `hdr_len`, datapad-aware `body_off` / `body_len`, positional `a1..a4`
  and Table 9-26 roles (`bssid`/`sa`/`da`/`ta`/`ra`, NULL when the
  clause defines none — control frames are RA/TA only, a WDS frame has
  no single BSSID), `seq_num` / `frag_num` / `tid` / `amsdu` (−1 when
  absent), and the radiotap `fcs_stripped` / `bad_fcs` record.
  `dot11_frame_body()` refuses a Protected body; `dot11_frame_payload()`
  locates LLC/SNAP with the `dot11_data` status codes;
  `dot11_fcs_strip_len()` is the FCS arithmetic for a possibly
  truncated capture. Runt → 0 with `hdr_len == -1`; type-3 Extension
  frames are reported, not decoded.
- `src/dot11_data.c` — every entry point is now a wrapper over the view;
  the formula body is deleted. `tests/test_dot11_data.c` was the
  regression net for that commit (unchanged, 17666 before and after).
  One narrowing: `dot11_data_header_len()` / `dot11_mgmt_hdr_len()`
  return −1 for a frame of the other type instead of computing a header
  the frame does not have.
- `src/radiotap.c` — `radiotap_info_t` gains `fcs_present` and
  `datapad`, the two FLAGS bits the view consumes (both were stepped
  over before).
- `tests/frame_build.h` — spec-derived builder: `fb_dot11_hdr()` appends
  FC, Duration, A1–A3, SeqCtl, then A4 / QoS / HTC **iff the test says
  so** — presence is stated, never inferred from the flags, which is
  the difference between a builder that checks the parser and one that
  copies it. `fb_fcs()` is the real 802.3 CRC-32 (check value pinned);
  `fb_ciphertext()` never starts `AA AA 03`; `fb_radiotap()` builds a
  header with FLAGS / CHANNEL / DBM_ANTSIGNAL in bit order.
- **Fix A** — `src/eapol_log.c :: eapol_observe_dot11()` takes
  `dot11_data_header_len()` and `dot11_data_addrs()`; its own formula
  and address switch are deleted. Own commit, because `eapol_log.c` is
  +20 on the risk gate. See [[pcap-export]] §3.

**Mutation (A).** `has_htc` rule in `src/dot11_frame.c` changed from
`order && (type == 0 || has_qos)` to `order` (`grep -c` = 1 applied,
0 after the inverse edit): 33 assertions red across
`test_m1_non_qos_strictly_ordered_is_recorded` (eapol),
`test_header_length_table` (frame view),
`test_order_bit_adds_nothing_without_qos`,
`test_order_bit_composes_with_four_address` (dot11_data) and
`test_order_bit_does_not_hide_a_plaintext_frame` (fragattack).
`test_m1_qos_with_htc_is_recorded` stayed green, as it should — the two
cases are separable. Restored green.

- **Decode once in `probe.c` / `capture.c`.** `on_probe_frame()` strips
  the FCS radiotap announces (`dot11_fcs_strip_len(caplen, origlen,
  fcs_present)`, so a snaplen-truncated capture strips only the trailer
  octets it still holds), builds one `dot11_frame_t` with the
  FCS/DATAPAD/BADFCS hints, and reads `type`/`subtype`/`retry`/`a1`/
  `a2`/`bssid`/`sa`/`da`/`seq_num` and the body from it; every inline
  `dot11[...]` read and `dot11_mgmt_hdr_len()` call in that function is
  gone. The observers keep their `(dot11, len)` signatures this slice.
  `capture.c :: decode_frame()` gained `origlen` and its
  `DLT_IEEE802_11_RADIO` arm goes `radiotap_parse` → hints →
  `dot11_frame_decode` → `dot11_frame_payload`, with the FCS taken off
  the length handed to the IP decoder and DATAPAD honoured (a 26-octet
  QoS header puts LLC/SNAP at 28; before, such a frame was dropped as
  bare LLC).
- **Fix I** — the stale `if (dot11_len < 36) return;` ahead of the
  assoc/reassoc/probe-response arm is deleted; the floor is the view's
  header plus the subtype's fixed part (`mhdr + 6`, or `+ 12` for a
  probe response). A 30–35-octet (re)association response is legal and
  now reaches `assoc_observe()`. A Protected (ciphertext) body in that
  arm is refused by `dot11_frame_body()` instead of parsed.
- Operator-visible: the monitor packets band's per-frame length now
  excludes the FCS when radiotap says one is present; a CTS/ACK that
  arrives with trailing octets no longer shows a TA made from them;
  short association grants appear in the assoc view. No JSONL value
  changes.
- Builders converted to `frame_build.h`: `test_eapol_log.c ::
  build_frame` (now `build_frame_opt`, capped at exactly 24 + 8 + n
  because `feed_exact()` mallocs that many — the first draft capped at
  a round 256 and ASan-less `free()` caught the heap overrun instead),
  `test_capture_path.c :: mon_frame`, and `test_dot11_data.c ::
  build_data` in its own commit — that one computed the header length
  with the production formula, so it was a tautology.

**Mutation (I).** `if (dot11_len < 36) return;` reinserted at the top
of the assoc/probe-response arm in `src/capture/probe.c` (`grep -c` =
1 applied, 0 after the inverse `sed '/.../d'`): 10 assertions red in
`tests/test_capture_path.c :: test_a_short_assoc_response_records_the_grant`
(both the 30- and the 33-octet response), driven through
`probe_test_dispatch()`. Restored green, 431/0 in `sloth_test_pcap`.

**Not claimed.** Observers other than `eapol_log.c` still re-derive
header fields from `(dot11, len)` through the `dot11_data` wrappers;
their migration to taking the view directly is the next slice. The
`src/action_snoop.c` copy is owned by a parallel slice this round and
was not touched here.

## 2026-10-15 — Derived source lists, `libsloth_core.a`, per-config object directories (#115)

**Why.** The Makefile kept seven source lists by hand — `SRCS`,
`TEST_SRCS`, `CAPTURE_PATH_SRCS`, `FUZZ_EAPOL_SRCS` and three inline
lists in the `fuzz` recipe — and the inline ones rotted first: on
2026-10-14 two fuzz targets failed to link in CI because a module they
named gained a dependency they did not. The six build configs also
shared one object directory, which is why `make clean` between configs
was a rule rather than a habit.

**What landed** ([[architecture]] "Build layout").
- `APP_SRCS` (`main.c`, `tui.c`, the real platform vtable) and
  `CORE_SRCS` (everything else the current `WITH_*` config compiles,
  filtered from `CORE_SRCS_ALL` by feature group). `sloth` links the app
  objects plus `build/<cfg>/libsloth_core.a`.
- `sloth_test` takes `$(wildcard tests/*.c)` minus the capture-path
  pair; its core is `CORE_SRCS_ALL` minus `probe.c` plus
  `src/reset_all.c` and the research tools' library halves, derived from
  `RESEARCH_SRCS`/`MCP_SRCS`. `sloth_test_pcap` is the same with
  `-DWITH_PCAP` and probe.c back in.
- `make fuzz`: one rule, `build/fuzz/bin/fuzz_%` from
  `tests/fuzz/fuzz_%.c` and a clang-built core archive (plus the null
  renderer and fake platform). The archive keeps targets narrow —
  `fuzz_radiotap_parse` still links no snooper or alert code. Binaries
  moved from `/tmp/sloth_fuzz_*` to `build/fuzz/bin/`.
- Object directories `build/n?p?w?s?/`, `build/test/`,
  `build/test-pcap/`, `build/fuzz/`, each with a flags stamp so a changed
  `EXTRA_CFLAGS` recompiles, and a member stamp so a dropped source
  leaves the archive. `sloth` relinks on a config switch. `-MMD`
  replaces the `TEST_HDRS` wildcard. `build/` is ignored.
- `make cppcheck` is unchanged: it still scans `src research`, the exact
  command CI runs. A new test holds the two argument lists equal until
  #119 makes CI call the target.

**Tests** (`tests/test_build_recipe.c`): no `$(CC)`/`$(FUZZ_CC)`
command names a literal `.c`; no variable spells out a `tests/` source
other than as a `filter-out` exclusion, and `TEST_SRCS` is the
wildcard; `CFG_TAG` names all four feature flags and the bare
`%.o: %.c` rule is gone; the cppcheck target's arguments equal ci.yml's.
`BR_MAX_LINES` raised to 4096.

**Mutations.** (a) `src/radiotap.c` added to the fuzz link recipe →
`test_no_compile_or_link_command_names_a_source` red; (b) a
`TEST_EXTRA = tests/null_tui.c` line → `test_no_variable_spells_out_a_test_file`
red; (c) `$(WITH_PCAP)` dropped from `CFG_TAG` →
`test_object_dir_is_per_config` red; (d) cppcheck scan args replaced by
`$(CORE_SRCS) $(APP_SRCS) research` → `test_cppcheck_target_matches_ci`
red; (e) `src/dot11_frame.c` deleted from `CORE_COMMON_SRCS` → `sloth`,
`sloth_test`, `sloth_test_pcap` and three of four fuzz targets fail to
link (`fuzz_radiotap_parse` does not reach it and still links — the
narrow property). Each restored by an inverse edit, green again.

**Not done here.** `agents/AGENTS.md` still says "Update the Makefile
SRCS and TEST_SRCS" and keeps the `make clean` between configs rule;
ci.yml keeps its own cppcheck command. Both are `agents/`/`.github/`
edits, batched into #119.

## 2026-10-15 — Bare `--data-socket` defaults to `unix:/run/sloth/sloth.sock` (#136)

Owner ruling 2026-10-15 on #136: the bare flag stops meaning loopback
TCP. A `tcp:127.0.0.1:8765` listener is readable by every local account
(CWE-1188, threat model TB-4), and it was what an operator got for
naming no transport at all.

- Bare `--data-socket` → `unix:/run/sloth/sloth.sock`. `/run/sloth` is
  validated by `sfile_system_dir()` — real directory, not a symlink,
  owned by root or the effective uid, not group/other-writable — and
  never created or chmod'ed.
- Failure exits `2` with the remedy (`RuntimeDirectory=sloth`, or
  `install -d -m 0750 -o <euid> /run/sloth`, or the explicit
  `tcp:127.0.0.1:8765`). **No silent TCP fallback.**
- Explicit `unix:`/`tcp:` specs unchanged. The shipped unit already
  passes the `unix:` spec explicitly, so production is unaffected.
- Code: `data_socket_default_spec(run_dir_ok)` (pure),
  `data_socket_default_dir_ok()`, `data_socket_default_refusal()` in
  `src/data_socket.c`; `src/main.c` argv parsing and `--help` text.
- Pages: [[cli-reference]], [[data-socket-exposure]] (§1 table, new
  §1.1, §4.1 notice, §5.1 typed spec), [[jsonl-schema]] transports,
  [[threat-model]] TB-4. README and `examples/stunnel/README.md` now
  type the loopback spec.
- Guards: `tests/test_docs_consistency.c ::
  test_data_socket_default_documented` pins `--help`, the
  cli-reference row and README to `DATA_SOCKET_DEFAULT_SPEC`;
  `test_main_assigns_no_tcp_default` reads `src/main.c` for a TCP
  literal assigned to the spec.

## 2026-10-15 — Radiotap applied before parsing: one gate, DATAPAD out, FCS false positives pinned (#123)

**Why.** #122 gave `radiotap_info_t` `fcs_present` / `datapad` and taught
both monitor entry points to strip the FCS and decode with the hints.
Three things in #123 were still open: `on_probe_frame()` read `it_len`
itself and discarded `radiotap_parse()`'s verdict, so an `it_len` below
the 8-octet fixed header (which the parser rejects) was accepted and the
"802.11 frame" began inside the present bitmap (defect H); the
data-frame observers in `probe.c` take a bare `(dot11, len)` and put
LLC at the end of the MAC header, so with DATAPAD an EAPOL handshake
was read two octets early and missed; and nothing in the capture-path
suite pinned what the FCS strip buys a beacon — `fuzz_ie_overruns`
climbing on every healthy beacon on ath9k/rt2800 (`MGMT_FUZZ` on clean
air) and `ie_order_hash` suppressed (defect G).

**What landed.**

- `src/capture/probe.c` — `if (!radiotap_parse(...)) { tally; return; }`
  is the gate, and `rt.hdr_len` the offset; the private `it_len` read is
  gone. Refusals are counted in `mon_radiotap_reject_total()` and
  published as `capture_health_t.parse_rejects` by
  `probe_health_poll()`.
- `src/capture/probe.c` — for data frames, when the view's `body_off`
  exceeds `hdr_len` the pad is removed into a static buffer before
  `eapol_observe_dot11()`, `frag_observe()`, `pm_forge_observe()` and
  `queue_evict_observe_downlink()` run. Removing it once, rather than
  teaching four observers the hint, also keeps the EAPOL collector's
  verbatim `DLT_IEEE802_11` handshake export free of pad octets. The
  evidence ring still keeps the capture exactly as delivered.
- `src/views/iface.c` — `mon rt-reject N` on the health strip, only when
  non-zero. Not in JSONL.
- Docs: [[monitor-mode]] Limits, [[jsonl-schema]] `beacon` row
  (semantics corrected, no field change), `docs/views/beacons.md`,
  `docs/views/interfaces.md`.

**Tests** (`tests/test_capture_path.c`, through `probe_test_dispatch()` /
`capture_test_dispatch()`): FCS beacon with a `DD 7F 00 00` trailer →
`fuzz_ie_overruns == 0`, `ie_order_hash != 0`, and the same octets with
the flag clear → 1 overrun, hash 0 (the control); DATAPAD QoS EAPOL M1
→ one event, flag clear → none; DATAPAD+FCS UDP/53 query →
`dns_log` record; `it_len = 4` → no frame, reject tally +1, health poll
agrees; 100 bad-FCS frames still reach the monitor ring, the evidence
ring and `rf_quality` (100 % bad-FCS). `tests/test_state.c`: the strip
entry.

**Mutations** (each `grep -c` = 1 applied, 0 after the inverse edit,
green restored):

- `rt.fcs_present` → `0` in `on_probe_frame()`'s
  `dot11_fcs_strip_len()` call: red in
  `test_an_fcs_beacon_walks_no_phantom_element` and
  `test_fcs_is_stripped_before_the_frame_is_recorded`.
- `out->body_off = need;` in `dot11_frame_decode()`: red in
  `test_a_datapad_eapol_m1_reaches_the_collector`,
  `test_a_datapad_dns_query_reaches_the_dns_log`,
  `test_radiotap_datapad_frame_reaches_the_ip_decoder`.
- depad block disabled (`if (0 && ...)`) in `probe.c`: red in
  `test_a_datapad_eapol_m1_reaches_the_collector` only.
- `radiotap_parse()` return discarded: red in
  `test_a_short_radiotap_length_is_refused_and_counted` and the
  oversized-`it_len` case of
  `test_monitor_seam_rejects_frames_below_the_guards`.
- `mon rt-reject` printed unconditionally: red across the
  `test_health_strip_*` quiet cases and
  `test_health_strip_reports_radiotap_rejects`.

**Not claimed / deferred.** Bad-FCS frames are still parsed by every
per-type observer — pinned, not decided; that policy is open. The IP
stream's `cap_health.parse_rejects` stays 0: `capture.c`'s radio arm
already gates on `radiotap_parse()` but does not tally (it returns one
"not decodable" for many reasons, and splitting them is the sensor-health
tally work, `SH_PF_RADIOTAP_BAD`, P5). `radiotap_parse()` still does not
check `it_version == 0`.

## 2026-10-15 — Privilege drop after capture opens, default on for root runs (#140)

**Source**: `src/privdrop.c`, `src/privdrop.h`, `src/main.c`,
`src/capture/probe.c` (`probe_set_iface`),
`packaging/systemd/sloth-sensor.service`, `tests/test_privdrop.c`,
`tests/test_unit_file.c`, `tests/test_capture_path.c`.

**Updated pages**:

- [cli-reference.md](cli-reference.md) — new "Privilege" group:
  `--user NAME` (default `sloth` when the account exists) and
  `--no-privdrop`; the three stderr announcements; what a dropped run
  can no longer do (`[m]` onto a new radio, the other-user pid map,
  writing `/etc/avahi/services`); exit-code `2` row gains the four
  privdrop refusals.
- [deployment.md](deployment.md) — §3.3 "Inside the process": what is
  shed and when, the steady-state `CapEff: 0000000000001000` under the
  shipped `--hop` unit, and the hand-run default; §3.5 the new
  `SystemCallFilter=capset` re-allow and why it is safe; §5 the
  `/proc/<pid>/status` check; §6 no longer says there is no in-process
  drop.
- [monitor-mode.md](monitor-mode.md) — new section: why `CAP_NET_RAW`
  is needed only to open the radio and `CAP_NET_ADMIN` for every
  `--hop` retune.
- [threat-model.md](threat-model.md) — TB-2 "Enforced since #140" and
  its remaining unchecked cases; the §5 row for "Root for the life of
  the process" moves to **Closed**.

**Notes**:

Owner ruling 2026-10-15, "only use root when necessary", made this a
default rather than the opt-in the issue body first proposed. The split
follows `observe_resolve_profile()` (#84): `privdrop_resolve()` is a
pure plan, `privdrop_apply()` performs it with raw `capget`/`capset`/
`prctl`/`setres[ug]id` (no libcap) and reads every step back, failing
closed with exit `2`.

Placement in `main()`: after `capture_open()`/`probe_open()` and the
scope verdict, before `--pcap-dir`/`--eapol-dir`/`-o`/`--db`/socket/
discovery open — so every sink is created as the account the run lives
as and `secure_file.c`'s ownership check holds against that account.
`dns_init()` moved below the drop because it starts the `--allow-active`
resolver thread, and `capset`/`no_new_privs` are per-thread: a worker
created earlier would have kept root's set.

Deviations from the issue body, each forced by the kernel or the
ruling: the apply order runs `PR_CAPBSET_DROP` **first**, while
`CAP_SETPCAP` is still effective (after `capset` or a `setresuid` away
from 0 it is gone and the drop would `EPERM`); the bounding drop is
skipped when `CAP_SETPCAP` is not held (the shipped unit, whose own
`CapabilityBoundingSet=` already does that job); `keep_net_admin` is
`(hop || allow_active) && held`, because `capset` cannot grant a
capability the permitted set lacks; `PRIVDROP_NONE_ROOT_ANNOUNCED`
became `PRIVDROP_ROOT_KEEP_UID` (uid 0 kept, capabilities shed) plus
`PRIVDROP_DISABLED` (`--no-privdrop`), since the ruling forbids a root
run that silently stays fully root.

`capset` is in systemd's `@privileged`, which the shipped unit denies.
Measured with `systemd-run --user` under the unit's filter lines: the
binary exits `2` at the drop ("capset: Operation not permitted")
without the new `SystemCallFilter=capset` line, and runs with it. The
binary and the unit therefore have to be upgraded together.

`probe_set_iface()` now opens the new handle before stopping the old
one. A dropped run has no `CAP_NET_RAW`, so `[m]` onto a new radio
fails at the open; stopping first would have turned that refusal into
a lost radio.

**Mutations (each applied, `grep -c` = 1, red, inverse edit, `grep -c`
= 0, green).**

1. `keep_net_raw = 1` in `privdrop_resolve()` — 6 tests red, including
   `test_net_raw_is_never_kept_by_a_shedding_plan` (24 shedding plans
   checked) and the forked apply test (the child cannot `capset` a cap
   it does not hold).
2. `want_admin = req->hop` (the `allow_active` term dropped) —
   `test_allow_active_alone_keeps_net_admin` and
   `test_describe_names_uid_account_and_kept_cap` red.
3. `exit_code = 0` on `REFUSE_NO_SUCH_USER` —
   `test_unknown_user_is_refused_with_exit_2` red.
4. The `PR_SET_NO_NEW_PRIVS` call removed from `privdrop_apply()` —
   `test_apply_unprivileged_plan_sets_nnp_and_sheds` red (child exit 10,
   the readback refuses).
5. `ROOT_KEEP_UID` with `shed_caps = 0` (the "silently stays fully
   root" case) — 4 tests red.
6. `SystemCallFilter=capset` commented out of the unit, and separately
   moved onto the `@system-service` line *before* the deny —
   `test_unit_sandbox_keys_present` red both times.
7. The pre-#140 `probe_iface` clear put back in the failed-open branch
   of `probe_set_iface()` —
   `test_a_failed_retarget_open_keeps_the_current_radio` red in
   `sloth_test_pcap`.

**Not claimed.** The root half of `privdrop_apply()` — `setresuid`,
`setgroups`, `PR_CAPBSET_DROP`, ambient clear under real caps — cannot
run in CI (non-root) and is the hand checklist on the issue:
`CapEff: 0000000000001000` with `--hop`, `0` without, `NoNewPrivs: 1`,
`chan_retune_failures` staying 0. That a live probe worker survives a
refused `[m]` needs a real radio and is argued from the code.

## 2026-10-15 — Alert identity: hash-first lookup and incident side state (#112)

`find_by_key()` compares a 64-bit FNV-1a per slot before `strcmp`
(which still decides — a forced-collision test proves it), and looks a
key up as it will be stored, so an over-long key no longer opens a new
incident every tick. `pcap_cool[]` became a per-key side table that
also carries `pcap_path`, `pcap_write_failures`, `reopen_count` and,
after an eviction only, `first_seen`. `alert.*` records gain the
additive `reopen_count`. Pages: [[jsonl-schema]], [[alerts]].

## 2026-10-15 — Typed alert-key builder (#112)

`src/alert_key.h`: MAC / IP / number / token / hex / remote-string /
set components, each with a fixed shape. A remote string is a
sanitised readable prefix plus the FNV-1a of the full string, so two
values sharing a prefix can no longer merge into one incident the way
`%.30s` merged them. Overflow yields `""` and `fire()` now refuses an
empty key. The nine rules that put remote-chosen text in a key migrate
one per commit; [[alerts]] → *Dedup key shapes* carries the
before/after table, [[jsonl-schema]] the `key` note.

## 2026-10-15 — View and alert-type lists generated; prose counts markered (#117)

`include/sloth_views.def` and `include/sloth_alerts.def` are X-macro
lists; `sloth_view.h` / `sloth_alert.h` (re-included by `sloth.h`)
expand the enums, and the label table, `view_for_key()`, the `tui.c`
draw dispatch, the `main.c` view dispatch and view-select, and the
`alert_type_name()` / `alert_technique()` tables are expanded from the
same rows, length-pinned by `SLOTH_STATIC_ASSERT`. The hardcoded
`VIEW_COUNT == 35` tests are gone. View and rule counts on [[sloth]],
[[what-sloth-does]], [[views-catalog]], [[index]], [[attack-map]],
README and MISSION.md sit in count markers (HTML comments) that
`make docs-counts` rewrites and `make test` checks. No behaviour change:
same keys, same order, same enum values. Pages: [[architecture]] →
*Generated lists*, [[alerts]], [[views-catalog]], [[cli-reference]],
[[wiki-maintenance]], [[jsonl-schema]].

## 2026-10-15 — The poll tick becomes a declared phase table (#113)

Architecture slice S5. `main.c :: poll_data()` sequenced ~45 calls by
hand, sat in a file no test binary links, and had drifted into five
verified stale reads plus a sixth found while moving them (channel
summary before `beacon_snapshot()`). `src/poll.{h,c}` replaces the body
with `poll_tick()` over `g_poll_stages[]` — PLATFORM, SNAPSHOT, DERIVE,
ALERTS, POST, EMIT, DURABLE — and one `poll_ctx_t` clock reading per
tick through the seam. `tests/test_poll.c` pins the table invariant and
runs the real table end to end on the fake platform; every reorder was
mutation-proved (move the stage back, watch its test go red).

Contract: JSONL record **order within a tick** changed — state records
now follow the tick's alerts and describe this tick, not the previous
one. Shapes and fields unchanged.

Pages: [[architecture]] (new *Tick* section, capture seam),
[[jsonl-schema]] (*Order within a tick*, cadence), [[ring-buffers]],
[[sqlite-schema]] (write path).

## 2026-10-15 — Fuzz the parsers about to be refactored (#125)

Six libFuzzer targets ahead of the Track P rewrites, so each rewrite
has a sanitizer baseline to keep: `fuzz_action_observe`,
`fuzz_assoc_request_parse` (which also hands a parsed request's MLE body
to `mle_parse()` — one parser's bounds trusted by another),
`fuzz_mle_parse`, `fuzz_dns_read_name` (over `dns_log_parse()` until
P10a lifts name decoding out), `fuzz_tls_log_parse` and
`fuzz_decode_frame`. The last reaches the static `decode_frame()`
through a new seam, `capture_test_decode_frame()`, and not through
`capture_test_dispatch()`: libpcap's offline buffer runs past each
record's caplen, so only a direct call puts the fuzzer's redzoned
buffer under the decoders.

#115 had already made the plain targets a wildcard, so those five
needed no Makefile edit. `decode_frame` lives inside `WITH_PCAP`, so it
gets `FUZZ_PCAP_TARGETS` and a second archive (`build/fuzz-pcap/`,
`-DWITH_PCAP`, `-lpcap`); `make fuzz` runs it after the plain targets.
The CI fuzz job's runner has no `libpcap-dev`, so `FUZZ_PCAP=auto`
(default) prints a `SKIPPED` line there instead of failing;
`FUZZ_PCAP=1` makes it fatal once that job installs the package.
[[architecture]] → build section carries the mechanism.
`test_every_fuzz_harness_is_built` holds the list to `tests/fuzz/`.

## 2026-10-15 — One bounded reader, one TLV iterator, a parse-fault tally (#126)

`src/bytes.h`: `be16/be32/le16/le32/le48`, a bounded cursor (`rd_t`,
short read → 0 + sticky fault, never past the end) and one TLV iterator
(`tlv_next`, 1+1 and 2+2) with one overrun policy — stop and report.
`sensor_health` gains `parse_faults` and nine `parse_fault_<kind>`
fields from a sibling enum (`sh_parse_fault_t`), kept out of both the
`evictions` sum and the change-only signature. Some kinds are reserved
for later slices and reported as unmeasured, not as zero faults.
Page: [[jsonl-schema]] → *Parse faults*.

## 2026-10-15 — Operator-supplied files are untrusted bytes (#137)

`rq_open()` sets `DEFENSIVE`, `TRUSTED_SCHEMA=0`, no extension loading
and a 1 MiB `SQLITE_LIMIT_LENGTH`, reads each back, and refuses a corpus
whose `research` is not the FTS5 table or that holds a view or trigger;
`MATCH` still works. `db_open()` sets `DEFENSIVE`. The manifest reader
fails on a C0/DEL byte in `latest`/`url`; a bad roster line is echoed
bounded and sanitised; the snapshot writer escapes SSID and label
(`\t` `\n` `\\` `\xHH`, `\x2d` for a literal `-`) and the reader
unescapes and range-checks channel/mfp with `strtol`. Pages:
[[research-corpus]], [[sqlite-schema]], [[manifest-format]],
[[wifi-sigint-techniques]] (snapshot format), [[cli-reference]],
[[threat-model]] (TB-6, two risk rows closed).

## 2026-10-15 — the batched `.github` / `agents` edit (#119)

One commit instead of four +40s. CI's fuzz job installs libpcap-dev and
runs `FUZZ_PCAP=1`, so `fuzz_decode_frame` (#125) runs in CI instead of
being skipped. CI's cppcheck job is now `make cppcheck` - the duplicated
command and the test that pinned the two copies together are gone, a
test asserting there is one copy replaces it. `agents/AGENTS.md`: the
view/alert recipes describe the `.def` X-macro lists (#117) and the
derived source lists (#115); the gate list includes both test binaries
under ASan+UBSan; the "make clean between configs" rule is downgraded
now objects are per config. `agents/converge.md` gains the sibling-grep
rule. [[architecture]] gains "do not add arrays to `sloth_state_t`".

## 2026-10-18 — the suite is built the way the program ships (#116)

`sloth_test` is compiled `WITH_NCURSES` + `WITH_PCAP` and links
`src/tui.c` and `src/capture/probe.c`. Views draw into an offscreen
ncurses screen (`tui_init_offscreen()`, `newterm()` over `/dev/null`);
`tui_test_line()` / `tui_test_screen()` read the cells back through the
wide-char API, and `tests/runner.h` gains `ASSERT_LINE_HAS`,
`ASSERT_SCREEN_HAS` and `ASSERT_SCREEN_LACKS`. The capture-path suite
runs inside `make test`; `sloth_test_pcap`, `tests/null_tui.c` and
`tests/test_capture_path_main.c` are deleted, and `make
test-capture-path` is an alias for one release. `make
sloth_test_noflags` builds the suite without either flag, link-only.
`probe_clear` joins `SLOTH_RESETS` (its exclusion existed only because
probe.c was not linked). First compile of `dashboard_bands.c` in the
test build found the packets-band bargraph comparing a truncated slot
against the untruncated info string, so a long info took a new slot per
packet; it now matches on the stored form, and `dashboard_info_clear()`
resets the table. The `[m]` key tests in `test_iface_graph.c` would now
have opened the host's interfaces; they go through the `--iface`
allow-list refusal instead. Pages: [[architecture]], [[sloth]],
[[cli-reference]].

## 2026-10-19 — #116 continued: view tests assert what they draw

`tests/test_views_render.c` drives every `sloth_views.def` entry
through `tui_draw()` (tab selection by reverse video, body equals the
view's own draw, dashboard has no tab bar, wrapped tab bar, a seeded
row for the two draws nothing called) and ratchets `ASSERT(1)`: 98 at
the start of the slice, 10 left, none of them a render test. The ones
left are sanitizer-only no-crash checks with nothing observable to
assert: `test_action_snoop.c`, `test_chanhop.c`, `test_capture.c`,
`test_dns_snoop.c`, `test_fragattack.c`, `test_fragattack_view.c`
(NULL snapshot), `test_jsonl.c` (two), `test_karma.c` (NULL key
buffer), `test_pcap_format.c`. Reading the screens back found five
display defects, each fixed with the assertion that found it: the
dashboard's KARMA `!` badge was drawn into the cell the panel separator
then overwrote and had never shown; the DNS log's Answer column sat two
cells right of its header on unselected rows; the WiFi detail pane
padded the signal value and printed `dBm` under the next column; the
packet detail pane said "build with WITH_PCAP=1" from code compiled only
WITH_PCAP; the process tree's fold set had no reset, so one test's fold
leaked into the next (`view_procs_fold_clear()` joins `SLOTH_RESETS`).
`test_procs.c`'s detail case used PID 99 and printed the host's process;
it uses a PID above any `pid_max` now. Pages: [[mutation-testing]].

## 2026-10-18 — process memory on `sensor_health` (#121)

The production sensor reached 7.7 GB RSS over twelve days on the
pre-2026-10-14 binary and the stream never said so. `sensor_health`
now carries `rss_kb`, `rss_hwm_kb`, `sqlite_mem_kb`,
`sqlite_mem_hwm_kb`, `malloc_kb`, `fd_count` and `resolver_calls`,
appended after the parse-fault breakout, `-1` for "not measured", and
outside the change-only signature (sampled only after a line is already
going out). Read-only samples of the new binary on the issue showed
RSS flat (+720 kB over 2 h 18 m, `[heap]` +8 kB, no NSS mapped), so
the growth lived in code the 2026-10-14 fixes removed; these fields are
what would show a recurrence. [[jsonl-schema]].

## 2026-10-18 — the remaining thresholds into the `--tune` registry (#120)

Forty rows appended to `src/tune.c`. Five are the flags that parsed
with `atoi()` or a private `strtol` — `--correlate-retain`,
`--handshake-retention`, `--db-interval-secs`, `--db-retain-days`,
`--db-max-mb` — now aliases through `tune_set_value()`, so `5x` and
`abc` exit 2 naming the knob instead of becoming 5 and "default"; the
`--wps-*` aliases lost their `atoi()` the same way. The other
thirty-five are the detector thresholds that were still `#define`s
(`scan.*`, `deauth.flood_*`, `beacon.flood_*`, `auth.flood_*`,
`assoc.flood_*`, `probe.flood_*`, `btm.abuse_*`, `saq.flood_*`,
`rts.flood_*`, `bd.*`, `queue_evict.*`, `transit.*`, `presence.*`,
`seqnum.corr_*`). The `#define` stays as the default and the row reads
it; the use site reads the knob. Ring-backed counts cap at the ring.
`sensor_health.tuned` reports them with no schema change. Clearing the
`[j]` seqnum table no longer resets `--correlate-retain`. Pages:
[[cli-reference]], [[jsonl-schema]], [[retention]].


## 2026-10-18 — element helpers once: SSID, PHY tier, OUI vendor (#127)

`src/dot11_ie.{h,c}` holds the SSID copy, the PHY-tier classifier and
the vendor-IE OUI table that were each written two or three times.
Defect F fixed: probe_pnl.c read Element ID Extension 81 as Multi-Link
and ignored 106/107, so `pnl_client.phy` disagreed with `beacon.phy`;
both now use 106/107/108 and ext 81 alone reads `legacy` on both (and in
`wifi_assoc_req.phy`, which shares the beacon parser). The WPS
attribute walk in `beacon_parse_ies` and the WSC walk in `eap_parse.c`
moved onto the shared iterator and now count in `ie_overrun`.
Page: [[jsonl-schema]] → *Parse faults*.

## 2026-10-18 — Supply-chain basics, first slice (#142)

`db_open()` and `rq_open()` refuse a **loaded** sqlite below 3.31.0
(`src/libver.c`); the compile-time `#error` (#134) cannot see the
library the dynamic linker picks. `sloth --version` gains two lines
naming the loaded libpcap and sqlite, and `sensor_health` gains `libs`
with the same two, appended and outside the change-only signature.
`make check-deps` (run by `all`) applies pkg-config floors — sqlite
3.31.0, libpcap 1.9.0 — fatal when unmet, a one-line notice when
pkg-config or a `.pc` file is absent. `make sbom` writes a CycloneDX
1.5 SBOM of the five link deps (`tools/sbom.sh`). `tests/test_ci_pins.c`
gains a `runs-on: *-latest` classifier; the workflow half of the slice
(runners to `ubuntu-24.04`, the `sbom` and `release-attestation` CI
jobs) did not land and is the open remainder. New page
[[release-checklist]], including the manual `git tag -s` step. Pages:
[[jsonl-schema]], [[cli-reference]], [[version-checkin]],
[[threat-model]] (TB-7 and its risk row, partly closed).

## 2026-10-19 — #142's CI half: pinned runners, SBOM job, release attestation

The builder's workflow edit was refused by the permission classifier;
this one came from the main session. All nine `runs-on: ubuntu-latest`
are now `ubuntu-24.04`, and `test_no_workflow_runs_on_a_moving_image`
scans every workflow (putting `-latest` back in one turns it red). CI
gains an `sbom` job (`anchore/sbom-action` v0.24.3 by full digest), and
`.github/workflows/release-attest.yml` attests the binary and writes
`SHA256SUMS` on `v*` tags (`actions/attest-build-provenance` v4.2.2 by
full digest). Tag signing remains manual. [[release-checklist]],
[[threat-model]].

## 2026-10-19 — `src/alerts.c` split by domain behind an ordered rule table (#118)

The 5,370-line `src/alerts.c` is now `src/alerts/`: `engine.c` (the
incident ring, `fire()` and its variants, eviction, side table, taint
tracker, snapshot, pcap export, `alerts_update()`), `rules_table.c`
(the rule order and nothing else), and five rule files — `rules_wired.c`
(25 rules), `rules_wifi_mgmt.c` (21), `rules_twin.c` (12),
`rules_enterprise.c` (5), `rules_mle.c` (5). `alerts_update()`'s
hand-written sequence of 68 calls became a loop over
`g_alert_rules[]`, copied verbatim; rule bodies moved unchanged.
`src/alerts.h` did not change. New `tests/test_alert_rules.c` holds the
table to the rule definitions (every rule run exactly once) and pins
the order dependencies by name: `rule_deauth_flood` and
`rule_evil_twin` before `rule_evil_twin_attack_chain`, and
`wifi_downgrade_update()` before the loop. `make mutate` defaults to
the engine and the five rule files. Not moved, because this slice could
not edit them: `.github/scripts/mutate-equivalents.txt` and
`docs_drift.py` / `docs-drift.yml` still name `src/alerts.c`, and so
does `agents/AGENTS.md`'s "How to add an alert rule". Pages:
[[alerts]], [[mutation-testing]], [[architecture]], [[threat-intel]],
[[jsonl-schema]], [[where-exploits-happen]], [[btm-abuse]].

## 2026-10-19 — RSN element parsed once; SAE-EXT-KEY is WPA3 (#128)

`src/rsn_ie.c` is the one RSNE (§9.4.2.24) parser: every field
including PMKIDs and the Group Management Cipher, a Version check, and
`truncated` set when a declared count or a fixed field runs past the
element (the suites that fit are kept). `beacon_parse_ies()` and mle.c's
per-STA-profile reader both use it; mle.c's private cipher-rank table is
gone. **Contract change**: `enc` on `beacon`, `wifi_ap` and
`twin_episode` is now `WPA3` for a BSS offering only SAE-EXT-KEY (AKM
24/25), which logged `WPA2` before — the label now uses the same
`RSN_AKM_FAMILY_SAE` predicate as `akm_bits`. The reserved
`parse_fault_rsn_malformed` is wired, and `fuzz_truncated_rsn` also
counts an overrunning count. Pages: [[jsonl-schema]]; per-view doc
`docs/views/beacons.md`.

## 2026-10-19 — Pcap-edge input gate (#141)

New `src/capture/frame_edge.{c,h}`: `frame_view_init()` is the first
call in both `on_packet()` and `on_probe_frame()` and refuses a record
whose caplen is 0, above 65535, or above its own origlen, or whose
`ts_usec` is outside 0–999999; the callbacks read the resulting
`frame_view_t`, never `hdr`. `frame_view_radiotap()` is the one radiotap
gate (verdict, FCS strip, 10-octet 802.11 minimum) for both radio entry
points — #123 had already made `probe.c` honour `radiotap_parse()`'s
return; this removes the second copy of the rule in `capture.c`.
Refusals land in the #126 parse-fault tally as a new appended kind,
`frame_edge` (`sensor_health.parse_fault_frame_edge`, additive). Tests:
`tests/test_frame_edge.c`, three capture-path cases, and
`tests/fuzz/fuzz_frame_edge.c`. The IPv4 Total Length clamp the issue
also named is #132's. Pages: [[architecture]], [[jsonl-schema]].

## 2026-10-19 — one render/export sanitisation choke point (#138)

`src/netstr.{c,h}`: `display_sanitize()` (UTF-8 aware; invalid octet,
C0 except `\n`, DEL, C1 and the bidi controls → `?`) runs on every
string `TPRINT` (now `tui_printf()`), `t_puts`/`t_putn` and the views'
former direct `printw`/`addstr` emit, in both backends.
`netstr_copy()` (C0/DEL → `?`, high octets kept) is the ingest copy for
name-class fields — the SSID once, in `dot11_ie_ssid_copy()`, plus
qname, NBNS, DHCP hostname, SNI, QUIC host, HTTP Host/UA and mDNS
names. `json_escape()` output is always valid UTF-8 (`�` for an
invalid octet; DEL, C1, U+2028/9 `\u`-escaped) — informational, not a
break: every value that parsed before parses the same. CEF and syslog
map C0/DEL/C1 to a space. Pages: [[jsonl-schema]] (common envelope,
versioning note), [[threat-model]] (TB-5 closed, residual stated).

## 2026-10-19 — #119: `--replay` / `--ticks` and the `replay-check` gate

The remaining half of #119 (owner ruling 2026-10-15). New flags
`--replay FILE[,FILE]` and `--ticks N`; `make replay-check` runs the
shipped `sloth` on savefiles that `tests/replay/gen_replay.c` builds at
run time from `tests/frame_build.h` arrays, normalises the JSONL and
diffs it against the committed `tests/replay/golden.jsonl`. CI gains a
`replay` job and a sanitized replay step in `sanitize`; `mutate.py`
gains `--target {test,replay-check,all}`. Created [[replay-integration]]
(linked from [[index]]); updated [[cli-reference]] (Replay group, exit
code 1, build targets), [[jsonl-schema]] (`capture_iface` /
`monitor_iface` = `replay`), [[mutation-testing]] (`--target`).

## 2026-10-19 — #132: one transport dispatch; IP length, fragments, IPv6 extension headers

`src/capture/capture.c`: `l4_from_ipv4()` / `l4_from_ipv6()` reduce an
IP packet to its transport segment, `decode_l4()` is the one
TCP/UDP/ICMP dispatch for both versions (IPv6 gains the Kerberos/88 and
SNMP/161-162 arms its copy had lost), and `decode_tcp()` reads the data
offset once for the thirteen `try_*` observers. IPv4 Total Length and
IPv6 Payload Length clamp the segment, so Ethernet padding no longer
reaches the payload parsers; a non-first fragment is labelled
`IPv4 frag` / `IPv6 frag` and not parsed; IPv6 Hop-by-Hop, Routing,
Destination Options, AH and Fragment headers are walked, and
`packet.proto` is the protocol the walk ends on. The reserved
parse-fault kinds `ip_truncated` and `ip_fragment` are now measured.
Pages: [[jsonl-schema]] (`packet.info` values, the two kinds),
[[architecture]], [[kerberos-snoop]], [[snmp-snoop]];
`docs/views/packets.md`.

## 2026-10-19 — one DNS name reader; the shipped TLS/HTTP parsers under test (#131)

`src/dns_wire.{c,h}`: `dns_read_name()` / `dns_skip_name()` (RFC 1035
§4.1.4) replace the three verbatim `read_name()` copies in
`dns_snoop`, `dns_log` and `mdns_snoop` and `nbns_snoop`'s
`skip_name()`. The shared reader refuses the reserved label types
`01`/`10`; the copies refused only `10`, and NBNS refused neither. The
compression bound is unchanged: 20 pointers followed, the 21st refused.
The reader copies raw; marking stays at the stores (#138), and the
passive DNS cache (`dns_set_resolved`) joins them. `sni_snoop()` and
`http_snoop()` are now wrappers over `tls_log_parse()` /
`http_log_parse()`, and `src/sni_snoop.c` / `src/http_snoop.c` are gone
(the credential scanner moved to `http_log.c`). Running their suites
through the shipped parsers found three divergences, each resolved
toward the spec: session_id > 32 and empty cipher_suites (RFC 8446
§4.1.2) and a lowercase method (RFC 9110 §9.1). All `u16be` statics →
`be16` from `src/bytes.h`. `fuzz_dns_read_name` drives the reader
directly. Pages: [[jsonl-schema]] (versioning note),
[[ja3-fingerprinting]].

## 2026-10-19 — #130: observers consume the frame view

Every 802.11 observer gained a view entry (`*_frame(const dot11_frame_t
*f, ...)`) and `on_probe_frame()` calls only those, so a monitor frame
is decoded once end to end — the byte entry points are wrappers kept
for tests and fuzzing. The per-file Frame Control decoders in
`fragattack.c`, `pm_forge.c`, `queue_evict.c`, `deauth_snoop.c`,
`assoc_track.c`, `action_snoop.c`, `beacon_snoop.c`, `ctrl_frames.c`
and `eapol_log.c` are gone. View gains `proto`, `dot11_frame_depad()`,
`dot11_frame_tid/amsdu/ccmp_pn()` and a test-only decode counter. No
behaviour change: the suite and `make replay-check` are unchanged.
Page: [[architecture]] (802.11 frame view).

## 2026-10-19 — #129: Multi-Link Element Presence Bitmap read per 802.11be

`mle_parse()` read Multi-Link Control bit 4 as "MLD MAC Address
Present" and refused a Basic MLE with it clear. In the Basic variant
bit 4 is **Link ID Info Present** and the MLD MAC is unconditional, so
every client (non-AP) MLD in a (Re)Association Request was dropped.
Verified against hostapd `ieee802_11_defs.h` and Wireshark
`packet-ieee80211.c` (the IEEE 802.11be-2024 text itself was not read).
Updated [[jsonl-schema]] (`wifi_mld` semantics: client MLDs now
appear) and [[mac-randomisation]] (MLD bullet).

## 2026-10-19 — #109: clock migration finished; flood_* forwards deleted

Every remaining direct `time(NULL)` / `clock_gettime()` in `src/` moved
onto the seam: the wired snoopers, the protocol logs, `jsonl.c`,
`main.c`, nineteen views, the platform rate code, and last the Track P
files (`beacon_snoop.c`, `capture/capture.c`, `capture/probe.c`,
`deauth_snoop.c`). Wall stayed wall. What moved clock: the channel-hop
dwell and the 30 s settle before the Wi-Fi baseline is frozen (was a
difference of two wall readings, so an NTP step could fire it early or
never) are now monotonic; the bandwidth and interface-rate deltas read
the new `sloth_mono_ts()`. `tests/test_clock_seam.c` no longer keeps a
hand list: it walks all of `src/` (`.c` and `.h`), exempts only
`src/sloth_clock.c`, and asserts it found that file and the calls in
it. The #88 `flood_wall()` / `flood_mono_ms()` /
`flood_test_set_clock()` forwards in `flood_window.h` are gone. JSONL
output unchanged; `make replay-check` golden unchanged. Pages:
[[architecture]] (clock seam bullet), [[alerts]].

## 2026-10-19 — #110 (second half): fragattack and the last find_or_alloc tables onto `stab_t`

The five FragAttacks tables (BSS, key-install witness, open
reassemblies, association times, A-MSDU-flip PNs) and six more
hand-written find-or-allocate tables (NDP router advertisements, SSDP,
ONVIF, SMTP AUTH LOGIN flows, per-BSSID EAP posture, EAPOL in-flight
handshakes) are `stab_t STAB_OLDEST`; DHCP, already counted, moved too.
Eleven `evict_*` fields appended to `sensor_health`. `stab_del()` and
`stab_expire()` added so a completed reassembly and an expired PN are
retired without being counted as loss. Updated [[jsonl-schema]] (field
list, sample, semantics, uncounted list) and [[ring-buffers]] (users,
the two retire calls, and the three bodies left hand-written with the
reason for each).

## 2026-10-19 — Wi-Fi SIGINT guide for non-specialists

Added [[wifi-sigint-guide]]: the radio environment around an ordinary
person — beacons, probe requests and what randomisation does and does
not hide, cars (factory hotspots, wireless CarPlay/Android Auto, TPMS
and fobs as sub-GHz, Tesla phone-key BLE), Axon body cameras (what the
user guides and FCC grants document, what is not published, why sloth
ships no radio fingerprint), Flock plate readers (vendor LTE documents
vs. community Wi-Fi/BLE observations, with their dates and measured
false-positive rates), Bluetooth LE around a person, the inference
ladder from presence to Wi-Fi sensing, and the legal frame by
jurisdiction. Every claim was researched and then independently
fact-checked against its source before being written; 21 candidate
claims were dropped for lacking an openable source and are not on the
page. Linked from [[index]] (read-first list and WiFi SIGINT section),
[[how-wifi-works]] and [[wifi-sigint-techniques]].

## 2026-10-19 — Wi-Fi SIGINT guide: every phone radio

Added §3 to [[wifi-sigint-guide]] ("What your phone itself transmits:
iOS and Android", 3.1–3.4): Wi-Fi scanning, joined, hotspot, AWDL,
Aware/Direct/RTT and the Control Center "off" semantics; Bluetooth LE
Continuity frames, address rotation and its leaks, action-triggered
frames, Quick Share / Fast Pair / Find Hub / Android Information
Service; cellular, Wi-Fi Calling, UWB, NFC, satellite, Thread, Airplane
Mode and power-off; a summary table of identifier, rotation and switch.
Sources 87–117 added. Later sections renumbered 4–8. Recorded that
sequence-number randomisation is now the common case on current phones
(iOS 16.1+, Android 12-compliant handsets) in [[mac-randomisation]] and
`docs/views/seqnum.md`, replacing the "rare; custom firmware" wording.
Five researcher/fact-checker pairs (99 claims kept, 36 dropped) and five
review lenses (51 findings, all applied) preceded the commit.

## 2026-10-19 — deauth tables on `stab_t`; two evict fields (#143)

`src/deauth_snoop.c`'s observation and (BSSID, victim) tables, the
last hand-written find-or-add pair that the #110 close-out grep
missed, are now `stab_t` STAB_OLDEST. `sensor_health` gains two
appended fields, `evict_deauth_obs` and `evict_deauth_victim`; rows
aged out after 60 s of silence are retired, not counted. Recency stays
monotonic milliseconds, held in the row's `time_t` stamp. Detector
behaviour, eviction victim and snapshot order are unchanged; the replay
golden differs only by the two keys. Updated [[jsonl-schema]] (field
list, example, counted list, meaning) and [[ring-buffers]] (the
"still hand-written" list).

## 2026-10-19 — recorded mutation run: views, probe.c, main.c (#143)

[[mutation-testing]] gains "Recorded run: views, probe, main": one
`make mutate` run at `6542fd1` per area, sampled with `--seed 143` —
`src/views/*.c` 8/55 killed (14.5%), `src/capture/probe.c` 12/25
(48.0%), `src/main.c` under `--target replay-check` 5/60 (8.3%) — with
the exact commands, the confidence interval for each sample, and where
the survivors cluster. The "don't waste cycles" note on `main.c` now
names its replay-check oracle.

## 2026-10-19 — deauth stamp fits a 32-bit `time_t` again; review fixes (#143)

Review of the `stab_t` move found that its build-time check
(`sizeof(time_t) >= sizeof(uint64_t)`) dropped every 32-bit-`time_t`
target — i386, and armhf without `_TIME_BITS=64` such as Raspberry Pi
OS bookworm 32-bit — with no owner ruling and no deployment note. The
check is gone. `src/deauth_snoop.c` rows keep the `uint64_t` monotonic
`last_ms` for ageing and give `stab_t` an epoch-relative `time_t stamp`,
rebased to now − 60 s and restamped at every snapshot, so a stamp stays
under about a minute and fits any `time_t`. 32-bit targets build as
they did before the slice; the eviction order is unchanged, since a
rebase shifts every stamp by the same amount. Two tests pin what was
only claimed: the age-out's upward walk leaves `[E,D,C]` where
`stab_expire()` would leave `[D,E,C]`, and eviction order survives the
epoch move. Updated [[ring-buffers]], `docs/views/deauth.md` (128-row
tables, the two evict counters) and [[mutation-testing]] (`LC_ALL=C`
on the views command, since the sample depends on glob order, and 43
min as the cost of a re-run).

## 2026-10-19 — #85 close-out: dead-worker scope, `scope_dropped` contract

`capture_scope_poll()` derived `no_capture` from "a handle is open", so
a capture thread that died (`perm_lost`, `iface_gone`, any exit) kept
its handle and the scope read `enforced` while nothing was collected.
The scope state now uses the same liveness as `capture_running`
(`capture_worker_live()`), so a dead worker reads `no_capture`.
`scope_dropped` no longer counts a `[y]` deselect of a pinned,
still-valid interface under an allow-list — authorization failures
only, as [[jsonl-schema]] already said (owner decision 2026-10-19: the
code follows the doc). Owner decisions of the same date recorded in
[[jsonl-schema]], [[cli-reference]] and `docs/views/interfaces.md`:
a replugged adapter stays failed closed until restart, and an
unresolvable `--iface` name stays a stderr notice plus `degraded`. The
consumer example's comment no longer claims fail-closed means nothing
out of scope was collected.

## 2026-10-19 — README and site pages follow the applied MISSION §2 (#84)

README's "Strict observation" table said sloth had "exactly two"
behaviours beyond observation; MISSION §2 rule 1 (rewritten 2026-10-14)
lists five. The table now carries reverse DNS, the scan trigger,
`--hop`, a routable `--data-socket` and promiscuous mode, each with its
default, opt-in and what `--strict` does to it. The WiFi SIGINT section
no longer calls `--strict --hop` an open owner decision (ruled
2026-09-30: `--hop` stays allowed under `--strict`), and the stale
"§2.1", "first carve-out" and "sole carve-out" references are gone.
`docs/index.html` and `docs/philosophy.html` dropped "never scans, never
modifies kernel state". The `--strict` help text stopped saying a
routable socket still binds under it (refused since 2026-10-06), and
[[cli-reference]]'s `--hop` row stopped counting kernel-state writes.
`tests/test_docs_consistency.c` now pins MISSION §2's flags to the ones
`src/main.c` parses, both ways, for `--allow-active`, `--strict` and
`--hop`.

## 2026-10-19 — data-socket exposure drops the "carve-out" framing (#84)

[[data-socket-exposure]]'s mDNS note called the Avahi advertisement a
"carve-out (MISSION.md §2)". The charter rewrite retired that framing;
§2 rule 1 covers the advertisement as an opt-in, announced
network-using service, and the note now says so. The site hero's "Every
exception opt-in and announced" was narrowed to every network-using
option, since §2 names promiscuous mode as the one write that is
neither.

## 2026-10-19 — #90: `[y]` KARMA view fits 100x33

The `[y]` view's page budget now counts its two-line legend and starts
from the row the view begins on, so a full table no longer pushes the
legend (the "a hypothesis, not an identification" line) off a 100x33
screen. Rows fit the width instead of wrapping: the top SSID shrinks
first, then the tool label, keeping the `/conf? provisional` tail whole.
The second legend line was 108 columns and is shortened to 97. Detail in
`docs/views/karma.md` (*Fit at the 100x33 minimum*); see [[alerts]] for
the `KARMA_AP` rule it mirrors.

## 2026-10-19 — #90: sloth corroborates, never confirms

Recorded the owner ruling of 2026-10-19 (#145 ruling 2) in
[[jsonl-schema]] and the `KARMA_AP` row of `docs/views/alerts.md`: there is no
`CONFIRMED_ATTACK` state and no tier above CRIT, which for `KARMA_AP`
means *corroborated*. `signature_version` and the boolean `validated`
stay as shipped. `tests/test_alerts.c ::
test_karma_pmkid_harvest_noted` now pins that a PMKID alone leaves the
candidate at WARN.

## 2026-10-19 — #90: a clipped `[y]` tool label is marked

A tool label the `[y]` KARMA view had to shorten to fit 100 columns now
ends in `~` (`[ESP32 M~/med? provisional]`), and below three kept
characters only the marker is left (`[~/med? provisional]`), so a stub
like `ES` is never read as the whole name of some other tool. The
`docs/views/karma.md` mockup is redrawn as the row renders at 100
columns. The same top-of-screen page budget in the other list views is
tracked in #150.

## 2026-10-19 — #95 close-out: reentrant time calls

The last eight non-reentrant time call sites in `src/` (`posture.c`
`gmtime`, six protocol views and three dashboard bands `localtime`)
now use `gmtime_r`/`localtime_r` into a local `struct tm`, and their
`tests/cppcheck.supp` entries are gone. [[threat-model]] X1 row
updated: no non-reentrant time call remains.

## 2026-10-19 — #95 close-out: worker signal masks and the lock table

Every worker thread (capture, probe, DNS) is now created through
`worker_thread_create()` (`src/worker_thread.c`), which starts it with
SIGINT and SIGTERM blocked so `on_signal()` only ever runs on the main
thread; `tests/test_worker_thread.c` checks the helper, a live DNS
worker's kernel-reported mask, and that no other `src/` file calls
`pthread_create()`. [[architecture]] gains *Threads, signals and locks*:
the thread list and a table of every module mutex, what it guards and
what it takes while held. The issue's proposed rule (no module takes
another's lock while holding its own) was checked and does not hold —
43 cross-module edges, all acyclic — so the page records the measured
order and an acquire-downward rule instead, and corrects the
`src/fragattack.c` comment that called `eapol_log`'s mutex a leaf.

## 2026-10-19 — #95 close-out: compiler and architecture coverage

Added [[compiler-coverage]]: CI builds on gcc (Ubuntu 24.04's default)
and clang for fuzzing, x86-64 only, with no 32-bit, big-endian, musl or
BSD job. Records that wire parsing goes through `src/bytes.h` byte
assembly and `memcpy`, never casts, and lists the host assumptions that
do exist — in-place netlink attribute casts (4-octet aligned, including
64-bit reads), `long` timestamps, no `time_t` width assertion, `int`
lengths, unaudited `char` signedness in the text-protocol scanners.
Linked from [[index]].

## 2026-10-19 — #95 close-out: rollback instructions

[[release-checklist]] gains section 5, *Rolling back to the previous
tag*: fetching and verifying a release (signed tag, `SHA256SUMS` against
the release notes, `gh attestation verify`), the finding that v1.8.4 and
earlier have none of the three (unsigned tag, no checksums in the notes,
no attestation workflow yet) and so can only be rebuilt from the tagged
commit, and a table of what on-disk state survives a downgrade: the
`--db` file is refused across a schema change (v5 here, v4 at v1.8.4)
and must be moved aside; JSONL is appended to in the older, additive
shape; snapshot, research DB, pcaps and reports carry over; the shipped
unit's flags all exist at v1.8.4. Step 10 no longer calls the
attestation workflow pending — it landed in `9131b8e`.

## 2026-10-19 — #96 close-out: word-form counts, dashboard `!persist` badge

Removed the last spelled-out counts that described the build: "the six
rules" in the [[alerts]] frontmatter and in [[sloth]], and "Three rules
return `""`" in [[alerts]] § Exposure rules, which named three of the
five cited-but-techniqueless kinds; the two-rule note in
[[threat-intel]]'s Last-updated line now names the rules.
`tests/test_docs_consistency.c :: test_no_word_form_counts` fails on a
number word (two..twenty) directly before "rules" or "views" in any wiki
page but this log, README.md or MISSION.md; two subset counts that are
not the build's shape ([[wifi-sigint]]'s v1.1 "four views",
[[tool-fingerprints]]' "three rules" of matching) are allowed by exact
page, phrase and occurrence count.

The `!persist` storage-failure badge now shows on the ncurses dashboard,
the startup view, which has no tab bar: right-aligned on the Interfaces
title rule, and under the "terminal too small" notice. [[retention]] §6
no longer records the gap; [[cli-reference]] § Status badges and
[[dashboard]] describe where it is drawn. The dashboard minimum size in
[[dashboard]] and [[ip-palette]] is corrected from 100×33 to the 102×41
`view_dashboard_draw()` computes.

## 2026-10-19 — #96 review: dashboard `!persist` badge edge cases

Review fixes on the dashboard badge. A badge too long for the
Interfaces title is now cut between whole `sink:N` tokens and marked
`+`, never mid-number (a raw character cut had turned `eapol:2147483647`
into `eapol:2147`). On a terminal too small for the tile the badge goes
on the row after the "too small" notice, which wraps below ~76 columns,
instead of overprinting it on row 1. The layout-unchanged test's
comment now names the mutation that actually made its row diff fail.
The sanitised run of the new truncation test found `persist_badge()`
summing the three counters in an `int`; the total is now summed wide
and saturated at `INT_MAX`.
[[cli-reference]] § Status badges, [[dashboard]] and [[retention]] §6
updated.

## 2026-10-20 — Alert evidence reaches disk; no partial evidence files (#92 slices 1+2)

`dump_new_alert_pcaps()` now exports an incident's cited evidence-ring
frames through `evidence_export_pcap()` — gated on `--collect-handshakes`
and `--eapol-dir` per the 2026-10-08 ruling, under the same
`pcap.min_severity` floor and per-key cooldown as IP alert pcaps — as
`<incident_id>-<event_id>-<RULE>.pcap`. A DEAUTH_FLOOD CRIT used to
write zero frames because the loop skipped every alert without a
`match_ip`. `pcap_path` / `pcap_write_failures` on `alert.*` events now
also appear for evidence-citing alerts (additive), and `alert_t.pcap_path`
grew from 80 to 256 bytes so a real directory no longer truncates it.
The exporter writes temp → fsync → no-clobber `renameat`, unlinking the
temp on every failure path, so nothing zero-length or truncated is left
under a final name. The ring and exporter moved to `CORE_COMMON_SRCS`
because the engine, which every build links, now calls them. Pages:
[[pcap-export]], [[jsonl-schema]], [[cli-reference]].

## 2026-10-20 — Evidence export review fixes (#92 slices 1+2)

An evidence pcap name is unique within one process only, so a restart
that re-fires a key in the same wall second can rebuild a name an
earlier run left on disk. The commit refused it and the engine retried
every tick, forever: a write, fsync, unlink and counted failure per
tick, and a `sensor_health` record per tick through `storage_failures`.
The engine now exports through `evidence_export_pcap_unique()`, which
commits under `-2` … `-99` and reports the name used; all 99 taken is
counted once and ends the incident. An alert citing evidence that has
all aged out now falls back to `--pcap-dir` when it also has a
`match_ip`, instead of being marked done with nothing written. The
bare-name fallback for a path over 255 bytes is now tested in both
exporters. Pages: [[pcap-export]], [[jsonl-schema]].

## 2026-10-20 — #92 slice 4: PM_FORGE and QUEUE_EVICT cite their frames

#107's last slice. `PM_FORGE` now cites the contradicting pair (the
PM=1 Null/QoS-Null and the PM=0 data frame on another TID), and
`QUEUE_EVICT` the session-change frame plus the released burst, as
`evidence_count` / `evidence_id_N` on the `alert` and `alert.*`
records. `on_probe_frame()` stamps the evidence-ring ID on the decoded
frame view (`dot11_frame_t.event_id`) so every frame observer can read
it; the bounded per-row ring is `src/ev_cite.h`. A later session change
with one stray frame keeps the reported release's citations, and a
repeated sequence number cites nothing. [[pcap-export]] § Which alerts
cite frames, [[jsonl-schema]] and [[alerts]] updated.

## 2026-10-20 — #92 slice 4: flood and Action-frame rules cite their frames

`AUTH_FLOOD`, `ASSOC_FLOOD`, `BTM_ABUSE` and `SA_QUERY_FLOOD` now cite
the evidence-ring IDs of the frames they counted. Each tracker already
kept one entry per frame; it now keeps that frame's id beside the
timestamp, and the citation query walks the same window the count used.
`BTM_ABUSE` cites only the Disassociation-Imminent Requests, the ones
its threshold counts. [[pcap-export]] § Which alerts cite frames and
[[alerts]] § Engine updated.

## 2026-10-20 — #92 slice 4: beacon-sourced rules cite their frames

`BEACON_FLOOD`, `EVIL_TWIN` (both pair branches and the attack chain)
and `KARMA_AP` now cite evidence-ring IDs. The AP record carries a
four-entry ring of its newest beacons (`beacon_ap_t.ev_ids`) and the
frame that first carried each distinct SSID (`ssid_history_ev`); the
new-BSSID ring keeps each arrival's first beacon. A twin pair cites
both halves, the chain cites the twin plus the deauth flood, KARMA the
SSID set. `EVIL_TWIN_PROXIMITY` and `SSID_CONFUSION` are not in this
slice. [[pcap-export]] § Which alerts cite frames and [[alerts]]
§ Engine updated.

## 2026-10-20 — #92 slice 4: citation fixes from review

`PM_FORGE` kept citing only PM=0 frames on a long run: the shared
`src/ev_cite.h` ring ignored a re-push of an id it already held, so the
one PM=1 Null behind a run of contradictions stayed the oldest entry and
was the first evicted. A re-push now moves the id to newest, which keeps
the sleep declaration in the list. `KARMA_AP` now cites the newest frame
carrying each SSID instead of the first, which the evidence ring has
long since evicted on a long-lived AP. The same-security `EVIL_TWIN`
branch cites the half `twin_choose_sides()` accuses first, or the lower
BSSID when nothing decides, instead of whichever half the signal sort
put first. New tests seed stale frames outside the window for the four
flood citation queries, and pin the deauth/disassoc ring id on a
`QUEUE_EVICT` release through the capture callback. [[pcap-export]]
§ Which alerts cite frames updated.

## 2026-10-20 — #91 close-out: retune reason, acknowledged dwell, occupancy bench

`set_channel()` returns the nl80211 ack's errno (negative) instead of
`-1`; `linux_wifi_ack_result()` decodes the ack and is tested against
hand-built `NLMSG_ERROR` bytes. The reason reaches the interface health
strip (`retune-fail N EBUSY`) and `sensor_health` as the additive
`chan_retune_last_errno` and `chan_retune_reason` ([[jsonl-schema]]).
`chanhop_tick()` now only proposes; `chanhop_confirm_retune()` commits,
so a refused retune accrues no visit, dwell or frame on the unreached
channel and frames attribute to the confirmed one. `chanhop_service()`
is the poll-loop body moved out of `main.c` and driven in tests through
`tests/fake_platform.c` with injected `EBUSY` / `EINVAL` / `EPERM`. The
`sensor_health` signature dropped the raw channel numbers and failure
count, which made a hopping or refusing sensor emit every poll. `make
bench` times seqnum correlation and the PNL union at full occupancy;
the figures are in [[ring-buffers]] § Max-occupancy bench. Hop defaults
unchanged.

## 2026-10-20 — #91 review: `sensor_health` stops churning on one refused hop channel

The close-out kept `chan_confirmed_ok` in the `sensor_health`
change-only signature. With one `--hop` channel the driver always
refuses (`EINVAL`), that bit flips twice a rotation, so the record went
out on most polls for the life of the run. The signature now carries the
sticky set of refusing rotation slots (`chan_refused_mask` on the state,
published by `chanhop_service()`) and whether any retune was ever
acknowledged, instead of the agreement bit; the emitted fields are
unchanged ([[jsonl-schema]] § Cadence). A test drives
`chanhop_service()` and the emitter together for 60 s and counts lines
from the file, not from the 16 KiB `slurp()` window. A positive
`set_channel()` return is now covered as `EIO`. `make bench` binaries
moved under the per-config `build/<cfg>/bench/`.

## 2026-10-20 — #92 slice 3: hashed per-session manifest; truthful wired-ring snaplen

[[pcap-export]] gains §5. Every file sloth commits under `--pcap-dir`
and `--eapol-dir` (IP alert pcaps, evidence pcaps, handshake pcaps,
`eapol.22000`) gets a line in `sloth-manifest-<start>-<suffix>.jsonl`
in that directory: name, size, SHA-256 re-read after commit, sink,
incident and rule where there is one, written-at, and `reconstructed`.
One manifest per directory per run, `O_EXCL`, each line fsync'ed;
swept with `--eapol-dir`. The page says plainly that a hash is not
chain of custody. Manifest failures count on the sink's existing
`storage_*_failures` ([[jsonl-schema]]); no new field, no flag. The
per-alert and `w` pcaps now declare snaplen 64, what the wired ring
keeps, instead of 65535. The embedded SHA-256 gained the FIPS 180-4
896-bit vector.

## 2026-10-20 — #92 slice 3 review: manifest hashing leaves the EAPOL lock

[[pcap-export]] §5. The three `--eapol-dir` sinks now pin a committed
file under the EAPOL lock (open + size + dup'd dirfd) and hash, append
and fsync its manifest line after releasing it, so the poll thread no
longer waits on the capture thread's hash of a growing `eapol.22000`.
The pin hashes only the committed size of the committed inode, so a
later append or replace cannot make a line describe bytes it did not
commit. Measured with a new `make bench` program: a 16 MiB 22000 file
costs ~80 ms per line on an i7 laptop, all of it now outside the lock
but still on the capture thread — the page says so. A manifest whose
failed append cannot be cut back is abandoned for `-N` rather than
appended to after the fragment. New tests: the `--eapol-dir` manifest
failure on the EAPOL counter, a failed handshake rename not listed, a
failed fsync spending its `seq`, the clamp on a corrupt ring
`raw_len`, an unnamed kind omitting `rule`.

## 2026-10-20 — TLS ClientHello list walks bounded at the extension

CI fuzzing (fuzz_tls_log_parse, run on 48e3dfe) found a heap-buffer-overflow:
the supported_versions, supported_groups and signature_algorithms walks in
`src/tls_log.c` read a 16-bit pair at index i while checking only
`i + 1 <= elen`, so an odd-length extension let the last read take one byte
past itself - the next extension's type, or past the buffer when it was the
last extension. Bound is now `i + 2`. Effect on output before the fix: a
straddling read could report TLS 1.3 for a 1.2 hello and add a bogus curve
or signature algorithm to the JA3/JA4 fingerprints. Regression tests in
`tests/test_tls_log.c` fail in a plain build without the fix.

## 2026-10-20 — #104 slice 6: MLE_RECONFIG_NO_MLO and MLE_PR_BEACON_DIFF

[[alerts]] gains a "Multi-Link rules keyed by BSSID" section and
[[wifi-state-of-the-art]] a paragraph on the MLE detector family. Two
WARN kinds, both T1669, read a new per-BSSID table (`sloth_mle_bss_t`,
`src/mle.c :: mle_bss_observe_frame()`) fed from Beacons and Probe
Responses: a Reconfiguration MLE from a BSSID that never sent a Basic
MLE, and a Probe Response whose own Basic MLE names another MLD MAC or
own Link ID than the same BSSID's Beacon within 30 s. Only fields both
frame types carry are compared, so hostapd's multi-link Probe Response
(Per-STA Profiles, a leading AP-MLD-ID Basic MLE for another MLD) stays
quiet. Also fixed: `beacon_parse_ies()` kept the last ext-107 element,
so a Beacon carrying Basic then Reconfiguration MLE dropped the AP MLD
from the roster; it now keeps the last *Basic* one (type-filtered, and
last-wins like hostapd's `ieee802_11_parse_mle()`, so an Association
Request's malformed trailing Basic MLE is the one the structural rules
see). Citation
`research/ieee/802.11be-2024-9.4.2.322-bss-mle-consistency.md`
(hostapd, Wireshark, mac80211; the paywalled clause itself not read).
`MLE_SWITCH_RATE` is dropped per the #145 ruling; #104 closes on this
slice.
## 2026-10-20 — #105 family B close-out: `SURV_DNS` and a Verkada row

[[alerts]]. The surveillance-vendor watchlist in `src/vendor_watchlist.c`
gains one row, `control.verkada.com` (Verkada's camera control plane,
cited to its *Camera Network Settings* firewall allowlist), under the
#145 ruling-2 bar: a row only for a vendor that publishes its own
network-requirements or allow-list document, one row per document. Ring
was checked and failed it (its ports page names no domains); the other
scope-extension vendors had no such document this pass could locate.
`research/papers/surveillance-vendor-endpoints.md` records each verdict.

New `ALERT_TYPE_SURV_DNS` (LOW, alert count 75 → 76): a DNS query from
a host on the segment naming a watchlist domain, keyed
`surv-dns:<vendor>:<local-host>` like `SURV_CLOUD_SNI`. Queries only —
a response's source is the resolver. LOW because a lookup is weaker
than a session; the two rules corroborate each other and neither
confirms a device. No ATT&CK technique, on the named list in
`tests/test_research_corpus.c`.

## 2026-10-20 — #105 review fixes for `SURV_DNS` / `SURV_CLOUD_SNI`

[[alerts]]. Three review findings on the family B close-out. A query
name or SNI longer than the 63 bytes sloth stores was kept as a prefix
that could end on a watchlist suffix, so
`<43 x a>.control.verkada.com.evil.example` matched Verkada; the
parsers now flag a stored name shorter than the wire name
(`dns_log_entry_t.qname_trunc`, `tls_log_entry_t.host_trunc`, via the
new `dns_read_name_len()`), and both rules skip flagged rows. Both
rules' detail now names the smallest hostname the local host used for
the vendor across the ring, so two names under one key no longer emit
an `alert.update` per minute for unchanged evidence. And the docs now
say that a forwarding resolver on the segment is its own asking host
for `SURV_DNS`.
## 2026-10-20 — Pixie Dust: two rules, probe-response WSC, WPS sessions on [b] (#82)

`WPS_PIXIE_PROBE` (WARN, T1110.002) fires on a WPS run that reached M1
and M3 and never M4..M8/Done, then stayed silent for
`wps.pixie_silence_s` (60 s); `WPS_PIXIE_LIKELY_SUCCESS` (CRIT,
T1110.002) on a registration at the same AP that reached M7/M8/Done
within `wps.pixie_success_window_s` (24 h) after such a run. Source:
Bongard, Hack.lu 2014 (`research/papers/bongard-pixie-dust-2014.md`,
retrieved and quoted). `src/wps_track.c` gains a per-attempt view and a
16-frame opcode ring per session; the Beacons detail screen gains a
**WPS SESSIONS** block; the probe-response path now walks the WSC
element through `beacon_parse_ies()` and merges it into the beaconing
AP; `tests/fuzz/fuzz_eap_wsc_parse.c` fuzzes `eap_wsc_parse()` and the
session machine behind it. The weak-RNG chipset watchlist is struck:
the source maps no observable identifier to any flawed generator, so no
row has a primary source (#145 ruling 2).

## 2026-10-20 — Pixie Dust review: what the rules do not see (#82)

A review read reaver's source (t6x fork at `f9b5e15`) and found the
first slice's "reaver -K reruns at once" wrong: reaver runs `pixiewps`
while it handles M3 and, on success, sends M4..M8 in the same exchange,
so a successful `reaver -K` is one ordinary-looking M1..M8 run and
neither Pixie rule fires on it. `WPS_PIXIE_PROBE` catches failed,
timed-out or deferred offline attempts; `WPS_PIXIE_LIKELY_SUCCESS` the
later run with the PIN. `docs/views/alerts.md`, `alerts.md` and the
research document now say so. The success detail now says "may be an
online PIN brute force" when the probing station also sent refused M4
guesses (new `guess_n` in `src/wps_track.c`), since one missed M4 in a
successful online brute force reads as an M3 abandon. The short title
`WPS_PIXIE_SUCCESS` is documented as deliberate (`ALERT_TITLE_LEN` is
20). Tests now hold every `attempt_close()` guard, each seen red.
## 2026-10-20 — #77 last no-hardware slices: `[b]` stack measurements, WSC M1/M2 vendor strings

The `[b]` detail screen gains a `STACK MEASUREMENTS` block showing
`ie_order_hash` and TBTT jitter. Neither prints a bare 0: a 0 hash
renders as "not decoded", and a jitter with fewer than two residuals
renders as "not measured (n/2 samples)". A real 0 µs is printed as a
reading. `eap_wsc_parse()` now reads the WSC 2.0 §12 Manufacturer /
Model Name / Model Number / Serial Number attributes from M1/M2 into
`eap_wsc_info_t`. They are filtered to printable ASCII, clamped at the
§12 maxima, and measurement only (no rule, no output). New page
[[attack-hardware-fingerprints]] documents both and carries the refile
text for the capture-gated remainder (known-stack table, two-radio
Pineapple pattern, verdict layer, jitter threshold).

## 2026-10-20 — #77 review: stack block moved below the handshakes, resets relabelled

The `STACK MEASUREMENTS` block on the `[b]` detail screen moves from
under `RADIO` to below `CAPTURED HANDSHAKES`, its note folds into the
header, and it is drawn only when it and the back hint both fit. The
screen does not scroll, and the block had been pushing the handshake
counts and the back hint off the bottom. The reset clause now reads
`baseline reset(s) (TSF back / BI change / gap)`, since the counter
includes gap and Beacon Interval rebases. The unsourced "probably not
one AP" sentence is removed from [[attack-hardware-fingerprints]]. The
not-measured hint now names monitor mode and consecutive beacons rather
than the TSF, which every beacon carries (802.11-2020 §9.4.1.10).

## 2026-10-20 — #101 slice A: `COUNTRY_ABSENT`, `DFS_MASKING`, and the regulatory channel table

Two new alert kinds and a new page. `COUNTRY_ABSENT` (LOW, WARN when it
touches a designated BSSID or SSID) fires on a 5 GHz AP that has sent
no Country element (IEEE 802.11d, now 802.11-2020 §9.4.2.8), with the
same time-and-beacons observation floor as `TPC_ABSENT_HIGH_BAND`; its
detail calls itself a heuristic with no advisory. `DFS_MASKING` (LOW,
WARN on outside corroboration) fires on a BSSID absent from the RF
baseline whose `first_seen_channel` — new on `beacon_ap_t`, set once on
insert — is a DFS channel with no CSA from it or an SSID peer leading
there. Its DFS set comes from the new compiled-in table
`src/reg_table.c` (FCC 47 CFR 15.407, ETSI EN 301 893 V2.1.1, dated
2026-10-20, labelled heuristic), documented on the new
[[regulatory-table]] page. Both have empty techniques and are on the
cited-without-technique list in `tests/test_research_corpus.c`, with
`research/ieee/802.11d-country-element.md` and
`research/regulatory/dfs-15.407-en301893.md` as their sources.

## 2026-10-20 — #101 slice A review: citations corrected, CSA lure closed, signature stilled

The FCC channel availability check is cited as 47 CFR 15.407(h)(2)(ii)
("Channel Availability Check Time"), not as FCC KDB 905462 D02: the 60 s
is in the section itself. The ETSI values are cited as EN 301 893 §4.2.6
with the numbers from Annex D Table D.1. U-NII-3 is (a)(3)(i); (a)(3)
now also covers U-NII-4, still untabulated. `DFS_MASKING` no longer
accepts a CSA from an SSID peer as an excuse unless the CSA's addr2
equals its addr3 and the peer was then heard on the target channel: a
CSA forged in the real AP's name (the #63 lure) used to suppress the
finding in exactly the case it exists for. Its WARN escalation now
reads only the twin half of an evil-twin episode; the half the twin
rules judged real stays LOW. `COUNTRY_ABSENT` states its observation
floors instead of live seconds and beacon counts, which had made every
tick a new observation and an `alert.update` every 60 s per AP. See
[[regulatory-table]] and [[alerts]].
## 2026-10-20 — #101 slice B: 6 GHz regulatory claims, `REG` column, `wifi_regulatory`, power delta

`src/reg_6g.c` parses the HE 6 GHz Operation Information's Regulatory
Info subfield (802.11ax-2021 §9.4.2.249) and the Transmit Power
Envelope element (tag 195, §9.4.2.161), retained per BSSID beside the
802.11d/h envelope. The `[b]` list gains a `REG` column that takes the
width the fixed columns leave; the detail screen gains a `REGULATORY`
block with the observed-vs-claimed power delta, shown as an observation
with its free-space / 0 dBi assumption stated and never as an alert.
New change-only JSONL record `wifi_regulatory` ([[jsonl-schema]]).
Documented in [[wifi-sigint]] and `docs/views/beacons.md`.

## 2026-10-20 — #101 slice B review fixes

The `REG` column is dropped below 136 columns instead of forcing its
4-cell floor and wrapping rows that fit without it. The power delta is
highlighted only past a 10 dB margin (the ±5 dB TPC Report tolerance of
802.11-2020 §9.4.2.16 plus typical receive gain); a smaller excess is
printed uncoloured. The JSONL change cache is now 8-way set-associative
over 4096 slots, so two live keys sharing a slot no longer evict each
other and re-emit every tick ([[jsonl-schema]] is unchanged: same
records, fewer duplicates). Documented in [[wifi-sigint]] and
`docs/views/beacons.md`.
## 2026-10-20 — #106 slice A: camera identity from mDNS, SSDP and the transmitter OUI

Three new WARN kinds, each on the empty-technique exposure list and each
reading a table sloth already keeps against the new embedded
`src/camera_vendor.c`. `CAM_MDNS_SERVICE` matches DNS-SD types IANA
registers for camera video (`axis-video`, `cctv`) plus `rtsp`, reported
as a protocol rather than a camera. `CAM_SSDP_DEVICE` matches a NOTIFY
for UPnP `DigitalSecurityCamera:1`, or `Basic:1` only with a
camera-vendor SERVER product token; `ssdp_device_t` gains `server`,
kept across a byebye. `CAM_SETUP_OUI` matches a beaconing BSSID in a
camera vendor's IEEE MA-L block with the U/L bit masked, and carries
`randomized-local` when that bit was set. Sources in
`research/papers/camera-vendor-identity.md`; [[alerts]] has the summary.

## 2026-10-20 — #106 slice A review fixes

`CAM_SSDP_DEVICE` now fires once per device UUID per tick: one camera's
DSC:1 and Basic:1 rows, or one UUID from two addresses, used to fire
alternating details and climb observations and `alert.update` events
with time. The OUI table is pinned to a digest of the registry's names
so the provenance check runs on hosts without ieee-data. [[alerts]]
says "one alert per identity" and spells out the per-service-instance
mDNS keying; the Ubiquiti departure from #106 Case B is marked as
awaiting an owner ruling.
## 2026-10-20 — #106 slice B: `CAM_RTSP_UNAUTH`, anonymous RTSP DESCRIBE

New passive observer `src/rtsp_snoop.c` reads RTSP/1.0 (RFC 2326) and
RTSP/2.0 (RFC 7826) on TCP 554 and 8554 and pairs each DESCRIBE with its
response by CSeq, per connection (RFC 7826 §18.20). A 200 to a DESCRIBE
that carried no `Authorization` header, on a connection with no earlier
401, is recorded as anonymous for that (server, port, path); the new
`CAM_RTSP_UNAUTH` rule raises one WARN per server IP with the
distinct-path count. It corroborates and does not confirm. No credential
is read, stored or compared: an `Authorization` header is presence-only
and a Request-URI with userinfo or a `user=` / `password=` parameter is
not tracked. Two eviction kinds, `rtsp_exchange` and `rtsp_stream`,
join the `sensor_health` breakout. Basis: `research/rfc/2326-7826-rtsp.md`;
see [[alerts]].

Review follow-up, same day: a DESCRIBE whose header block does not end
in its TCP segment is now dropped instead of counted anonymous (its
`Authorization` may be in the next segment); credential-shaped URL
parameters are matched by name stem (`login`, `account`, `token`,
`auth` join `user` / `pass` / `pwd`, covering Foscam's `loginuse` /
`loginpas`); the alert detail's example path is the smallest anonymous
path and carries no port, so slot order no longer moves the incident.
The one-message-per-segment limit is now stated in the operator docs.

## 2026-10-20 — #106 round 2: camera identity on the device record

**Created pages**: [camera-detection.md](camera-detection.md) — the
camera rules with their sources, and the join that puts their evidence
on the device record.

**Updated pages**: [index.md](index.md), [jsonl-schema.md](jsonl-schema.md),
[sqlite-schema.md](sqlite-schema.md), [release-checklist.md](release-checklist.md),
[cli-reference.md](cli-reference.md), [views-catalog.md](views-catalog.md),
[alerts.md](alerts.md); source doc `docs/views/devices.md`.

`src/camera_join.c` folds the camera rules' inputs onto `device_t`:
`device_class` (`camera` / `camera-vendor`), `camera_vendor`,
`camera_model` (ONVIF `name` + `hardware` scopes), `setup_mode` and a
`cam_signal_mask`, joined on IP for the LAN signals and on MAC for the
beacon ones, never a setup SoftAP's BSSID to a LAN IP. A camera heard on
the LAN with no record for its IP gets an IP-only record (`Src` `C`, no
MAC). The setup-SSID prefix table and the SSDP row test moved into
`src/camera_vendor.c` so the rules and the join share them; no rule's
behaviour changed. The Devices view gains a `Class` column (`CAMERA` /
`CAM?`), flexing IP / Vendor / Name widths, and an `Enter` detail with
the signal trail, ONVIF scopes, mDNS instances, SSDP `SERVER` and RTSP
exposure. JSONL `device` gains five additive fields; `--db` goes to
schema v6 with an in-place, add-column-only v5 → v6 migration, the first
migration `db_open()` performs. Default-credential matching stays struck
(#145).

## 2026-10-20 — #106 round 2 review: when an IP is not a camera key

**Updated pages**: [camera-detection.md](camera-detection.md),
[cli-reference.md](cli-reference.md), [jsonl-schema.md](jsonl-schema.md),
[sqlite-schema.md](sqlite-schema.md); source doc `docs/views/devices.md`.

The LAN join now refuses two keys it could not stand behind. A row older
than `camera.join_fresh_secs` (new `--tune` knob, 3600 s) is history on
the trail, not a join — the ONVIF / SSDP / RTSP tables never age rows
out, so a three-day-old camera row used to mark whichever host held that
lease now. An IP two device records hold (two LANs on one subnet) joins
neither. ONVIF and SSDP rows keep one source address per family, IPv4
joining first and IPv6 only attaching, so a dual-stack camera stops
flapping between its ARP record and an IP-only IPv6 twin. In `--db`,
only the MAC-keyed beacon evidence stays sticky; the IP-joined bits,
their class and the model follow the latest tick. The mDNS key is
documented as the advertised A-record address, not a packet source. The
Devices list mockup is now a real harness render, and the Hits cell
stays inside five cells (`123k`).

## 2026-10-21 — Charter widened to Bluetooth and BLE; migration path by design

Owner rulings of 2026-10-21. MISSION §1 now covers Bluetooth Classic (BR/EDR) and Low Energy, read from the host HCI controller or an Ubertooth; §2 rule 1 holds Bluetooth to the same no-injection rule (no inquiry, no active scan, no connection or GATT read, no advertising, no Ubertooth transmit or jamming mode). Schema changes now always ship a chained, value-preserving migration from the previous version (src/db.h, [[sqlite-schema]], agents/AGENTS.md); only a file from a newer build is refused.

## 2026-10-21 — #152: THREAT_DOMAIN does not match a cut DNS name

**Updated pages**: [threat-intel.md](threat-intel.md),
[alerts.md](alerts.md), [ja3-fingerprinting.md](ja3-fingerprinting.md);
source doc `docs/views/alerts.md`.

`rule_threat_domain` now skips `dns_log` rows flagged `qname_trunc`, the
guard `SURV_DNS` gained in d54110e: the stored 63-byte prefix of
`<43 x a>.malware.testing.com.evil.example` used to raise a CRIT for an
IOC domain nobody queried. [[threat-intel]] gains a table of every rule
that matches a `dns_log` or `tls_log` name against a table and its
status, and drops the SNI and HTTP `Host:` triggers it listed — they
were never implemented.
## 2026-10-21 — #155: telling a camera from a router on a mixed-vendor OUI

**Updated pages**: [camera-detection.md](camera-detection.md),
[alerts.md](alerts.md), [jsonl-schema.md](jsonl-schema.md),
[sqlite-schema.md](sqlite-schema.md); source docs `docs/views/devices.md`,
`docs/views/alerts.md`; research `research/papers/camera-router-role.md`
(new), `research/papers/camera-vendor-identity.md`.

Owner ruling on #106: Ubiquiti, TP-Link and Wyze go in the OUI table, as
314 mixed-vendor rows verbatim from the registry snapshot. A mixed match
is a vendor name and a +1 prior, never a class and never `CAM_SETUP_OUI`
alone (only beside a camera setup SSID), and never matches a locally
administered address. The device classifier scores RTSP `DESCRIBE`
answered with `application/sdp` (+2) as the one deciding signal — a mixed
block reads `camera-vendor` at score >= 3 with it — and vetoes on a DHCP
server (BOOTREPLY from UDP 67 or option 54; `dhcp_snoop()` now takes the
packet source), a Router Advertisement with lifetime > 0, and a DNS
responder to >= 2 LAN clients, making a mixed block `not-camera`. Camera
evidence meeting a veto is a conflict, shown (`CONFL!`) and not resolved.
DHCP options 55 / 60 are kept and shown, never scored. Dropped by the
fact-check: an RTP-source signal, an uplink-ratio score, an AP veto. On a
switched port most mixed-vendor devices read unclassified; the page says
why. New `lan_role` table (`evict_lan_role`); JSONL `device` gains six
fields; `--db` schema v7 with a v6 → v7 step, and the steps now chain.

## 2026-10-21 — #155 review: limits and presentation

**Updated pages**: [camera-detection.md](camera-detection.md),
[jsonl-schema.md](jsonl-schema.md); source doc `docs/views/devices.md`.

`not-camera` is documented as resting on router-role frames any LAN host
can forge (an option-54 REQUEST, a BOOTREPLY from UDP 67, an RA with a
chosen SLLA), so it is not evidence of absence. On a mixed-vendor record
that no class calls a camera the Devices detail prints `Vendor ...
(mixed-vendor block; not a camera claim)` instead of `Camera vendor`;
`camera_vendor` in JSONL and `--db` keeps its name and is read beside
`device_class`. The score floor is noted as implied by the two required
bits, and the issue's two uplink statements as unresolved.
## 2026-10-21 — #144 slice 2: the Bluetooth host source over the HCI monitor channel

**New page**: [ble.md](ble.md). **Updated pages**:
[cli-reference.md](cli-reference.md), [jsonl-schema.md](jsonl-schema.md),
[alerts.md](alerts.md), [non-ip-sensors.md](non-ip-sensors.md),
[research-corpus.md](research-corpus.md), [index.md](index.md); source
doc `docs/views/alerts.md`.

`--bt-monitor` opens libpcap's `bluetooth-monitor` (DLT 254) before the
privilege drop and decodes an allow-list: NEW_INDEX, single-report LE
Advertising Reports, and the host's own scan, advertise and connect
commands. Multi-report events are refused whole and counted; extended
reports are counted, not decoded. Nothing read off the channel is
written verbatim anywhere, because link keys and LTKs cross it. Raw
`bluetoothN` devices are refused on every path, including the IP
capture's first-device fallback. New sensor kind `ble`, the
`ble_device` eviction tally, a Bluetooth block appended to
`sensor_health`, a DLT 254 `--replay` route, and `BT_OWN_TRANSMIT`, an
own-operational-state finding (no technique, the `NO_MONITOR_MODE`
form) for a host stack that makes the controller transmit, bucketed by
recency.

Review pass, same slice. The finding now tracks **on/off state per
controller** for the kinds that stay on the air — advertising (legacy,
extended, periodic), inquiry / page scan, periodic inquiry, and an LE
scan enabled under active parameters — and ends each at its disable,
Exit Periodic Inquiry Mode, Reset or DEL_INDEX, rather than going quiet
120 s after the enable while the controller kept transmitting. Each kind
keeps its own clock, so two kinds inside the window are two incidents.
LE Set (Extended) Scan Enable under active parameters is itself counted
as an active-scan transmission. `ble_own_tx` = `never` is documented as
"no transmit command seen since the channel opened", with
`ble_own_tx_on`, `ble_own_tx_asserted` and `ble_own_tx_baseline` (a
Reset seen on every controller) appended to `sensor_health`, and the
passive-scan procedure power-cycles the adapter under sloth to reach a
complete baseline. `ble_controllers` counts primary controllers present
now (DEL_INDEX decrements it, AMP is not counted); the accounting bucket
it used to double as is `ble_index_records`. The own-state exemption set
is pinned in `tests/test_research_corpus.c ::
test_own_state_kinds_are_named`.

## 2026-10-21 — #144 slice 3: the Ubertooth capture stream

**New page**: [ubertooth.md](ubertooth.md). **Updated pages**:
[ble.md](ble.md), [cli-reference.md](cli-reference.md),
[jsonl-schema.md](jsonl-schema.md), [non-ip-sensors.md](non-ip-sensors.md),
[research-corpus.md](research-corpus.md), [index.md](index.md); new
corpus document `research/bluetooth/ubertooth-link-types-and-core-clauses.md`.

`--bt-capture PATH` reads a classic pcap file or FIFO the operator fills
with `ubertooth-btle` or `ubertooth-rx`; sloth links no libubertooth,
sends no USB request and starts no process. The path is checked with
`stat()` at startup and opened once, non-blocking, on its own worker
after the privilege drop, so a FIFO without a writer never holds
startup and is never reopened; reads wait in `poll()` so stop always
returns. Link types 256 (BLE LL with PHDR), 192 (PPI around 251) and 255
(BR/EDR) are read; anything else, pcapng included, is refused with a
message. `src/btle_ll.c` decodes the advertising PDUs, SCAN_REQ and
CONNECT_IND against a trusted length (the claim bounded by the record
and the Ubertooth's 50-octet capture limit), parses AD only inside it
and never claims a CRC; `src/bredr_bb.c` keeps the LAP only, labels the
0x0080 reference UAP as the tool's reference (configured or tool-derived), and derives no
BD_ADDR or vendor. Advertisers join the BLE device table, now keyed by
sensor too (`sensor_iface` `ubertooth`), as a second `ble` sensor;
counts are labelled samples of one channel. `sensor_health` gains the
`btcap_*` block (bucketed in the signature) and `evict_bredr_lap`. The
wiki page lists the allowed and forbidden Ubertooth tools and flags,
the jam-mode firmware global, and DISABLE_TX firmware, which sloth
cannot detect.

## 2026-10-21 — #144 slice 4: BLE detectors, the `[*]` view, `ble_device` / `ble_alert`

**Updated pages**: [ble.md](ble.md), [ubertooth.md](ubertooth.md),
[alerts.md](alerts.md), [cli-reference.md](cli-reference.md),
[jsonl-schema.md](jsonl-schema.md), [views-catalog.md](views-catalog.md);
new view doc `docs/views/ble.md`; new corpus documents
`research/bluetooth/ble-spam-flood.md`,
`research/bluetooth/ble-watchlist-categories.md`,
`research/cve/2023-45866.md`.

Rules over advertisements other devices broadcast, all WARN.
`BLE_ADV_FLOOD` (T1499) gates on distinct addresses, rate and a payload
key the BLE Spam tool's source documents, all three together, because
no threshold has a cited basis; `BLE_HID_UNEXPECTED` (T1200) is a
CVE-2023-45866-class precursor from Hak5 / Espressif public addresses or
HID appearances on rotating random addresses; `BLE_WATCHLIST` (empty
technique, cited-basis list) is row-driven and ships with no rows.
Five `--tune` rows (`ble.*`). The AD parser now decodes Service Data
(0x16) and keeps every 16-bit service UUID listed. `[*]` BLE is the
first punctuation view key. `ble_device` and `ble_alert` are change-only
with RSSI and counts bucketed; `evict_ble_flood` joins `sensor_health`.
The stalk-grade CRIT is deferred: "non-resident" is undefined.

## 2026-10-21 — #144 slice 4 review: fresh-address flood gate, settled change signatures

**Updated pages**: [alerts.md](alerts.md), [ble.md](ble.md),
[cli-reference.md](cli-reference.md), [jsonl-schema.md](jsonl-schema.md);
`docs/views/alerts.md`, `docs/views/ble.md`,
`research/bluetooth/ble-spam-flood.md`.

`BLE_ADV_FLOOD` gate 1 counts **fresh** addresses (new to the key since
the two windows before, in a window whose predecessor held traffic)
instead of addresses present: 25 stable Fast Pair advertisers fired the
old gate. The basis is the tool's `randomize_mac()` before each payload,
re-read and quoted; the same read shows its Apple attacks keep one
address per run, now stated as a gap. `ble_device` signs a sticky
`pdu_mask` (new field) instead of the last PDU type, and keeps the first
manufacturer pair; `ble_alert` signs the last closed window, not the one
in progress, and gains `fresh_addrs`. The HID rotation form's first
window is per sensor.

## 2026-10-21 — slothweb spec committed

`docs/web-ui-spec.md` is the #102 spec (2026-09-30 draft) with a header recording the rulings made since: localhost-only allow-list first, read-only, no active reverse DNS, SQL box behind a default-off flag, system fonts, generated OUI table, in-tree `web/`. Milestones become child issues; #102 is the tracker.

## 2026-10-21 — slothweb W0 (#157): allow list and refusals, no routes

**Created pages**: [slothweb.md](slothweb.md). **Updated pages**:
[index.md](index.md). New `web/README.md`.

`web/` gains the `slothweb` binary (`make web`, `make web-test`; not in
`make embedded`, no `src/` file linked). Loopback-only bind by default
on `127.0.0.1:8770`; `--web-allow-remote` gates a non-loopback bind or
`--web-allow` entry and is announced on stderr; `--strict` refuses both.
Peers outside the allowed-peer list are closed at accept() and counted.
Every GET/HEAD is 404, every other method 405, a header block over 8 KB
431; idle and slow clients time out on an absolute budget. slothweb's
flags are documented in `web/README.md`, not in [cli-reference.md](cli-reference.md),
which is sloth's own parser.

## 2026-10-21 — slothweb M0 (#158): embedded page, /api/health, SSE tick

**Updated pages**: [slothweb.md](slothweb.md). Updated `web/README.md`.

Three routes behind W0's allow list: `/` serves one page (`web/ui/`
assembled by `web/tools/embed.c` into `build/web/web_assets.c` at build
time, not committed) with an ETag and `304`; `/api/health` is JSON whose
socket and database fields are already present as `"none"`/`null`;
`/events` is Server-Sent Events with a 1 s `tick` counter, a 15 s `: ping`,
a 24-stream cap (`503`) and a drop at 64 KB unsent. The page's CSP is
`default-src 'none'` plus the SHA-256 of its one inline style and one
inline script, the font is the system monospace stack, and a test checks
the served bytes for any URL or external font, style or script
reference. `405` for every writing method is unchanged on every route.

## 2026-10-21 — slothweb M0 (#158): Host check, stream tests

**Updated pages**: [slothweb.md](slothweb.md). Updated `web/README.md`.

Review of M0. A routed request whose `Host` is not `localhost` or an IP
literal is now `421`, closing DNS rebinding before M1 puts sensor data on
the stream; no `Host`, or two, is `400`. Accepted sockets get
`TCP_NODELAY` (spec §10.2). New tests pin the stream behaviour that was
claimed but unguarded: the first tick at once, a departing client seen
on the read path, the drop at exactly the 64 KB backlog, and the
`SO_SNDBUF` cap; a compile-time check keeps the output buffer at least
as large as the drop threshold. `--help` no longer describes W0.

## 2026-10-21 — slothweb M1 (#159): data-socket client, /api/live, Overview

**Updated pages**: [slothweb.md](slothweb.md). Updated `web/README.md`.

slothweb now reads sloth's data socket (`--socket`, default
`unix:/run/sloth/sloth.sock`, `tcp:` with literal addresses only) on its
own thread, reconnecting at 250 ms doubling to a 4 s cap. Every line is
decoded by a strict bounded reader that refuses ill-formed UTF-8,
duplicate members and anything over 16 KB, and every outgoing string is
escaped so markup in a hostname or SSID stays text. The device count is
the length of sloth's latest `device` pass (the TUI's `device_count`),
not published when a `socket_gap` or bad line may have shortened it.
`/api/live` and the `/events` `tick` and `record` events feed the
Overview's tiles and record ticker; `/api/health` carries the socket's
state and counters. Flags stay in `web/README.md`.

## 2026-10-21 — slothweb M2 (#160): rollups, slothweb.db, /api/series, Activity

**Updated pages**: [slothweb.md](slothweb.md). Updated `web/README.md`.

slothweb derives the spec §5.1 metrics from the records it already
decodes (every one has a source sloth writes today), with keys checked
and canonicalised by type and running totals turned into deltas floored
at zero. They roll into 10 s, 1 min and 1 h buckets with sum, count, min
and max, keyed metrics bounded by `--web-max-keys` (512 devices, 256
hosts, least recently seen out, evictions on `/api/health`). Buckets go
to slothweb's own `slothweb.db` (`--store`), opened under sloth's
secure-file rules, identified before any write (sloth.db and a newer
schema are refused untouched) and migrated by a chain from v0 per the
2026-10-21 rule; writes are batched on their own thread, compaction is
hourly with `--web-max-mb` and `--web-retain-days`. Built with
`WITH_SQLITE=0` it keeps the 10 s tier in memory only. `/api/series`,
`/api/keys` and `/api/metrics` validate every parameter and bind them;
the Activity view draws band charts and small multiples without
baselines (M3). An hour of records on a pinned clock gives 42,120 fine
rows and about 1.1 MB on disk.

## 2026-10-21 — slothweb M2 review fixes (#160)

**Updated pages**: [slothweb.md](slothweb.md). Updated `web/README.md`.

The store is identified on a read-only connection, so a refused WAL-mode
sloth.db keeps its WAL byte for byte (a read-write connection closing
last would have checkpointed it into the file). The `--web-max-mb`
ceiling runs after every 10 s write, not only hourly, and takes keyed
rows before the global series'; a key evicted after one sample and under
10 s keeps only its 10 s row (`oneshot_dropped`). A high-water row
evicted and seen again on one connection is a baseline, not a second
count of its total. New tests cover the merged-answer cap and the full
store queue.

## 2026-10-22 — slothweb M2 second review fixes (#160)

**Updated**: [slothweb.md](slothweb.md) — key churn is judged on a
key's whole life: until its samples span a minute its 1 min and 1 h
buckets are held in memory and dropped if it is evicted first
(`churn_dropped`, was `oneshot_dropped`), so churn of two or three
samples per key no longer reaches the 30-day and 400-day tiers. The
store is at schema v2 (an index on `t` per tier; a ceiling trim at
256 MB went from 4.8 s to 0.2 s, at the cost of about 36% of the fine
rows the ceiling holds), and the orphan sweep runs once per trim. A
cleanly closed WAL-mode file is identified as an immutable URI, so a
refused sloth.db no longer gets a `-wal` and `-shm` left beside it. The
evicted-id filter rotates two generations of 4,096 ids. The DEFENSIVE
read-back and the writer's second identify are tested through seams.

## 2026-10-22 — slothweb M3: baselines and anomalies (#161)

**Updated**: [slothweb.md](slothweb.md) — M3 shipped: local hour-of-week
baselines with an sd floor and the MAD ratio, nine anomaly rules as
episodes (A4 moves to M4 with the OUI table; A7 measures a host's
10-minute peak flow count, since the stream has no peer lists; A8 joins
NXDOMAIN answers to the client by qname), fed from the buckets as they
close rather than from the store, kept in `slothweb.db` schema v3 across
restarts, served as `/api/anomalies`, `/api/baseline` and an `anomaly`
event, and drawn by the Anomalies view and the Overview's band,
heatmap and top anomalies. Updated `web/README.md`.

## 2026-10-22 — slothweb M3 review fixes (#161)

**Updated**: [slothweb.md](slothweb.md) — A1 scores a minute with the
cell's week-to-week spread plus the spread of minutes inside the hour
(learnt from the minute rows; Poisson for counters), and so does the
MAD ratio and the UI band; a minute is scored against its own UTC hour
bucket's cell (half-hour zones). A2 needs no older evidence of the MAC
in slothweb itself (sloth resets `first_seen` at its restart), folds a
burst of new MACs into one episode, and its reported set refuses rather
than forgets. A9 checks a late-released first row. Episodes evict only
their own rule's closed ones (or a rule over its share). Baseline
persistence deletes before it writes, never forgets a delete, takes
over a stale row, and keeps a refused batch; a shrinking restore is
sliced. Restored values are range-checked. The ceiling's blind spot
(the analysis state) is documented and warned about at start.

## 2026-10-22 — slothweb M3: A2 evicts, the ceiling keeps an allowance (#161)

**Updated**: [slothweb.md](slothweb.md) — A2's reported set forgets
its oldest MAC when full (`reported_evicted`) instead of refusing, so a
new MAC always gets its episode; a forgotten MAC may be reported again,
at most once per eviction. The `reported-set-full` episode and the
retry of refused MACs are gone, and a burst's or trickle's evidence
counts exactly the MACs judged new. The `--web-max-mb` ceiling keeps a
history allowance (a week of hour rows per baseline series) beside the
analysis state, `used <= max(ceiling, analysis + allowance)`
(`store_ceiling_raised`), and a ceiling below the estimate plus the
allowance is refused at start.

## 2026-10-22 — slothweb M4: devices and lookup (#162)

**Updated**: [slothweb.md](slothweb.md) — `sloth.db` read read-only
(`--sloth-db`: `SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW`, immutable
where that makes no side file, a connection per request, an authorizer
holding a column allow-list tested against `tests/test_db.c`'s
guardrail), the §9.1 query language compiled to one bound statement
and fuzzed, the IEEE vendor table generated at build time from
uncommitted CSVs (sloth's own table without them), passive names only
and a passive PTR cache (`slothweb.db` v4; empty until sloth's `dns`
record carries a PTR target), rule A4 and A2's durable first_seen,
`/api/devices`, `/api/device/{mac}`, `/api/lookup`, and the Devices
view, the drawer and the Lookup view.

## 2026-10-22 — slothweb M4 review fixes (#162)

**Updated**: [slothweb.md](slothweb.md) — the WAL reader opens
`readonly_shm=1` (a crashed sloth's WAL read into a private index, so
a restarting sloth never meets `SQLITE_BUSY_RECOVERY`) through a VFS
that never creates a named file; sloth's `db_open()` gets a 1 s busy
timeout; a hot journal is an error, not "not a sloth.db"; the newest
readable schema is tied to `DB_SCHEMA_VERSION` by a test; `alerts.key`
is predicate-only; A2's sloth.db new MACs skip random ones before the
limit; `seen:<=DATE` includes the day; `name:` and `has:name` skip
NBNS group names.

## 2026-10-22 — BLE: LE Extended Advertising Report (0x0D) decoded

**Updated**: [ble.md](ble.md) — subevent 0x0D (Core Specification
Vol 4 Part E §7.7.65.13) is decoded, one report per event, into the
same advertiser table and detectors as 0x02: a Legacy-bit report takes
its legacy PDU code, so `BLE_ADV_FLOOD` keys the same on a BT 5
controller under an extended scan; an extended PDU is `EXT_ADV` /
`EXT_SCAN_RSP`; an anonymous advertisement (Address_Type 0xFF) is one
zero-address row. The multi-report rule is reconciled explicitly: 0x0D
is refused whole for the same layout ambiguity, and a `Num_Reports`
neither layout accounts for is malformed. Fragments are not
reassembled: the first is decoded from its whole AD structures, the
rest are recognised through a fixed 16-key train table and counted.
The passive-scan procedure allows a passive extended scan; sloth still
starts none. [jsonl-schema.md](jsonl-schema.md) — five `ble_ext_*`
counters in `sensor_health` (`ble_ext_adv_undecoded` narrowed to the
0x0D records that reached no row), and `ext_adv`, `primary_phy`,
`secondary_phy`, `adv_sid` on `ble_device`; all additive.

## 2026-10-23 — BLE: multi-report advertising events decoded

**Updated**: [ble.md](ble.md) — LE Advertising Reports (0x02) and LE
Extended Advertising Reports (0x0D) with `Num_Reports` > 1 are decoded,
every report, as consecutive per-report records. The refusal they
replaced rested on reading the clauses' arrayed parameters as per-field
blocks; Core v5.4 Vol 4 Part E §5.2 defines them as ParameterA[0],
ParameterB[0], ParameterA[1], ..., and §7.7.65.13 says a controller may
coalesce reports from several advertisers into one event, so the
refusal undercounted `BLE_ADV_FLOOD`'s input. An event whose reports do
not fill it exactly is malformed whole. A Legacy-bit 0x0D report must
say Primary_PHY LE 1M and Secondary_PHY 0x00 (the clause's "shall") and
its SID reads none. The anonymous-train collision is documented, and
eviction is by last touch. [jsonl-schema.md](jsonl-schema.md) —
`ble_multi_report_rejected` kept at 0 for archive continuity; the 0x0D
twin added on 2026-10-22 is gone before it shipped; `ble_adv_reports`,
`ble_ext_adv_reports` and `ble_ext_adv_undecoded` count events and
`ble_ext_adv_fragments` reports; PHY value 4 (LE Coded S=2, Core v5.4);
`ext_adv` covered by `pdu_mask` in the change signature. The `ble`
sensor's observation count now includes 0x0D events.
[cli-reference.md](cli-reference.md) — `--bt-monitor` names both
report events.

- 2026-10-23 — [[slothweb]]: M5 (#163). WiFi view (channel waterfall,
  AP table with AKM names, downgrade flags, SSID history and KARMA,
  deauth timeline with DEAUTH_FLOOD episodes, probe clients over their
  band), History view (30 d strip and range picker, who was here,
  alerts, anomalies and flows in the range, sessions and `--report`'s
  new-since), and the SQL box behind `--web-allow-sql` with
  [[sqlite-schema]]'s recipes extracted at build time; the credential
  columns withheld from both sloth.db readers, the box included.
- 2026-10-23 — [[slothweb]]: M5 review fixes (#163). The SQL box rests
  after each statement as long as it ran (a looping client no longer
  stops sloth restarting its WAL), refuses temporary files (a large sort
  is a `400` `temp_space`, not gigabytes in the temporary directory) and
  `dbstat` (so [[sqlite-schema]]'s space recipe is refused there); the
  History presence strip ends at the range's end and reads the hour tier
  for a range older than `--web-retain-days`; a channel sloth labels `?`
  is its own band.
- 2026-10-23 — [[jsonl-schema]]: `dns.answer` on a PTR response (#165)
  now carries the PTR record's decoded target name (RFC 1035 §3.3.12,
  compression per §4.1.4) instead of staying empty — the gap
  slothweb's `passive_ptr` cache (M4, #162) was built against and
  documented as unfilled. `qname` is unchanged. `host_cache_add` is no
  longer fed a PTR record's `(answer, qname)` pair, which is inverted
  relative to the IP/host shape every other qtype feeds it.

- 2026-10-23 — [[slothweb]]: M6 (#164). The Flows view (sloth.db's
  protocol tables through the M4 allow-list, SMB1 in the critical
  colour, a chord diagram with its fold stated; `mqtt_flows` never
  read), a polish pass over every view, `web/README.md` rewritten for a
  five-minute start with a troubleshooting table held to the source and
  a security section, a synthetic demo (`make web-demo`), the
  five-minute check (`make web-quickstart-check`) and screenshots of
  the demo in `docs/assets/slothweb/`.
- 2026-10-23 — [[slothweb]]: M6 review fixes (#164). The view now
  reaches the address (`#flows`): a local `history()` had hidden
  `window.history`, and a test now refuses any declaration named after
  a browser global the page uses. Chord labels are cut only after a `.`
  or `:`, behind `…`, so a cut address never reads as another whole
  one; the Flows table's address columns grow to 40 characters. The
  README's beside-sloth command is the literal one, installed binary
  and a store in `/var/lib/sloth`.

- 2026-10-23 — [[jsonl-schema]]: #165 audit of the PTR decode. A PTR
  record is taken for a `PTR` question only (one ahead of the A in an A
  response used to become that record's `answer`, a host name the host
  cache and captive-portal check read as an address); `answer` holds 63
  bytes, not 45, and a target that would be cut, the root name, the
  text `NXDOMAIN`, or one not exactly filling its RDATA is skipped. A
  PTR row's answer stays out of the IP index and the dashboard's IP
  colouring.
- 2026-10-23 — [[alerts]]: `BEACONING` capped (#148, owner ruling
  2026-10-23). Still one finding per (destination, port) track, key
  `beacon:<ip>:<port>` unchanged in shape (an IPv4-mapped peer's key
  string does change, to its IPv4 form) and `match_ip` the destination, but at
  most `bd.max_findings` (new `--tune` knob, default 16, 1..64) are
  open; the strong tracks past them are one `beacon-overflow` finding
  that counts them and names the next four. Seats change hands only by
  a margin, so near-equal tracks do not flap. New `alert.resolve`
  reasons `displaced` and `drained` ([[jsonl-schema]]); the knob in
  [[cli-reference]]; [[beacon-detection]] now treats an IPv4-mapped
  peer (`::ffff:a.b.c.d`) as its IPv4 address.
- 2026-10-23 — [[ble]]: address-rotation hints (#156 item 2, owner
  ruling 2026-10-23: internal use only, off by default). New section
  with the hypothesis wording ("corroborates, does not confirm, and
  identifies no device or person"; "These records alone are not
  grounds for personnel action or physical identification"), the
  grades, guards and the privacy statement; [[cli-reference]]:
  `--ble-rotation-hints`, ignored with a notice without a BLE source;
  [[jsonl-schema]]: four `ble_rot_*` `sensor_health` counters present
  only with the flag; [[alerts]]: `BLE_HID_UNEXPECTED` form (b) counts
  advertisers under it. Sources in
  `research/bluetooth/ble-address-rotation.md`, which also corrects the
  issue's "RPAs rotate every 5–15 min" (spec: a recommended maximum of
  15 minutes; observed: seconds to days).
- 2026-10-23 — [[ble]]: address-rotation hints, review round (#156).
  A token first heard on three addresses inside one 10 s seam is
  poisoned (a sequential spray never interleaves), and the flood gate
  is judged at commit too; no link on an HCI adapter whose scan filters
  duplicates or was never seen enabled; poison window 3600 s (the
  token's documented life), and a full poison list fails closed;
  expiry runs without frames, digests go after 20 s of silence;
  committed chains survive seam-table eviction on their rows; Fast
  Pair tokens need a 5-octet filter (a 4-octet one is under the 40-bit
  bound). [[alerts]]: `BLE_HID_UNEXPECTED` form (b) de-duplicates on
  payload hints only, so a lone fast rotator still fires.
  [[jsonl-schema]]: three decade-banded fields, no signature edge, the
  residual inference stated; the payload-versus-timing reading
  corrected. The `[*]` estimate carries the timing-only caveat.
- 2026-10-23 — [[ble]]: address-rotation hints, integration (#156).
  Hints never weaken a detector: tokens are attacker-supplied, so
  [[alerts]]' `BLE_HID_UNEXPECTED` form (b) counts addresses with the
  flag on exactly as with it off, and the `[*]` estimate is the one
  consumer. Links are window-scoped: one lasts only while both its
  addresses are in the seam table, and neither row keeps a hint once
  either leaves, so no link outlives what could revoke it (the
  row-persistence of the review round is gone). An address either side
  of a link keeps its digests until the link goes, so an older address
  speaking again after 20 s of silence still poisons the token.
  [[cli-reference]] and the view say "recent window only".
- 2026-10-23 — [[views-catalog]]: list views fit the 100x33 minimum
  (#150). Every paged view takes its page from the cursor after its
  headers, `view_page_budget()` in `src/views/view_page.h`, counting
  only the rows under its table; the old `LINES - 5` assumed a one-row
  tab bar, which is six rows at 100 columns. List rows are clipped at
  the edge instead of wrapping (`tui_clip_rows()`), and text drawn
  below the last row is dropped. Found on the way: Deauth's selected
  row printed the source address in the BSSID column (a shared static
  buffer), its BTM section ran two rows past its budget, FragAttacks
  overran by one even under a one-row bar, Interfaces drew its key
  hints over its health strip, Devices left the last row empty. The
  Alerts enrichment says "unknown (not in list)" so the line fits.
- 2026-10-23 — [[views-catalog]]: #150 review follow-up. The row clip
  now starts just before each list view's column headers, so status
  lines and banners above a table wrap again: at 100 columns Conns'
  `[SCAN ALERT]` banner had lost its fourth address and the `+N more`
  count, and Deauth's `iface:` and the Alerts filter status were cut
  the same way. Twins narrows SSID and drops `Last` below 114 columns
  so a `!*#?` row keeps all four flags (`docs/views/twins.md`). Brand
  letters and Packets' hex/ASCII bytes now draw through the clip and
  the bottom-edge drop. The page contract for a new list view is in
  [[views-catalog]] "Adding a view".
- 2026-10-26 — [[views-catalog]]: #150 second review. The row clip
  counted one cell per glyph, so a wide glyph (emoji, CJK) in an SSID,
  hostname or HTTP path let a cut row reach the edge and wrap; it now
  counts with `wcwidth()`. A row cut through anything but padding ends
  with `›`, and the per-view docs for Connections, Beacons, WiFi,
  Packets and Interfaces name the columns hidden at 100 columns.
  Research's source titles and URLs, and the Interfaces sensor-health
  strip, are broken onto rows (`tui_addstr_wrapped()`) and counted in
  the page instead of being cut at column 99; the strip's buffer grew
  from 160 to 512 octets, since every fault at once had been truncated
  before it was drawn.
- 2026-10-23 — [[ble]]: address-rotation hints, follow-up (#156).
  `BLE_ADV_FLOOD` and `BLE_WATCHLIST` are now pinned, like
  `BLE_HID_UNEXPECTED`, to write the same alerts with the flag on as
  off (a flood at its gates; watched categories holding linked rows),
  and [[alerts]] says so. Which side of a link leaves first is stated: eviction always takes
  the older address, retention can take the newer one alone after the
  frame clock steps back, and both now have a test.
- 2026-10-23 — [[ble]]: address-rotation hints, follow-up review (#156).
  The `BLE_ADV_FLOOD` pin gains a second flood, on Fast Pair's
  spam-listed key, with a committed link's two addresses counted inside
  it, so a flood lane that counted a chain's addresses once would fail
  the suite; the first flood only held the gates to hint counters. The
  test helper that was meant to make three links made one; it now lays
  its pairs out in time order and the suite asserts all three commit.
- 2026-10-26 — [[ble]]: no page change (#156 review). The second
  `BLE_ADV_FLOOD` pin hard-coded its rotated addresses' report count,
  so a change to those runs could move the flood off its gates while
  the suite stayed green (seen: F's run lengthened, a shifted rate gate
  passed the second flood). The count now comes from the runs
  themselves, and an assertion fails when no room is left for every
  flooder to be heard.
- 2026-10-23 — [[deployment]]: §4 is now "Migrating a build-tree
  sensor" (#153, repo side only; the live host change stays the
  owner's). New `packaging/bin/sloth-migrate-sensor`, a POSIX sh tool
  the owner runs as root after `sudo make install`: `--dry-run` prints
  every action and changes nothing; the apply mode installs the sysusers
  fragment and runs `systemd-sysusers`, backs up the unit and
  `/etc/default/sloth`, stops the service, copies (never moves) `data/`
  to `/var/lib/sloth` as `sloth:sloth` 0700 and compares SHA-256 per
  file before switching, installs the hardened unit with the old
  ExecStart's site flags carried into `SLOTH_ARGS` (`--no-privdrop`
  dropped; path flags accepted only when they map onto the unit's own
  `/var/lib/sloth` names; unknown flags, `tcp:` sockets, `-o`,
  `--eapol-dir` and quoting refused), starts it and verifies CapEff
  `0000000000001000`, `NoNewPrivs: 1`, active, and a `sensor_health`
  with `chan_retune_failures` 0 on the data socket; any failure restores
  the previous unit and defaults, sets the copy aside and restarts the
  old service on its old data. A hardened unit already in place is only
  re-verified. The recipe warns against `make install-service` first (it
  overwrites the unit with no backup). `make deploy-test` runs
  `tests/deploy/test_migrate_sensor.sh` against a scratch root with
  stub commands. Absence checks seen red under one mutation each of the
  tool, restored by the inverse edit: a write in the dry-run branch
  (tree hash); a `systemctl` call from the dry-run branch (call log);
  `refuse()` without its `exit 2` (tree hash and call log of the
  unknown-flag refusal); the checksum comparison short-circuited
  (unit switched and defaults written after a corrupted copy); the
  post-verify `rollback` replaced by `exit 1` (hardened unit and
  defaults left in place); a `systemctl restart` and a write in the
  already-migrated branch, and a write in its dry run (second run
  changes nothing); `--no-privdrop` appended to `SLOTH_ARGS`;
  `--with-research`'s `/home` path appended to `SLOTH_ARGS`; a byte
  appended to the source after the copy (source untouched); the path
  resolver moved back into a command substitution, where its refusal
  exits only the subshell (the `..` refusal changes nothing). The
  socket reader's reconnect (a stale socket refuses the first connect)
  was seen red with the retry removed.
- 2026-10-23 — [[deployment]] §4/§4.1: review fixes to
  `packaging/bin/sloth-migrate-sensor` (#153). A HUP, INT or TERM from
  just before the stop onwards now rolls back (trap set before the stop,
  further signals ignored while the rollback runs; the doc says to run
  it in tmux or screen). Verify reads `sensor_health` for `SETTLE_SECS`
  (90) after the first record, which a reader's connect emits before
  any retune, and requires `chan_retune_failures` 0 in every record and
  a confirmed channel; the socket reader now lives past that window,
  and runs each child in the background under a TERM trap (with a stop
  flag for a TERM that lands between a fork and its `child=$!`), because
  `pkill -P` then `kill` raced its loop and could orphan a socat. The
  fork window is reasoned, not reproduced, and no test isolates it.
  The already-migrated path requires a `.bak-migrate-*` unit backup
  (renamed `.rolled-back-*` by a rollback) and `/var/lib/sloth/sloth.db`,
  and otherwise refuses, so `make install-service` first no longer reads
  as a migration. Preflight refuses a symlinked `/var/lib/sloth` or
  `/var/lib`; the copy is `chmod -R go-rwx` because `secure_file.c`
  refuses group/other bits; a rollback is reported done only if the old
  unit stays up on one MainPID past `ROLLBACK_SETTLE_SECS` (15), else
  `ROLLBACK INCOMPLETE` (the `/run/sloth` case is in the doc). §4.1
  rewritten: unit backup first, no `install-service`, `cp -pR` of the
  whole data dir, `go-rwx`, a sha256 diff before the switch, old data
  left in place. Test harness: the refusal message check evaluated
  `check()`'s own `$2`, which embeds the whole output, so it always
  matched (`grep -F` takes each line as a pattern); it now checks the
  expected fragment. Fixture modes are 0600/0700; ROOT is exported and
  must lie in the scratch dir; `TOOL_SH` runs the tool under another
  shell. Seen red under one mutation each of the tool, restored by the
  inverse edit: the signal trap removed (exit 129, hardened unit left);
  the rollback's signal ignore removed (rollback ran twice on a second
  HUP); the settle loop disabled, and separately the reader deadline put
  back to `HEALTH_SECS` (a 0-then-5 stream passed); the confirmed-channel
  check disabled; the CapEff/NoNewPrivs comparison replaced by `break`;
  the MainPID check replaced by `if false`; the `until is_active` wait
  replaced by `until true`; the one-ExecStart refusal, the not-sloth
  refusal and the odd-file refusal disabled; rollback's `rm -f` of a
  defaults file it wrote removed; rollback's `reenable` removed; the
  backup check and the copied-db check of the already-migrated path
  disabled; the backup rename removed; the symlink refusal disabled;
  the `chmod -R go-rwx` disabled; the rollback stability check replaced
  by `if false`; the rollback's `stop_health_reader` removed, and
  separately the reader's TERM trap removed (each time the held-open
  socat outlived the tool). `make deploy-test` 197 passed, 0 failed, also with
  `TOOL_SH="busybox sh"` and `"bash --posix"`. Three runs, each the
  first after a mutation batch, failed the reader-outlived check; the
  last one named the process, a reader the `stop_health_reader`
  mutation had left alive for its 70 s deadline, matched by name. The
  check now finds processes by an open file under the case's own
  scratch dir, and the held-open stub `exec`s its sleep so no orphan of
  the stub itself holds one. shellcheck is not
  installed here and has still not run; CI does not run `make
  deploy-test`.
- 2026-10-26 — [[deployment]] §4: second review fixes to
  `packaging/bin/sloth-migrate-sensor` (#153). The first round's fixes,
  measured but left uncommitted on cc09283, are committed. Verify now
  fails only on a retune failure whose `chan_retune_reason` is `EPERM`
  or `EACCES` (or absent): an `EINVAL` from the regdomain refusing a hop
  channel happens under the root unit too, and failing on it would roll
  a healthy sensor back every time; it is printed as a note. Rollback
  recreates `/run/sloth` with the mode and owner preflight recorded when
  the old socket lives there, because the hardened unit's
  `RuntimeDirectory=` removes it on stop and `data_socket.c` never makes
  it; a socket below it, or a symlinked `/run/sloth`, is refused.
  `SLOTH_IFACE` comes from the hardened unit's `BindsTo=` device, and a
  different radio in the old `sloth-monitor-up` line, a `MON_IFACE`
  override or an `--iface` list without it is refused. Old `[Service]`
  keys the hardened unit replaces are printed as `not carried`. The
  rotation is 11 channels, about 22 s, not ~40. A dry run on a migrated
  host is now checked against the call log, and `mutating_calls` covers
  `kill`, `mask`, `try-restart` and the reload verbs. shellcheck 0.11.0
  (fetched into a scratch dir, not installed) found SC2015/SC2329 in the
  tool and SC2016/SC2034/SC1003/SC2010 in the test; the tool's are
  fixed, the test's first three are disabled with the reason (eval'd
  single-quoted checks), and `holders()` reads fd links instead of
  parsing `ls`. All three scripts are now clean. Seen red under one
  mutation each, restored by the inverse edit: a `systemctl restart` in
  the already-migrated dry-run branch (the new call-log check); the
  monitor-up exclusion removed from the not-carried list; the
  `/run/sloth` recreate replaced by `if false` (rollback-rundir: the old
  unit did not come back); `EINVAL` counted as a privilege failure
  (einval-passes); the `--iface` membership test replaced by a match
  of anything. `make deploy-test` 262 passed, 0 failed, also with
  `TOOL_SH="busybox sh"` and `"bash --posix"`. CI still does not run
  `make deploy-test` or shellcheck; that needs a `.github/` change.
- 2026-10-23 — [[slothweb]]: the Spacetrucker restyle. The chrome takes
  the owner's design system: tokens under the page's
  semantic names, a brass-edged top bar, the pill status strip, eyebrow
  labels, rounded brass cards, HUD tiles; the side panel became a
  footer. The data take the TUI's colours (owner ruling 2026-10-23),
  generated at build time from `src/tui_palette.c` and `src/tui.c` by
  `web/tools/palette.c` and checked against the TUI's own renderer by
  `web/tests/test_tui_colors.c`. A cream light theme behind a toggle,
  dark by default; its data colours keep their hues, darkened to 4.5:1.
  No motion layer; the CRT layer faint and off in light.
- 2026-10-26 — [[slothweb]]: the restyle's review. The TUI's alert-hot
  override is ported (an alert's `match_ip` in `CP_ALERT_HOT_*` for an
  hour, bold from WARN; `/api/live` carries `match_ip`); every record
  sloth emits from the monitor radio is a monitor row, stamp included,
  pinned against `src/jsonl.c`; an alert counts toward the cross-panel
  index by its `match_ip` alone; closed anomaly cards are marked by a
  dashed edge, not by dimming; `utf8()` and `lowerAscii()` are pinned
  and ported. `docs/web-ui-spec.md` §8.1 amended to point at the
  served tokens.
- 2026-10-26 — [[retention]] §2d, [[cli-reference]], [[jsonl-schema]],
  [[pcap-export]]: the `--pcap-dir` age sweep (#166, owner ruling
  2026-10-26: keep alert pcaps two weeks). `--tune pcap.retain_days`
  (default 14, 0..3650, 0 = forever); swept at startup and hourly, at
  most 1024 directory entries per poll tick with the pass resuming on
  the next; only `alert_YYYYMMDD_HHMMSS_<slug>[_N].pcap` and the
  manifest, regular files by `fstatat(AT_SYMLINK_NOFOLLOW)`, removed by
  `unlinkat()` on the pinned dirfd. `sensor_health` gains
  `pcap_retain_days`, `pcap_swept`, `pcap_sweep_errors` while
  `--pcap-dir` is set, decade-banded in the signature. The #92 evidence
  pcaps in `--eapol-dir` were already covered by `eapol_sweep()` on the
  7-day handshake window, and stay there.
- 2026-10-26 — [[retention]] §2d, [[pcap-export]] §1, [[cli-reference]]:
  #166 review. `--pcap-dir` and `--eapol-dir` resolving to one
  directory (dev/ino of the pinned descriptors) exit 2, since
  `eapol_sweep()` would expire alert pcaps on the 7-day handshake
  window; a stale-clock guard spares files written since startup until
  one window of monotonic uptime; a sweep error prints
  `sloth: --pcap-dir retention sweep:`, not `export failed`. README now
  says alert pcaps are deleted after `pcap.retain_days`.
- 2026-10-26 — [[captive-portal]]: #169. Graded: a wrong
  connectivity-check answer alone is LOW ("legitimate captive portals do
  this too"), CRIT on a `--my-ssid`/`--my-bssid` network, from a live
  evil-twin BSS, or to a client served a kit page. Two sentinels added
  (`www.msftncsi.com/ncsi.txt`, `clients3.google.com/generate_204`).
  New `portalkit:` findings for the default pages of wifiphisher,
  Pineapple Evil Portal / PortalAuth, airgeddon and fluxion, from their
  public source at pinned commits (`research/tools/captive-portal-kits.md`);
  T1557.004 and DET0379 in `research/mitre/T1557-004.md`. Alerts carry
  the responder as `match_ip`; the JSONL record gains `server`,
  `server_port` and `kit`.
- 2026-10-26 — [[captive-portal]]: #169 review. The Apple sentinel is
  the 69-byte page Apple serves (one trailing LF); without it every
  genuine answer read as a hijack. Sentinels added for NCSI's IPv6 hosts
  and for Firefox's `canonical.html` and `firefox-portal-detection.com`.
  The CRIT grade is now tied to the event's own client (ARP join to the
  associated station, or the sensor's Wi-Fi link only for events on it)
  instead of whichever single station was heard. The alert carries
  T1557; T1557.004 is the kit rows' research basis.
- 2026-10-26 — [[sqlite-schema]]: schema v8 (#170). The `alerts` table
  is one row per finding, not per incident: a key's re-fire after an
  eviction, a quiet period or a restart advances its newest row, `count`
  sums the incidents, `reopens` counts them, `incident_id` joins the
  latest back to the JSONL stream. The engine keeps `first_seen` across
  every reopen. The v7 → v8 step only adds the three columns; the
  owner's 867,748 rows for 7,598 keys are folded by the opt-in offline
  `--db-compact-alerts SRC DST`, which never writes SRC.
- 2026-10-26 — [[sqlite-schema]]: #170's review. `alerts` gains
  `incident_first_seen` in the same v7 → v8 step (still unreleased), and
  slothweb's History range reads and the TUI detail pane's "sustained"
  time the latest incident from it instead of the finding's
  `first_seen`. The live row keeps the peak `sev` and that peak's
  detail, as the compactor does, so a LOW reopen no longer erases a
  CRIT. `count` and `reopens` are documented as lower bounds sampled at
  writes. `--db-compact-alerts` refuses a non-empty `SRC-wal` /
  `-journal`, opens SRC immutable so nothing appears beside it, and run
  as root hands DST to SRC's owner; the swap procedure checks the side
  files and the owner.
- 2026-10-26 — [[rf-distance]]: new page. The RSSI distance data point
  (owner request "use rf signal strength to estimate distance as a data
  point"): ITU-R P.1238-10 eq. (1) solved for distance, P_tx from the
  TPC Report / Country ceiling / BLE TX power or assumed, median of the
  last K samples, bands and trend with hysteresis, `--my-bssid`
  calibration. [[jsonl-schema]] gains `est_dist_m` / `est_dist_band` /
  `est_dist_trend` / `est_ptx_source`; [[cli-reference]] the five `rf.*`
  knobs; source document `research/papers/rssi-distance-estimation.md`.
- 2026-10-26 — [[rf-distance]] review round: a band is now held by a
  margin sized from the median's spread (3 dB floor) for 10 s, and the
  trend left the `ble_device` signature ([[jsonl-schema]]) - a seeded
  hour of noise on a band boundary wrote over a thousand records and now
  rides the heartbeat. A Country ceiling widens the interval downward
  only, is not used above 20 dBm or on 6 GHz. Probe and association rows
  take the band from radiotap. Beacons and Probe plan the distance cell
  by width (none at 100 columns). The detail-pane example is one the
  code produces: `~4.5m (2.0-10m) room steady, Ptx 20 assumed`.
- 2026-10-26 — [[slothweb]]: the IEEE registry CSVs are committed
  (owner ruling 2026-10-26, reversing the 2026-10-21 one; #162).
  `web/data/` holds `oui.csv`, `mam.csv`, `oui36.csv` and `iab.csv` from
  Debian's `ieee-data` 20260625, byte for byte, with `SOURCE.md` (the
  IEEE URLs, the package version, each file's SHA-256, how to refresh);
  `.gitignore` re-includes `web/data/` past the `data/` rule and
  `.gitattributes` keeps the CSVs out of end-of-line conversion. The
  generated `build/web/web_oui_table.c` stays build output. `make
  update-oui` (`web/tools/update_oui.sh`) copies from
  `/usr/share/ieee-data` or fetches from the IEEE, checks each header
  and registry, and rewrites `SOURCE.md`'s block; nothing else runs it.
  Fixed first: `oui_gen` hung on any multi-file registry (a per-file
  4,096-slot name index rehashing every earlier name into 8,192 slots;
  full after `oui.csv`'s 20,012 distinct names, from 39,627
  assignments), now one index sized for the build. The default
  build has the full table, A4 on; `web-test` is told which table to
  expect, and CI's two-row-registry step became a build and test of the
  empty-`WEB_OUI_DIR` fallback. slothweb 0.5 MB to 3.3 MB. Page:
  vendor table bullet, README bullet, acceptance rows, Last updated.
- 2026-10-26 — [[slothweb]], [[sqlite-schema]]: History's "THE LAST 30
  DAYS" answered "sloth.db was too slow to answer; try again" on the
  owner's 254 MB snapshot (schema v6, 867,748 alert episodes): its one
  `GROUP BY` over `alerts.first_seen` had no index and took 253 ms
  against the 250 ms request budget. sloth now creates
  `idx_alerts_first_seen` and `idx_devices_first_seen` on every open
  (no schema bump: an index is a new table's case; a v7 file without
  them gains them and every row reads the same; the one-time build is
  276 ms and +4.8 % on that snapshot, 280 ms and +6.9 % for 1M generated
  alerts, on tmpfs). slothweb counts per cell over that index (32 ms),
  or without it buckets the rows in range itself, found by
  `last_seen >= from` when most of the table is older (a scan otherwise:
  measured, the `last_seen` read costs twice a scan per row when most
  rows are in range, so the bound is not taken blindly); gives the strip
  its own 1500 ms budget; caches it 60 s per sloth.db state; and a
  timeout names the read and the rows it had counted, which the page
  appends to "try again". Seen red under one mutation each, restored by
  the inverse edit: the `last_seen` bound dropped (the ticks are a
  scan's), the cache made to miss, the mtime left out of the state, the
  old error body, either `CREATE INDEX` removed.
- 2026-10-26 — [[slothweb]], [[sqlite-schema]]: the History fix's
  review. The overview cache's `-wal` half is now tested (a writer with
  checkpoints off appends to the `-wal`, the main file's stat
  unchanged, and the next strip is counted again; seen red with the
  state compared on the main file only). The snapshot's own shape,
  every row in the last 30 days and so the scan plan, is timed against
  the 1500 ms budget, and the budget's case is restated as a range:
  123–246 ms idle, 0.3–1.1 s loaded, 6–12 times the idle scan but
  1.3–5 times the loaded one; a 503 now carries the `plan` that ran
  out. The index build is quoted as about 0.65 s CPU and 0.93–1.85 s
  wall under load on the snapshot (the 276 ms first quoted was not
  reproduced; the CPU time alone is over twice it): a
  ~1M-row file delays sloth's start by roughly 1–2 s once on a desktop,
  likely several seconds on a Pi. sloth now stores an alert episode
  stamped across a backward clock step (last_seen before first_seen) as
  ending where it began, so the `last_seen` bound's
  `first_seen <= last_seen` holds by construction for new rows (seen red
  with the clamp removed).
- 2026-10-26 — [[deployment]] §4.2-§4.4, §6, [[slothweb]], `web/README.md`:
  the owner's ruling on #153 (the live sensor moves off
  `--data-socket tcp:127.0.0.1:8765` to the unix socket),
  `slothweb.service`, and sloth.db freshness on the DB-backed views
  (#168). `sloth-migrate-sensor` takes options in any order:
  `--data-socket-unix` turns an old unit's `tcp:` data socket into the
  hardened unit's `unix:/run/sloth/sloth.sock --no-discovery` (nothing of
  the `tcp:` spec is carried; verify reads `sensor_health` from the unix
  socket as the invoking user; a rollback restores the `tcp:` unit byte
  for byte); without it the refusal is word for word the old one, and
  `make deploy-test` pins it on the live spec. `--with-slothweb` adds
  step 6 after the sensor verifies: back up a differing
  `slothweb.service`, install the shipped one, install
  `/etc/default/slothweb` only where there is none, enable, restart, and
  verify active plus `/api/health` on the bound address (asked from
  `127.0.0.1`/`::1`, a loopback peer the allow-list always admits)
  saying `"db":"open"`, `db_mode` `wal` or `immutable` and the stream
  `connected`; a failure there rolls back slothweb alone and exits 3.
  Its preflight runs with the sensor's and refuses a missing binary or
  curl, drop-ins, quoting in `SLOTHWEB_ARGS`, a `--socket`/`--sloth-db`/
  `--store` there, or a busy port with the unit not running; under
  `--dry-run` the busy port is a printed note instead, because the
  owner's dry run comes before the hand-started slothweb is stopped
  (§4.4). `packaging/systemd/slothweb.service`: `User=sloth`, both
  capability sets empty, `ProtectSystem=strict`, `ProtectHome=yes`,
  `ReadOnlyPaths=/var/lib/sloth`, `StateDirectory=slothweb` 0700,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`,
  `SystemCallFilter=@system-service`, `MemoryMax=512M`;
  `systemd-analyze verify` clean and `security --offline=true` 1.3 OK
  on systemd 261 (run locally on a copy; CI has no verify step, and
  `.github/` is unchanged). `packaging/default/slothweb` ships empty
  (loopback) with the Tailscale recipe commented, placeholders from
  `100.64.0.0/24`. `make install` places slothweb (refusing without a
  prior `make web`), `make install-service` the unit and, no-clobber,
  the defaults (checked on a DESTDIR stage: an edited file survived a
  second run). `/api/health` gains `sloth_db_mtime` (the file's, or the
  newer of it and its `-wal` for a WAL reader; `lstat`, regular files
  only), `sloth_db_age_s` (never negative), `sloth_db_stale_after_s`
  (600) and `sloth_db_stale` (older than that while the stream is
  connected with a record in the last 60 s; `null` when not open; the
  members appear only with a `--sloth-db`, so the M0 shape stands); the
  Devices, WiFi AP table, Flows, History and Lookup views show
  `database as of HH:MM`, in the warning colour when stale.
  `test_same_uid_reader_beside_a_writing_sloth` holds the deployment's
  read: a 0700 directory made 0500 for the reads, 0600 files, a writer
  of the same uid committing between three WAL reads, each commit seen,
  the listing unchanged. Found while measuring: an unreverted mutation
  from an interrupted earlier pass (`act()` running its command under
  `--dry-run`) was in the working tree and is removed; and
  `test_web_unit_runs_as_sloth_with_no_capabilities` scanned for `CAP_`
  after `uf_logical_lines()` had cut the buffer, so the scan saw only
  the first line and passed vacuously; it now runs before the cut. The
  slothweb dry-run case's "asked nothing" check was vacuous too: with no
  slothweb running, a stray `web_verify` never reaches curl, so it stayed
  green under that mutation; the case now has an old slothweb running
  and went red. Seen
  red under one unique-match mutation each, restored by the inverse
  edit and checked byte-identical: the unit given a `/home/` path, a
  `CAP_` bounding set, no `AmbientCapabilities=`, `AF_PACKET`, a
  `--web-bind` in `ExecStart`, `ReadWritePaths=/var/lib/sloth`,
  `StateDirectory=` naming `sloth`, `DynamicUser=`; the Makefile's
  slothweb defaults with `install -b`, and without the no-clobber
  guard; the defaults file with a live `--web-allow-remote`, and a
  non-placeholder address; `web_sdb_is_stale()` without the stream
  condition, and with `>=`; the route's quiet-stream condition dropped;
  the `-wal` branch of `web_slothdb_data_mtime()` removed; `lstat`
  made `stat`; the immutable open forced; the age clamp removed; the
  unknown case `false` for `null`; the stale class dropped from
  `dbAge()`; the members emitted without a `--sloth-db`; the mtime
  emitted for a file not open; the Lookup line removed; and in the tool
  a `tcp:` socket accepted without the flag, `act()` running under
  `--dry-run`, the `tcp:` spec carried into `SLOTH_ARGS`, verify on
  `TCP-CONNECT`, a restart on the already-migrated path, rollback
  keeping a defaults file it wrote, the slothweb dry run asking health
  and writing its unit, the slothweb idempotence branch disabled, the
  slothweb rollback restarting or rolling back the sensor, leaving its
  unit, its defaults or its enablement, the operator's defaults
  replaced, the slothweb preflight dropped from the migration path, the
  dry run refusing a busy port, and the real run accepting one.
  Measured, parent (dc65af3) to this tree: `make test` 34027 to 34148
  assertions, `make web-test` 21394 to 21485, `make deploy-test` 262 to
  394, each 0 failed; shellcheck 0.9.0 and 0.11.0 both clean on the
  three scripts, and the web suite also against SQLite 3.45.1.
- 2026-10-26 — [[deployment]] §2, §6, [[slothweb]], `web/README.md`:
  the third review of #153 / #168. slothweb shares the sensor's uid,
  and a process may signal any process of its own uid, so a
  compromised slothweb could `SIGSTOP` or `SIGKILL` the sensor; §6 now
  says so and why it is accepted (the `0600` socket and `0700`
  directory), and the unit denies `kill tkill tgkill rt_sigqueueinfo
  rt_tgsigqueueinfo pidfd_send_signal`. `tgkill` goes with the rest,
  since `tgkill(pid, pid, sig)` reaches any process; slothweb sends no
  signal (its handler writes to a pipe), and under a scratch seccomp
  launcher denying the six it served `/api/health`, `/` and
  `/api/devices` over the demo stream and exited 0 on `SIGTERM`. The
  lasting fix, a `slothweb` account in group `sloth`, is named, not
  done. `ReadOnlyPaths=-/var/lib/sloth`: without the `-` a host whose
  sensor never started fails slothweb with `226/NAMESPACE`. `make
  install` refuses a `./slothweb` older than any file under `web/src`,
  `web/ui`, `web/tools`, `web/data`, the recipes page or the
  `Makefile` (checked on a `DESTDIR` stage, refused then accepted after
  `make web`). The freshness line carries the date when it is not
  today's, since "stale" is said only while the stream is current.
  `test_same_uid_reader_beside_a_writing_sloth` makes `sloth.db`, its
  `-wal` and `-shm` `0400` for the reads, and says it does not pin
  `readonly_shm` (green without it, as under the real mount;
  `test_crashed_sloth_restarts_beside_a_reader` red). The unit test's
  `ReadWritePaths=` check tokenises the value, so
  `/var/lib/sloth /var/lib/slothweb` is refused. `sloth-migrate-sensor`
  restores the slothweb unit only once it has replaced it: a failed
  backup no longer reports `ROLLBACK INCOMPLETE` for a unit never
  touched. Seen red under one unique-match mutation each, restored by
  the inverse edit and checked byte-identical: `tgkill` dropped from
  the deny line, the `-` dropped, a `ReadWritePaths=/var/lib/sloth
  /var/lib/slothweb` line added, the path-boundary test in
  `uf_path_under()` made `1`, the Makefile's freshness check pointed at
  a missing file, the date dropped from `dbWhen()`, and the rollback's
  old condition restored (the new `web-backup-fails` case).
  `systemd-analyze verify` clean and `security --offline=true` 1.3 OK
  on a copy; CI has no verify step and `.github/` is unchanged.
  Measured, parent (14193e9) to this tree: `make test` 34148 to 34170
  assertions, `make web-test` 21485 to 21494 (21495 against SQLite 3.45.1),
  `make deploy-test` 394 to 401 under shellcheck 0.9.0 and 0.11.0, each
  0 failed; `make test` under ASan + UBSan 34168.
- 2026-10-26 — [[slothweb]], new page [[alert-remediation]]: the Alerts
  page (open incidents first, then closed, one row per alert key with its
  incidents; filters by severity, type and search), an alert's page
  (what it is, why it matters with its corpus sources, how to
  investigate and fix it, evidence, the key's incidents as runs, the
  device), both built in from the rule table, the wiki, `research/` and
  the new remediation page by `web/tools/alertkb.c`; the detail shown
  only for the 50 types whose formats `test_alertfmt.c` audits; History
  and the drawer collapse by key too; every Overview tile a link to the
  view of what it counts. [[alert-remediation]] linked from [[index]].
- 2026-10-26 — [[slothweb]], [[alert-remediation]]: the Alerts page's
  review. The stream's incidents are one row per key (the open one, else
  the newest closed, the rest counted in), and a row's incidents and
  count are the key's on the list and the alert's page alike. sloth's
  `incident_id` (FNV-1a64 over the key, time and counter, invertible to
  the key's hash) is no longer served: slothweb names an incident by a
  startup nonce and a counter, and `/api/live`'s `incident_id` became
  `alert_id`. The Alerts list's filters sit inside its bounded read and
  the capped note names how far back it reached; History counts each
  listed key over its rows in the range and reports its scan; the
  drawer's alerts walk the table by slices under the budget instead of
  filtering the newest 20,000 rows of every device. "What it is" is the
  trigger's first sentence, the whole cell under details with its code
  spans as code. The detail audit refuses every appearance of the
  detail it cannot follow (aliases, helper arguments). The rule table's
  six brute-force rows say CRIT, as their `fire()` sites do, and four
  floods say WARN/CRIT, held by a test against `src/alerts/`. WEAK_TLS's
  remediation, trigger cell and `research/rfc/8996.md` are about the
  client's ClientHello; on-device steps are conditional on the device
  being the operator's; ROGUE_DHCP and ROGUE_RA ask first whether more
  than one is by design. The theme toggle redraws a view with its
  parameters (it dropped an alert page's id and a drill-down's filter).
- 2026-10-26 — [[slothweb]], [[alert-remediation]]: the Alerts page on
  the current tree. The stream's alert titles and details, and sloth.db's
  on the Alerts list, an alert's page and the drawer, go out in the
  display form, the detail gated before it is escaped so a withheld one
  is never kept; the Alerts list, an alert's runs and its device's other
  alerts, and the records view's two lists are sortable, resizable
  tables, and History's alerts in the range gain an incidents column and
  their links; the Alerts page's rows took a class of their own (they
  had laid their grid over the Overview's latest alerts). Tests now hold
  a v8 row's 1 + reopens on the list and the page, a key counted over
  rows before the window, and the drawer keeping a slice's newest keys
  (its read now orders them so); the last two unconditioned "locate and
  remove" steps are conditional on the premises.
- 2026-10-26 — [[ble]], [[deployment]] §7, [[cli-reference]]:
  `sloth-ble-scan`, the operator's passive-scan holder for
  `--bt-monitor`, and `sloth-ble-scan.service`, which runs it for the
  life of the sensor (owner request: nothing else on the sensor host
  uses Bluetooth). On the reference host `hcitool lescan --passive`
  fails with EIO even with bluetoothd masked; the HCI user channel
  worked (7489 reports from 74 addresses in 60 s, all seen by a
  concurrent `sloth --bt-monitor`, `ble_own_tx` `never`). The helper
  (`src/ble_scan/`, not linked into `sloth`) sends only HCI_Reset, Set
  Event Mask, LE Set Event Mask, LE Set Scan Parameters with the scan
  type a builder constant 0x00, and LE Set Scan Enable, falling back to
  the extended pair only on 0x01/0x11; every packet passes an
  independent gate first. MISSION §2 checked first, and agrees: a
  passive scan sends no SCAN_REQ (Core Spec v5.4 Vol 6 Part B
  §4.4.3.1), sloth still sends no HCI command, and the helper is an
  operator tool like `sloth-monitor-up`; nothing in `research/` says
  otherwise. The unit: `DynamicUser=yes`, `CAP_NET_ADMIN` only,
  `AF_BLUETOOTH` only, `Conflicts=bluetooth.service`, `After=` and
  `PartOf=sloth-sensor.service`, `WantedBy=sloth-sensor.service`; hciN
  is brought down by the helper's own `--down` (HCIDEVDOWN) inside the
  sandbox, not by `hciconfig`/`btmgmt` as `+` root. Installed by `make
  install-service`, never enabled. The sensor's unit gains
  `AF_BLUETOOTH` (measured: `socket(AF_BLUETOOTH, SOCK_RAW,
  BTPROTO_HCI)` is `EAFNOSUPPORT` under the old list via `systemd-run
  --user`, succeeds under the new one; `PrivateNetwork=yes` also
  `EAFNOSUPPORT`, so the helper's unit has none); the monitor bind's
  `CAP_NET_RAW` is held, since `bt_monitor_open()` precedes
  `privdrop_apply()` in `src/main.c`. `sloth-migrate-sensor` carries
  `--bt-monitor` instead of refusing it. Seen red under one mutation
  each, restored byte-identical (sha256 checked): the builder's
  `BLES_SCAN_TYPE_PASSIVE` set to 0x01 (two builder tests); the
  gate's legacy scan-type check dropped, and separately its per-PHY
  check (`test_gate_refuses_every_transmitting_command`);
  `src/ble_scan/ble_scan_cmd.c` appended to `CORE_COMMON_SRCS`
  (`test_helper_is_not_linked_into_sloth`); in the unit
  `CAP_NET_RAW` added to the bounding set, `AF_INET` to the families,
  a `PrivateNetwork=true` line, a `+` on `ExecStartPre`, `/home/` in a
  comment, `Conflicts=` removed, `WantedBy=multi-user.target`; in the
  sensor's unit a `Requires=sloth-ble-scan.service` line and
  `AF_BLUETOOTH` removed; a `systemctl enable` recipe line in
  `install-service`; and the `--bt-monitor` branch removed from the
  migration (the new `bt-monitor-carried` deploy case, exit 2).
  `systemd-analyze verify` clean and `security --offline=true` 1.3 OK
  on a copy. Not run on hardware here: the host test is the owner's.
  Measured, parent (49adbb0) to this tree: `make test` 35154 to 35379
  assertions, `make deploy-test` 401 to 403, each 0 failed.
- 2026-10-26 — [[ble]], [[deployment]] §2/§3.5/§7, [[cli-reference]]:
  the `sloth-ble-scan` review. **AF_BLUETOOTH leaves the sensor's
  shipped unit**: with the family allowed, a compromised sensor with no
  capabilities could bind a raw HCI socket (Inquiry and Remote Name
  Request pass `hci_sec_filter`) or connect an L2CAP one and make an up
  hciN transmit, so it moves to the opt-in drop-in
  `packaging/systemd/sloth-sensor.service.d/bt-monitor.conf`, which
  `make install-service` places inert in `share/sloth`, §7.1 copies
  into place, and `sloth-migrate-sensor` writes (and removes on
  rollback) only for a unit carrying `--bt-monitor`; that the list
  merges was measured on systemd 262 with AF_INET. **A No-Op is not a
  restart**: Command Complete for opcode 0x0000 (§7.7.14) no longer
  re-arms; only a Hardware Error does. A Hardware Error during the
  sequence itself now retries from the Reset within the 5-per-60 s
  budget instead of exiting. The decisions — the sequence, the 0x01 /
  0x11 fallback and nothing else, the disable per mode, the re-arm
  decision, argv — are a pure step function in `ble_scan_cmd.c`, tested
  with hand-built events. At start an `ENODEV` / `EBUSY` bind is retried
  for 30 s (boot ordering), and `--down` on an unregistered hciN is not
  an error. The `sloth` link recipe now fails, and deletes the binary,
  if `nm` finds a `bles_` symbol or a sloth source names the builder;
  the Makefile text test missed `CORE_COMMON_SRCS += $(BLE_SCAN_SRCS)`.
  `make install` installs the helper on Linux only. Docs: `Conflicts=`
  runs both ways — starting bluetoothd, including by D-Bus activation,
  stops the scan cleanly and it does not restart, so the mask is
  required (measured with two user units on systemd 262); stopping
  bluetoothd with links up sends their disconnects; `WantedBy=` pulls
  the scan in, `PartOf=` only carries stops and restarts, and an
  automatic restart of a crashed `Restart=always` unit restarted its
  `PartOf=` dependant (measured, SIGSEGV, systemd 262); the journal
  check greps the helper's lines. The unit tests now count every
  single-value hardening key (the last assignment wins), allow only
  the two Exec lines, refuse `Group=` / `SupplementaryGroups=` /
  writable paths and an empty `SystemCallFilter=`, and make `[Install]`
  an allow-list. Seen red under one mutation each, restored
  byte-identical (sha256): the 0x0000 clause put back
  (`test_nop_never_restarts_the_scan`); `(phys & ~0x05u)` dropped (the
  new 0x03 and 0x07 cases); 0x0C added to the fallback statuses; the
  extended disable swapped for the legacy one; the HW-error retry
  removed from `bles_after_establish`; ENODEV dropped from
  `bles_bind_transient`; the `--delay` bound moved to 61; the empty-dev
  check removed; a Command Status 0x00 accepted as an answer; the link
  check, with `ble_scan_cmd.c` in `CORE_COMMON_SRCS` plus a bare
  `bles_build` reference in `src/main.c`, and separately with the header
  included from `src/alerts/rules_ble.c`; in the scan unit, each
  appended: `ProtectSystem=false`, `NoNewPrivileges=false`,
  `PrivateDevices=false`, `ExecStartPost=+/bin/sh -c true`,
  `ExecStopPost=!/usr/bin/hciconfig hci0 up`, `SupplementaryGroups=sloth`,
  `ReadWritePaths=/var/lib/sloth`, an empty `SystemCallFilter=`,
  `Group=sloth`, `WantedBy=bluetooth.target`, `WantedBy=sloth-sensor.service
  multi-user.target`, `RequiredBy=sloth-sensor.service`,
  `Alias=bt-scan.service`; `AF_BLUETOOTH` back in the sensor's list; a
  second key in the drop-in, and the drop-in as a deny list; the
  Makefile installing the drop-in into the unit dir, and the
  helper's install line unguarded; in the migration, the flag not
  recorded, the rollback keeping the drop-in, and the drop-in written
  for every unit. Judged wrong in part: the `SLOTH_BLE_HCI`-empty case —
  `${VAR}` is always exactly one argument, so an empty setting is `""`,
  a usage error (exit 2, not restarted), which is now tested rather
  than defaulted to hci0. Not run on hardware here. Measured, parent
  (4b87d52) to this tree: `make test` 35379 to 35582 assertions, `make
  deploy-test` 403 to 409, each 0 failed.
- 2026-10-26 — [[deployment]] §2, §4.4, §7.1, [[ble]], [[cli-reference]]:
  `sloth-ble-scan` integrated onto main (8b938ff, after the libpcap
  setter checks and the non-blocking monitor poll) with the review's
  findings fixed. `make install-service` put `packaging/default/sloth`
  over `/etc/default/sloth` with `install -b`, so §7.1's own `sudo make
  install install-service` would have run the sensor without the site's
  `SLOTH_ARGS` (confirmed with `DESTDIR`); it is now no-clobber like
  slothweb's (`[ -e … ] ||`), and the units, the sysusers fragment and
  the inert drop-in are still replaced, being the shipped artefact.
  Build, gate and write are one `bles_send()` with a writer `main.c`
  supplies, the helper's only `send()`, tested with a recording writer
  and a scan of `main.c`. `tests/test_unit_file.c`'s lookups are
  NULL-safe (a missing key had made `strcmp(NULL)` end the suite with
  SIGSEGV, seen on the old scanner with `NoNewPrivileges=` deleted), and
  the scan unit's `[Service]` is an allow-list with one `Environment=`.
  The reference host's hand-made `10-bluetooth-monitor.conf` is removed
  in §7.1, and after a §4.4 migration, so one drop-in grants
  `AF_BLUETOOTH`. Seen red under one mutation each, restored
  byte-identical (sha256 checked): `install -b` restored on
  `/etc/default/sloth` (2 failed); the gate dropped from
  `bles_write_gated()` (8); a byte flipped between the build and the
  gate in `bles_send()` (24); a second `send()` in `disable()` (1);
  `hci_write()` calling `write()` (2); `NoNewPrivileges=` deleted from
  the scan unit (2 failed, rc 2, the key named, not rc 139);
  `DeviceAllow=/dev/mem rw` added (1); `Environment=LD_PRELOAD=…` added
  (2). Measured, parent (8b938ff) to this tree: `make test` 35157 to
  35681 (35585 with the two slice commits alone), `make web-test` 84650
  to 84650, `make deploy-test` 401 to 409, each 0 failed.
- 2026-10-26 — [[capture-scope]] (new), [[slothweb]], [[jsonl-schema]]:
  slothweb's top bar has a Monitor | Hybrid | Local switch (owner
  request). Every `/api` route but `/api/health` and `/api/query` takes
  `scope=`, taken out by the shared parameter parser; Hybrid's answer is
  unchanged without it. Each datum is placed by what it is, in one
  table held to `include/sloth_alerts.def`, `web_live.c`'s poll types,
  app.js's monitor-row types and `src/device_risk.c`'s weights: alerts
  by the rule's input, interfaces by whether sloth named them a monitor
  radio, devices by their sources and camera signals. A device seen
  both ways is in both, with each scope's own address or SSID, signal,
  first and last seen and recomputed risk; presence splits into
  `dev.present.monitor` and `dev.present.local`. The WiFi view is empty
  under Local and the Flows under Monitor, each saying why; the SQL box
  is unscoped and labelled so. sloth's `sensor_health` gains
  `capture_linktype` and `monitor_only`, so the stream's IP records
  count as Monitor's while the IP capture is itself a radio.
- 2026-10-27 — [[capture-scope]], [[slothweb]]: the capture scope's
  review. The host's own tables (`arp` from `/proc/net/arp`,
  `dhcp_lease` from the lease files, `scan_entry` from the `/proc`
  sockets) and the rules over them (`PORT_SCAN`, `ARP_SPOOF`) stay Local
  while the IP capture is a radio. A device row's anomaly count, z,
  `has:anomaly`, `anomaly:`, `z:`, camera source bit and Monitor
  PROBE_ONLY follow the scope's own evidence; A2 is placed by its MAC's
  presence. The open-anomalies tile and strip take the scope's count
  from `/api/live`; the Records view counts each type's scoped records;
  a device row's ticker line under Monitor carries no address or
  hostname; an interface is no scope's until the connection has named
  its radios, and a new connection forgets the old one's. The WiFi view
  under Local is the managed card's own scan and link
  (`/api/wifi/local`). Local's device reads join `arp` once per
  statement (7.2 s to 33 ms at 32,840 devices and 5,000 ARP rows). An
  out-of-scope view is checked but not read. The ring and store cost of
  the presence split is measured and stated. `monitor_only` is reported,
  not used to tag.
- 2026-10-27 — [[slothweb]]: kept settings. Every control a viewer can
  change is kept per browser under one versioned `localStorage`
  namespace, `slothweb.v1.*`: each table's column widths and sort, the
  view, theme, scope, sensitivity, the ticker's pause, and every view's
  filters, windows and search boxes. The address still wins over a kept
  value; a reset per table and one for everything; the previous build's
  keys moved in on the first load. No server state.
- 2026-10-27 — [[slothweb]]: kept settings, review. A link that names
  an Alerts filter sets the search and window to their defaults too; a
  kept alert type is no longer taken for a drill-down; each drill-down
  bar's `show all` clears the kept filters; a scope in an address is
  applied, not kept; the Anomalies kind chip narrows only its list, not
  the Overview's top five or the tile's drill-down; a table writes back
  only its current columns' widths; the move from the build before
  touches only that build's four keys. `test_prefs.c`'s census reads a
  control's id in any attribute order and covers the toggle buttons.
- 2026-10-27 — [[architecture]] *Test discipline → Temporary files*:
  `make test` and `make web-test` clean up after themselves. Every test
  path goes under `$TMPDIR` (`tests/tmp_dir.h`, `web/tests/wt_tmp.h`);
  each runner points `TMPDIR` at a private run directory, removes it at
  exit and fails the run on anything left in it (`LEAK: <path>`); the
  make recipes wrap that in an outer `mktemp -d` for crashes. Fixed the
  leaks the guard found: 13 entries a passing run used to leave in
  `/tmp` (the shared `sloth_db_*`, `sloth_jsonl_*`, `sloth_regjsonl_*`,
  `sloth_snap_*`, `sloth_alert_inv_*` files, the `sloth_pcap_*` and
  `sloth_cap_*` directories, and five export directories cleaned by name
  that the #92 slice 3 manifest kept from emptying, including the fixed
  `/tmp/sloth_evexport_test`, now an `mkdtemp` name). No `src/` change.
- 2026-10-27 — [[architecture]] *Temporary files*, review fixes: an
  interrupted run cleans up (the make recipes trap INT/TERM/HUP into
  their EXIT trap; both runners remove their directory on SIGINT,
  SIGTERM and SIGHUP through a `vfork()`ed `rm`, after `fork()` hung in
  a handler). A long `TMPDIR` no longer puts the run directory outside
  make's: the outer base is `$TMPDIR` only up to 19 characters, from
  one `TEST_TMP_DIR_MAX` passed to the runners as `-D`. A run directory
  that cannot be removed fails the run; a 0500 directory a failed test
  left is opened up first. `make bench` runs inside the outer directory
  and honours `$TMPDIR`. `test_data_socket.c`'s `spec[80]` truncated the
  socket path under a longer `TMPDIR`. New `tests/test_tmp_dir.c`.
- 2026-10-27 — [[slothweb]]: the glyph layer, slice V0 of
  `docs/web-visual-spec.md`. G1 (band sparkline), G5 (binary presence
  strip) and G6 (bullet and count bar) as pure mark-list functions plus
  painters in `web/ui/glyph.js`; rules R1 to R12, the caption grammar
  (R9), the three empty states (R5) and the honest-window rule (R4) in
  `web/README.md`; the status strip reduced to the network's facts with
  every slothweb fact in the footer (F5). The geometry is ported into C
  in `web/tests/test_glyph.c` and the JS pinned verbatim out of the
  served page, so `make web-test` holds both sides with no node and no
  new dependency (owner ruling 2 of 2026-10-26). No new data: no new
  series, no route payload changed.
- 2026-10-27 — [[slothweb]]: the owner's sloth icon in the page header and
  as the favicon, two inline `data:` PNGs (`web/ui/icon-64.b64`,
  `web/ui/icon-32.b64`; sources in `docs/assets/slothweb/icon/`); the
  page's CSP gains `img-src data:` and nothing else; the no-external-
  reference test admits exactly those two forms (seen red with an
  `<img src="/icon.png">` and with a stylesheet `<link>`).
- 2026-10-27 — [[vendor-research]] (new page), [[slothweb]], `web/README.md`,
  `web/data/SOURCE.md`: the drawer's and Lookup's "vendor research"
  section under the OUI card (owner request 2026-10-27). One cited
  Markdown file per OUI holder in `web/data/vendors/` (front matter,
  summary, numbered sources, a confidence word per field, `unknown`
  where nothing is documented), compiled into the binary by
  `web/tools/vendorkb.c` into `build/web/web_vendorkb_table.c` (never
  committed); the build refuses a file with a dangling `[n]`, a missing
  field or a name not its file's, naming the file. Lookup by the IEEE
  name with spelling folded (`web_vkb_norm()`), `/api/device/{mac}` and
  `/api/lookup` gain `"vendor_research"`, `web/ui/app.js` draws it as
  text with sources as plain lines (no link). Three sample entries
  (Murata Manufacturing, AMPAK Technology, Tesla) written from the
  companies' own pages, Wikipedia, board documentation, iFixit and NCC
  Group; FCC grantee codes left `unknown` because the FCC ID databases
  were not reachable from the session. `web/tests/test_vendorkb.c`
  holds every entry to the committed registry. The research set (the
  reference host's 163 vendors and the ~120 commonest) follows in later
  slices.
- 2026-10-27 — [[slothweb]]: copy JSON on every detail view (owner
  request). `/api/bundle?kind=device|alert|lookup&id=` splices the
  detail routes' own answers verbatim (`web/src/web_bundle.c`) inside
  an envelope, a registry of optional sections marked
  `available: false` until their slices land, a glossary, a prompt and
  the limits; `web/ui/bundle.js` copies it (clipboard, or a hidden
  textarea and `execCommand` on plain http) and offers it as a
  download. The body is the route's own heap buffer, 512 KB at most.
- 2026-10-27 — [[slothweb]]: copy JSON review fixes. The records
  sections follow the scope (Monitor's device lines carry no address or
  name) and match whole addresses; `sensor` counts are the scope's; no
  host name in `server`; the glossary's `risk` is sloth's 0..3 level;
  nested reads report `no_data` / `too_large` / `read_error` in their
  own words; the markers are reserved under the cap; the page fetches
  ahead so the clipboard write stays inside the click, keys what it
  keeps on the scoped request and expires it.
- 2026-11-02 — [[slothweb]]: copy JSON second review. Ticker records
  keep their address members (`web_live_rec_t.addr`) and the bundle
  matches only those, not the cut line (a 68-byte query name had left
  `192.0.2.123` as `192.0.2.12`; an SSID of an address matched); an
  alert id is decoded once and echoed canonical (`d1%2530` is
  `bad_id`, not d10); a failed prefetch holds off 10 s; the drawer's
  control sits before close; `server.slothweb.version` is
  `build_version` and the hard-coded milestone is gone.
- 2026-11-01 — [[wiki-maintenance]]: `wiki_sync.sh` flattens a
  `docs/wiki/<dir>/` subdirectory onto the flat GitHub wiki
  (`<dir>-<page>`, `<dir>/README.md` as `<dir>`), rewriting the links
  in both directions, and refuses a flattened name that would overwrite
  a top-level page; owner's go-ahead for the alert-assessment pages.
  `tests/deploy/test_wiki_sync.sh` (21 checks, run by `make
  deploy-test`) seen red with the subdirectory loop removed (9 failed)
  and with the collision guard removed (1 failed).
- 2026-11-02 — [[wiki-maintenance]]: `wiki_sync.sh` rewrites a
  top-level page's `](../doc.md)` (a document in `docs/` beside the
  wiki) to its `blob/main` URL; [[slothweb]]'s link to
  `../web-visual-spec.md` had been published broken. Seen red with the
  rule removed (2 of 22 checks).
- 2026-10-27 — Alert assessments: `docs/wiki/alert-assessments/`, one
  research file per alert type for the alert detail page, linked from
  [[alerts]] and the index. 72 of the 90 alert types assessed; the other
  18 (LDAP_SEARCH_FLOOD, BGP_NOTIFICATION_BURST, SSH_BRUTE_FORCE,
  RDP_BRUTE_FORCE, SNMP_COMMUNITY_BRUTE, MQTT_BROKER_BRUTE, ATTACK_PATH,
  WEAK_TLS, NO_MONITOR_MODE, CLEARTEXT_CRED, BEACON_FLOOD, AUTH_FLOOD,
  FRAG_AMSDU_EAPOL, FRAG_MIXKEY, FRAG_PN_GAP, FRAG_EAPOL_RELAY,
  SA_QUERY_FLOOD, MFP_UNPROTECTED) are pinned as pending in
  `tests/test_alert_assessments.c`. Each file's front matter carries
  `rule_file` (file:line of the `rule_*()`), `count_semantics`,
  `severity_assessment`, `false_positive_risk` and `noise_verdict`; the
  body has the evidence that proves or refutes a firing, benign causes,
  a bibliography and the verification notes. Noise verdicts across the
  72: 43 not seen, 7 quiet, 14 noisy, 5 very noisy and 3 mixed
  (quiet in incidents, noisy in `count`). The five noisiest on the
  reference host, all per-evaluation counting of a standing condition
  rather than that many events: ATTACK_TOOL_UA 3,136,284,897 fires on
  2 keys; WPA_DOWNGRADE 672,230,373 on 794; MY_NETWORK_RECON
  541,307,682 on 5,558; MGMT_FUZZ 501,455,737 on 403; KARMA_AP
  415,695,109 on 60. `README.md` there is generated from the front
  matter by `docs/wiki/alert-assessments/gen_index.sh`. The new test
  checks, for every assessed type, that the front matter parses, `type`
  and `technique` match the compiled table, `rule_file` names a line
  containing `rule_`, the Bibliography has an entry and the index has a
  row; seen red by deleting `PORT_SCAN.md` and by moving ARP_SPOOF's
  `rule_file` off its line.
- 2026-10-27 — [[slothweb]] *An alert's proof*, [[pcap-export]] §6,
  [[cli-reference]] (slothweb pointer), [[deployment]] §6: `slothweb
  --pcap-dir DIR` shows an alert's capture at the bottom of its page,
  found through sloth's manifests (`incident_id`, then the record's
  `pcap_path`, then rule and time, labelled), SHA-256 recomputed
  (`hash verified` / `HASH MISMATCH` / `no manifest entry`), decoded
  frame by frame (802.11 by sloth's own `src/` parsers, the IP layers by
  a bounded summary decoder, `truncated at snaplen 64` stated) and
  downloadable; handshake pcaps and `eapol.22000` never served. The
  type's assessment and bibliography from
  `docs/wiki/alert-assessments/<TYPE>.md` when written ("no assessment
  yet" until then). The drawer's alert rows are tap targets, checked at
  360 px under touch emulation.
- 2026-11-01 — [[slothweb]]: alert triage and the FRRS emitter record
  (`docs/web-frrs-spec.md`, owner request 2026-10-27). Triage buttons
  (false, noise, incident, follow recommended) on every alert row,
  append-only in slothweb.db v6 with its v5 migration test, filterable
  (`/api/alerts?triage=`), the open-alerts tile saying what is triaged
  out; the record's BEI, SCS, EC/S, TACDB and Report groups from what
  sloth already records, every field with its source; the TACDB tab with
  units, platforms by nomenclature, sloth's correlations as suggestions,
  JSON Lines export and import. slothweb's first write routes: POST,
  same-origin, bounded, rate limited; `--web-read-only` removes them;
  `--web-assessments` feeds "follow recommended"; both are tabled in
  `web/README.md`, not [[cli-reference]], which
  `tests/test_docs_consistency.c` holds to sloth's own flags.
- 2026-11-02 — [[slothweb]]: triage and TACDB review fixes. "Follow
  recommended" reads the assessments' own vocabulary (`noise_verdict`
  `noisy` / `very noisy` → noise; `false_positive_risk: high` and
  `severity_assessment` are advice, never a state) and front matter past
  4 KiB; the import refuses a file without its header first or its
  `end` line last, merges units parent first whatever the order, never
  merges platforms on a name alone, rolls back whatever it began (a
  headerless file had left the write connection's transaction open
  until restart); deleted TACDB rows count toward twice each cap, the
  export carries live rows only; imported triage meets each alert's 64,
  5,000 per file and half the table; restores re-check depth and the
  unit; S1 needs the stream's confidence and takes the earlier address
  as primary, S2 one kind per MLD, S3 the low nibble and the vendor
  (`docs/web-frrs-spec.md` §14, Q15, Q16).
- 2026-11-02 — [[slothweb]]: the triage and TACDB second review
  (`docs/web-frrs-spec.md` §3.1, §12.1 Q2/Q3/Q15, §14). An operator's
  change is never refused for room: one alert past 64 rows folds (first
  and newest kept, the fold counted), imported rows at most 8 of it, the
  table at 20,000 folds superseded rows (imported first, then aged-out
  alerts', never a current row) and always takes a clear; an unchanged
  write adds no row. "Follow recommended" gives `noise` only for
  `false_positive_risk` high and `noise_verdict` noisy (FRAG_PLAINTEXT
  and SMB1_USE, `low`, no longer get it), else "no automatic triage".
  The import runs prepared in one transaction, 1,000 triage lines at
  most (`413`), refuses a `ts` over 300 s ahead, records the importer
  and keeps the file's `by` / `peer` as claims; its check runs the merge
  and rolls it back. Bidirectional controls refused in operator text;
  a body's deadline scales with its length; `make install` installs the
  assessments and `slothweb.service` passes `--web-assessments`
  ([[deployment]] §6). Each seen red under its mutation (the commit
  lists them).
- 2026-11-02 — [[slothweb]], [[ble]], [[capture-scope]]: the BLE view
  in slothweb (owner request "add bluetooth to the web ui"). A tab
  (key `0`) at TUI parity with `[*]`: the same columns and cells, one
  colour a row (bright for HID or watchlist), the header, rotation-hints,
  empty-state and legend lines verbatim; a drawer in the TUI detail's
  order plus the PDUs, PHYs, a 24 h presence strip, the rate and the
  `hid_oui` findings; the address in words as a column; every column a
  server sort word; the findings table; a `bluetooth` block in Health;
  a `ble advertisers` tile on the Overview and a `ble` pill in the
  strip. slothweb keeps the rows itself (`web/src/web_ble.h`: the
  stream's `ble_device` / `ble_alert` / `sensor_health` members; sloth.db
  has no BLE table) and persists them in slothweb.db v7 (`ble_device`,
  `ble_alert`, additive migration from the triage slice's v6, with its
  tests on a v6 file holding triage rows). The
  Bluetooth SIG assigned numbers (company identifiers, 16-bit service
  UUIDs, appearance values) are committed as CSVs under
  `web/data/btsig/` with a SOURCE.md and compiled in by
  `web/tools/btsig_gen.c`; `web/tools/update_btsig.sh` refreshes them
  from a given directory and never fetches. Two global metrics,
  `ble.devices` and `ble.adv_rate`, both Monitor's. `/api/ble`,
  `/api/ble/alerts`, `/api/ble/{addr}`; out_of_scope under Local.
  On review, before it shipped: a resolve on a seeded finding resolves
  the stored row instead of writing a second; `ble_alert` gained
  `n5..n7` and `detail` inside v7 (unreleased), so a seeded flood keeps
  its fresh count, rate, window and citation line and a `hid_oui`
  finding its address; the header's count is sloth's `ble_devices` and
  `flood keys` became `standing floods`, which is what the web can
  count; the BLE tables are in `--web-max-mb`'s ceiling (unflagged
  advertisers before keyed history, the row cap 8 × 1024 and flagged
  rows last); a failed write re-dirties its batch; the SIG generator
  escapes `?`; `/api/live`'s `ble` member is sized for its worst case;
  `ble.devices` is sampled with an Ubertooth alone; the 5 s refresh
  keeps rows a "more" brought in; and every sort word is tested in both
  directions. Each new test seen red under a named mutation.
- 2026-11-02 — [[slothweb]], [[ble]]: the BLE view rebased onto the
  triage slice. Both bumped slothweb.db to v6; triage keeps v6, the BLE
  tables become v7 (`v6 -> v7`, additive, one `BEGIN IMMEDIATE`), tested
  on a v6 file holding a triage row and a TACDB platform, on a v5 file
  through both steps, and with the failure that leaves a v6 file
  unchanged. BLE keeps key `0`; TACDB, after it, carries no digit. The
  demo's three FRRS advertisers now use sloth's own words (`iface`
  `bluetooth-monitor`, `est_ptx_source` `ble_ad_tx_power` / `assumed`).
  Review fixes: an address flood evicts the oldest row with neither a
  HID flag nor a watch category (the oldest of all only when every row
  is flagged), so the rows that matter stay in memory and reach the
  store; a row's `adv_count` and `last_seen` only move up, as the
  store's upsert keeps them; the start notice counts advertisers and
  findings apart; `--help` names `/api/ble`, `/api/ble/alerts` and
  `/api/ble/ADDR`; the drawer header has the `bundle-btn-ble` hook for
  the copy-JSON bundle. Each seen red under a named mutation.
- 2026-11-01 — [[vendor-research]], [[slothweb]], `web/README.md`: the
  research set. 277 entries in `web/data/vendors/`, written by two
  research sessions from the sources each cites and checked against
  those sources; the merge re-fetched the cited pages of ten more
  entries (no web search: that budget was spent) and found every
  checked claim. 160 of the reference host's 163 vendor names (1667 of
  1672 devices) find an entry; SJI Industry Company, Reliance
  Communications LLC and SJIT Co., Ltd. are pending, because no public
  documentation ties them to a company (the registry gives only
  addresses shared with other registrants, which is not documentation
  that they are one). `web/data/vendors/COVERAGE.md` lists both sides,
  `REFERENCE_HOST.txt` the reference list with device counts, and
  `test_coverage_matches_reference_and_entries` holds the three
  together. Where both sessions covered one company, one file per IEEE
  string was kept (Roku: the file with every field cited; Alps Alpine
  dropped for the entry with documented silicon; six alias overlaps
  left to the file named for each string). The generator passes over
  `COVERAGE.md` by name; the entry count is a `count:vendors` marker
  that `make docs-counts` rewrites and `tests/test_docs_consistency.c`
  checks.
- 2026-11-02 — [[vendor-research]], [[slothweb]], `web/README.md`: the
  research set's review. A source line now ends at its access date and
  a source marked as not reached or not supporting its claim is refused:
  the notes never reached the drawer, which showed 92 such sources as
  accessed. A source no `[n]` cites is refused, not noted: the 86 such
  sources (every one of them among the 92) were dropped and the lists
  renumbered, and the other six, cited registry sources checked against
  the committed `oui.csv`, now cite that copy (each claim re-checked
  against it). A new `affiliates`
  field holds separate companies of an entry's group that registered
  blocks under their own names (34 strings moved from `aliases`, among
  them AUMOVIO's European and Malaysian entities, the Raspberry Pi
  Foundation, Shenzhen Tenda and Technicolor (China)); a MAC found
  through one is flagged `"affiliate":true` and its country, parent and
  founded go out as `unknown`. Content fixes after fetching the cited
  pages: Amazon Fire 7 SoCs by generation, SparkLAN's Bluetooth version
  (stated only for WPEA-152GN(BT)), Mitsumi DWM-W028's Foxconn ODM and
  AR6014G, Vantiva's Quantenna and Marvell parts, Murata's Type-to-chip
  pairs, Bilian's TS16949, HUMAX Networks' sister-company silicon and
  CVEs out of its fields. `REFERENCE_HOST.txt` and `COVERAGE.md` keep
  names only, no device counts; the coverage test checks every
  reference name against the registry, the Have paths and the count
  line; `test_generator_refuses_each_defect` runs the built generator
  over fixtures. Each new check seen red under a named mutation, the
  files restored byte for byte.
- 2026-11-02 — [[vendor-research]], [[slothweb]]: the FRRS record's SCS
  `certification_fcc` reads the registrant's vendor research entry
  (`fcc_grantee` with its source lines; none for an affiliate, a
  registrant without an entry, an entry without a code, an address in
  no block), `docs/web-frrs-spec.md` §4.2's hook wired. `microsoft.md`
  folded into `microsoft-corporation.md` (one registrant, four registry
  spellings; 276 entries then); the
  page writes no confidence word after `unknown`; Raspberry Pi's
  summary loses a clause its source does not hold (re-fetched), SparkLAN's
  found_in names DeviWiki, Espressif's randomisation is `inferred` and
  its block counts come from the committed registry copy (319 and 1,
  ieee-data 20260625, not the live list's 355 and 19). The README points
  at Lookup for the section, the demo being locally administered. New
  checks seen red: the affiliate branch and the source marking removed
  from `f_cert()`, `Microsoft` dropped from the merged entry's aliases,
  the `unknown` test removed from `vendorResearch()`.
- 2026-11-02 — [[slothweb]]: the FRRS Report's RSSI against time
  (owner ruling on `docs/web-frrs-spec.md` Q7: "Keep, bounded").
  Three gauges in the existing tiers, `rf.rssi.sta` (`probe_client`),
  `rf.rssi.bssid` (`beacon`, and `assoc`, whose signal is the AP's
  frames) and `rf.rssi.ble` (`ble_device` with `has_rssi`), each
  sampled only from a record heard within 10 s of its `ts`; the minute
  tier keeps them `--web-retain-days` (30 d), the device class's
  `--web-max-keys` bounds them with its eviction, counted on
  `/api/health`; Monitor's scope; not scored by A1. `series_rssi` in
  the Report is the last 24 h in 48 half-hour cells with min and max,
  drawn as a text sparkline in the TUI's glyphs and heat ramp; "not
  kept" is gone. A sloth gauge, not a calibrated measurement. Each
  absence assertion seen red under a named mutation.
- 2026-11-02 — [[architecture]], `README.md`: a Mermaid system map
  replacing an auto-generated one the owner shared, which routed every
  input through `sensors.c` and left out slothweb's read of `sloth.db`,
  the monitor-radio and Bluetooth capture paths, `sloth-ble-scan`, the
  compiled knowledge (assessments, vendor research, registries) and the
  triage/TACDB store.
- 2026-11-02 — [[slothweb]]: the alert page reads the 72 written
  `docs/wiki/alert-assessments/` files (the 18 pending say "no
  assessment yet"): a numbered Bibliography item `7. ` is entry `[7]`,
  `## Verification notes` is not citation-checked, an assessment is
  measured by writing it rather than priced at the worst-case escape
  (which had sent every real one as `too_large`), and the counters are
  labelled for what they are: `count (evaluations)`, `observations`
  following it once the detail moves, never frames or requests.
- 2026-11-02 — [[slothweb]], [[pcap-export]] §6: the review of the
  alert page's proof. The pcap download hashes the bytes it serves and
  says so in `X-Sloth-SHA256`; the manifest index sorts on a read-order
  field instead of scaling `written_at_epoch` (an 18-digit stamp
  overflowed); a Bibliography's own prose is `bibliography_note`, never
  folded into the entry above it; the capture's frame index is a data
  table (sortable, resizable, kept, its filter kept); the drawer's alert
  list is found by a `data-ev` mark, not its label's words.
- 2026-11-02 — [[slothweb]], [[pcap-export]] §6, [[cli-reference]]:
  the proof's second review. Evidence pcaps (`--eapol-dir`, raw 802.11
  frames that may carry EAPOL/PMKID material) are listed but withheld
  unless `--web-serve-evidence-pcap`, which is announced and, with
  `--web-allow-remote`, refused unless spelled `=remote`. A file named
  by several manifest lines is verified by any line that matches, and
  a disagreement is said (`conflicting manifest lines (N)`) instead of
  the newest stamp winning. `truncated at snaplen N` only when the
  snaplen cut the record, otherwise `N of M bytes captured`. A listed
  name that is a symlink or FIFO is marked `unreadable: not a regular
  file`.
- 2026-11-02 — [[slothweb]]: copy JSON rebased onto main's triage,
  FRRS, BLE, vendor research and alert-proof slices. `kind=ble` splices
  `/api/ble/{addr}` (the router's out-of-scope note under Local) and is
  mounted through the BLE drawer's `#bundle-btn-ble` hook with the
  scope; `kind=platform` splices `/api/frrs/tacdb/view` through
  `SlothFrrs.mountBundle()`. The optional sections main now has data
  for are the owning routes' answers: `frrs` (`/api/frrs/report`,
  `/api/frrs/report/alert`), an alert's `triage` (`/api/frrs/history`),
  and `vendor_research`, `assessment` and `evidence` lifted whole out
  of the drawer's and the alert page's own answers; a new reason word,
  `no_store`, for an FRRS route without slothweb.db.
- 2026-10-27 — [[location]] (new): `--location LAT,LON[,ALT]` and
  `--gps /dev/ttyXXX | gpsd://[HOST[:PORT]]` (with
  `--gps-allow-remote`, `--gps-baud`). Every new alert incident is
  stamped once, as it opens: JSONL `loc` on `alert` / `alert.*`, the
  `sloth.db` alerts row (schema v9, the v8 → v9 step adds six nullable
  columns), the manifest line of every pcap it writes. A fix older than
  `gps.max_fix_age_s` stamps nothing. `device_positions` and
  `sensor_positions` for a moving sensor; `sensor_health` `gps_*`; the
  TUI's alert detail and health strip; slothweb's alert page, drawer
  scatter and `/api/positions` (JSON, GeoJSON, GPX); the inert
  `gps.conf` drop-in. Pages touched: [[cli-reference]], [[jsonl-schema]],
  [[sqlite-schema]], [[pcap-export]], [[deployment]], [[slothweb]].
- 2026-11-02 — [[location]] review: a `GSA` no longer re-stamps an
  older `GGA` / `RMC` position as a fresh fix; `loc_ts` / `loc.ts` is
  stated as receipt time and a piped FIFO as treated live;
  `gps_quality` is -1 before any GGA or TPV; `gps_reconnects` counts
  lost sessions, not failed attempts; the privacy section says what
  slothweb and the data socket serve. [[slothweb]]: a cut GeoJSON or
  GPX export says so. Pages touched: [[jsonl-schema]], [[slothweb]].
- 2026-11-02 — [[location]] review round 2: a fix is aged on sloth's
  monotonic clock from its receipt (`loc_ts` stays wall time), so a
  wall-clock step back no longer keeps an old fix fresh; EOF, a read
  error or an unplugged receiver ends the fix at once; a `GSA` mode 1
  no longer ends a fix (NMEA 4.10 sends one per constellation); a
  non-finite or out-of-range position is ignored, and accuracy outside
  0..100000 m or altitude outside -1000..20000 m is dropped from the
  fix rather than recorded; `device_positions` at rest samples only on
  an RSSI band change or every `gps.sample_s` x 10, with the row rate
  and the `--location` recommendation for a parked sensor. Pages
  touched: [[sqlite-schema]], [[jsonl-schema]].
- 2026-11-02 — [[slothweb]] copy JSON meets [[location]]: rebased onto
  triage/FRRS, BLE, the alert's proof and the bundle; the alert page's
  `loc-alert` sits after `frrs-alert` and above the proof (`ev-alert`,
  the capture still last), `loc-drawer` after `frrs-drawer`. The
  bundle's `location` section, `{available:false}` until now, is the
  location routes' own answer spliced: a device's `/api/positions?mac=`
  JSON, an alert's page `loc` stamp. FRRS keeps "no location axis": the
  sensor's position is not the emitter's. Pages touched: [[slothweb]].
- 2026-11-02 — [[architecture]] (via `agents/AGENTS.md`): `make gate`
  (`tools/gate.sh`) is the whole build surface in one locked, measured
  run; the web generators depend on `build/web/.flags` so a sanitized
  make rebuilds them (CI alone had caught a leak and a `qsort(NULL)` in
  `btsig_gen`); the wall-clock-budget rule and the parallel-session
  rules written down from this week's work; follow-ups filed as #173
  (rules whose count follows the tick rate), #174 (18 assessments
  pending), #175, #176, #177.
- 2026-11-02 — [[deployment]] §7.2, §7.3: the `gps.conf` drop-in is
  enabled a whole block at a time, `[Service]` line included (a lone
  directive is ignored by systemd and `--gps gpsd://` then has no TCP
  family; hit live); GPS time into the host clock through gpsd `-n` and
  ntpsec's `shm` refclock, `time1` from the measured offset, no PPS on
  a USB u-blox 7. The reference host runs `--gps gpsd://127.0.0.1:2947`
  with a 3D fix on 13 satellites.

## 2026-11-02 — Antenna fixture Rev N build guide

**Source**: the owner's ten-page Rev N build-guide PDF ("improve this
with better documentation").

**Created pages**:

- [antenna-fixture-rev-n.md](antenna-fixture-rev-n.md) — every
  dimension and standard from the PDF, plus what it left to the
  builder: a BOM with the SMA/RP-SMA gender trap and coax losses, a
  thread-coupon procedure with ASME L1 engagement targets, ABS torque
  guidance for the bulkhead nuts and the six M6 base bolts, a sector
  A/B/C labelling and bearing convention, a passive validation method
  (own AP, twelve 30° positions, RSSI per sector), an honest
  account of sloth's single monitor radio and the two ways three
  sectors reach it, a build record and
  re-inspection schedule. Render in `docs/assets/antenna-fixture-rev-n.png`.
  The OpenSCAD source the PDF cites is not in the repo; its home is an
  owner call.
- 2026-11-02 — GNSS observation: new page [[gnss]]. sloth records what
  the `--gps` receiver sees the way it records the Wi-Fi and BLE air:
  the `[#]` view (37 views), the change-only `gnss_fix` / `gnss_sky` /
  `gnss_sat` records and five `gnss_*` `sensor_health` fields, schema
  v10 (`gnss_fixes`, `gnss_sightings`, stamp-only step), the `gps`
  sensor finally registered, slothweb's GNSS tab (`web/ui/gnss.js`,
  `/api/gnss`, `/api/gnss/fixes`, four `gnss.*` gauges). Observation
  only; the detector hooks (history rings, signatures) are named for
  the next slice. Updated [[jsonl-schema]], [[sqlite-schema]],
  [[views-catalog]], [[cli-reference]], [[non-ip-sensors]],
  [[location]], [[index]].
- 2026-11-02 — [[gnss]] review round: `jam` sticky across the TPVs gpsd
  omits it from (it rides only the TPV after a UBX-MON-HW poll; per
  TPV it re-signed `gnss_fix` and `sensor_health` every second); the
  clock-offset band held with hysteresis (a 9600-baud offset hovers at
  the 500 ms edge); the used count signed as a band; `el` / `az`
  carried with flags, absent from the records rather than -1, negative
  kept; an empty `satellites` set empties the sky; the `[#]` cursor
  follows the satellite; slothweb's table on the one `DataTable`, the
  fix strip walking `/api/gnss/fixes` with `since=`; what a set
  satellite writes and the band-edge case stated. Updated
  [[jsonl-schema]], [[sqlite-schema]], `docs/views/gnss.md`,
  `web/README.md`, `MISSION.md`'s key list (`[#]`).


- 2026-11-02 — BLE Devices waterfall: [[slothweb]]'s BLE tab (now
  labelled `BLE Devices`; the GNSS tab `GPS Sat`) gains a header strip
  and two panels in the WiFi view's style: device classes by time (the
  class mix, a second `web_chmix` keyed by class slug, rows in
  slothweb.db v7's `chmix` as kind 3, no schema step) and advertisers by
  time graded by sloth's distance bands; `/api/ble/classes`,
  `/api/ble/proximity`, `ble.class.advertisers`, `ble.class.adv`, the
  `bleclass` key class. sloth re-sends `ble_device` once a 10 s slot
  while it hears the advertiser (the slot in the change-only
  signature). New research page `research/bluetooth/ble-device-classes.md`.
  Updated [[ble]], [[jsonl-schema]], [[slothweb]].
- 2026-11-02 — BLE Devices waterfall review: the BLE `adv_count` marks
  in their own high-water table (a random-address flood no longer evicts
  the Wi-Fi and flow marks); trackers read before the 256-address cut;
  each row graded at its announced power (new `ble_device`
  `ext_tx_power`); `now.sensor` for the no-sensor and Ubertooth-only
  states; the drawer's BLE lines reset per address; the research page
  recorded in [[research-corpus]] and `research.db` rebuilt. Updated
  [[jsonl-schema]], [[slothweb]], [[research-corpus]].

## 2026-11-03 — Antenna designs kept in the docs

Owner ruling: "keep antenna designs in the docs". New
`docs/hardware/antenna/` (one directory per revision, a README listing
them); Rev N's render moved there from `docs/assets/`, the original
build-guide PDF kept beside it, and
[antenna-fixture-rev-n.md](antenna-fixture-rev-n.md) §12 names the
directory as the home of `rev-n.scad` when it is supplied.

## 2026-11-03 — Triage verdict `known` (known good)

Owner request: "this needs a Green tag for known or a sigint term for
known good traffic". [[slothweb]]'s triage gains a fourth verdict,
`known` (known good: expected traffic from a friendly or neutral
emitter, friend or neutral in MIL-STD-2525's green), drawn green and
triaged out like false and noise; `/api/frrs/summary` and
`triage_counts` count it, `triage=known` filters it. Stored as 4, no
slothweb.db schema step. Updated [[slothweb]], `docs/web-frrs-spec.md`,
`web/README.md`.

- 2026-11-03 — BLE Devices gaps closed: anonymous advertising
  (`addr_type` 255, no AdvA) is one `anonymous` entry and one advertiser
  in Unknown, whatever its row's accumulated fields read as (chmix kind
  4, the zero address; neutral band, no drawer), so for it
  `ble.class.advertisers`, `ble.class.adv` and the class mix agree and
  never move class; it has no proximity row, takes no read slot and is
  never nearest (`anonymous_heard` says it was left out). A1 on
  `records.rate{ble_device}` across the 10 s slot measured from the
  baseline code: at most one pre-step sample per cell on the host, z at
  most 1.55, no change. Updated [[slothweb]].

- 2026-11-02 — [[research-corpus]]: four GNSS documents under
  `research/gnss/` cite the planned observation-layer detectors ahead of
  the code — spoofing (Psiaki & Humphreys 2016, Humphreys et al. 2008),
  jamming (DHS 2017, u-blox 7 MON-HW, gpsd 3.27), time and position
  integrity (chrony, gpsd time HOWTO, week rollover) and the ATT&CK
  mapping (Mobile T1464 for jamming; no technique for spoofing, time or
  position jumps, so those three take the second exemption form). Each
  `alert_kinds` line is commented out until its `X()` entry lands.
  `research.db` rebuilt. Pages touched: [[research-corpus]].

## 2026-11-03 — The four GNSS rules

Owner: "finish ... gps dectors". `GNSS_JAMMING` (WARN, CRIT on a lost
fix; Mobile T1464 by owner ruling), `GNSS_SPOOF_SUSPECT` (LOW on two
heuristics, WARN on three, never CRIT), `GNSS_TIME_JUMP` and
`GNSS_POSITION_JUMP` (WARN; empty technique, second exemption form) in
the new `src/alerts/rules_gnss.c`, last in the rule table; 90 → 94
rules. They read the per-poll snapshot: `s->gnss_hist` points at
gps.c's copy of the rings, which now carry the host's monotonic and
wall clocks, the receiver's time, `speed`, `eps` (TPV `eps` parsed),
`leapseconds` and a `reacq` flag per fix, and the mode per second.
Twelve `gnss.*` knobs, each default argued from `research/gnss/` with
its quote. The four research documents' `alert_kinds` uncommented and
`research.db` rebuilt; one assessment per kind; remediation sections;
`tests/test_gnss_rules.c` with hand-built sequences, every absence seen
red under a named mutation. No new JSONL record. Updated [[gnss]],
[[alerts]], [[cli-reference]], [[research-corpus]], [[alert-remediation]],
`docs/views/alerts.md`, `docs/views/gnss.md`,
[alert-assessments/](alert-assessments/README.md).

Review fixes before push. Receipt time is not epoch time:
`GNSS_TIME_JUMP` now measures from the last accepted fix, never from a
fix that did not hold, skips a fix read from a queue (a reader stalled
by Ctrl-Z or load draining gpsd's buffer a millisecond apart, which
fired the first version) and takes a suspend as a reacquisition;
`GNSS_POSITION_JUMP` takes Δt from the receiver's own time, so a
moving receiver's queued fixes no longer shrink the bound to the error
estimates. `GNSS_JAMMING` reads the median C/N0 of the tracked
satellites (ss > 0) with the tracked count, and requires the list to
hold, so a building hiding four of ten satellites is no longer a 12 dB
collapse. The four research documents speak of the kinds in the
present tense and `research.db` is rebuilt; [[cli-reference]] no longer
says no rule reads a position.

## 2026-11-03 — Bad-FCS frames stop reaching content parsers (#178)

A beacon, probe-response, assoc-response or probe-request whose
radiotap FLAGS carried BADFCS used to reach its content parser anyway;
only `rf_quality_observe`, `mon_frame_record` and the evidence ring
tested it. #123 (2026-10-15) deferred the question of whether a
bad-FCS frame should feed the per-type parsers at all; #178 answers no,
citing a real-host symptom — a BSSID accumulating several short,
mostly non-printable "SSIDs" sharing one `last_seen`, heaviest on the
weakest signal, the signature of bit errors rather than an AP renaming
itself. `on_probe_frame()` (`src/capture/probe.c`) now returns right
after the evidence-side bookkeeping, before the type dispatch, once
`fr.bad_fcs` is set. New parse-fault kind `SH_PF_FCS_FAILED` /
`parse_fault_fcs_failed`, wired immediately, additive to the
`sensor_health` JSONL record. Updated [[jsonl-schema]] (both pinned
parse-fault lists, a `fcs_failed` bullet, the row table, the literal
example line) and `docs/views/beacons.md` (an "FCS-clean since #178"
note; old rows from before this version are not deleted retroactively).

## 2026-11-03 — IPv6 neighbours in the sensor's table (#176)

**Source**: `src/platform/linux_neigh.c` (new), `src/platform/linux.c`,
`src/devices.c`, `src/views/arp.c`, `src/alerts/rules_twin.c` (unchanged,
now reached by IPv6 rows); `tests/test_parse.c`, `test_devices.c`,
`test_arp.c`, `test_captive_portal.c`.

**Changed pages**: [[captive-portal]] (the first grading route joins an
IPv6-only client too), [[jsonl-schema]] (`arp` rows carry IPv6
addresses), [[capture-scope]], [[views-catalog]],
`alert-assessments/ARP_SPOOF.md` (anchors; the rule now sees IPv6
bindings), `docs/views/arp.md` and `docs/views/devices.md`.

An IPv6-only client had no row to join on: `s->arp_entries` was
`/proc/net/arp`, which the kernel keeps for IPv4 only, so the
CAPTIVE_PORTAL grade could not tie the client's address to a MAC the
monitor table had heard associating, and the Devices view showed it
with no address. The kernel's IPv6 neighbour cache is now dumped over
rtnetlink (`RTM_GETNEIGH`, AF_INET6; what `ip -6 neigh` prints) into
the same table after the IPv4 rows, resolved states only (REACHABLE,
STALE, DELAY, PROBE, PERMANENT; never INCOMPLETE, FAILED, NOARP or a
proxy entry). The parser is pure and tested on hand-built netlink
messages (states, families, a delete, NLMSG_DONE, missing and odd-sized
attributes, a truncated header, the cap). A device keeps one address:
IPv4 over IPv6, a global IPv6 over a link-local, else the first seen.
The ARP view's address column widens to the longest address. Each new
absence assertion was seen red under a named mutation (rank flattened,
every state resolved, the column fixed at 15, the join refusing ':').

Not in this slice: passive learning of NS/NA bindings off the capture.
The table stays what the host itself resolves, as the IPv4 half always
was; on the reference host that is 27 rows against 55,578 devices, so
an over-the-air IPv6 client the sensor never exchanged packets with is
still unjoined. Filed on #176 as the follow-up.

## 2026-11-03 — rf.rssi.ble in a key class of its own (#177)

**Source**: `web/src/web_rollup.h`, `web_rollup.c`, `web_baseline.c`;
`web/tests/test_metrics.c`, `test_series.c`, `test_rollup.c`,
`test_frrs.c`, `test_bledev.c`; `web/README.md`.

**Changed pages**: [[slothweb]] (tiers and bounds, the RSSI series, the
BLE section).

The BLE advertiser series shared the device class with the Wi-Fi keys,
so a resident random-address advertiser (a new key every fifteen
minutes) could evict a quiet Wi-Fi station's signal history under
pressure. `rf.rssi.ble` now has the `ble` class, churnable, capped at
the same `--web-max-keys` N as the device class; one flag still sizes
every address class (N device, N/2 host, N BLE). `/api/health` carries
the class in `series_keys`, `series_key_caps`, `key_evictions` and
`key_returns`. The baseline cap is unchanged (the metric moved class,
it did not gain one). Seen red with the metric back in the device
class: the station's series evicted, device evictions 2, BLE class
empty.

The Report's 24 h fine read, the second half of the issue, was measured
rather than cached: with 8,640 fine buckets for one advertiser in the
store and the ring, `/api/frrs/report` answered in 5 ms mean, 9 ms
worst of 20, against `/api/series` fine at 0.8 ms and `/api/health`
at 1 ms, on the build host under the test harness. The transient is
8,642 points, not a megabyte. Nothing to shrink at that cost; the
number is on the issue so a slower host has a baseline.

## 2026-11-03 — The last 18 alert assessments (#174)

**Source**: `docs/wiki/alert-assessments/*.md` (18 new files),
`MLD_MAC_COLLISION.md` and `MLE_CROSS_LINK_CIPHER_DOWNGRADE.md`
(literature search recorded), `README.md` there regenerated,
`tests/test_alert_assessments.c` (`pending[]` now empty).

Every `ALERT_TYPE_*` has an assessment: the six wired brute-force rules,
the four wired posture rules, the four Wi-Fi management floods and
protections, and the four remaining FragAttacks kinds, each with the
rule's code anchors re-read, its count semantics, the reference host's
firing data (read from its `sloth.db` on 2026-11-03: rows, evaluations,
keys, severity, reopens over 2026-10-14 to 2026-11-03) and every
citation fetched. The two MLO pages now record a real search (Crossref,
arXiv, the web, mentor.ieee.org, patents, the hostap list; dblp and
Semantic Scholar unreachable, Google Scholar not run) and what it
found: the TGbe drafting record requires one pairwise cipher list
across an MLD's links, so the cross-link posture is non-conformance, and
no public treatment of AP-MLD identity cloning exists.

Code findings the pages record for follow-up (not fixed here):
FRAG_AMSDU_EAPOL reads the EAPOL SNAP at the first subframe's payload
(body offset 14) while the paper's frame carries it in the first 8
bytes of the A-MSDU body; FRAG_MIXKEY's generation lookup is keyed on
SA so downlink reassemblies never qualify; FRAG_PN_GAP holds one
session per (BSSID, SA, DA, TID) and advances `last_pn` on a
sequence-number mismatch; `rule_attack_path` also walks paired
responses and, with `rule_weak_tls`, hard-codes `match_port`;
`tls_ver_is_weak()`'s SSL branches are unreachable; `linux.c` treats
ARPHRD 804 as Prism monitor (it is IEEE 802.15.4); no Telnet snoop
exists though the corpus lists it; the RDP `proto_mask` constants
disagree with MS-RDPBCGR; `snmp.community_brute` above 8 silently
disables the rule; the MQTT CONNACK decoder scores v5 by v3.1.1 codes;
`fragattack.h` and the FragAttacks corpus document still say
CVE-2020-26139 and -26146 are not implemented.

## 2026-11-03 — Rules whose count followed the tick rate (#173)

The per-type assessments measured fire counts of 7.5e6 to 3.1e9 on a
handful of keys for the rules below. The engine counts an observation when
a detail differs from the one it last emitted, so any detail value that
moved without the evidence moving made `observations` follow
`evaluations`. Fixed per rule, not in the engine: `ATTACK_TOOL_UA` fires
once per (src, tool) a pass instead of once per matching HTTP ring entry
(up to 256 a pass) and summarises the target(s) and request count;
`DGA_DOMAIN` fires once per name a pass and names the client from the
newest query, not whichever of query and response slot came last (which
also made the resolver the `match_ip`); `WPA_DOWNGRADE` carries the
posture's age as a band (`30s+`/`5m+`/`1h+`/`1d+`) instead of seconds;
`MGMT_FUZZ` carries the defect kinds and a defects-per-100-frames band
instead of three running counters; `FRAG_PLAINTEXT` drops the row's
shared last SA/DA (another FragAttacks kind's hit rewrote it) and takes
its frame count by decade; `SMB1_USE` takes the session packet count by
decade; `PM_FORGE` gets the 900 s recency bound `QUEUE_EVICT` already
had (`PM_FORGE_REPORT_SECS`). `CAM_SETUP_OUI` needed no change and is
pinned. Shared helper `count_bucket()` (`src/alerts/engine_internal.h`).
Tests in `tests/test_alert_tick_rate.c`, each standing assertion seen
red under the old detail or fire. Updated [[alerts]] (a detail-discipline
bullet, with the engine edge that remains: a change arriving inside
the 60 s update floor counts per pass until the floor passes; the
`observations` row of [[jsonl-schema]] now says so too),
[[smb-snoop]], [[jsonl-schema]] (the MGMT_FUZZ lifecycle example),
[[alert-remediation]] (FRAG_PLAINTEXT, PM_FORGE), the eight assessments'
`count_semantics` / `noise_verdict` and Assessment text (the reference
host figures predate the change and are the owner's to re-measure), and
the `rule_file` line of every assessment whose rule moved.
On review: `MGMT_FUZZ`'s counters saturate at 0xffff while `frame_count`
keeps climbing, so past saturation the per-100 band fell with every frame
and a fault in every beacon drifted down to the stray-frame reading
(`under 1` after about a week at 10 beacons/s); a saturated counter now
reads `counters saturated, rate no longer measured` instead of a band.
`PM_FORGE`'s bound was measured on the frame's capture stamp against the
host clock, so a `--replay` of a savefile older than 900 s reported
nothing; it now ages on `last_contradiction_arrival` (`sloth_wall()` when
the contradiction was processed), as table ageing does elsewhere
([[replay-integration]]). `QUEUE_EVICT`'s bound has the same shape and is
left for its own change.

## 2026-11-03 — FRAG_EAPOL_RELAY knows the AP MLD MAC (#180)

`FRAG_EAPOL_RELAY` (CVE-2020-26139) fired on every handshake of a
Wi-Fi 7 AP MLD: the authenticator's EAPOL address is the AP MLD MAC,
the over-the-air BSSID the per-link address, so neither address equalled
the BSSID (reference host alert `d10040`, 2,964,009 evaluations, three
incidents, all the AP's own M1/M3). `frag_ap_identity()` in
`src/fragattack.c` now answers "is this the AP?" as the BSSID, or the
MLD MAC that BSSID's beacon advertised (fed by a new
`frag_note_beacon()` call in `on_probe_frame()`'s beacon branch), or —
only while no beacon from the BSSID has been decoded — the
mld-sibling heuristic (unicast, locally administered, octets 1-4 equal,
octet 5 within ±1), which withholds the frame into a separate
`eapol_mld_sibling` count and is named in the detail of a real relay on
the same BSS. The key-install gate of `FRAG_PLAINTEXT` / `FRAG_BCAST` /
`FRAG_AMSDU_EAPOL` files the AP's two advertised identities as one
station; the heuristic is never used there. The FRRS record's
`ecs.mld_mac = null` was "not surfaced", not "not captured": a beacon's
Basic MLE never lists the reporting BSSID as a link, so neither
`mle_canonical()` nor FRRS's `wifi_mld` link join can bind them. New
evict kind `evict_frag_ap_ident`, additive to `sensor_health`; replay
golden regenerated for that one field. Updated [[fragattacks]],
[[jsonl-schema]], [[architecture]], [[alert-remediation]], the
FRAG_PLAINTEXT assessment and the rule row in `docs/views/alerts.md`.
The `needs-pcap-fixture` follow-up stays open. On review: "no MLE" is
recorded only from a beacon captured whole and carrying no Basic MLE at
all (a snapped capture or a refused MLE is not evidence of absence), and
the page now states the two limits — a forged beacon steers the binding
until the next real one, and a nontransmitted BSSID of a Multiple BSSID
set, which never beacons itself, still has only the heuristic.

## 2026-11-03 — Per-incident rows in sloth.db (#175, schema v11)

sloth.db gains `alert_incidents`, one row per incident (key,
incident_id, type, the incident's own first and last seen, its last
and peak severity, count, observations, and its close time and
reason) beside the per-finding `alerts` row, which is unchanged. The
--db writer fills it from the engine's snapshot every tick and from a
new engine lifecycle hook (`alerts_set_incident_hook()`, open /
severity / close), so an incident evicted between ticks, a peak
between ticks and every close reason are recorded; bounded at 256
incidents a key, on the finding tier. `DB_SCHEMA_VERSION` 10 -> 11,
the step a stamp (no backfill: a v10 row's peak and sum belong to no
single incident), tested on a v10 file and on one whose stamp is
refused. slothweb allow-lists the table (key and incident_id
predicate-only, `WEB_SDB_SCHEMA_MAX` 11): `/api/history/alerts` reads a
key's sev, count and incidents per incident in the range, and
`/api/alert` builds its runs from the incidents and adds
`db_incident` (data for #179's header). Updated [[sqlite-schema]]
(v11, *Per-incident rows*, the upsert rule, the chain), [[retention]]
(the finding tier, the per-key bound) and [[slothweb]] (History, the
alert page).

## 2026-11-03 — The alert page leads with observations; an over-long triage note refused visibly (#179, #181)

#179: slothweb's alert page and copy-JSON bundle headlined `count`,
which for a per-tick rule is time-in-table (44.8M on an EVIL_TWIN pair
of one detail change). The header now reads observations ("detail
changes"), incidents ("times opened"), first and last seen, the span,
the rule's `confidence` and its verdict phrase, then `count` as
evaluations with a tooltip; `/api/alert` writes `observations`,
`incidents` and `sev_history` before `count`, so `alert.page` does too,
nothing renamed. New structured members `confidence` and `rule_reason`
(the stream's; a word from a table of the rule's literals in
`web_alertfmt.h`, matched after the detail's last quote, so served
where the detail is withheld); the Alerts page sorts open rows by
severity then observations and mutes a row under 20% confidence
below CRIT (a CRIT at 5% is a hard signal a forged claim lowered).
#181: a triage note over its 240 bytes is refused with the bytes sent
and the bound and said beside the buttons; the note is counted in bytes
as typed and none over the bound is sent; the history is drawn from the
server's rows only. Updated [[slothweb]] and the EVIL_TWIN, KARMA_AP,
CAM_SETUP_OUI, CAPTIVE_PORTAL and SSID_CONFUSION assessments'
`noise_verdict` (the presentational recommendation is done).

## 2026-11-03 — Alert list confidence floor inclusive (owner ruling)

Owner answered #179's open question: the Alerts page's display-only
muted floor is `confidence <= 20`, not `< 20`, so EVIL_TWIN rows whose
only signal is "vendor OUI differs" (20%) are drawn muted. CRIT rows
are still never muted. [slothweb.md](slothweb.md), the EVIL_TWIN
assessment and web/README.md say so.

## 2026-11-03 — slothweb glyph slice V1: every Overview number compared (#171)

G1 on every Overview tile (urgency order: alerts, anomalies, sensor,
throughput, devices, records/s, then BLE), on the strip's network facts
and the footer's drops, from the `live.*`, `sensor.drops`, `ble.devices`
and new `records.total` series, with G1's band words and arrow; G1 with
the episode shaded on anomaly cards; the hour-of-week grid as G4 with no
hatch; shared-scale small multiples sorted by |z|. On review: the
footer's drops carries its last bucket's count and names its bucket,
scales restart on a scope change, an anomaly card keeps its y-range and
reads a long window from the minute tier, and the V1 glyph functions are
pinned whole. Updated [[slothweb]].

## 2026-11-03 — slothweb glyph slice V2: how near, and coming closer (#171)

G2 range sparklines in the Devices and AP tables' signal column, the
drawer and the Lookup card, from the existing `rf.rssi.bssid` and
`rf.rssi.sta` series (the spec's `ap.rssi` and `sta.rssi`) through a
new `"rf"` row member; the number bold, and the band and trend worded,
by sloth's own distance estimate, never a slope of the page's. The new
mark and G5's first-seen cell; G6 bullets on risk, karma and the
anomaly score, bars on the anom and flow total counts. Updated
[[slothweb]].

## 2026-11-03 — slothweb glyph slice V3: the air picture (#171)

The WiFi view as four panels: channels as G3 horizon strips on each
channel's own 30 d scale, or control frames as z against the channel's
hour-of-week baseline with the second band at the slider's k, a stacked
top-5 drill-in per column beside them and the stacked grid one control
away; emitters nearest first with the SSID count as squares; the deauth
frames as a G7 rug that collapses when empty; the probing clients with
G2 and G5. History's 30 d strip as a G7 rug on one scale. Updated
[[slothweb]].

## 2026-11-03 — slothweb glyph slice V4: the attack chain and the Flows matrix (#171)

G8, the chain timeline: deauth, twin, association and karma lanes on
one time axis with the links sloth made between them in words, on the
WiFi view's chains panel, the alert page and the drawer, from the new
`/api/wifi/chain` (sloth.db's incidents and associations, the stream's
`twin_episode` links kept in memory). The Flows view draws the source
by destination matrix first and the chord second
(`/api/flows/graph?form=matrix`). The slice's review matched a stage's
alert key at its BSSID fields (a substring took the text across a
pair's two halves, or an attack-chain key's SSID), counted an
association as a stage only on a BSSID with a twin or karma incident
(otherwise every busy AP with routine deauth frames was a chain), laid
the link words out so a taint and an attribution in one column no
longer overprint, kept each chain's scale per cell width, and said in
the caption when only the most deauthed BSSIDs were read. Updated
[[slothweb]].

## 2026-11-03 — README and agent lessons after the GNSS, BLE, triage, issues and #171 work

README's slothweb, Alerts and Status sections now name the BLE Devices
and GPS Sat tabs, the `known` triage verdict, the alert page's order,
the four GNSS rules, `alert_incidents` (sloth.db v11) and the antenna
fixture guide. `agents/AGENTS.md` gains "Cost and concurrency": one
builder plus one fixing reviewer, one workflow at a time, change-local
tests, and the integration traps that turned CI red after green slices.

## 2026-11-05 — Stage 0 contract freeze: the coupling inventory, ADRs 1 to 7, pack schema v1 (#185)

Created [architecture-split.md](architecture-split.md), the measured
coupling between the three concerns #184 proposes to split into `sloth`,
`sloth-dash` and `sloth-comint`: the `Makefile`'s slothweb section
(573–902, not the 575–760 both issues cite) reference by reference, the
include lines out of `web/` resolved through `-iquote src` as well as the
explicit `../../src/` ones, the intelligence tables in `src/` with a
counted row count and the lookup function behind each, the committed data
in `web/data/`, and #184 §2's contract table C1–C10 filled in from the
greps. Nine disagreements with #184 are recorded in §5 rather than
smoothed over, the largest three being that `rsn_ie.c` is not in
`WEB_CORE_SRCS`, that `tests/` reaches into `web/` from eight places
including three fuzz harnesses that `#include` slothweb source, and that
the intelligence list in §1 is missing nine tables that meet its own
definition. Every list carries the command that produced it.

Created [adr/](adr/README.md) with the seven records #184 §2 lists —
three repositories, the corpus staying with the rules, intelligence as
files, `libsloth-wire`, no runtime dependency, opt-in sharing, versions
per repository and per seam — each with context, decision and
consequences, and with the owner's 2026-11-04 rulings on names,
visibility, the vendor research workflow's home and the artifact's home
recorded where they apply. Five gaps #184 does not decide are marked
`OPEN — needs owner ruling` in place: the new repositories' licence,
which intelligence tables move, what `libsloth-wire` contains beyond
`WEB_CORE_SRCS`, and where `sloth-ble-scan.service` lives.

Created [pack-schema.md](pack-schema.md), the v1 draft for Stage 1:
manifest fields (schema and pack version, build time, per-file SHA-256,
bytes, source URL, retrieval date, licence, format), the file set
grounded in what `web/data/`, `web/data/btsig/` and `web/data/vendors/`
hold today with each `SOURCE.md`'s own counts, the `src/` tables as
`csv-rows` files, the two named tables that have no rows to carry, and
the rule that a published pack version is never re-published with
different bytes. Marked a draft throughout. Updated
[index.md](index.md).

## 2026-11-05 — ADS-B slice 1: --adsb, the aircraft table, adsb_aircraft (#26)

New [[adsb]]. `--adsb PATH|file:///PATH` re-reads the `aircraft.json` a
local readsb / dump1090-fa writes about once a second (sloth never
touches the SDR; no network; `sbs://` and `beast://` refused as not yet
supported). `src/adsb.c` parses it per readsb's README-json.md into
`adsb_aircraft_t` rows (256 cap, overflow counted), sticky-merged,
retired 60 s after the decoder last heard them; `adsb_health_t` reports
`waiting` / `live` / `stale` / `error` off the decoder's own `now`
advancing. The `adsb` sensor registers, `sensor_health` gains `adsb_*`
(only with `--adsb`), and the change-only `adsb_aircraft` record signs
held altitude bands (1,000 ft below 9,750 ft, 4,000 ft above, edges at
x,750 ft, 100 ft hysteresis) and held 0.1° position cells, never the
per-second figures; expiry writes one `"gone"`. Updated
[[non-ip-sensors]], [[cli-reference]], [[jsonl-schema]], [[index]].
View, slothweb, `--db` and the emergency alert are later slices.

## 2026-11-05 — ADS-B slice 1 review (#26)

[[adsb]]: a first `aircraft.json` whose clock is already more than
`ADSB_STALE_S` behind the host's (a decoder that hung before sloth
started) now reads `stale` and contributes no rows until the decoder's
clock moves; before, each aircraft in it was written as a `live`
`adsb_aircraft` with a wrong `last_seen` and `gone` a minute later.
`--help` for `--adsb` names `beast://` beside `sbs://`, as
[[cli-reference]] already did.

## 2026-11-05 — ADS-B in slothweb (#26)

[[adsb]]: slothweb's ADS-B tab. `/api/adsb` serves the aircraft slothweb
keeps in memory from `adsb_aircraft` and the `adsb_*` block of
`sensor_health`: 512 rows, gone rows kept 600 s, live rows quiet 660 s
aged out, a 32-position track per row. The page draws the decoder's
health, the aircraft table, a north-up position plot with altitude-coloured
tracks (no map tiles) and a detail panel; Monitor's and Hybrid's, as
BLE is. Updated [[slothweb]].

## 2026-11-05 — GNSS and ADS-B history (#26)

[[sqlite-schema]] v12: `adsb_aircraft` (entity tier, one row per address
ever listed: first and last seen, visits, sightings, last callsign /
squawk / category, altitude, speed and RSSI extremes, emergency and
position ever seen) and `adsb_sightings` (observation tier, one row per
change on the `adsb_aircraft` record's rule), written by `write_adsb()`;
the v11 → v12 step is a stamp. slothweb reads them and the v10
`gnss_sightings` (`/api/gnss/seen`, `/api/gnss/sat`, `/api/adsb/seen`,
`/api/adsb/aircraft`): a "seen" table in each tab and per-item history
(a satellite's C/N0 and elevation, an aircraft's altitude profile and
recorded track). Updated [[adsb]], [[gnss]], [[slothweb]].

## 2026-11-05 — which GNSS satellite, and the sky's trails

[[gnss]]: slothweb names each satellite: the RINEX identifier, and the
vehicle on that PRN at the record's time from the IGS satellite metadata
(release 2441, committed in `web/data/gnss/` with its SOURCE.md and
compiled in at build): name, NORAD and COSPAR numbers, SVN, block,
launch, plane and slot. The sky plot draws each satellite's trail over
1 to 24 h from `gnss_sightings` (`/api/gnss/tracks`). Updated
[[slothweb]].

## 2026-11-05 — APRS stations off Dire Wolf's packet log

[[aprs]], new page: `--aprs PATH` tails the `-L` CSV log a local Dire
Wolf (144.390 MHz) writes - from its end at startup, a new or rotated
file from 0, copytruncate handled, 256 KiB a poll, 1024-byte lines -
receive-only and file-only. The parser follows Dire Wolf 1.7's
`src/log.c` (22 fields, `quote_for_csv()`), refusing a line with a bad
shape, channel, time or callsign and leaving any other bad field
absent. Stations keyed by source call (512, one hour to expire; an
object's position is not its sender's); the `aprs` sensor;
`sensor_health`'s `aprs_*`; `aprs_packet` per packet and change-only
`aprs_station` (held 0.01° cells); [[sqlite-schema]] v13
`aprs_stations` (entity) and `aprs_packets` (observation), a stamp-only
step; slothweb's APRS tab with `/api/aprs`, `/api/aprs/seen` and
`/api/aprs/station`. Updated [[cli-reference]], [[jsonl-schema]],
[[non-ip-sensors]], [[sqlite-schema]], [[slothweb]], [[index]].

## 2026-11-06 — Self-tag and demote, not silence (#183 item 2)

`PM_FORGE`, `RECURRING_TRANSIT` and `BLOCKACK_ATTACK` had no roster
exoneration (unlike `MY_NETWORK_RECON` / `UNKNOWN_DEVICE`, #183 item 1),
so a finding whose MAC turned out to be the sensor's own radio
(`ownership_is_own_device()`) still read as a third party. All three,
plus the already-designed-for `ATTACK_PATH` case, were named in #183 as
needing the same tag-and-demote treatment; `ATTACK_PATH` keys on an IP
(`http_log_entry_t` carries no MAC, and sloth has no "this is one of the
host's own IPs" primitive — unlike the MAC roster, that is genuinely new
infrastructure, not plumbing that already exists) and is left as a named
follow-up rather than built on a guess. The three MAC-keyed rules now
still fire when the party is the sensor's own address — a compromised
sensor is worth knowing about — but drop one severity step (new shared
`sev_demote_one()`, `src/alerts/rules_wifi_mgmt.c`) and tag the detail
"self (the sensor's own radio)" instead of silence or an unqualified
attacker reading. `BLOCKACK_ATTACK` had no test driving it through
`alerts_update()` before this touched it; added a baseline alongside the
self case. Tests: `test_pm_forge_self_device_demoted_and_tagged`,
`test_pm_forge_self_device_on_my_bssid_is_warn_not_crit`,
`test_recurring_transit_self_device_demoted_and_tagged`,
`test_blockack_attack_fires_warn_without_ownership`,
`test_blockack_attack_self_device_demoted_and_tagged`
(`tests/test_alerts.c`). Updated the three assessments' Assessment
section (the reference-host noise figures predate this and are not
re-measured, same caveat as #173's entries above) and the `rule_file`
line of every assessment whose rule moved — all twenty-one in
`rules_wifi_mgmt.c`, because the new shared helper sits above
`rule_deauth_flood`, the first of them.

## 2026-11-06 — the sensor's position on sensor_health

[[location]] / [[jsonl-schema]]: `sensor_health` carries `loc_lat`,
`loc_lon`, `loc_alt_m` and `loc_src` while a position exists (a fresh
fix, else `--location`), signed on the 0.01° cell. slothweb keeps it and
`/api/gnss` ends with `loc` ([[gnss]]). The first slice of the Radar
view, whose dome centres on it.

## 2026-11-06 — the Radar tab

[[slothweb]]: a Radar tab after APRS, one orthographic half-dome centred
on the sensor (the position [[location]] carried a slice earlier) that
places GNSS satellites at their az/el, aircraft and APRS stations at
their true bearing and elevation angle with the range on a log scale
(0.3 m to 300 km), and the Wi-Fi and BLE distance bands as counted
rings from the new `/api/radar` census. Drag, tilt, zoom, pick; a side
panel opens each family's own tab. Satellites only under Local
([[capture-scope]]). Exempt from the visual spec's R12 by owner ruling
(`docs/web-ui-spec.md`), the first such exemption.

## 2026-11-06 — the Radar dome is the page

[[slothweb]]: on the Radar tab the dome fills the window below the tab
bar; the header, the camera buttons, the picked panel and the caption
are small panels over it, the explanation folded under "about this
view". Owner request: the radar first, everything else secondary.

## 2026-11-06 — the receive antenna's gain in the distance estimate

[[rf-distance]]: `--tune rf.rx_gain_db_wifi` and `rf.rx_gain_db_ble`
(dBi, default 0) subtract the sensor antenna's gain from the RSSI before
the distance is solved; a `--my-bssid` calibration in force supersedes
it. Owner: a 9 dBi antenna on the Wi-Fi monitor radio. Updated
[[cli-reference]].

## 2026-11-06 — Radar: devices on the north axis, labels that never overlap

[[slothweb]]: the Radar dome adds the 50 most recently heard Wi-Fi and
50 BLE devices that carry a distance estimate, each on the north axis
(no bearing exists for them) at its own estimated distance with a faint
ring, from `/api/radar`'s new `devs` lists; a label layout pass in which
no label can overlap another; a velocity tick for any aircraft or APRS
station with a speed and heading. The per-band rings stay, fainter.

## 2026-11-06 — Radar device labels: ten a family, hover for the rest

[[slothweb]]: after a first look at 100 stacked labels, only the 10 most
recently heard Wi-Fi and BLE devices are labelled; any other shows its
label while hovered or selected; labels compact; no label under a
floating panel.

## 2026-11-06 — Radar: the APRS window, objects and trails

[[slothweb]] / [[aprs]]: the Radar view's one control, `APRS for`
(default 1 h), keeps an APRS entity on the dome until it has been silent
that long; objects and items become entities of their own keyed by
name; each carries its newest status and comment; a moving one draws
its 24 h trail. New `/api/aprs/tracks` over sloth.db's `aprs_packets`.

## 2026-11-07 — the `[^]` ADS-B TUI view and the `adsb` health token (#186)

New `docs/views/adsb.md`. The 38th view draws the
`--adsb` decoder's aircraft table (`src/views/adsb.c`): one row per
address, freshest first by the decoder's own last-heard time with the
address as the tie-break, over a header of the decoder's state, the
aircraft count, how many report an `emergency`, the message total, the
clock age, the source and the read / parse / overflow / bad / expired
tallies. ICAO, callsign, squawk, altitude (barometric, else geometric,
else `ground`), ground speed, track, RSSI, age, and a width-flexing
RSSI bar over -30..0 dBFS; rows unheard for 30 s dim, the cursor
follows the aircraft across the re-sort. **Distance (km) and bearing
(deg true) are drawn only when the sensor's own position is known**
(`gps_location_current()`), absent rather than empty otherwise;
`gps_bearing_deg()` joins `gps_distance_m()` in `src/gps.c` for the
second half of that pair. `--adsb` also adds an `adsb` token to the
Interfaces health strip beside `gps`. The key is `^` because every
letter and digit already selects a view, `*` is BLE and `#` is GNSS.
Observation only: the emergency-squawk rule, `sbs://` input and the
`packaging/` notes are still open on #186. Updated [[adsb]],
[[views-catalog]], [[cli-reference]], [[non-ip-sensors]].

## 2026-11-08 — `ADSB_EMERGENCY`, flag only (#186)

The last alert item of the ADS-B family. `src/alerts/rules_adsb.c`
raises `ADSB_EMERGENCY` for an aircraft the `--adsb` decoder lists
while the source is live with squawk 7500, 7600 or 7700, or a DO-260B
emergency/priority status other than `none`: one incident per address
and condition (the code, else the status word), LOW on first sight,
WARN once held `adsb.emerg_hold_s` (10 s, new knob) of the aircraft's
own message time, never CRIT. Flag only: ADS-B is unauthenticated and
a false alarm can be injected, so sloth surfaces it and never acts.
Empty technique, second exemption form; basis in the new
`research/adsb/emergency-squawks.md` (SERA.13005, readsb's
README-json.md, Costin & Francillon 2012, Schäfer et al. 2013, each
read first-hand; ICAO Doc 8168 / 4444, FAA AIM and DO-260B not).
slothweb: Monitor's scope, the detail shown (audited: callsign, squawk,
status word), and the ADS-B tab's ALERT column and detail line link an
aircraft to its open incident (`/api/adsb` rows carry `alert`).
`packaging/default/sloth` notes that `/run/readsb` needs no unit
change. New assessment `alert-assessments/ADSB_EMERGENCY.md`. Updated
[[alerts]], [[adsb]], [[non-ip-sensors]], [[attack-map]],
[[cli-reference]], [[research-corpus]], [[alert-remediation]].

## 2026-11-09 — `--adsb sbs://`, the decoder's SBS output (#186)

The last open item of #186. `--adsb sbs://[HOST[:PORT]]` (default
`127.0.0.1:30003`, numeric loopback only) reads readsb's / dump1090's
SBS / BaseStation TCP output with a client that never writes a byte to
the socket, announced on stderr. Lines are framed with a 512-byte cap
across reads (CRLF; garbage and over-cap lines are parse errors, not
fatal), parsed per readsb's `modesSendSBSOutput()` (`net_io.c`), and
merged into the same `adsb_aircraft_t` table with the same sticky
merge, cap and expiry, so an MSG,3 position and an MSG,1 callsign for
one address are one row; a row's age is the line's generated time.
Freshness is any line within 130 s (readsb heartbeats every 60 s); a
refused connect or a closed session is a read error, retried with
2..30 s backoff. SBS's emergency flag is not mapped to a status word:
the 7x00 squawk drives `ADSB_EMERGENCY`. The hardened unit needs
`AF_INET` by drop-in (the `gps.conf` gpsd block is that line).
`beast://` stays refused. New fuzz target `fuzz_adsb_sbs`. Updated
[[adsb]], [[cli-reference]], [[non-ip-sensors]].

## 2026-11-09 — `--adsb beast://`, the decoder's Beast output (#186)

The last open input of #186. `--adsb beast://[HOST[:PORT]]` (default
`127.0.0.1:30005`, numeric loopback only) reads readsb's Beast binary
output with the same never-writing client and backoff as `sbs://`, and
decodes the Mode S frames in sloth (`src/adsb_beast.c`): a framer for
readsb's 0x1A-escaped stream (types 1/2/3; receiver id and Radarcape
frames skipped; garbage, unknown types and cut frames are parse errors
with resync), CRC-24 with no bit correction, DF17/18 only intact,
DF4/5/20/21 only for an address a clean DF17 or DF11 vouched for in
the last 60 s (readsb's `icaoFilterAdd()` rule; DF18 does not vouch),
TC 1-4 identification, TC 5-8 as on-ground, TC 9-18 / 20-22 altitude
and CPR (a global pair within 10 s, refused across NL zones, else local
against the aircraft's own fix, every result bounded by a speed limit),
TC 19 velocity, and TC 28 subtype 1's emergency word and Mode A code.
RSSI per readsb's formula, `seen` from the read time (the Beast
timestamp is the receiver's clock). `ADSB_EMERGENCY` fires on Beast
rows from a squawk or the status word. Known-answer tests from *The
1090 Megahertz Riddle*; new fuzz target `fuzz_adsb_beast`. Updated
[[adsb]], [[cli-reference]], [[non-ip-sensors]], [[jsonl-schema]].

## 2026-11-09 — `GNSS_TIME_JUMP`: a late read is not judged (#182)

The queued-read guard's mirror. A reader late by a steady amount on
every fix passes the queue test, and the next-fix hold then confirms
the lag: 1.5 s of reader starvation reads as a held -1500 ms step and
its recovery as a held +1500 ms one. `read_lateness()` sums, from the
anchor, the host's gap past the receiver's over the reads on which the
receiver kept its fix interval (`fix_interval_ms()`, the ring's
median); past 250 ms the fix is neither judged nor the anchor, and a
lateness standing 30 s is re-anchored on unjudged. A real step at the
ordinary cadence still fires: its host gap is the interval. The detail
gains the two gaps and the interval. Added because a late read must
not be judged, not because the cause of 2026-11-03's 97 fires (alert
d15049, during a rebuild/test gate, per-step detail not retained) was
confirmed; the host was then silent from 2026-11-05 to 2026-11-09
over 39,783 fixes. TOFF parsing (the issue's item 1) not done. Updated
[[gnss]], [[alerts]], `alert-assessments/GNSS_TIME_JUMP.md`.

Review, same day: the first draft summed each pair's host gap past the
receiver's, which a receiver can move. One 300 ms nudge of the
receiver's time with its fixes read on time read as lateness, blinded
the rule, and a 5 s step after it was re-anchored on unjudged 30 s
later; before the guard the nudge became the anchor and the step fired.
A pair now adds only what the host's gap shows on its own (the lesser of
its excess over the receiver's gap and over the interval, nothing when
they disagree in sign). Residual, stated in the rule and the assessment:
a reader falling behind on the very pair where the receiver dropped an
epoch is not seen, since at 1 Hz that gap is a whole-second step's.
- 2026-11-10 — ADR 0008 "own fleet" (#192 F0): the owner's own sensors share at full fidelity over the tailnet, pulled by slothweb; ADR 0006 stays the rule for community sharing.
- 2026-11-10 — [[fleet]] (#192 F1): slothweb's read-only `/api/fleet/export?since=` (JSON Lines, member allow-list held to `web_secret.h`, no credential, username, alert key or detail, EAPOL row or RADIUS identity), the `--peer NAME=URL` pull over the tailnet (`--peer-interval-secs`, `--peer-allow-outside-tailnet` announced), slothweb.db v7 -> v8 (`peer_sites`, `peer_sightings`), `/api/health`'s `fleet` and `/api/fleet/peers`. Updated [[slothweb]], [[cli-reference]], [[index]].
- 2026-11-10 — [[fleet]] (#192 F1 review): the export holds each line to the importer's own checks before sending it (a stored value outside the importer's ranges no longer refuses a peer's whole answer at every pull; the row is left out and its kind marked truncated); the pull refuses a transfer coding and a second `Content-Length`; the importer takes altitude to 100,000 m as `web_loc_set()` does.
- 2026-11-11 — [[fleet]] (#192 F2): the Fleet tab (`web/ui/fleet.js`): the sites on an SVG map with the distance between each pair, per-peer health cards, "seen at more than one site" for Wi-Fi, BLE, APs and probed SSIDs with a per-site timeline; `/api/fleet/overview` and `/api/fleet/shared`; the pull's backfill of a kind cut at its cap (`next=1`, `next_<kind>` cursors, `kind=&after=` pages, the state in slothweb.db's `meta`). Updated [[slothweb]].
- 2026-11-11 — [[fleet]] (#192 F2 review): an alert answer whose reader scan (20,000 rows) stops short of the floor is cut and backfilled from the scan's oldest row (`web_sdb_alerts_upto()`); an F2 puller against an F1 peer retries without `next=1` (`pages_refused`), so a fleet upgrades a host at a time; the shared list's verdicts in one pass per table; the budget checked between its lookups.

## 2026-11-11 — device risk: anonymity counts once, own devices exempt (#191)

`device_risk_score()` put 97% of a field sensor's devices in HIGH,
because four near-collinear anonymity signals (randomised MAC, unknown
vendor, no hostname, probe-only) summed to three. They are now one point
between them, so anonymity stops at MED and HIGH takes an evidence
signal (a cleartext credential or an alert naming the device's IP), CRIT
both. Bit 64 (`SELF`) marks the sensor's own interfaces and rostered
devices, which record no anonymity signal. `00:c0:ca` resolves to Alfa Network.
slothweb scores from `risk_signals` in every scope and no longer reads
the stored `risk_level`, so rows stored under the old sums read at the
new level. The replay golden file's three probe-only device rows move
from HIGH to MED. `docs/views/devices.md`, [[posture-report]], [[capture-scope]],
[[slothweb]].

## 2026-11-11 — the "self" tag is the sensor's own interfaces only (#183)

`PM_FORGE`, `RECURRING_TRANSIT` and `BLOCKACK_ATTACK` tag a finding
"self" and demote it one step only for an address on the self roster,
no longer for a `--known-mac` device, which was being described as the
sensor's own radio. `ATTACK_PATH` has no self tag yet: the sensor keeps
no record of its own IP addresses. [[alerts]].

That left a rostered device passing repeatedly at full WARN. Owner
ruling 2a: `RECURRING_TRANSIT` demotes a `--known-mac` device one step
and tags it "rostered device", in its own words; "self" wins for an
address on both rosters, and the key is unchanged. `PM_FORGE` and
`BLOCKACK_ATTACK` are not softened by the roster: the station they
name may be the one under attack.

## 2026-11-11 — `EVIL_TWIN`: one device's own radios are not a pair (#188)

Every CRIT row on a field sensor over six days was the 2.4 and 5 GHz
radios of one box. A pair whose BSSIDs differ in at most two bytes, on
different bands, first heard within 10 s of each other is one device.
A locally administered BSSID has no OUI to compare, vendor-IE hashes are
compared within a band only, a steer from a sibling address is not a
hard signal, and a soft-signal CRIT needs 50% confidence. A rogue on a
locally administered address, which that left at WARN and 35%, reaches
CRIT again through a late arrival (owner ruling 3b): `+late-arrival`,
+20, when the later half was first heard 120 s or more
(`twin.late_arrival_s`) after the earlier one, the earlier one has been
heard since, and the sensor has been at rest that long. It only
corroborates other evidence, and only on a pair with a locally
administered half: two globally administered addresses are scored on
their OUIs as before (a same-vendor or OUI-only pair 20%, a two-vendor
pair with a vendor-IE mismatch 55%).
An AP that drops out and returns is not a late arrival: the beacon
table remembers the BSSID/SSID pairs it has dropped (4096, for the
session) and only a name new on its address counts, which also
replaces the full-table guard. Limits: once that memory overflows, an
entry it does not know is not counted until it reaches back a day; and
a transmitter can announce the name it will copy ahead of time and be
a return. The deauth-then-twin chain (`twin-chain:`) takes its pair from
the same scorer (owner ruling 4a): a flood against one radio of a
dual-band device no longer names and taints the other, a locally
administered half is admitted on evidence and not on its first three
bytes, and two inventory-approved radios are not each other's rogue.
Limit: a copy on a locally administered address with no evidence of its
own is not named under a flood. [[alerts]], [[evil-twin-reproducer]],
[[action-frames]], [[cli-reference]]; `docs/views/twins.md`.

## 2026-11-11 — `EVIL_TWIN_PROXIMITY` needs a twin (#189)

The rule fired on any BSSID with a 15 dBm swing in 60 s; 254 of 300
firing BSSIDs had no same-SSID twin. It now fires only for half of a
candidate pair, with the window's minimum above -92 dBm, and not while
a GNSS fix in the last 60 s shows the sensor moving. [[alerts]],
`docs/views/twins.md`.

## 2026-11-11 — posture report while running, one record per session (#190)

`--report-interval SECS` writes `report.live.*` beside the report path;
`--report-history` keeps `report.<UTC session start>.*` at exit so a
restart no longer replaces the last session's record. A killed session's
live file is set aside as `.unclean`. `SIGUSR1` forces a live write and
is blocked in the worker threads. Nothing prunes the per-session files.
[[posture-report]], [[cli-reference]], [[deployment]], [[retention]].

## 2026-11-11 — slothweb: the presence strip coloured by the sun at the sensor

Owner ruling ("color the 24 hour presence based on night sunrise day
sunset"): a present cell of G5 takes `--sun-night`, `--sun-rise`,
`--sun-day` or `--sun-set` by the sun's elevation at the sensor's own
position (`/api/gnss`: the fix, else `loc`), computed on the page by
`web/ui/sun.js`; no position or a cell over an hour keeps the one ink,
and says so. G5's ruler is drawn in the three tables' headers with the
phases as a band. R1 gains its second exception, for G5 only
(`docs/web-visual-spec.md`, `web/README.md`). [[slothweb]].

## 2026-11-11 — every key of a metric on the Activity graph, a colour a key

Owner request ("make the activity page able to show all the keys on the graph with color coding") and ruling: R1's one ink is set aside for this one graph mode (recorded at the head of `docs/web-visual-spec.md` and under R1 in `web/README.md`). The Activity graph drew one key over its band, the others only as small multiples. A `keys: one` / `keys: all` button (kept as `act.allkeys`, one key the default) now draws every key the key picker holds as its own line on one shared y-scale, each in the key's hash colour (`ipColorIndex()`, the colour the key already has as an address or a device swatch). A ranked, numbered legend lists every key with its latest value, largest first; the top five lines carry rank and key at their end; hover, focus or a pick draws one line last in colour and the rest in `--rule`; the band is drawn only for a picked key; a device's entry opens its drawer; a presence metric is stacked strips. Data: the new `/api/series/all` (`web/src/web_allkeys.c`), each key merged into at most 480 cells, keys in byte order, at most 32 to an answer, the 256-key cap said as `listed` of `total` and in the caption as "256 of 300 keys". `web/ui/allkeys.js`, `web/tests/test_allkeys.c`. [[slothweb]].

## 2026-11-11 — satellites coloured by constellation; the emitter report in two columns

Two owner requests on slothweb. The GNSS tab colours each satellite by its constellation, one key-palette colour per `gnssid`, in the sky plot, its trails, both tables' GNSS column and a key under the sky; C/N0 keeps its heat in the signal cells. The emitter report's sections show two columns, the field and what was observed; where a value came from is its tooltip. [[gnss]], [[slothweb]].

## 2026-11-11 — slothweb: triage notes on anomalies and links between findings

Owner request. An anomaly is triaged through the alert's own rows, routes, states and guards (`POST /api/frrs/triage` takes an anomaly id, `tid` in `/api/anomalies`: "a" + FNV-1a 64 of rule, metric and key; the finding, every episode of it, as an alert's is every incident of its key; each row records its episode and a state from an earlier episode is answered as carried; `anom_subject` keeps the descriptor so a note outlives the engine's 24 h and a hash collision is refused). Operator links from an anomaly to an alert, another anomaly or a device (`relation`, `POST /api/frrs/relate`, `GET /api/frrs/related`), read from both ends, a gone end "no longer held". Candidates on the same MAC or address within 600 s offered, never stored ("possibly related, not established"). slothweb.db v8 (additive; v7 to v8 migration and its failure tested). Evidence bundle: `alert.related`, `device.related`. UI: `web/ui/notes.js` (`SlothNotes`), four hooks in app.js. Tests: `web/tests/test_notes.c`, `test_store.c`. [[slothweb]].

## 2026-11-11 — slothweb: every signal graphic is an S-meter on its band's scale

Owner rulings. Every signal graphic on the page is a receiver's S-meter bar (G2's range sparkline replaced; `glyph.g2()` kept, no caller). 6 dB per S-unit on the scale of the band heard on, from one table (S9 = -47 dBm at 2.4 GHz, -54 at 5 GHz, -56 at 6 GHz: the free-space path-loss offset against 2442 MHz), which amends the visual spec's R3; the S reading beside the dBm, stepped in tens past S9; two peak-hold ticks for the window's least and greatest; the face and every band's S9 said once per table; "band unknown: 2.4 GHz scale" where a row names no band. The GNSS and ADS-B signal cells take the same face on dB-Hz and dBFS with no S-units, and the GNSS trail column is gone. The `rf` member gains `radio`. [[slothweb]].

## 2026-11-11 — slothweb: the presence ruler and its words in the sensor's time zone

Owner ruling on the sun-phase strip: G5's ruler ticks its midnights in the sensor's zone, not the viewer's clock, so the ticks and the sun band agree, and the words' sunrise and sunset times are in the same zone and name it (`sensor time (slothweb's host), UTC-7`); every other time on the page stays the viewer's. The zone is `utc_offset_s`, which `/api/devices` and `/api/history/devices` now report (slothweb's host's offset, taken as the sensor's; a copied sloth.db read elsewhere shows that machine's). One offset, the window's end's, serves the ruler: a range over a day says so. No offset from the server: the viewer's clock, named as that. [[slothweb]].

## 2026-11-11 — keys: all walks every key, not the key picker's 256

Owner rulings on the first build: "lift the cap", dimmed lines "a little more visible", the hour tier kept for 30 d. `/api/series/all` now answers the union of the rollup's keys and the keys the store holds a bucket of in the window (`web_store_keys_after()`, a seek a series), 128 to an answer and fewer when it is full or has run 100 ms, `total` on the first. The page draws what has arrived under `loading N of M keys`, drops the read on a metric, scope, window or mode change and stops it when the view is left; the graph holds 8,192 keys and a read stops at 60 s, either said in the caption as `N of M keys`. Past 256 keys the 256 largest are lines and the rest the range they span in each cell; the legend keeps 200 entries in the page under a filter box. Unfocused lines are `--faint`, not `--rule`. The key picker keeps its 256. [[slothweb]].

## 2026-11-11 — slothweb: the hour-of-week grid always drawn, provisional cells marked

Owner ruling ("it always only has one tile highlighted"). All 168 cells of G4 are always drawn; an all-warming grid is 168 `--rule` tiles under the now outline, not the outline alone. A warming cell with a sample (1 <= n < 3) is provisional: a `--tui-dim` bar on its tile, 1 px for 0 so far, a quarter, a half or three quarters by thirds of the provisional scale (0 to 1 for shares, 0 to the largest sampled mean otherwise), never a heat token and never the whole tile. A never-sampled cell is the bare tile; no baseline is R5's dash and `no data`. The caption names the scale and counts fed, provisional and not yet observed cells. R8, F3 and G4 amended in `docs/web-visual-spec.md` and `web/README.md`; [[slothweb]] also records what a restart costs the baseline (the start hour always, the stop hour too when it is an earlier one).

## 2026-11-11 — slothweb: an SSID's detail, vendor research at the drawer's foot, the Probes tab

Three owner requests. (1) Every SSID on the page is selectable and opens an SSID detail drawer from the new read-only `/api/wifi/ssid?ssid=` (base64url of the octets, compared with `=`): BSSIDs now and once, associated and probing stations, 24 h presence, KARMA and twin findings, alerts by BSSID or the SSID's key component with a work-bounded walk; `web/src/web_ssidview.c`, `web/ui/ssid.js`. (2) The device drawer's vendor research moved to the drawer's foot (`#dr-vendor`); Lookup unchanged. (3) New Probes tab from `/api/probes/clients|ssids|shared|groups` over sloth.db only (no store): stations heard probing and what sloth ties each to, networks searched for, an inverse-frequency similarity (`w = ln(N/df)`, at least `min` shared uncommon names) and groups; `web/src/web_probes.c`, `web/ui/probes.js`. [[slothweb]], [[capture-scope]].

## 2026-11-11 — host status, every source and the attached receivers; slothweb's Sensor health page

Owner request: list every radio, SDR and GPS in sensor health, add voltage, temperatures and CPU, and graph status and trends. The sensor writes four new record types once a minute (JSONL 1.1.0, `src/sys_status.c`): `sys_status`, `sys_sensor`, `source_status` (all seven sources, a source the command line did not enable as `not_configured`) and `receiver_hw` (USB devices matched against a table of receiver IDs from usb.ids, wireless interfaces, Bluetooth controllers). Everything is the text of a regular file under /proc or /sys through two new platform ops; no ioctl, no device node, no helper; a missing reading is absent, never zero; USB serial numbers are not read; a source is tied to a receiver only where sysfs ties them. A batch also goes out at once when a held band gets worse, never for a recovery. A replay reports no host. slothweb keeps the newest batch (`/api/sys`), shows the sources and receivers as tables, the host as tiles, and trends as G1 and G5 with a window of 1 h to 30 d and a trend word by a stated rule; eight metrics in the existing tiers, the keyed four in a new `sys` class, no store version change, none scored by the anomaly engine. [[jsonl-schema]], [[slothweb]], [[deployment]].

## 2026-11-11 — slothweb: anomaly triage follow-up, and its store step resequenced

Owner rulings: a triaged-out state carried from an earlier episode dims the card at once, the "earlier episode" mark kept on it (a carried incident never dims); an alert may be linked to a device with no anomaly in it (alert to alert and device to device stay refused); a BLE advertiser is a link kind, named by address and address type as the TACDB names one, "no longer held" once the ledger has let it go, the anonymous type refused, no name stored; the Anomalies view's table form carries the triage chip and panel. The fleet (#192) reached main first with slothweb.db v8, so `anom_subject` and `relation` are v9, migrated from a v8 file with the fleet's rows untouched. `web_frrs_verdicts()` reads alerts' triage rows only, so an anomaly's decision neither travels in the fleet export nor takes its limit. [[slothweb]].

## 2026-11-11 — plain notes on devices and the rest; slothweb-mcp and the agent's write path

**Source**: owner request 2026-11-11 ("an openclaw agent will need to read the data thru an mcp and add notes to anomalies, devices, and other observations and devices").

Slice 1: plain notes (`web/src/web_notes.c`, `web/ui/subnotes.js`) on six kinds of subject (device, BLE advertiser, SSID by its octets, GNSS satellite, aircraft, APRS station), append-only with retraction as a row, only retracted notes folding at the caps (64 a subject, 20,000); `GET /api/frrs/notes`, `GET /api/frrs/notes/marks`, `POST /api/frrs/note`; `/api/glossary`; slothweb.db v10 (`note`, `relation.via`) with its migration from v9, its failure case and the chain from v7; `via` gains `agent`; the bundle's `device.notes` and `ble.notes`.

Slice 2: `slothweb-mcp` (`web/mcp/`, `make web-mcp`), an MCP server over slothweb's HTTP API on loopback, 22 read tools and 5 write tools; `slothweb --web-agent-secret PATH` and the `X-Slothweb-Agent` header (`web/src/web_agent.c`): a write proving the run's secret, from loopback with no Origin, is recorded `via: agent`; one without the header can never be; a wrong secret is 403. New page [[slothweb-mcp]]; [[slothweb]], [[cli-reference]].

## 2026-11-11 — KARMA_PROBE_FORGE (#187 S2); PMKID_HARVEST and HANDSHAKE_HARVEST (#172)

**Source**: #187 and #172, integration round 2026-11-11.

#187: `KARMA_PROBE_FORGE` (T1557, WARN/CRIT) for a BSSID answering stations' directed probe requests for SSIDs it never beaconed, the classic KARMA radio that `KARMA_AP`'s beacon fan-out cannot see. `src/karma_detect.c` records answers paired to their requests; the `[y]` view gains an FR column; knobs `karma.forge_ssids` and `karma.forge_window_s`. Sources: Dai Zovi & Macaulay 2005, airbase-ng. S3 (probe-response latency) not built: no primary source. `karma.ssid_thresh` is now bounded by `MAX_AP_SSID_HISTORY` (8), since a larger value could never be reached and switched `KARMA_AP` off silently.

#172: `PMKID_HARVEST` and `HANDSHAKE_HARVEST` (T1040), from `src/harvest_track.c`, which joins association requests, EAPOL-Key messages and deauthentications. Five `harvest.*` knobs, all heuristic. Sources: Steube 2018, the hcxdumptool README, and §12.7 as the collector cites it. Tests use hand-built frames, not pcap fixtures. [[alerts]], [[alert-remediation]].

## 2026-11-11 — own-state alerts, the beacon memory on sys_status, designated networks (JSONL 1.2.0)

**Source**: owner requests 2026-11-11.

`SENSOR_UNDERVOLT` (WARN) and `SENSOR_SOURCE_DOWN` (WARN; CRIT for the monitor radio and the IP capture), own-state kinds read off `sys_status` (`src/alerts/rules_sensor.c`), held across flaps and resolved with the new `alert.resolve` reason `recovered` after 120 s clear. `sys_status` gains `beacon_recall_*`, the state of the memory behind EVIL_TWIN's late-arrival signal; slothweb's Sensor health says whether that signal is on or quiet. A new change-only `ownership` record carries the `--my-ssid` and `--my-bssid` rosters and the known-device roster's count (not its MACs); slothweb (`web/src/web_own.c`) marks designated networks "yours" in the SSID drawer, Probes and the WiFi AP table. [[jsonl-schema]], [[slothweb]].

## 2026-11-11 — slothweb: the agent secret by group, agents retract agents' notes, restarts inside an hour

**Source**: owner request 2026-11-11 (the OpenClaw agent on the same machine).

`--web-agent-group NAME` writes the agent secret `0640` in a group holding slothweb's user and the operator, so `slothweb-mcp` needs no sudo; `slothweb.service` gains `RuntimeDirectory=slothweb` and gives `fchown` back to its filter. An agent may retract only notes written `via: agent` (`403 not_agent_note`); the page may retract any. slothweb.db v11 `anom_cover` keeps each run's observed minutes, so an hour split by a restart is judged on all runs' minutes and fed from the minute tier; a kill loses only the minute in progress. [[slothweb-mcp]], [[slothweb]], [[deployment]].
- 2026-11-11 — [[fleet]] (#192 I5): locating an emitter two or more of the owner's sites hear, from each site's RSSI by sloth's own model (`src/rf_model.h`, now a leaf both sloth and slothweb link; ITU-R P.1238-10), with a one-sigma band, receivers calibrated by another site's own radio (`own=1`, the header's `own_macs`, bounded +/-20 dB, 2.4 GHz Wi-Fi only), readings paired within 120 s on skew-corrected clocks; two sites give the range circles' crossings and the nearer site by dB, three a least-squares fix; `/api/fleet/locate`, the overview's `calibration`, the map's located emitters and metre scale. A stored 0 dBm is no reading, and an ARP-only device takes its probe reading. Updated [[slothweb]], `web/README.md` and `research/papers/rssi-distance-estimation.md` ("Two or more sensors").

## 2026-11-11 — slothweb-mcp `--from-loopback`

A slothweb bound to the host's Tailscale address (`--web-bind
100.x.y.z:8770`) listens on nothing at `127.0.0.1`, and a connection to
the bound address comes from that address, so `slothweb-mcp` could not
write to it. `--from-loopback` binds `127.0.0.1` (or `::1`) as the
source before connecting, as `curl --interface 127.0.0.1` does; slothweb
sees a loopback peer and takes the agent secret by its existing rules.
A loopback source reaches this host only, so it needs no
`--allow-remote`. [[slothweb-mcp]] section 7 adds the setup for an agent
on another machine, through `ssh -T`. [[cli-reference]].
- 2026-11-11 — [[fleet]] (#192 I6): GNSS regional or local. The export's `gnss=1` (the newest fix and the tracked median C/N0 on the `gnss` line; `gnss_event` lines, the four GNSS keys' `alert_incidents` of the week); the pull samples each receiver (coverage spans and a week's reference position kept in slothweb.db `meta`, no schema step); each GNSS incident and each JAM_IND / CN0_DROP the samples show classified regional (same class at a site within `--peer-gnss-region-km` within 120 s), local (covered sites silent) or undetermined (none covered); the baseline between static sites against 3 x (eph + eph) with the site past its own bound named; a clock step at one site named to it, the skew beside it; `/api/fleet/gnss`, the overview's `gnss`, the Fleet tab's GNSS panel. The window and the region are choices with no source, said so in the page and the route's `basis`.
- 2026-11-11 — [[fleet]] (the merged views, owner request "combine data from all sloth hosts in the web ui make non local devices and data show in a grey state"): `/api/devices`, `/api/wifi/aps` and `/api/ble` carry the peers' rows (`web/src/web_fleetview.c`): a local row another host reported gains `sites`, a key only a peer reported follows the local rows on the page that ends the list as `"remote": true` with `site` and only what `peer_sightings` holds, at most 100, in the route's own sort, never a key this site holds; `/api/device/{mac}` and `/api/ble/{addr}` answer for a peer-only address with each host's row and `note` naming the hosts that saw it; `fleet=0` is the route's own answer byte for byte, nothing merged without a `--peer` or outside Hybrid; the page draws remote rows grey with the host's name, a `+name` on shared local rows, and a per-view "This site / All sites" choice (`fleet.devices`, `fleet.aps`, `fleet.ble`). Display only: no risk, alert, anomaly, baseline, series, triage, tile count or export reads them. No schema change.
- 2026-11-11 — [[fleet]] (the merged views, the Probes tab): `/api/probes/clients` and `/api/probes/ssids` carry the peers' `probe` rows in the route's window (`web/src/web_fleetview.c`): a station with no `probe_clients` or `pnl_clients` row here is a remote row with its MAC, the SSIDs the peers heard it ask for and the times, every sloth.db-only member `null` or absent; an SSID no `pnl_ssids` row names is a remote row with its counts `null`; a local station or SSID a peer also heard gains `sites`, one a peer; `/api/device/{mac}`'s `fleet` gains `probe_rows`; `fleet=0` is the route's own answer byte for byte; `/api/probes/shared` and `/api/probes/groups` never merge (the similarity is this site's). The page: grey rows with the host's name, `+name`, "This site / All sites" kept as `fleet.probes`, a grey station opening its drawer, a grey network listing its hosts. No schema change.
- 2026-11-11 — [[fleet]] (#192 I7): aircraft across the sites. The export's `adsb=1` (an `adsb_rx` line: the decoder's state and messages/s and its demonstrated coverage, the farthest airborne position per 30-degree sector over 24 h from the site's own position; `aircraft` lines for sloth.db's `adsb_aircraft` rows changed within 6 h, the current visit's newest position, each held to the importer's checks); stored as peer_sightings kinds `aircraft` and `adsb` (two days, 3,000 rows a peer) and `meta` `fleet.adsb.<peer>`, no schema step; an I6 export refuses `adsb=1` and the puller falls back for the hour. `/api/fleet/aircraft` classifies each aircraft confirmed (two receivers at overlapping times), unconfirmed (inside another receiver's demonstrated sector and 4/3-earth horizon while it answered, was not cut and heard others, yet never heard it), out of that receiver's coverage, or undetermined with its reason (`single_receiver` today), and flags two receivers' positions further apart than the aircraft could fly; the overview's `aircraft`; the Fleet tab's aircraft panel with a polar coverage plot per receiver. Basis `research/adsb/multi-receiver-verification.md` (new: Strohmeier, Lenders and Martinovic's survey, section V-F, and the radio horizon); the thresholds are choices, said so. Updated [[adsb]], [[research-corpus]] and `web/README.md`.
- 2026-11-11 — [[fleet]] (#192 I7 review): the aircraft cross-check's paths to a false `unconfirmed` closed. An export whose aircraft read never ran (no `sloth.db`, budget spent, body full) now says `truncated_aircraft`, not an empty complete list; a peer read at its 3,000-row cap, or a comparison out of room, reads as a cut answer. A sector's reach is the median of its hourly farthest position, so one bad decode or a ducting evening cannot stretch it; the horizon credits no antenna height and needs the receiver's own altitude (`no_site_altitude` otherwise). A position's time is bounded by `pos_prev` (sloth rewrites a held position each heartbeat), which widens the window, asks the second receiver to be hearing others at both ends of it, and widens the mobility allowance instead of flagging a stale position as a jump. The research document's horizon is now the stated 4/3-earth derivation, its survey quotations re-checked against the PDF.
- 2026-11-12 — [[fleet]] (the merged views, the ADS-B tab): `/api/adsb` and `/api/adsb/seen` carry the peers' `aircraft` rows (#192 I7's, `web/src/web_fleetview.c`): an address neither the panel's table nor (for the inventory) `sloth.db`'s `adsb_aircraft` holds is a remote row with what the peer's line held (address, callsign, squawk, category, emergency, on-ground, its newest altitude as `alt`, speed, track, position, RSSI, messages, the times), the decoder's state, rates, alert and track absent; the table takes only a peer's aircraft from the last 660 s plus a pull interval, the inventory those in its `days` window and its `q`; a local aircraft a peer also heard gains `sites`. `/api/adsb/aircraft` gains `fleet` naming the hosts and each one's row, `remote` when this site holds nothing of it. `fleet=0` is each route's own answer byte for byte. The page: grey rows with the host's name, `+name`, "This site / All sites" kept as `fleet.adsb`, a peer's aircraft on the plot as a grey ring at its last position labelled with its host and no track; the Radar dome asks `fleet=0`. I7's cross-check untouched; no schema change.
- 2026-11-11 — [[fleet]] (#192 I2, I3, I4, I8): identity across the sites. slothweb's `--my-ssid` and `--my-bssid` (this site's own networks, which sloth.db and the stream do not carry); the export's `ident=1` (`own_net` lines, replaced at each answer that counts them; on ap lines `ie_fp`, `vie_fp`, `wps_manuf`, `wps_model`, `wps_num` from the FRRS ledger and `attacks`, `attack_first`, `attack_last` from the `EVIL_TWIN` and `KARMA_AP` keys naming the BSSID at a field, read by `web_sdb_ap_attacks()`); peer_sightings kind `own_net` and meta `fleet.ident.<peer>`, no schema step; `/api/fleet/findings` (I2 probing for another site's own SSID, randomised MACs left out, known clients exonerated; I3 a site's own BSSID or SSID heard beyond its reach and one BSSID at two places at once; I4 one fingerprint with an attack alert at two sites, in order; I8 known against incident, peer verdicts shown and never applied); each check that needs distance judged against an AP's P.1238 reach to the site's weakest AP signal less 20 dB, so the owner's two sites, 16.8 m apart, read `co_located`; the overview's `findings` and the Fleet tab's identity panel.
- 2026-11-12 — [[alerts]] (#197): `ATTACK_PATH` judges HTTP requests only. A paired response carries its request's host and path (`http_log_pair_response()`) with `src` = the server, and the rule fired it as a second CRIT `path:<server>:<label>`, the victim named as its own attacker with `match_ip` (so the per-alert pcap and `ALERT_TAGGED`) pointed at it; `rule_attack_path()` now skips `is_response` rows. `ATTACK_TOOL_UA` gains the same guard (a response keeps no User-Agent today, so no record changes). The ring's other readers checked: the captive-portal check reads responses by design, the HTTP view and the JSONL `http` record show both halves as observations, slothweb's `WM_HTTP_REQUESTS` already skips rows with `status`. Updated `alert-assessments/ATTACK_PATH.md` (and the `rule_file` lines of every `rules_wired.c` assessment after it, shifted by the change).

## 2026-11-12 — `GNSS_TIME_JUMP`: a lateness that varies (#182)

No rule change. The 2026-11-09 late-read guard sums, from the anchor,
each pair's host gap past the receiver's on the pairs where the
receiver kept its interval, so the sum is the read's lateness however
it got there; the tests had only a steady 1.5 s. New:
`test_time_jump_varying_reader_lag_does_not_fire` (a lateness wandering
0.8..2.2 s with jumps of 1.3 s, and one jittering 1.4..1.6 s, judged
at once and read by read; all four runs red with the guard removed) and
`test_time_jump_step_after_varying_lag_fires` (a 5 s step at the
ordinary cadence once the wander clears; red with every fix skipped).
A pseudo-random sweep of 3,000 runs, lateness 0..3 s, fired nothing;
it is not kept. Item 1 (judge the step on gpsd's `TOFF`) still waits on
the owner's ruling on `?WATCH={"pps":true}`; no newer reference-host
figures in `noise_verdict`, the host's sloth.db not read. Updated
[[gnss]], `alert-assessments/GNSS_TIME_JUMP.md`.
- 2026-11-12 — slothweb page header shows the host name (`/api/health` gains `hostname`) in place of the "M6" milestone label.

## 2026-11-12 — EVIL_TWIN: two devices meant to be there; EVIL_TWIN_PROXIMITY on the accused half (#188, #189)

**Source**: issues #188 and #189 (field sensor, 2026-11-04 to 2026-11-10).

The last two benign CRIT shapes of #188 are WARN: a carrier SSID every subscriber's gateway broadcasts (`carrier_ssid`, -35 context, `+carrier SSID`; exact names) and a pair with a barely heard half (`faint`: strongest reading at or under -92 dBm, or fewer than the new knob `twin.crit_min_beacons` (5) beacons; `+faint`, gates a soft CRIT and moves no weight). Hard signals are untouched. `EVIL_TWIN_PROXIMITY` on an attributed pair now reports only the accused half (#189's "preferably the accused half"); an unattributed pair still reports either. [[alerts]], [[cli-reference]], `alert-assessments/EVIL_TWIN.md`, `alert-assessments/EVIL_TWIN_PROXIMITY.md`.
- 2026-11-12 — [[slothweb]], [[slothweb-mcp]] (#198): many alerts triaged as one. `POST /api/frrs/triage/bulk` (one state on up to 100 ids at one token, each id written as `/api/frrs/triage` writes it, each one's outcome reported); incidents (`POST /api/frrs/incident` add/member/close, `GET /api/frrs/incidents`): a decided state over alerts by id and standing filters (type, address, first_seen window) that auto-join new alerts until the close, a member reading the incident's state unless its own decision is at or after the incident's; `/api/alerts`'s `incident=`; slothweb.db v12 (`incident`, `incident_member`) with its migration; the Alerts page's incidents panel, selection and bulk verdict (`web/ui/incident.js`); five slothweb-mcp tools, an agent closing only an agent's incident. Updated `web/README.md` and `docs/web-frrs-spec.md` §3.7, §5.2.
- 2026-11-12 — [[slothweb]] (owner request "when multiple sloths exist on the network use that for better location in the radar view"): the Radar tab's fleet areas. With a `--peer`, `/api/fleet/locate` for `wifi`, `ap` and `ble` every 30 s, each located emitter drawn as a light translucent `--data` area on the dome's ground through its own log projection: a least-squares fix's disc, else where every site's one-sigma band overlaps, else a fainter wash over the nearer site's side when `nearest` is outside its sigma, else nothing; the alpha shared out over the areas so overlaps read darker, under every mark; peer sites as hollow squares; hover or tap for the key, form and band and a side panel; a device dot and its area linked; the **fleet areas** button, `radar.fleet` kept only when off, hidden with no peer; nothing fetched under Local. No route and no schema change. Updated [[fleet]] and `web/README.md`.
- 2026-11-12 — [[slothweb]] Radar fleet areas, review: the nearer-side wash reaches past its site's disc (sites more than twice the band plus 20 m apart drew nothing); an overlap's label sits inside it; a tap takes an area only with nothing picked, so tapping off the marks still clears; `/api/fleet/locate` fetched only with a peer in `/api/health` and the button on; stacked alpha capped at a third of `--data`; "may be within" in place of "fix" on the label.
- 2026-11-12 — [[posture-report]] (#190, the rest): `--report-interval` and `SIGUSR1` now also keep `snapshot.live.txt` beside `--snapshot-out` (hidden `.tmp`, `fsync`, rename; `# session<TAB>running`; removed when the shutdown snapshot is written), so the AP inventory is current on a long-running sensor while `snapshot.txt`, which the shipped unit also reads as `--baseline-in`, still moves only at a clean stop. `--report-interval` with only `--snapshot-out` is accepted. New knob `report.retain_days` (90, `0..3650`, 0 = forever) deletes per-session records and `.unclean` files at start and shutdown, only with `--report-interval` or `--report-history`. A TSan test drives a beacon writer thread against forced live writes. The posture page's Cadence section, which still said "written once at exit", now lists every file. [[cli-reference]], [[deployment]].

## 2026-11-12 — the self roster takes what the iface rows do not carry (#183)

The self roster was one address per `/proc/net/dev` row, capped at 32.
A new platform op, `get_self_macs` (Linux: `src/platform/linux_self.c`),
adds every netdev's `IFLA_ADDRESS` and `IFLA_PERM_ADDRESS` from an
rtnetlink dump, each Wi-Fi phy's sysfs `macaddress` and `addresses`
pool, and every wireless device in nl80211's interface dump, which is
the only source for a device with no netdev (a P2P device probing from
its locally administered address). Asked on the first tick, on any
change to the interface set, and every 30 s. The roster grows from 64
to 128 and, when full, drops the least recently confirmed address
instead of refusing the newest. Per-scan random addresses belong to no
interface and stay uncovered. BSD, Windows and the stub have no source
beyond their rows. [[alerts]], [[cli-reference]],
`alert-assessments/MY_NETWORK_RECON.md`, [[alert-remediation]].
- 2026-11-12 — [[jsonl-schema]], [[slothweb]], [[alerts]] (#187, #172 remainder): `jsonl_version` 1.3.0, a MINOR bump for three added record types, `karma_suspect`, `harvest_station` and `harvest_chain` (`src/jsonl.c` `jsonl_emit_lures()`): the tables `KARMA_AP` / `KARMA_PROBE_FORGE` and `PMKID_HARVEST` / `HANDSHAKE_HARVEST` read, one change-only record per row, a `gone` record when a row leaves its table, counts only. slothweb keeps them (`web/src/web_lure.c`), answers `/api/lures` and shows the WiFi view's "lures and key harvesting" card (`web/ui/lure.js`). Its detail audit now lists `PMKID_HARVEST`, `HANDSHAKE_HARVEST`, `SENSOR_UNDERVOLT` and `SENSOR_SOURCE_DOWN` (`rules_sensor.c` binds each field to a plain variable; no detail text changed). Updated the four kinds' assessments and `web/README.md`; `tests/replay/golden.jsonl` moves only in `sensor_health`'s `jsonl_version`.
- 2026-11-12 — [[ble]] (#156 item 1, follow-up): two more tests pin `watch_findings()`'s per-group drop count past the group cap (`tests/test_ble_rules.c`). A group is (sensor, category), so one category on two sensors is two drops; a stale row of a group does not stand in for the group, so its first recent row past the cap is counted. Each was seen red under its mutation (the `seen` scan without the `sensor_iface` comparison, and without the recency test); both clauses had been unpinned. No behaviour change, no wiki page text changed. Item 2 (`--ble-rotation-hints`) is unchanged; item 3, the 802.11 crosswalk, still waits on #151's captures.
- 2026-11-12 — [[attack-hardware-fingerprints]] (#151, the parts buildable from public sources): `src/attack_hw.c`. (1) The known-stack IE-order table: matcher pinning hash and count, collision reported as ambiguous, a validator refusing any row without a capture SHA-256 or with an `UNVERIFIED` evidence string; ships with **no rows**, because none of the seven wanted stacks has a citable source for its element order. (2) The Pineapple setup-AP pairing: a `KARMA_AP` BSSID plus a different live BSSID beaconing exactly `Pineapple_` and four hex digits, the setup SSID Hak5's Mark VII docs state (`research/tools/wifi-pineapple-mk7.md`); adjacent MACs, shared order hash, channel and timing are not documented, so not used. (3) The verdict layer: `tool`/`stack`/`pair`/`oui` into `none` / `suspected-<device>` / `corroborated-<device>`, corroborated needing two classes with one capture-backed (unreachable today). On the `KARMA_AP` detail and as `hw_verdict` / `hw_signals` (`jsonl_version` 1.4.0); never moves severity or confidence. `rules_twin.c` gains a four-line hook in `rule_karma_ap()`; the assessment anchors after it moved by 3-4 lines. `tests/replay/golden.jsonl` moves only in `sensor_health`'s `jsonl_version`. Updated [[jsonl-schema]], [[tool-fingerprints]], `alert-assessments/KARMA_AP.md`, `docs/views/alerts.md`.
- 2026-11-12 — TUI forms of the glyph set (#195, R12 of `docs/web-visual-spec.md`): `src/tui_glyph.c` holds the pure cell forms. The Devices Enter detail draws G2's S-meter (`███████▁▁ ▁▁  S7  -61 dBm`, on the band's scale, the window's range in words) and G4's 7 by 24 hour-of-week grid (`▪` at four heat levels; `src/dev_how.c` counts this run's watched and present hours, empty after a restart). The Channel view's activity bar is now G3's horizon strip of control frames a minute over 24 minutes, each row on its own scale (`▄` to half, `█` above), and the table is cut at the edge instead of wrapping. The Alerts view opens with G7's begun rug, one lane per severity over the last hour. The Twins view draws G8's chain lanes (deauth, twin, assoc, karma) for the selected pair, keys matched at their BSSID fields. Updated `docs/views/devices.md`, `channel.md`, `alerts.md`, `twins.md`.
- 2026-11-12 — [[slothweb]] (#195, the V-slices' smaller leftovers): F4, a tile's explanatory prose is its hover note (the tile's `title`) and the line under its glyph a state or nothing; the Records panel's per-type G1 (`records.rate`, the busiest 4 of the first 8 types in the hour, `web/ui/facts.js`); G4's 56 by 28 form on the Lookup card (`glyph.g4()` gains `pad`); the probe-flood rug on the WiFi chains panel (`/api/alerts` by type name, a lane per severity, `SlothAir.floodRug()`); the Flows `counts` column as a G6 bar per number; `/api/wifi/chain` takes a BSSID with an EVIL_TWIN or KARMA_AP row and no deauth key as a candidate, the BSSIDs an alert names read first. Still left, with reasons in `docs/web-visual-spec.md` §10: History's per-severity ticks, the Flows matrix's TUI form, G2 on the managed card, a 6 GHz probe's band, the screenshots and §9's DOM walk. Updated `web/README.md`.
- 2026-11-12 — [[alerts]] (#197): `ATTACK_PATH` stops naming the victim as its own attacker. The HTTP observation ring carries both halves of a conversation, and `http_log_pair_response()` deliberately copies the request's `Host` and path onto the response, whose `src` is the server — so `rule_attack_path()`, which walked every row and keyed `path:<src>:<label>`, fired a second CRIT per malicious request keyed on the server and pointed `match_ip`, the `--pcap-dir` carve and the device's `ALERT_TAGGED` risk bit at it. It and `rule_attack_tool_ua()` now walk request rows only, through `http_entry_is_request()` in `src/http_log.h`, which is where the ring's request/response attribution contract is now written down. The `[h]` view, the JSONL writer and `cp_check_response()` want both halves (or only the response) by design and are unchanged; `docs/wiki/alert-assessments/ATTACK_PATH.md` had already described this duplicate and recommended exactly this fix on 2026-11-03. Still open: escalating the severity on the paired response's status, and showing that status on the request's row.
- 2026-11-12 — [[fleet]] #196 known limits: the backfill keeps a suspended segment's cursor and pages a new cut's gap first (a peer cut at every pull now reaches its oldest rows); the GNSS reference's re-anchoring recorded in meta `fleet.gnssref.<site>` and shown (`reference_moved_at`, `reference_moved_m`, the GNSS card's "re-anchored N m on <date>"); the skew measured at the request's middle in ms with its round trip (`rtt_ms`), `skew_moved` at 2 s plus half of it; the own-radio list re-read every 10 min with every `/sys/class/net` entry looked at; a peer's `own_net` rows expired a day after its last ident answer (`own_expired`); aircraft still have no backfill, the reason stated. No schema step, no export version change. Updated `web/README.md`.
- 2026-11-12 — [[fleet]] #196 known limits, review: the GNSS reference re-anchors only once the moved median has settled (two reference samples past the bound and within it of each other), so a re-siting is announced once at its whole distance rather than twice at half (the median of an even count stops halfway for a sample); the skew's wall-clock base no longer loses up to a second when the second turns between the caller's `time()` and the pull; a test for the merge past 4 suspended backfill segments; the aircraft no-backfill reason corrected on the cap (the first pull's six hours is about 260 at sensor B's rate). Updated `web/README.md`.
- 2026-11-12 — [[alerts]] (#194): `EVIL_TWIN`'s late arrival can no longer be switched off two ways. The beacon table's memory of dropped APs (`src/beacon_snoop.c`) keeps band, `enc` and vendor-IE hash, so a return as another radio is an arrival (announcing ahead on another band, security or IEs no longer works); and it does not remember entries first heard during a beacon flood (`beacon.flood_thresh` in `beacon.flood_window_s`; exempt for 60 s and 256 entries after the table was empty), so a flood no longer overflows it. Open: the same radio announced when the gap does not count; a flood kept under the threshold. #193 (the chain naming a locally administered copy with no evidence of its own) stays as it is under the owner ruling, pending field data. `alert-assessments/EVIL_TWIN.md`.
- 2026-11-12 — [[gnss]] #182 item 1 (owner ruling "182 yes"): sloth's one `?WATCH` line is now `?WATCH={"enable":true,"json":true,"pps":true}` (`GPSD_WATCH_LINE`, bytes pinned in `tests/test_gps.c`), so gpsd also sends `TOFF`; `src/gps.c` parses it (a malformed one is a parse error) into a TOFF ring on `gnss_hist_t`, and `GNSS_TIME_JUMP` judges a step on consecutive TOFFs (gpsd's real − clock, free of sloth's read latency), falling back to the read-time measure and its late-read guard, kept unchanged, where no TOFF was read within 3 s. TOFF is never paired with a fix (the second site's gpsd sent 7 TOFF to 14 TPV and no PPS in 5 s). The detail names the measure. No JSONL field, no sloth.db column. Updated the GNSS_TIME_JUMP assessment (and the four GNSS assessments' line citations), [[cli-reference]], [[location]], `docs/views/gnss.md`.
- 2026-11-12 — [[alerts]], [[attack-hardware-fingerprints]], [[jsonl-schema]] (#187, #151 owner decisions): `KARMA_PROBE_FORGE` is WARN while a radio only forges answers (two stations and a beacon fan-out no longer make it CRIT) and CRIT when a station is captured: sent a forged answer for a name, asked the BSSID to associate under it within the new `karma.forge_assoc_s` (60 s, 5..600), and granted (`karma_forge_captured()`, ` +captured <sta>`). Its detail's `fan_note` became `fan`, and slothweb's detail audit now lists the kind. `KARMA_AP` subtracts `KARMA_W_IE_VARIETY` = 15 confidence when its SSIDs carry two or more distinct, all-known IE fingerprints (`+IE variety`), and is CRIT on a `corroborated` hardware verdict; `suspected` stays context. The tool attribution's `low/med/high` maps onto the tiers as `suspected` at every field count, so the attribution drops the word (`[ESP32 Marauder? provisional]`) and the verdict states the tier once; `jsonl_version` 1.5.0 for `karma_suspect`'s `tool` value form; the replay golden regenerated for it.
- 2026-11-12 — [[fleet]], [ADR 0009](adr/0009-fleet-monitor-only.md) (owner hard rule): fleet sharing carries monitor data only and names its host. The export reads devices in the Monitor scope and withholds this host's local network whole (`web_fleet_local_build()`: the managed card's joined networks, every BSSID carrying their SSIDs, its station dump, every ARP MAC, `--my-ssid`/`--my-bssid`, its own radios, the roster), sends alerts and verdicts only of 64 allow-listed types (36 withheld, a new type withheld until classified) with no address, never `own_net` or `own_macs`, and adds `hostname` and `share_rule` to the header. The importer refuses the same from any peer (`refused_by_rule`) and a pre-rule peer's wifi/ap/probe rows; a one-time purge at start removes what an earlier build stored. I2 and I3 with a peer as the owner answer `no_own_networks_shared`. The rule is a hard rule in agents/AGENTS.md, CLAUDE.md and agents/converge.md. ADR 0008 left as written; 0009 supersedes its "What travels". Updated `web/README.md`, `docs/wiki/cli-reference.md`, the ADR index.
- 2026-11-12 — [[fleet]], [ADR 0009](adr/0009-fleet-monitor-only.md) revised to the owner's clarification ("yes anything that is thru monitor mode is game"; "upgrade together"): the rule is provenance, not subject. Share what sloth heard in monitor mode; never what it learned through the joined network or the wire. The joined network's APs and stations as heard over the air, probes for its SSIDs and a device the LAN also knows (its radio members only, read in the Monitor scope) now travel; `own_net` travels again under `ident=1`, so I2 and I3 with a peer as the owner run again (a peer that names none still answers `no_own_networks_shared`); `own_macs` names the monitor radios only, told from the managed card by `/sys/class/net/<if>/type` (801-803, an address no non-monitor interface shares; an unreadable type withheld); `MY_NETWORK_RECON` and `UNKNOWN_DEVICE` allow-listed (66 types, 34 withheld). Still withheld: ARP, DHCP, mDNS, flows, IPs, host names, the station dump, the managed card's scan and MAC, LAN and wired alert types, alert `ip`, verdicts on IPs, `DEV_RISK_SELF` rows, rows known only from the LAN. `share_rule` is `"monitor_only/2"` (importers take `"monitor_only"` too); the importer keeps `own_net` and an attested peer's `own_macs`; meta `fleet.rule.monitor_only.v2` resets every peer's clock and wifi/ap/alert/verdict backfill once so peers are asked again for what now travels, deleting nothing it allows. The local-network set (`web_fleet_local_build()`, `web_sdb_local_net()`, `web_sdb_keychk*()`) and its fail-closed cut are gone. The hard-rule sections of CLAUDE.md, agents/AGENTS.md and agents/converge.md restated. Updated `web/README.md`, `docs/wiki/cli-reference.md`.
- 2026-11-12 — [[attack-hardware-fingerprints]] (#187 S3): probe-response latency per BSSID, `src/probe_latency.c`, an observation with no cited threshold and in no verdict. Pairs a Probe Request with the Probe Response addressed back to its station inside one dwell (dwells numbered from the radiotap frequency, so a `--hop` retune voids the pair), first transmissions only, one answer per request per BSSID; radiotap TSFT when present (now decoded by `src/radiotap.c`), the pcap stamp otherwise, never mixed. Count, min, p10, median, p90 over the last 32 pairs, directed and wildcard apart. Not exported yet (waits on the next JSONL version) and not shown. Research: `research/papers/probe-response-latency.md` (Mishra, Shin & Arbaugh 2003 baseline; hostapd-mana and airbase-ng source read; no lure measurement exists).
- 2026-11-12 — [[attack-hardware-fingerprints]] (#187 S3 review): the BSSID's first answer is now remembered on the request (up to 16 answering BSSIDs each), not as the row's last-answered request, so a hostapd-mana per-SSID burst interleaved with an answer to another station no longer pairs its second answer; ambiguous and Retry-set answers mark the request answered too; a request heard only as a retransmission is voided (`req_retry`), and an overflowed answer list refuses unlisted BSSIDs (`resp_untracked`). The dwell rule's limit is written down: a silent excursion back to the same frequency inside 200 ms is not seen. `research/papers/probe-response-latency.md`: the hostapd-mana call path corrected to what `beacon.c` at d8d9e212 does (`hostapd_send_probe_resp_from_params()`), and the no-ack policy on broadcast-wildcard answers noted.
- 2026-11-12 — #199 bench helpers, `tools/lab/` (see `tools/lab/README.md`). `lab_capture.sh` runs tcpdump (dumpcap when present) on a monitor-mode interface for a set time or size and writes `lab/YYYY-MM-DD/<test>-<utc>.pcap` with a `sloth-lab-capture/1` sidecar carrying every plan #145 ruling 2 field (hardware and chipset, driver and firmware, band and channel, tool and version, test, UTC start and end, SHA-256, host). It refuses an interface sloth captures on: `SLOTH_IFACE` or an `--iface` in `/etc/default/sloth`, an `--iface` in a running sloth's command line, or a running sloth's packet socket bound to it (`/proc/PID/fd` against `/proc/PID/net/packet`). A sloth without `--iface` takes the first type-803 interface `/sys/class/net` lists (`find_monitor_iface()`, `src/capture/probe.c`), so on a host with two monitor radios only the sockets show which one it has; unreadable sockets are a refusal. `expect.sh` reads `/api/alerts?incident=N` and `/api/frrs/incidents?id=N` and judges the alert types against the matrix row (L7 and L8 are not judged by alerts). `lab/` is git-ignored; `make deploy-test` runs `tests/deploy/test_lab_tools.sh` on fixture `/sys` and `/proc` with stub tools.
- 2026-11-12 — [[jsonl-schema]], [[attack-hardware-fingerprints]] (#187 S3 export): JSONL 1.6.0. `beacon` gains `probe_lat` — the BSSID's probe-response latency (`src`, `n_dir`, `med_dir_us`, `p10_dir_us`, `p90_dir_us`, `min_dir_us`, `n_wild`, `med_wild_us`), absent until a pair was measured; not used in any verdict, no cited threshold; `beacon` is per pass with no change-only signature, so it signs nothing. `sensor_health` gains `evict_probe_latency` (`SH_EVICT_PROBE_LATENCY`, appended): the pending-request ring and the BSSID table's evictions. Not in sloth.db, slothweb or the fleet export.
- 2026-11-12 — [[cli-reference]], [[deployment]]: `--monitor-iface NAME` pins the 802.11 monitor radio. `probe_open()` used to take the first type-803 netdev in `/sys/class/net` readdir order, which a second radio in monitor mode on the same host (the #199 bench attacker beside `alfa0` on sensor A) could win. Pinned, it opens exactly `NAME` or nothing: missing or not type 803 sets `monitor_err` and does not fall back to discovery; `[m]` refuses a retarget elsewhere. Unpinned, unchanged. Separate from `--iface` by the owner's 2026-10-04 ruling that the monitor stream stays outside the allow-list. The shipped unit passes `--monitor-iface ${SLOTH_IFACE}`, the variable its `ExecStartPre` helper already prepares.
- 2026-11-12 — [[jsonl-schema]], [[alerts]], [[cli-reference]] (#172 follow-up): JSONL 1.7.0. Harvest clusters: every station row and chain row in `src/harvest_track.c` gets a cluster id (one counter, never 0, never reused in a run; a row that ages out and returns is a new cluster, the issue's `(sta, window_start)` key). `harvest_note_eapol()` returns the id the message was counted in and `eapol_observe_frame()` stores it on the event before pushing it: the station row's for an M1/M2 on a target the station asked, the chain's for the M2 that joined a victim (it wins). `eapol_event_t.harvest_cluster_id` takes the four bytes freed by moving `signal_dbm` into the padding after `ssid`, so neither the event nor `sloth_state_t` grows. On the stream: `eapol.harvest_cluster_id`, and `cluster_id` + `qevict` on `harvest_station` / `harvest_chain` (signed). QUEUE_EVICT correlation: `harvest_snapshot()` reads `queue_evict_snapshot()` before its own lock and marks a station row whose (target BSSID, station) pair, or a chain whose (BSSID, victim) pair, had a release within `harvest.window_s`; the PMKID_HARVEST / HANDSHAKE_HARVEST details end `cluster #N` and name that pair, which is the QUEUE_EVICT key; severity unchanged. Harvest-friendly AP posture: a 64-row table of BSSIDs heard sending the PMKID KDE in M1; `beacon.harvest_posture` is 1 with a PSK-family AKM, 0 without, absent when not observed; the issue's FT qualifier is not applied (FT is an AKM, and no source says it stops the KDE). TUI: the `[e]` view gains a `clust` column (heat-red while the cluster is a finding), a posture line for the selected row's AP, and `[g]` to show one cluster's rows under a summary (STA or station count, BSSIDs, PMKIDs, span); `view_claims_key()` claims `g` for VIEW_EAPOL. Assessment anchors repointed (`rules_harvest.c:52`, `:126`). `tests/replay/golden.jsonl` moves only in `sensor_health`'s `jsonl_version`. Not built: the hcxdumptool IE fingerprint (waits on #199 L5's capture). Updated `docs/views/eapol.md`, `docs/views/alerts.md`, `alert-assessments/PMKID_HARVEST.md`, `alert-assessments/HANDSHAKE_HARVEST.md`.
- 2026-11-12 — [[jsonl-schema]], [[alerts]], `alert-assessments/EVIL_TWIN.md` (#193 field data): JSONL 1.7.0. `sensor_health` gains `twin193_since`, `twin193_floods`, `twin193_floods_chain`, `twin193_named`, `twin193_late_laa`, `twin193_coincide` and `twin193_excl_carrier` / `_faint` / `_sibling` / `_any`, before `jsonl_version`: how often a deauth flood the twin-chain rule examined met a late-arriving locally administered copy of the flooded AP's SSID and security with no other twin evidence, once per flood episode, with its denominators and the exclusions that would have applied. Counted in `src/alerts/twin_field.c` from read-only hooks in `rule_evil_twin_attack_chain`; no alert, detail, severity or taint reads it (`tests/test_twin_field.c` compares the alert table with the hooks on and off). Shown on slothweb's Sensor health view (this session and the total across sloth restarts slothweb has seen) and in the posture report. Prefix `twin193_`, not `chain193_`: `tests/test_ble_rotation.c` refuses any `"chain` key in sloth's output. Replay golden regenerated for the added fields.
- 2026-11-12 — [[slothweb]], [[slothweb-mcp]], [[jsonl-schema]] (#187 slothweb remainder): one BSSID's KARMA detail. `GET /api/lures/bssid?bssid=` (`web/src/web_lure.c` `web_lure_bssid_route()`) answers the BSSID's `karma_suspect` row now and its changes over time (the newest 16, kept past `gone`), the stream's `KARMA_AP` / `KARMA_PROBE_FORGE` incidents whose key names it exactly (by the alert page's id), the `hw_verdict` / `hw_signals` of its newest `KARMA_AP` record, and the beacon's `probe_lat` (JSONL 1.6.0), which `web/src/web_jsonl.c` now keeps as `probe_lat.<member>` beside `loc`, with the record's text bound checked for the longer prefix. `web/ui/karma.js` draws it in a drawer opened from the lures card's BSSIDs and from the device drawer; another host's grey row reads `-`. `slothweb-mcp` gains `sloth_lures` and `sloth_lure_bssid` (25 read tools, 34 in all). The jsonl-schema `beacon` row no longer says slothweb does not carry `probe_lat`. No sloth-side change.
- 2026-11-12 — [[slothweb]], [[jsonl-schema]]: the two SQLite stores' size, tracked (owner: "add a monitor to track sloth db usage in the host and trends window. added it to the records tile with long term graph showing the limit for storage"). JSONL 1.7.0: `sensor_health` gains `db_max_mb` (sloth's `db.max_mb`, 0 unlimited, -1 no database open), before `jsonl_version`, in the change-only signature; `tuned` alone could not tell the default from a cut list. slothweb `stat()`s sloth.db and slothweb.db (main file plus `-wal`) on each `sys_status` (at most once a fine bucket) into `sys.db_mb` (keyed `sloth` / `slothweb`, the `sys` class, every tier), and on every `/api/sys` into its new `storage` member with the limit, where it came from, the share and a band (80 % near, 95 % full). Sensor health: a tile per store and a `storage` trend row on 0 to the limit with the limit drawn; the Overview's records/s tile: a line per store and sloth.db's 30 d G1 with the limit, linking to `#health?focus=db`. glyph.js G1 takes `opt.limit`, a `--sev-warn` rule, ported to `test_glyph.c`. `make replay-golden` regenerated: every `sensor_health` line gains the member.
- 2026-11-12 — [[slothweb]] (#200): `/api/alerts` under `incident=` or `triage=` (other than `any`) no longer pages forever. Those filters apply after sloth.db is read to the furthest offset a page can ask for (`WEB_ALERTS_OFFSET_MAX + WEB_ALERTS_LIMIT_MAX + 1` groups), so on a field sensor holding more groups than that, `"more"` stayed true with `next_offset` repeating while the filtered rows fit one page. sloth.db's groups past that read now set `total_more` only, never another page, and a page that shows no rows never names a next one. `web/tests/test_alerts.c :: test_filtered_paging_ends` (3,000 groups; seen red with the old `more`).
- 2026-11-13 — [[slothweb]], [[fleet]]: the Radar's Wi-Fi and BLE devices leave the north axis (owner: "instead of on the n/s axis in the radar use the data to plot the most probably point location. color code the wifi points and light transparent polygons for the shape of the estimated location polygon"). Each fleet area is an explicit polygon: a fix's disc, or a band overlap or nearer-side wash traced by marching squares over a grid of the region's margin (at most 67² samples, once an answer), filled and hit-tested even-odd so a hole stays a hole (a traced boundary, not a convex hull, which would cover the places both readings rule out). A device with an area is solid at its most probable point (the fix's centre; the server's candidate when inside the region, else the likeliest grid sample under one Gaussian a site about its range, sigma half its band; the side's anchor); one without is hollow on its distance ring at an angle from its address's hash, only the distance an estimate. ■ station, ◆ AP, ● BLE; a Wi-Fi mark and its polygon share one of five hues `--rw-0..4` (theme.css, both themes) by FNV-1a of the MAC, an owner ruling over R10 recorded in `docs/web-ui-spec.md`; `web/tools/palette.c` fails the build if two are within 15 CIEDE2000, one within 20 of `--signal`, the heat ramp, `--tui-normal`, `--data` or `--ink`, or under 3:1. Labels placed free (the two stacked columns gone). Display only: `/api/fleet/locate` and what travels unchanged. Updated `web/README.md` (Radar, Design tables), `docs/web-ui-spec.md` §8.14.
- 2026-11-13 — [[ssh-snoop]], [[rdp-snoop]], `alert-assessments/SSH_BRUTE_FORCE.md`, `alert-assessments/RDP_BRUTE_FORCE.md` (#202, field-reported): `SSH_BRUTE_FORCE` / `RDP_BRUTE_FORCE` now threshold a sliding window, not a lifetime count. `banner_count` / `connect_req_count` never decayed and the table has no time expiry, so a pair that ever crossed 10 banners/CRs stood as a CRIT forever, re-firing on every tick until eviction or a restart — sensor B logged 131,014 `SSH_BRUTE_FORCE` fires against 10 ordinary `Accepted publickey` logins. Fix: `ssh_snoop.c` / `rdp_snoop.c` each keep a private `flood_window_t` ring per flow (not in `ssh_flow_t`/`rdp_flow_t` themselves — those are copied wholesale into the already multi-megabyte `sloth_state_t`, and embedding the 272-byte ring directly overflowed the test binary's 8 MB default stack through a few nested by-value copies) and export one `brute_count` int, recomputed from the ring every `*_snoop_snapshot()` tick via the shared `flood_window_count()` (src/flood_window.c, #88 — the same primitive deauth/probe flood already use). Two new `--tune` knobs, `ssh.brute_window_s` / `rdp.brute_window_s` (default 60 s, 5..3600); `ssh.brute_force` / `rdp.brute_force`'s upper bound dropped from 1000 to 32 (`FLOOD_WIN_CAP`), since a windowed count can never exceed the ring it is read from. `banner_count` / `connect_req_count` stay as lifetime operator context; no rule reads them. No JSONL or db schema change — the ring is private, and the two counters it fed are unchanged fields. Updated the two assessments with a dated "Resolved" note rather than rewriting their field analysis.
- 2026-11-13 — [[jsonl-schema]] (`sys_status.receivers`): the known-receiver table (`src/sys_status.c` `sys_usb_table[]`) gains the SDRplay RSP2/RSP2pro (`1df7:3010`), RSPduo (`3020`) and RSPdx (`3030`) from `usb.ids` 2026.06.26, and the RSP1B (`3050`) and RSPdx-R2 (`3060`) from systemd's `hwdb.d/70-software-radio.hwdb` (systemd 257), which `usb.ids` does not carry yet. A USB device not in the table is not listed, so sensor B's RSPdx-R2, the APRS receiver since 2026-11-13, was missing from slothweb's attached receivers. No record shape change.
- 2026-11-13 — [[aprs]], [[jsonl-schema]], [[cli-reference]], [[slothweb]] (#204): the APRS channel from the GNSS position, a declared decoder frequency, and a silent decoder. `aprs_region_of()` (`src/aprs.c`, pure, coarse rectangles most specific first) maps the position sloth already stamps with (`s->gps` `loc_*`: a fresh fix, else `--location`; no gpsd client tool) to `north-america` 144.390, `iaru-r1` 144.800, `australia` 145.175, `new-zealand` 144.575, `japan` 144.640, `brazil` 145.570, else `unknown` with no default, or `none` with no position; the last region is held through a lost fix. Only the region and its channel are kept, never the position. `--aprs-freq HZ` declares the decoder's **configured** frequency (the host's `APRS_FREQ`, not `rx_fm`'s fs/4-high hardware tune); more than 6.25 kHz off the region's channel is `aprs_freq_mismatch`. `--aprs-silent-hours N` (default 6, 0 off): the log readable (`live`) and no packet for that long since the newest packet or this run's first read is `aprs_silent` (the sensor B log sat at 0 bytes from 2026-11-11 and nothing said so; `aprs_state` stays `live`, the file being fine). `sensor_health` gains `aprs_region`, `aprs_region_hz`, `aprs_freq_hz`, `aprs_freq_mismatch`, `aprs_silent`, `aprs_silent_after_s` and `aprs_quiet_since`, only with `--aprs`, after `twin193_*` and before `db_max_mb`; the region, mismatch and silent flag are signed. A field addition is a MINOR bump by the rule; it is left to the session that owns 1.8.0 (Versioning, "Pending bump"). slothweb's APRS tab names the region and channel (and the declared frequency) on its health line and says "silent for Xh" or "frequency mismatch" in a notice; the hard-coded 144.390 MHz is gone from the page's note, `web/src/web_aprs.h`, `include/sloth.h` and the wiki. No tool edits `/etc/default/aprs`: sloth stays receive-only and file-only.
- 2026-11-13 — [[aprs]], [[slothweb]]: the APRS tab's positions panel is an ATC-style radar scope (owner: "i want the positions view in aprs to look like an air traffic control radar with our GPS loctioin in the center"). `web/ui/aprs.js` `scope()`: centred on the sensor by the Radar's rule (`/api/gnss`: a fix under 60 s old, else the last fix, else `--location`), north up, each station at its haversine bearing and range; five range rings, a 5/10/30° bearing rose, a 6 s sweep re-lighting each blip with an afterglow decaying to 0.35 (stepped alpha, no gradient; still under `prefers-reduced-motion`), a 5-minute velocity leader, a data block (callsign; course and speed; altitude); `range` auto (smallest step holding 80 % of live stations, the rest on the rim with their distance) or 2..500 km, kept by `keepCtl`; click a blip to select. The sensor's coordinates are never drawn: `web/tests/test_aprs.c :: test_aprs_page_scope` counts `ctr.lat` / `ctr.lon` in `scope()` (seen red with a `fillText(ctr.lat…)` added). No position: the old fitted plot, its note saying why. Owner ruling row in `docs/web-ui-spec.md` exempts the scope from R12. Display only: no route, record or schema change.
- 2026-11-13 — [[snmp-snoop]], [[mqtt-snoop]], `alert-assessments/SNMP_COMMUNITY_BRUTE.md`, `alert-assessments/MQTT_BROKER_BRUTE.md` (#203, sibling of #202): `SNMP_COMMUNITY_BRUTE` / `MQTT_BROKER_BRUTE` now threshold a sliding window, not a lifetime count. `community_count` / `connect_count` / `connack_fail_count` never decayed and the tables have no time expiry, so a pair that ever crossed the threshold re-fired CRIT on every tick until eviction or a restart. `snmp_snoop.c` keeps a private `flood_window_t` per flow, noted on each new community, exported as `snmp_flow_t.brute_count`; `mqtt_snoop.c` keeps two, one for CONNECTs and one for refused CONNACKs, exported as `mqtt_flow_t.brute_connects` / `brute_fails`, so the either-path trip is unchanged. All recomputed every `*_snoop_snapshot()` tick, the rings staying out of the public structs as in #202. New `--tune` knobs `snmp.brute_window_s` / `mqtt.brute_window_s` (default 60 s, 5..3600); `snmp.community_brute`, `mqtt.brute_connects` and `mqtt.brute_fails` drop their upper bound from 1000 to 32 (`FLOOD_WIN_CAP`), defaults 5 / 10 / 5 unchanged. Lifetime counters stay as operator context. No JSONL or db schema change. The two assessments gain a dated "Resolved" note; seven `rule_file` anchors in `rules_wired.c` repointed.
- 2026-11-13 — [[snmp-snoop]], `alert-assessments/SNMP_COMMUNITY_BRUTE.md` (#203 review): the SNMP window noted a guess only where `community_count` increments, so once one sweep filled the 8-entry community set the pair was blind to every later sweep for the life of the row. `record_community()` (`src/snmp_snoop.c`) now also notes a string the full set does not hold, once per change of community (a walk on one unstored string counts once, not per packet). `snmp.community_brute` 9..32 is reachable; the saturation trap the assessment named is gone. Pinned by `tests/test_snmp_snoop.c :: test_window_counts_new_guesses_past_full_set`, both halves seen red.
- 2026-11-13 — [[sdr-sweep]] (new), [[deployment]] §9, [[slothweb]]: the SDR sweep and slothweb's Spectrum tab (owner request). `sloth-sdrsweep` (`src/sdrsweep/`, built when pkg-config finds SoapySDR) sweeps 0.5-2000 MHz in 6 MHz steps (8 MS/s, 8192-point Hann FFT, 16 frames a step) for 60 s of whole sweeps, writes `latest.json` (100 kHz max-hold rows, base64 bytes, and a peak list at full resolution: +6 dB average or +16 dB max-hold over the step's median floor, merged within 50 kHz, `clock harmonic?` at n x 24 MHz, `internal` against a `--calibrate` run by absolute level) and `status.json`, and stops cleanly on SIGTERM (a killed SDRplay client wedges the API service). `sloth-sdrsweep.{service,path}` and its own sysusers account, installed not enabled; the APRS hand-over is a documented drop-in. slothweb: `GET /api/spectrum`, `POST /api/spectrum/run` (gate as every write, no store needed, no agent, 409/429/503), `--spectrum-dir`, `--spectrum-request`; `web/ui/spectrum.js` draws the isometric waterfall. `make` now builds the helpers on its `all:` line (a prerequisite named before its variable was set expanded to nothing, so `sloth-ble-scan` was built only by `install`). Absence assertions seen red under a mutation each: tests/test_sdrsweep.c (overlap counted once, merge distance, calibration by absolute level, no transmit call, not linked into sloth, no site service in the unit) and web/tests/test_spectrum.c (GET never writes, refusals create nothing, the agent line, strings escaped, links not followed, the allow list).
- 2026-11-14 — [[sdr-sweep]]: `sloth-sdrsweep` fails closed on its cooldown record. A `status.json` that exists but cannot be read, or carries no `state`, now refuses the run (exit 3, "remove it to run") instead of reading as "no previous run"; a missing file (the first run) still passes. Found on sensor B 2026-11-13 when a hand-written, malformed `status.json` let the helper go on to open the radio (APRS held it, so it failed to open and nothing was harmed). slothweb's own 10-minute bound was never affected.
- 2026-11-14 — [[adsb]], [[aprs]], [[slothweb]]: the ADS-B tab's positions panel is the same ATC-style radar scope as APRS (owner: "we were supposed to be adding a radar type display to ads-b like aprs has"). The scope moved out of `aprs.js` into `web/ui/ppi.js` (`window.SlothPPI`: `centre()`, `geo()`, `autoRange()`, `make()` with `scope()`, the frame loop and click-picking), which both tabs drive with a spec of targets and tracks; APRS draws as before. ADS-B: rings in nautical miles (`adsb-range` auto or 5..250 NM, kept by `keepCtl`), each aircraft a ▲ turned to its track and coloured by altitude over 45,000 ft (dim on the ground, another host's grey and hollow), a 1-minute leader, history dots, and the ATC data block (callsign; altitude in hundreds of feet with ↑ / ↓ past 300 ft/min, ground speed; an emergency or a 7500 / 7600 / 7700 squawk on a third line, ringed). The sensor's coordinates are never drawn: `test_aprs_page_scope` counts them in `ppi.js`'s `scope()` and `test_adsb_page_scope` in ADS-B's spec (both seen red under a mutation). Display only: no route, record or schema change.

- 2026-11-14 — [[rtl433]] (new), [[jsonl-schema]], [[cli-reference]] (#208 slice 1): `--rtl433 SPEC` tails the JSON event log a local, already-running `rtl_433` writes (`-F json`, one object per decode), the same shape as `--aprs` and the file form of `--adsb` — sloth never opens, tunes, hops or runs the SDR and uses no network, so `MISSION.md` §2 is unaffected. `src/rtl433.c` is the pure half (line parser, spec parser, bands and signature) and `src/capture/rtl433_reader.c` the tail (rotation, `copytruncate`, a missing file as `waiting`, 256 KiB a poll, a line over 1024 bytes one bad line). Each line is keyed `(model, id)` into 256 rows that drop the least recently heard on full (`STAB_OLDEST`, `evict_rtl433`); the allow-list is only what rtl_433's `docs/DATA_FORMAT.md` and `src/r_api.c` document, and a temperature or pressure keeps the unit of the key it arrived under rather than being converted. The per-model keys (`state`, `code`, `flags`, …) are counted in `rtl433_other_keys` and not stored: `flags` alone is `DATA_INT` in `src/devices/tpms_citroen.c` and `DATA_STRING` in `tpms_renault.c`, so the name does not fix the type. `time` is recognised and skipped (its format follows `-M time` and the locale, and the file does not say which), and a row's clock is the host's. JSONL `1.8.0`: the change-only `rtl433_device` record (RSSI in 3 dB steps, the frequency in whole MHz, readings to one unit; `msgs`, `last_seen`, `snr`, `noise` and `freq2` written and unsigned) and the `rtl433_*` block on `sensor_health` with a per-reason reject breakout; a `rtl433` sensor kind and `source_status` row. Also fixed, found here: `sensor_register()` compared a caller's full source id against a stored, truncated copy, so a source id of 32 bytes or more (this one's, on the reference host) re-registered on every poll until the 16-slot registry filled. Not in this slice: the slothweb table and drawer, any detector, a sloth.db table, and the fleet export, which withholds the kind until the owner classifies it (ADR 0009 fail-closed).
- 2026-11-14 — [[rtl433]], [[slothweb]] (#208 slice 2): slothweb's rtl_433 tab and `GET /api/rtl433` from sloth's `rtl433_device` records and `sensor_health`'s `rtl433_*` block, kept in memory (`web_rtl433.c`, 512 rows, 660 s after sloth's last record, a new `first_seen` a new row); every string and number re-checked against sloth's own rule and bound, readings served in the unit they arrived in; Monitor scope, `out_of_scope` under Local; an `rtl433` member on `/api/health`. The fleet importer refuses an `rtl433_device` line from a peer (pending owner classification); the export has no writer. The receivers tab's `USED BY` stays blank for this source, and why. The rename-rotation note for `StandardOutput=append:`. No device drawer.
- 2026-11-15 — [[sqlite-schema]], [[slothweb]] (#207 slice 1, prerequisite for the Spectrum tab's Wi-Fi/BLE overlay): `beacon_aps` gains `operating_width` (schema v14), the `sloth_ch_width_t` sloth already decoded from HT/VHT/HE operation IEs (#66) but never persisted, so every reader of `sloth.db` treated every AP as 20 MHz wide. Upgrade-only on conflict (`MAX()`), the same reasoning as `downgrade_flags`'s OR: a beacon that stops carrying the operation IE it last carried must not erase a wider width this file already recorded. The v13 → v14 step is a single additive `ALTER TABLE`; `WEB_SDB_SCHEMA_MAX` moved with it (`test_schema_max_is_sloths` holds the two equal — caught locally as a `web-test` segfault before this companion bump, reported in the commit). slothweb's `/api/wifi/aps` serves the field as `operating_width`, through the M4 allow-list and the per-route forward-compat check (an older `sloth.db` without the column blinds that one route, as `downgrade_flags`/`akm_bits` already do). Not in this slice: the Spectrum tab's actual overlay rendering (BSS widths, BLE 37/38/39 bars, the legend) — see #207's open items.
- 2026-11-15 — [[architecture-rf-split]] (new), `adr/0010-wifi-rf-daemons.md` (new), [[index]], `adr/README.md` (#211 slice S0): the owner's rulings of 2026-11-14 and 2026-11-15 recorded as ADR 0010 (the sensor becomes `sloth-wifi` and `sloth-rf`, one repository; a shared gpsd reader linked into both; `sloth-rf.db` with the same DDL and `DB_SCHEMA_VERSION` and its own data socket; one slothweb; BLE stays with Wi-Fi, Meshtastic belongs to RF; headless first; `SLOTH_JSONL_VERSION` 2.0.0 at cutover per ADR 0007; `MISSION.md` §2 and ADR 0009 unchanged), and the coupling inventory produced by grep with each command beside its list: the RF files and what each `*_health_poll()` writes, the once-per-process services, GNSS in Wi-Fi-side code, the run flag in `src/capture/capture.c`, slothweb's single socket and database, the packaging, and the places the tree and #211 disagree (`sensor_positions`, `SENSOR_UNDERVOLT` and the GNSS health members marked OPEN). Docs only: no code, record or schema change.
- 2026-11-15 — [[architecture]] (#212, slice S1 of #211): the build seam for the sloth-wifi / sloth-rf split, no behaviour change. `CORE_COMMON_SRCS` is the union of `CORE_BASE_SRCS`, `GNSS_SRCS` and `RF_SRCS`; the worker run flag moved from `src/capture/capture.c` to `src/run_flag.c` so no RF or GNSS object references a `capture.o` symbol; the poll stage table is data the application passes (`g_poll_sloth`, `g_poll_wifi`, `g_poll_rf`), with `health` and `sensors` split into capture, GNSS, RF and host stages in the order the single functions ran. The replay golden is byte-identical and the sensor registry slots are pinned in `tests/test_poll.c`.
- 2026-11-15 — [[architecture-rf-split]], `adr/0010-wifi-rf-daemons.md`, [[adsb]], [[aprs]], [[rtl433]], [[gnss]], `alert-assessments/` (#212 review of S0 and S1, docs only): the inventory's §5 table gave no `capture/capture.h` include for `bt_monitor.c`, `probe.c` and `capture.c` (lines 15, 13 and 3 at `3148c553`); its §4.1 row named `gps_spec_parse()` at `src/main.c:1061`, which is `gps_reader_baud_ok()`; its migrate-tool `case` ends at 309, not 311. Its note on what S1 made stale now also lists the sentences that call `st_health()` and `st_sensors()` one function and the "one list" of §2.1. ADR 0010's open items now match the inventory's §9 (the GNSS source row and health members were missing; the symlink lifetime is marked as not from the inventory), and "neither daemon needs the other at run time" moved from Decision to Consequences as derived, since #211 does not extend ADR 0005. The four reader pages cite `src/poll_rf.c` / `src/poll_gnss.c` for the stages S1 moved, and 38 assessments cite `alerts_update()` at `src/poll_core.c:32` (`poll_st_alerts()`); the dated "Second pass" lines keep the line numbers of the commit they name.
- 2026-11-15 — [[architecture-rf-split]], [ADR 0010](adr/0010-wifi-rf-daemons.md): three of ADR 0010's open items ruled by the owner — sloth-wifi keeps GNSS health (source row, sensor row, `gps_*` / `gnss_*` members) beside `loc_*`; both daemons write `sensor_positions`, each to its own database; `SENSOR_UNDERVOLT` fires from sloth-wifi only. The `sloth` symlink's lifetime stays open. `agents/AGENTS.md` now names the three source groups instead of `CORE_COMMON_SRCS` (#212).

- 2026-11-15 — [[slothweb]] §Camera tab: `GET /api/camera.jpg` and `--camera-dir` (owner request: "show a current still image"). `web_camera.c` serves a capture helper's `latest.jpg` read-only (O_NOFOLLOW, regular file, 8 MB cap, whole-JPEG SOI/EOI check, nosniff, GET/HEAD only); `web/ui/camera.js` draws it on a canvas via `createImageBitmap()` so the page audit and CSP are unchanged. web/tests/test_camera.c (symlink, partial JPEG and POST cases each seen red under a mutation).
- 2026-11-15 — [[sdr-sweep]], [[deployment]] §9.2, [[slothweb]]: the Spectrum tab's ranges (owner: "show different ranges: last 3 scans, 1 hour, 5 hours, 12 hours, 24 hours. keep the display isometric and readable"; a sweep every 5 minutes, the shared SDRplay's decoder losing ~1 min in 5 accepted). `sloth-sdrsweep-auto.timer` (installed, not enabled) starts `sloth-sdrsweep.service` at `*:0/5`, so a site's drop-in applies to it; `SuccessExitStatus=3` for a start refused inside the cooldown; the helper's default cooldown 600 s to 150 s, with slothweb's own 120 s floor under the Run button. After each sweep run the helper writes `history/<started>.json` (one max-hold row, median floor, times, grid, the 64 strongest peaks; ~33.8 KB, 9.7 MB a day) and prunes past 25 h and 400 records. `GET /api/spectrum?range=` reads them through the strict reader, one row per run, max-pooled by k = ceil(runs x bins / 1.5 M) (24 h: fours, 1.85 MB measured), bad records skipped and counted; the answer without `range` is unchanged. The tab: a range selector kept per browser, rows placed by time with gaps hatched and dashed on an HH:MM axis, depth and ridge height adapting to the row count, an offscreen canvas under the hover. Absence assertions each seen red under a mutation: web/tests/test_spectrum.c (a member twice, another grid, O_NOFOLLOW, the start-in-window check, the name-in-window filter, the base64 result, the 120 s floor) and tests/test_sdrsweep.c (prune's name rule, prune's count bound, the top-64 selection).
- 2026-11-15 — [[victron]] (new), [[deployment]] §10, `adr/0011-sloth-va-transmits.md` (new), `adr/README.md`, [[index]], `research/victron/instant-readout-and-gatt.md` (new): `sloth-va`, the Victron reader the owner asked for ("connect to victron hardware and gather the data stream"). A separate binary under its own account, built where libsystemd is found, installed not enabled, linked into neither sloth nor slothweb. Instant Readout decoded from Victron's "Extra manufacturer data" (records 0x02 and 0x04) with AES-128-CTR of its own (FIPS-197, SP 800-38A vectors) under a BlueZ AdvertisementMonitor, i.e. a kernel passive scan; scheduled GATT sessions read only the 65970000 service Victron staff documented, else record the service list. PINs and keys via LoadCredential=, never logged. ADR 0011 records why it may transmit while sloth stays passive and that BT_OWN_TRANSMIT is left to fire on its connections. Absence assertions in tests/test_va.c each seen red under a mutation and restored: the key-check removed (test_wrong_key_refused), field()'s length check dropped (test_truncated_fields_absent), the SOC range check dropped (test_soc_out_of_range_absent), a diagnostic reason made a format (test_diag_never_carries_the_line), src/va/va_victron.c added to CORE_COMMON_SRCS (test_helper_is_not_linked_into_sloth_or_slothweb).
- 2026-11-15 — [[victron]], [[cli-reference]], [[jsonl-schema]], [[deployment]] §10.3: `--victron SPEC`, sloth's reader of the JSONL `sloth-va` writes, the same tail as `--rtl433` (`src/victron.c`, `src/capture/victron_reader.c`): an allow-list of value names with bounds, one row per address (16, a 17th refused and counted), the `victron` sensor kind, the change-only `victron_device` record (values banded in the signature) and `sensor_health`'s `victron_*` block, only with the flag; JSONL MINOR bump pending. sloth opens no Bluetooth socket for it. Not yet: sloth.db history, slothweb's tab, a source_status row, fleet classification (fail closed). Absence assertions in tests/test_victron.c each seen red under a mutation and restored: the bound test made always false (test_out_of_range_absent), victron_value_band() unbanded (test_signature_bands), the refused-record count dropped (test_table_refuses_a_17th; raising the cap instead crashed the suite), the `if (s->victron.configured)` guard removed (test_sensor_health_block).
- 2026-11-15 — [[cli-reference]], [[architecture]], [[jsonl-schema]], [[architecture-rf-split]], [[alerts]], [[pcap-export]], [[retention]], [[gnss]], [[adsb]], [[aprs]], [[rtl433]], [[location]], [[threat-model]], [[attack-hardware-fingerprints]], `alert-assessments/` (#213, slice S2 of #211): `sloth-rf`, the RF half of the sensor as a second daemon, additive (`sloth` keeps every flag and its stream is unchanged but for one field). It reads the GNSS receiver and the ADS-B, APRS and rtl_433 decoders' files or loopback sockets through the readers `sloth` uses, runs `g_poll_rf` and the rule table it selects (`g_alert_table_rf`: the GNSS rules, `ADSB_EMERGENCY`, `SENSOR_SOURCE_DOWN`; not `SENSOR_UNDERVOLT`, owner ruling 2026-11-15), and writes its own JSONL, data socket (bare default `unix:/run/sloth-rf/sloth-rf.sock`) and database (sloth's DDL and `DB_SCHEMA_VERSION`; the RF tables and `sensor_positions` fill, the capture tables stay empty). Headless; not installed (#215); slothweb does not read it yet (#214). `sensor_health` gains `daemon` (`"wifi"` / `"rf"`), `jsonl_version` 1.9.0; the replay golden differs by that member and the version string only. To link it without the capture, the alert engine, `sys_status`, the memory sample, the JSONL writer and `libver` stopped naming capture modules (the inventory's new §10 lists each seam with the symbol that forced it; 159 archive members and libpcap before, 46 and none after), and the Makefile checks the linked binary's symbols on every build (`check_rf_no_capture`). The flag checks both daemons share are one copy (`src/gnss_flags.c`, `src/rf_flags.c`, `src/daemon_start.c`); `make replay-check` runs both binaries on the refused command lines and compares stderr. `--victron` (the entry above, landed first) was folded into the same structure during the rebase: its check is in `src/rf_flags.c`, its record and `sensor_health` block in `src/jsonl_rf.c` (after rtl433's, before `daemon`), and sloth-rf takes the flag, runs the reader and writes both; its pending MINOR bump is this 1.9.0. `twin_class_label()` moved from `rules_twin.c` to `engine.c`, so the `rule_file` line of the 20 assessments citing that file was repointed.
- 2026-11-15 — [[architecture]], [[architecture-rf-split]], [[cli-reference]], [[jsonl-schema]] (#213 review of S2): the `nm` gate on sloth-rf guarded per archive member and named too few of them (`linux_tcpdiag.o`, `linux_neigh.o`, `discovery.o` and seven frame decoders could link with it green), so its definition list names those members, a pattern list holds twelve families, and its import list refuses the forward resolver and the netlink / raw-socket calls; the member count is 49, measured, not 46; sloth-rf's bare `--data-socket` remedy no longer offers `sloth`'s port 8765; its JSONL flag is documented as `-o` / `--out` with `--jsonl` as an extra spelling `sloth` refuses; the `beacon_recall_*` rows say sloth-rf's `sys_status` omits them.
- 2026-11-15 — [[cli-reference]] (#213, owner ruling: both daemons take the same flags): sloth-rf drops `--jsonl`, the spelling of `-o` / `--out` it alone accepted. It is `unknown argument`, exit 2 with the usage, as in `sloth`; the usage text and the `## sloth-rf` table no longer name it. Seen red before the change: `tests/test_rf_args.c :: test_sinks_and_account` (exit 2, the first line, nothing set, absent from `--help`), `tests/test_docs_consistency.c` (`src/rf/rf_args.c` parses no `--jsonl`) and `tests/replay/rf_refusals.sh` (both binaries, exit code and first line).
- 2026-11-15 — [ADR 0010](adr/0010-wifi-rf-daemons.md): the `sloth` symlink stays with no end date (owner: "keep it for now"), `slothweb.service` keeps `Wants=sloth-rf.service`, sloth-rf takes `-o` / `--out` only, and Victron is an RF-side source. `agents/AGENTS.md` describes the two daemons, `src/rf/`, the poll tables and the three JSONL files (owner approved). Also on `main`: the two `readdir` walks of the sweep history are in `tests/cppcheck.supp`, `va_victron.c` checks its bound before the index, and `web_spectrum.c` no longer leaks a history record's data when the record is outside the window or repeats its `data` key (the sanitize job's 9-byte leak on 15a2760b).
- 2026-11-15 — [[victron]], [[slothweb]], [[sqlite-schema]], [[jsonl-schema]], [[cli-reference]], [[architecture-rf-split]]: the web for the Victron gear. sloth.db v15: `victron_devices` (entity tier) and `victron_readings` (observation tier, at most one row a minute per device, `DB_VICTRON_MIN_S`), written by `write_victron()`; the v14 → v15 step is a stamp alone (new tables only), tested on a v14 file and on one whose stamp a trigger refuses. `source_status` gains a `victron` row (`SYS_SRC_VICTRON`, appended), so `SENSOR_SOURCE_DOWN` covers the file: live ok however quiet, missing stale, read error down. `victron_device` gains `services` (the newest session's UUIDs; sloth now keeps them, charset-checked, absent rather than cut) and `values_src` (`readout`/`gatt`); JSONL `1.10.0` (main's #213 took `1.9.0` and settled the earlier pending bump); `tests/replay/golden.jsonl` regenerated (the version and the `victron` source_status row; 62 records); sloth-rf's stream carries the row too (five sources, `tests/test_rf_loop.c`), [[cli-reference]] and [[architecture-rf-split]] say so. Fleet: `victron_device` withheld whole and refused on import (GATT values are an authenticated connection's; the row merges both paths). slothweb: the Victron tab (`web/ui/victron.js`, `.css`), `GET /api/victron`, `GET /api/victron/history`, `web_victron.c`, `web_sdb_victron_history()`, the allow-list's `victron_readings` columns, `WEB_SDB_SCHEMA_MAX` 15; Monitor scope, Local out_of_scope. Absence assertions, each seen red under a mutation and restored: `services_take()`'s charset test removed; merge()'s services copy made conditional; `write_victron()`'s 60 s test removed, and its readings-advanced test removed; `migrate_step()`'s return ignored (v14 failure test); the sys_status row's `configured` guard removed, and its LIVE mapped to STALE (the quiet-file half of `test_victron_source_down`); slothweb's value bound dropped, `clean()` widened to any printable, `jservices()`'s charset removed, `route_victron()`'s none_here forced 0, the history route's Local reason removed, `age_out()`'s TTL made false, the stale test made `age > after * 10`, `have` made `schema >= 14`, and the fleet importer's walk() skipping a `victron_device` line.
- 2026-11-15 — [[slothweb]] § Two daemons (new section), [[architecture-rf-split]] §11 (new), [[fleet]], [[cli-reference]], `web/README.md` (#214, slice S3 of #211): one slothweb reads both daemons. `--rf-socket SPEC` and `--rf-db PATH` name sloth-rf's data socket and database, parsed and refused as `--socket` and `--sloth-db` are (a non-loopback one under `--strict`; `--rf-socket` naming `--socket`'s socket, its default included; `--rf-db` naming `--sloth-db`'s or `--store`'s file). Neither has a default, and without them every route answers what it answered before: the parent's binary and this one, given one fixed stream, answered fourteen routes alike but for the clock's members and the random alert handle. With `--rf-socket` a second ingest thread reads into a second `web_live_t` and each consumer has one writer (`web_ingest.h`'s table): sloth's stream no longer reaches the ADS-B, APRS, rtl_433 and Victron panels (so its `sensor_health`, which has no rtl_433 block, cannot clear that tab), sloth-rf's never reaches the metrics, triage, BLE, lures or links, and its series go to the rollup, which locks, and only to series the other thread never adds to (`records.*` stay sloth's). GNSS per the owner's ruling of 2026-11-15: sloth-rf's `gnss_*` records, and its health block and position when its `sensor_health` carries them, sloth's otherwise (`web_gnss_record_fallback()`), a fixed precedence. The host batch is sloth's once sloth has reported; source rows are owned by name; each daemon's `db_max_mb` is its own store's. `sensor_health`'s `daemon` is a second guard: the other daemon's record on a socket is counted and not applied, nor what follows it on that connection. With `--rf-db` the GNSS, ADS-B, APRS and Victron history, the fleet's aircraft and GNSS views and the export's aircraft and GNSS incidents are read from sloth-rf.db; the export's device, AP and alert lines stay sloth.db's, its header is one, and rtl_433 and Victron stay withheld (`web_fleetshare.c` untouched). sloth-rf's alerts are listed and counted with sloth's from the stream, and an RF alert's page reads `--rf-db`; the alert history's merge across two databases is not in this slice. `/api/health` `daemons` and `rf_db`, `/api/sys` `host_from` and a third store, the tick's `rf`, and the health page's blocks exist only with the flags. Absences seen red, each restored: sloth's `sensor_health` handed to the rtl_433 panel; sloth's copies of the RF records handed to the tabs; the guard off; the RF stream handed to the metrics and the lures; the host batch, the source rows and the `gnss` row with two writers; sloth's `sensor_health` writing the served GNSS slots; `daemons`, `rf`, `host_from` and the third store row in a one-stream answer; the RF history and an RF alert's page reading sloth.db; the export ignoring `src.rf`, and reading sloth-rf.db's devices and alerts; the four configuration refusals.
- 2026-11-15 — [[slothweb]] § Two daemons, `web/README.md` (#214 review): an alert both daemons raise (the shared gpsd reader; sloth's RF rules until #216) is one incident, listed and counted once; with `--rf-db` an RF alert's list row, page, triage subject and bundle are sloth-rf.db's and never sloth.db's finding of the same key, and its page gives no `d` id (`db_file`, `db_id` null); every incident list holds both states (`WEB_LIVE_INC_ALL`); the sensor tile says sloth-rf's word in every scope; `alerts.fired` stays sloth's stream's alone, said under "Not in #214".
- 2026-11-15 — [[deployment]] (#215, slice S4 of #211): packaging for sloth-rf. `packaging/systemd/sloth-rf.service` (the `sloth` account, both capability sets empty, `RuntimeDirectory=sloth-rf` and `StateDirectory=sloth-rf` of its own, `RestrictAddressFamilies=AF_UNIX`, the decoders' directories read-only with `-`, no dependency or ordering key, installed and never enabled), its inert `sloth-rf.service.d/gps.conf` (staged as `share/sloth/sloth-rf-gps.conf`), `packaging/default/sloth-rf`, and `packaging/bin/sloth-migrate-rf`, which moves `--adsb`, `--aprs`, `--aprs-freq`, `--aprs-silent-hours` and `--rtl433` from `/etc/default/sloth` to `/etc/default/sloth-rf` and copies `--gps`, `--gps-allow-remote`, `--gps-baud` and `--location`. `slothweb.service` gains `--rf-socket`, `--rf-db`, `ReadOnlyPaths=-/var/lib/sloth-rf` and `After=` / `Wants=sloth-rf.service`. New §10 of the page, rows in §2 and §6. Absences seen red before they were claimed. In `tests/test_unit_file.c`, by a one-line mutation of the unit each: `AmbientCapabilities=CAP_NET_RAW`; a `BindsTo=` and `After=` on the radio's device unit; an `ExecStartPre=+…/sloth-monitor-up`; `RuntimeDirectory=sloth`; a second `RuntimeDirectory=sloth` line; `RestrictAddressFamilies=AF_UNIX AF_INET`; `Requires=sloth-sensor.service`; `--location` in `ExecStart`; a `ReadOnlyPaths=` entry without its `-`; `SupplementaryGroups=`; in slothweb's unit `Requires=sloth-rf.service`, `ReadOnlyPaths=/var/lib/sloth-rf` without the `-` and `ReadWritePaths=/var/lib/sloth-rf`; in the drop-in a live `[Service]` and `#DevicePolicy=closed` moved into the gpsd block; in the defaults file a live `--adsb`; in the Makefile the `[ ! -x sloth-rf ] ||` guard removed and the defaults file installed without its `[ -e … ] ||`. In `tests/deploy/test_migrate_rf.sh`, by a mutation of the tool each: the dry run writing; the serial GPS and the conflict not refused; a moved flag left in `SLOTH_ARGS`; the GNSS flags moved instead of copied; the second run rewriting and backing up; a failed second rename not putting `/etc/default/sloth-rf` back, or leaving a new one; temporaries and backups left after a failure; a missing backup; the tool running `systemctl`; a commented `SLOTH_ARGS=` read as the value, or rewritten; the `AF_INET` step printed for a file-only move; nothing to migrate still writing a file; `--apply` without the binary; `--adsb-extra` taken for `--adsb`; unrelated flags travelling; an existing `/etc/default/sloth-rf` replaced by the template; the sensor file's mode lost; a flag given twice or quoting inside the value accepted. The host has no shellcheck, so the two new scripts were run under dash, `busybox sh` and `bash --posix`, with gawk, mawk and busybox awk, and not linted locally; CI's `make deploy-test` lints them.
- 2026-11-15 — [[deployment]] (#215 review): six findings, all confirmed. (1) `slothweb.service` passed `--rf-socket` / `--rf-db` to a slothweb that exits on them when the unit is ahead of the binary: `make install` now refuses a `./slothweb` that lacks any `--flag` on the unit's `ExecStart`, and `make install-service` refuses, before writing anything, where the installed slothweb lacks one. (2) `Wants=sloth-rf.service` starts sloth-rf whenever slothweb starts, enabled or not (systemd.unit(5)); the unit comments and §2 / §6 / §10 said "installed and enabled" and now say what happens and that `systemctl mask sloth-rf` keeps it off; `install-service` installs `sloth-rf.service` only beside `/usr/local/bin/sloth-rf`, so it cannot fail `203/EXEC` under slothweb. `Wants=` itself stays, as #215 specifies. (3) `sloth-migrate-rf` refused a serial `--gps` only under `/dev/`; `src/gps.c` reads any value starting with `/` as a device, and so does the tool now. (4) `SLOTH_ARGS = …` (blanks before `=`), live for systemd (checked on 262 with a transient user unit), was "nothing to migrate"; both variables are now read that way and written back without the blanks. (5) A symbolic link at either defaults file was replaced by a regular file with its target left on the old flags; refused, naming `DEFAULTS=` / `RF_DEFAULTS=`. (6) Rules of the tool that no test held. Also found by the new signal test: an interrupt during the backup copy left the backup behind (the flag was set after the `cp`). Absences seen red before they were claimed, each by one mutation of the tool: the serial test put back to `/dev/`; the blank before `=` not allowed in `read_var`, or in `rewrite_var`; each `-L` test removed; each "backup already exists" test; the two-`SLOTH_RF_ARGS=`-lines and not-a-regular-file tests; each read-back test (a stub awk garbles the one rewrite); each `cmp` of a backup (a stub cp damages its copy); the single-quote arm of `unquote()`; `beast` dropped from the `AF_INET` hint; the flag-given-twice test limited to the sensor's file; each of the two signal traps (a stub cp or mv signals the tool); `-p` dropped from each of the four `cp` lines (the mode case is now 0664 under umask 022, since 0640 survives a plain `cp`); the backup flag set after the copy. In `tests/test_unit_file.c` and `tests/deploy/test_slothweb_unit.sh`, by the Makefile as it was: `sloth-rf.service` installed with no binary, and `install-service` writing the unit over a staged slothweb that lacks a flag.
- 2026-11-15 — [[deployment]] (#215 landed on main after #214): the sloth-rf section is §11 because Victron's `sloth-va` took §10 the same day; every `deployment.md §10` reference in the sloth-rf packaging now says §11. `sloth-migrate-rf` moves `--victron` with the other decoder flags, `sloth-rf.service` may read `/var/lib/sloth-va`, and `packaging/default/sloth-rf` lists the flag (Victron is an RF-side source, ADR 0010). `tests/deploy/test_migrate_rf.sh` case `victron` seen red with the flag off the move list.
- 2026-11-15 — [ADR 0001](adr/0001-three-repos.md): a "Rulings since" section records the owner's answers to all of #184 §5 — the presentation repository is `sloth-mesh` (not `sloth-dash`), the two new repositories are private under PolyForm Noncommercial 1.0.0, the vendor research workflow goes to `sloth-comint`, the alert assessments and research corpus stay in `sloth`, and the contract artifact is published as release assets on `sloth`. The older records and [[architecture-split]] still say `sloth-dash`; read `sloth-mesh`.
- 2026-11-16 — [[architecture]] § Temporary files → new § File descriptors (#209): the suite's descriptor-leak guard. `tests/fd_guard.h` samples the open-descriptor count at every `RUN_TEST` boundary and fails the run naming the case whose count did not come back, with the new descriptors and their `readlink` targets; `/proc/self/fd` where it exists, else an `F_GETFD` probe to the soft limit, both routes exercised on one host. The verdict is the count, not the identity, and the exit sample is taken after a new harness teardown (`g_test_teardown`, the reset registry again) so a finding means "nothing releases this" — before the teardown 24 cases looked like leaks for borrowing a module descriptor the registry owns. What it found that the registry could not release: `alert_pcap` had no registered reset at all (`g_dirfd` and the sweep's `DIR*` lived until the next `alert_pcap_set_dir()`), and `eapol_clear()` — the `[e]` view's `[c]` key — left eapol export's `g_out_fd` pinned; hence `alert_pcap_clear()` and `eapol_export_clear()`, registered, with no production call site. No unbounded leak exists in the suite as it stands: the open count stays at 4-6 for the whole run. Also `db_error()`, the counterpart of `jsonl_error()` that the second CI sighting wanted: every `db_open()` failure path records its reason in the same words as its stderr line, and `tests/test_jsonl.c :: test_emit_sensor_health_reports_db_max_mb` prints it on a refusal as `test_twin_field.c` prints `jsonl_error()`. Absences seen red and restored: one `open("/dev/null")` added to `test_rm_tree_removes_a_0500_dir_of_our_own` (one failure, named, `fd 4 -> /dev/null`, every later case clean); `open_fail()` in `db_prepare_private()` reduced to its `fprintf` (`test_open_refusal_says_why`, two assertions); and `fdg_report()`'s delta test relaxed to `> 1` (the guard's own leak case).
- 2026-11-15 — [[cli-reference]], [[architecture]], [[deployment]], [[slothweb]], [[adsb]], [[aprs]], [[rtl433]], [[victron]], [[gnss]], [[location]], [[fleet]], [[jsonl-schema]], [[sqlite-schema]], [[views-catalog]], [[alerts]], [[non-ip-sensors]], [[architecture-rf-split]] §12 (new), [ADR 0010](adr/0010-wifi-rf-daemons.md) (an "as built" note), [[what-sloth-does]], [[sloth]], [[index]], `README.md`, `web/README.md`, `docs/views/README.md` (#216, slice S5 of #211, the cutover; the one intentionally breaking slice, MAJOR signed off by the owner 2026-11-15). The Wi-Fi binary is `sloth-wifi`, with `sloth` a symlink to it in the build tree and in `$(PREFIX)/bin` (kept with no end date); `sloth-sensor.service` runs `/usr/local/bin/sloth-wifi`. It refuses `--adsb`, `--aprs`, `--aprs-freq`, `--aprs-silent-hours`, `--rtl433` and `--victron` with exit 2 and one line naming `sloth-rf` and `sloth-migrate-rf` (`src/rf_moved.c`), and links no decoder: the readers, the `adsb_aircraft` / `aprs_station` / `aprs_packet` / `rtl433_device` / `victron_device` records, the four decoder blocks of `sensor_health`, their `source_status` and sensor rows, `ADSB_EMERGENCY`, the ADS-B terminal view (deleted with its test and `docs/views/adsb.md`) and the interface strip's `adsb` token are sloth-rf's or gone. GNSS as ruled: one reader in both daemons; sloth-wifi keeps the flags, the `loc` stamp, `device_positions` and `sensor_positions`, the twin motion suppression, the `[#]` view and the receiver's health (`gnss` source row, sensor row, `gps_*` / `gnss_*` / `loc_*`), and no longer writes `gnss_fix` / `gnss_sky` / `gnss_sat`, the `gnss_fixes` / `gnss_sightings` tables or the four `GNSS_*` alerts. The seams that made it a link property: `sys_status_set_rf_side()` (`src/sys_status_rf.c`), `db_set_rf_side()`, `rf_side_install()` (`src/rf_side.c`), `g_poll_wifi` and `g_alert_table_wifi` in place of the union tables, and `check_wifi_no_rf`, an `nm` gate on the link, the mirror of sloth-rf's (seen to fail with a call to `adsb_state_name()` and to `rules_gnss_forget()` added to `src/main.c`). `SLOTH_JSONL_VERSION` is `2.0.0` in both daemons, with the migration table in [[jsonl-schema]]; nothing renamed, no number reassigned (`alert_type_t`, `sensor_kind_t`, `sys_src_id_t` are one numbering, absent rows are absent). The replay golden changed by the four `not_configured` decoder rows, `sources` 9 to 5 and the version. slothweb reads 1.x and 2.x and says which: `rf_stream` on `/api/health` and as the last member of `/api/adsb`, `/api/aprs`, `/api/rtl433`, `/api/victron`; a 2.x sloth-wifi with no `--rf-socket` is `not_configured` and the four tabs and the health view say so (`web/ui/rfstream.js`). Packaging: `sloth-migrate-sensor` accepts a unit running `sloth` or `sloth-wifi`; `make install-service` warns, twice, when the host's `/etc/default/sloth` still passes a decoder flag. The counts say which binary: `count:views` is sloth-wifi's, `count:rules` the kinds in the shared list, and two new markers, `count:rules-wifi` and `count:rules-rf`, the kinds each daemon raises (`make docs-counts`, `tests/test_docs_consistency.c :: test_counts_say_which_binary`). Unchanged, as ruled: `MISSION.md` §2, the fleet allow-list and device test (`web/src/web_fleetshare.c`), `web/tests/test_fleetshare.c` and `web/tests/test_fleet.c`; rtl_433 and Victron stay withheld. sloth-rf's behaviour is unchanged apart from the version string. Every absence assertion added was seen red under a mutation named at the assertion.
- 2026-11-15 — [[deployment]], [[slothweb]], [[jsonl-schema]], [[sqlite-schema]], [[architecture]], [[architecture-rf-split]] §12, [[release-checklist]], [[attack-map]] (#216 review, no stream or schema change): `make install-service` refuses a pre-cutover install (`bin/sloth` with no `bin/sloth-wifi`, whose new unit would fail `203/EXEC`) and prints a `NOTE` when `/etc/default/sloth` has `--gps` and `/etc/default/sloth-rf` has none, since the `GNSS_*` alerts and the `gnss_*` records and tables are sloth-rf's and stop silently without it; §11.4 says that, that pre-cutover RF history stays in `sloth.db` and is not shown by a slothweb with `--rf-db`, and the serial-GPS order when a decoder flag is present (the sensor cannot be restarted to check the fix first). slothweb: the ADS-B and APRS stores clear their `sensor_health` block on a blockless record as rtl_433's and Victron's did, so a 1.x sensor upgraded under a running slothweb no longer reads "decoder live" for ever; `rf_stream.reading` names the stream's own `MAJOR` (`3.x` is not reported as `2.x`) and the health view marks one it does not know; `/api/gnss` carries `rf_stream` and the GNSS tab gives the not-configured reason for its empty fix history; the rtl_433 and Victron state lines name sloth-rf's flag. The 1.x to 2.0.0 table places the members both daemons write and says `evict_rtl433` stays in sloth-wifi's record at `0`. The `nm` gate's limit is stated: `src/db.c`'s RF table writers are in both daemons and off in sloth-wifi at run time. The release workflow checksums and attests `sloth-wifi` and `sloth-rf` by name (`sloth` is a symlink). The RF test scenario feeds sloth-va's file, so the Victron absence assertions on the sloth-wifi side have a control.
- 2026-11-16 — [[research-corpus]]: `make gate` compares a rebuilt `research.db` with the committed one by content, not bytes; the SQLite header version stamp differed between the two hosts and turned every gate on sensor A red on its last line.
- 2026-11-16 — [ADR 0010](adr/0010-wifi-rf-daemons.md): the owner's ruling that a duplicate alert from both daemons is shown once is recorded; `agents/AGENTS.md`, `agents/FACTORY.md` and `agents/converge.md` follow the cutover (binary names, `g_poll_wifi`, per-daemon rule counts, the two rule tables), with the owner's approval.
- 2026-11-16 — [[contract]] (new), [[architecture-split]] (C2, C3, C4, C5, C9 shipped; §5 items 1, 2 and 5), [[cli-reference]], [[release-checklist]], [[index]] (#185 item 4): `make contract` builds `dist/sloth-contract-<SLOTH_VERSION>.tar`, reproducibly (sorted, `SOURCE_DATE_EPOCH`, owner 0, normalised modes, deterministic `ar`): `libsloth-wire.a` from exactly `WEB_CORE_SRCS` with its headers and a `${pcfiledir}`-relocatable `sloth-wire.pc`; `schema.sql` from the new `--print-schema` flag, the same bytes in `sloth-wifi` and `sloth-rf` (`db_schema_print()`); `jsonl-schema.md`; `palette.json` (`web/tools/palette.c json`); the alert knowledge bundle at its tree paths plus `alert-daemons.tsv`; `golden.jsonl` and a golden `sloth.db` applied from `schema.sql`; `MANIFEST.json` (contract format 1) and `SHA256SUMS`. No sample pcaps (`agents/AGENTS.md`). `make contract-check` (`tests/contract/check.sh`, in CI's `replay` job and `make gate`) verifies the sums and manifest, compiles a consumer against the unpacked archive alone that decodes a hand-built radiotap beacon, loads the schema, compares the golden db, and rebuilds under another umask to `cmp` the tars; each check seen red under a mutation. `release-attest.yml` attests the tar and attaches it and its `.SHA256SUMS` to the tag's release (a draft when none exists); not run until the next tag.
- 2026-11-16 — [[contract]], [[release-checklist]] (#185 review): `make contract-check` also verifies the tar's own `.SHA256SUMS`, parses `MANIFEST.json` and `palette.json` as JSON (`contract-db jsql`, SQLite's `json_valid()`), compares every copied payload with the tree, checks `alert-daemons.tsv` against `sloth_alerts.def` and the `rules-wifi` / `rules-rf` markers, requires the golden `sloth.db` to be `auto_vacuum=INCREMENTAL` with no row but `meta`'s (`contract-db facts`), pins the functions the shipped headers declare and the archive does not define (`tests/contract/declared-not-defined.txt`: 11 in `dot11_data.h`, 16 in `sensor_health.h`, a gap recorded in [[contract]] *Gaps*), feeds both overrun sites, and rebuilds under another time zone and locale; each seen red under a mutation. `tools/contract.sh` refuses to build without its `git ls-files` list. `schema.sql`'s header and [[contract]] say a migrated database has the new file's columns in another order. `release-attest.yml` refuses a tag that is not `v` + `SLOTH_VERSION` and builds the contract before its `-Werror` build; release-checklist step 9 publishes the workflow's draft instead of creating a second release.
- 2026-11-16 — [[contract]] *Gaps* (#185 review finding 2, owner: "fix that"): the alert bundle ships no host data. `docs/wiki/alert-assessments/` `MY_NETWORK_RECON`, `FRAG_AMSDU`, `FRAG_EAPOL_RELAY`, `FRAG_MIXED`, `FRAG_CACHE`, `FRAG_BCAST` and `research/papers/rssi-distance-estimation.md` no longer name the reference host's managed-card MAC, the addresses it heard, its database snapshot's path or the sensors; `research.db` rebuilt. `tests/contract/check.sh` fails on a MAC-shaped string outside `tests/contract/allowed-macs.txt` or a `~/` / `/home/` path in the bundle's text files; both seen red.
- 2026-11-16 — [[victron]]: sloth-va sends `AdvertisementMonitorManager1.RegisterMonitor` asynchronously (`sd_bus_call_method_async`, reply in `on_monitor_registered()`), because BlueZ's `GetManagedObjects` call back into sloth-va went unanswered under the blocking call and the monitor never activated (sensor B, 2026-11-15). The sensor B worker's uncommitted change, running there since 2026-11-15, brought onto main at the owner's request.
- 2026-11-16 — [[slothweb]]: the page's `<title>` and header brand read "sloth mesh" (owner: "change the title on the web ui to sloth mesh"; the dashboard's repo name under #184). The binary, unit, database and API keep the name slothweb; `web/tools/quickstart_check.sh` matches the new title.
- 2026-11-16 — [[victron]], [[sqlite-schema]], [[jsonl-schema]]: sloth-va decodes the Instant Readout inverter record (0x03: device state, alarm reason, battery V, AC output apparent power, V and A; Victron's published widths, hand-built vectors in `tests/test_va.c`, no published one) and names the Phoenix inverters. `ac_voltage_v`, `ac_current_a` and `ac_apparent_va` join sloth's allow-list (`src/victron.c`), `victron_device` (JSONL `2.1.0`) and `victron_readings` (schema v16, three `ALTER TABLE ADD COLUMN`; `WEB_SDB_SCHEMA_MAX` 16). slothweb's Victron tab gives an inverter its own card. Owner's request, for the sensor B Phoenix behind the VE.Direct dongle; not yet run against that device.
- 2026-11-16 — [[slothweb]] (#224, owner: "Make the WiFi and ble spectrums iso metric like the spectrum tab"): `web/ui/iso.js` (`window.SlothIso`) holds the isometric projection, back-to-front row painter, hit test and offscreen copy the Spectrum tab drew with; `spectrum.js` draws through it, its picture the same before and after (review: every canvas call of the old and new render() recorded and compared equal on 3-row, 30-row, 1 h and 24 h history sweeps and an empty one, and the old and new hit test equal at 14,536 points each). The WiFi channel waterfall and the BLE Devices tab's class and proximity panels are drawn with it by default: columns the channels (band-grouped, 2.4 / 5 / 6 GHz named), classes or advertisers, the time cells receding with the newest in front, height and heat the cell on one scale; hover names the cell in a tooltip, a click or the arrow keys pick it for the existing lists. An `isometric` checkbox per tab, kept as `wifi.iso` / `bledev.iso` (`false` when flat), brings back the flat grids with their own keys; the canvases' spoken labels follow the mode. No data, route or API change. `web/tests/test_iso.c`.
- 2026-11-16 — [[direction-finding]] (new), [[cli-reference]], [[jsonl-schema]], [[index]], [[antenna-fixture-rev-n]] §10: `--df-iface NAME[@METRES]` (repeatable, up to 3) and `--df-origin`. Extra monitor-mode radios whose frames are read only for the transmitter address and level, into `src/df.c`'s per-transmitter, per-radio table (the sensor radio is radio 0); no frame from them reaches a detector. Under `--hop` they follow the sensor radio's confirmed channel. Two change-only records, `wifi_df` and `df_radio` (JSONL `2.2.0`). The page says what levels on a line cannot give: side, range, a bearing. No `--db`, slothweb or fleet part. Owner's request for the sensor B row of Alfa adapters.
- 2026-11-17 — [[contract]], [[architecture-split]] (#185 finding 1, owner: "split the header"): `dot11_data_status_t` moved from `src/dot11_data.h` to `src/dot11_data_status.h`, which `dot11_frame.h` now includes; the contract ships that header instead of `dot11_data.h`, so its 11 data-frame prototypes no longer ship unlinkable and `tests/contract/declared-not-defined.txt` holds only `sensor_health.h`'s 16 (the deliberate hook). The archive stays exactly `WEB_CORE_SRCS`; contract format stays 1 (no release had published the header set).
- 2026-11-16 — [[multi-radio-sensing]] (new), [[cli-reference]], [[jsonl-schema]], [[deployment]], [[direction-finding]], [[index]]: `--monitor-iface` is repeatable. The first is radio 0 as before; each further one (up to 3) is another sensor radio with its own handle and reader thread (`src/capture/mon_radio.c`) feeding the one 802.11 path, which now runs under a dispatch lock (`src/capture/probe.c`). A frame an identical copy of which another radio delivered within 5 ms of capture time is dropped before any counter, ring or detector and counted per radio (`src/mon_radios.c`; the window from 657 frame pairs measured on sensor B, at most 78 us apart). Under `--hop` the list is dealt out between the radios (`chanhop_split()`), each with its own scheduler; a radio lost mid-run has its channels dealt out again and is not reopened. `sensor_health` gains `mon_extra_radios` and, with any, `mon_dup_dropped`, `mon_dedup_evicted` and a `mon_rK_*` block per radio (JSONL `2.3.0`); each further radio is a `sensor` row. Probe-response latency, the monitor stream's freshness and radio 0's direction-finding level stay radio 0's. No `--db` schema change, no slothweb view, no fleet enforcement point touched. Owner's request ("go with multi radio mode").
- 2026-11-17 — [[slothweb]] § Direction finding (new), [[direction-finding]]: the WiFi view's direction-finding card. `web/src/web_df.c` keeps the newest `df_radio` (4) and `wifi_df` (512, the row written longest ago giving way) from sloth-wifi's feed, a malformed record refused whole; `GET /api/df` answers the radios and the transmitters two or more radios hear, `lean` first and the widest margin first, at most 128, `reported` telling "off" from "not known" by the stream's `jsonl_version` (2.2.0). The `rssi` / `level` arrays are not kept (the stream decoder skips nested arrays). `web/ui/df.js` (`window.SlothDf`) draws two tables, textContent only, with a footer saying what the card is not (a bearing, a side, a distance; unlike antennas give leans that mean nothing). In memory only: no store, no series, no MCP tool, no fleet export. Monitor's and Hybrid's. Tests: `web/tests/test_webdf.c`. `web/README.md`: the route row and a "Direction finding" section.
- 2026-11-17 — [[slothweb]] (owner: "on the spectrum displays for wifi and bluetooth I want you to color code finding by band channel and ssid. come up with a scheme that's easy to tell by color groupings"; then "don't remove any text labels"): the isometric WiFi channel waterfall colours by identity, the height still the value: band a hue family (2.4 GHz amber, 5 GHz teal-green, 6 GHz violet) on a floor strip, the band name and each column's top; channel a shade step (2.4 GHz 1/6/11 vs overlapping; 5 GHz UNII-1 / 2A / 2C / 3, DFS dashed; 6 GHz PSC vs the rest); the body the cell's busiest transmitters in their SSIDs' `--k-*` colours; a key with the window's SSIDs, one pressed fading the others. BLE Devices: a hue per device class (Trackers red-orange), the class panel's advertisers as shade steps, the proximity panel grouped by class with a per-address shade, a class key per panel. `web/ui/iso.js` `paint()` takes optional `segments` / `cap` and `grid()` per-column `floor` / `cap` / `groupColor` / `groupShort` (without them its canvas calls equal the old ones); tokens `--iso-*` in `web/ui/iso.css` for both themes. Every text label kept. `web/tests/test_iso.c`.
- 2026-11-17 — [[slothweb]] § M5's WiFi (owner: "the spectrum should show where the clients sit in the spectrum highlighting their channel"; then "when highlighting an ssid on the water fall make all the others 70 percent transparent"; earlier "don't remove any text labels"): the isometric WiFi waterfall gains a clients lane under the band strip (a diamond per channel sized by the clients named on it, the count beside it where it fits, coloured by the busiest one's AP's SSID or its MAC; a tick at the foot of each cell that named one) and a Clients group in the key; pressing a client traces its channels, marks its cells and fades the rest; an SSID or a client highlight fades the others to 70 percent transparent (`ISO_FADE` 0.3), and the two are exclusive. `/api/wifi/channels?mix=1` gains per-row `clients` and a `clients` list with each client's vendor, `laa`, channels (frames and cells as hex), bucket bounds and AP (sloth.db's `assocs`, else the stream's `assoc` records, kept in memory by `web_chmix_assoc()`), additive. A count is a floor: the mix names five transmitters a bucket. Every label kept; the grid's text calls are now eight. Tests: `web/tests/test_chmix.c`, `web/tests/test_iso.c`, `web/tests/test_prefs.c`.
- 2026-11-17 — [[direction-finding]] § Radios off the line (new), [[cli-reference]], [[jsonl-schema]] (owner: three Alfa adapters in a triangle, 2 m sides, "2D direction finding"): `--df-iface NAME@X,Y` and `--df-origin X,Y` place the radios in two dimensions (metres east, north). With three or more not on one line, `wifi_df` gains `bearing_deg` (one of eight compass points: the direction of the power-weighted mean of the radio positions from their centroid) and `bearing_err_deg` (15/30/45: what a 3 dB error on one radio does to it); `df_radio` gains `x_m`, `y_m`. Withheld unless every placed radio heard the transmitter, the quality is `lean` and that error is 45 degrees or less, which with 2 m sides is a transmitter within about three metres. One form of position per command line (exit 2). JSONL `2.4.0`, additive. slothweb's card does not show the new members yet.
- 2026-11-17 — [[slothweb]] § Direction finding, [[direction-finding]] (owner: "build it"): the WiFi view's direction-finding card shows the 2.4.0 members. `web/src/web_df.c` keeps `bearing_deg` / `bearing_err_deg` of a `wifi_df` and `x_m` / `y_m` of a `df_radio` (a pair together or not at all, the bearing one of eight points with an error of 15, 30 or 45 and never beside `along_m`, an east/north place never beside `pos_m`; anything else refused whole) and `GET /api/df` answers them. The card gains a bearing column (`NW 315° ±30°`, `-` when sloth withheld it) and a radio's position reads `1.00 m E, 0.58 m S`. Its footer no longer says "not a bearing": it says not a fix, an angle of arrival or a distance.
- 2026-11-17 — [[slothweb]] § Radar, [[fleet]] (owner: "don't show the distance rings for each wifi source anymore since we have direction finding now"): the Radar no longer draws a ring for each unlocated Wi-Fi device. Its hollow mark stays at its estimated distance, at the arbitrary angle from its address. A BLE device keeps its own dashed ring (direction finding does not hear BLE), and the per-band rings with their counts stay for both families.
- 2026-11-17 — [[alerts]], `alert-assessments/EVIL_TWIN.md` (#227): `EVIL_TWIN` went CRIT on a neighbour's same-band TP-Link mesh (two nodes' locally administered guest VAPs, vendor-IE + late arrival, the early node at -90 dBm on 11 beacons). Two changes in `src/alerts/rules_twin.c`: a `mesh_vap` context deduction (-35, `TWIN_C_MESH_VAP`, `+mesh VAP`) when both halves are locally administered and each has a globally administered parent on its channel under another non-empty SSID with its low five octets, the two parents different addresses sharing four octets and one main SSID (review: a copy of one AP's guest VAP on another LAA first octet, one parent for both halves, is not the shape); and a late arrival counts only against an original heard at least once a minute over its entry (`TWIN_STEADY_FRAME_S` 60, `src/alerts.h`, grounded on the reference host's weakest steady APs at 36-44 s a frame). Hard signals untouched; #193's lone late copy against a steady original stays CRIT at 55. No JSONL, schema or slothweb change. Tests: `tests/test_twins.c`, suite "twins: a mesh's guest VAPs (#227)".
- 2026-11-18 — [[aprs]] § The sample-rate trap, § The channel (#210): a decoder on the right channel demodulating 246 kHz off it, with every process in the pipeline reporting success. `rx_fm -s 22050` asks an SDRplay RSPdx-R2 for 22050 × 46 = 1,014,300 Hz; SoapySDRPlay3 0.5.3 gives it the device's native 2 MS/s and `rx_fm` keeps its ÷46, so stdout runs at 43,478 samples/s (43,520 measured) and Dire Wolf is told 22,050. The LO offset comes from the rate **requested** (253.575 kHz → 144.643575 MHz) and the rotation from the rate **delivered** (500 kHz), so sensor A demodulated 144.143575 MHz: flat discriminator noise, no error anywhere, `aprs_state` `live` and the log 0 bytes until `aprs_silent` six hours later. The page now carries the symptom, the arithmetic, a verification that needs no second radio (measure the stdout rate against the `-s` value — bytes/s ÷ bytes per sample, the divisor taken from the `rx_fm` build in use since nothing in this tree records it, or format-free by changing `-s` and watching whether the rate follows; a mismatch by an integer-ish factor means the device kept its own rate), the owner's host-side workaround (`-f 144.636425M -s 22050` with `direwolf -r 43478`, host config outside this repo) and why it is fragile — it compensates with both rates at once, so a SoapySDRPlay3 that honours the request or picks another native rate moves the result by hundreds of kHz, silently. The proper fix stays open and unchosen (ask for a native rate and resample, or another front end — SoapySDR + csdr, GNU Radio); the front end and the unit files are the operator's call (`agents/dark-factory.md` §4.3). Sloth never spawns `rx_fm` (the `execv|execl|popen|system(|fork(` grep over `src/main.c`, `src/aprs.c`, `src/capture/aprs_reader.c` is empty), so this is documentation, not code. § The channel's "144.894 MHz" no longer reads as evidence of a working chain: that LO was sensor B's, taken then for a benign fs/4 offset, and sensor B has decoded nothing since 2026-11-11. Docs only; no C change.
- 2026-11-18 — [[slothweb]] § The restyle, § M5's WiFi (owner: "a consistent color palette for wifi channels both 2.4 and 5ghz that's used throughout the app when device or ssid is shown. use cool colors for 2.4 ghz and warm colors for 5ghz ... like greenbar paper make an alternating pattern in lists where the alternate bar color is the background but 8% lighter"): one colour per 20 MHz channel, both themes, written in `web/tools/palette.c` `CHAN[]` as `--ch-N` (2.4 GHz cool, 5 GHz warm) and `--ch6-0..3` (6 GHz violet), the build failing on a fill under 3:1 on `--bg`, `--panel` or a stripe, the chip ink under 4.5:1 and CIEDE2000 floors (sorted neighbours 20, 1/6/11 25); `web/ui/chan.js` the only mapping; a chip wherever an AP, station, device or SSID is shown with its channel; the isometric waterfall's floor, tops, key and client trace on the same colours (`--iso-b*` gone). `web/ui/greenbar.css`: every list alternates, the surface 8% toward white (toward black on the light cream). `web/tests/test_chan.c`, `test_iso.c`.
- 2026-11-18 — [[cli-reference]] § sloth-rf, [[deployment]] §11, [[jsonl-schema]] `source_status`, [[alerts]], [[slothweb]] health page, `alert-assessments/SENSOR_SOURCE_DOWN.md` (owner: "have sloth-rf trim itself depending on what sensors are installed at startup"). Once at startup, before any reader is configured, sloth-rf reads `idVendor` / `idProduct` of each device under `/sys/bus/usb/devices` (through the receiver inventory's seam and `/sys` guard, `sys_usb_has_kind()` in `src/sys_status.c`; no libusb, no device opened) against `sys_usb_table[]`'s cited `sdr` rows. With no SDR, a file `--adsb`, `--aprs` (with `--aprs-freq` / `--aprs-silent-hours`) and `--rtl433` are not started, one stderr line each; their rows read the new `source_status` state `not_installed` (JSONL 2.5.0, additive), which `SENSOR_SOURCE_DOWN` never judges and `sources_configured` does not count. Never trimmed: `--adsb sbs://` / `beast://`, `--gps`, `--location`, `--victron`. A sysfs that cannot be listed (or lists 256+ entries), or a device whose ID cannot be read when no SDR is found, trims nothing; `sys_usb_table[]` gains the rest of systemd's software-radio hwdb rows (the RTL2832U sticks under their makers' IDs, osmocom librtlsdr's list, and USRP, FUNcube, Perseus, XTRX, HydraSDR, bladeRF legacy, nRSP-ST) so a clone stick is not read as no SDR; a SPEC that does not parse is left for the usual refusal. A trim that leaves nothing to read runs on idle, as an empty command line does, so slothweb reads the `not_installed` rows instead of a retrying rf socket. `--no-sdr-trim` turns it off. Startup only. `src/rf_trim.c` (RF group; `rf_trim_*` on `WIFI_FORBID_DEF_PATTERNS`), `tests/test_rf_trim.c`; slothweb shows the row as `no SDR attached` with no up/down series. The unit needs no change: `PrivateDevices=` touches `/dev` only and `/sys` stays readable.
- 2026-11-18 — [[slothweb]] § Fleet (the Radar), `web/README.md` Radar § Sources, `docs/web-ui-spec.md` §8.14 (owner: "on the radar screen add a selection view to include or exclude sensor sources. and remove the box of text for sources"): a `sources` fieldset of checkboxes in the Radar's top-left panel (satellites, aircraft, APRS, Wi-Fi, BLE, and fleet areas with a peer; Local only satellites), each with its live count; an excluded source is neither drawn nor picked and the side panel closes when its item's source goes off; kept per browser as `radar.src` (the old `radar.fleet` moves in). The fleet areas button folded into it. The bottom-left caption (`#radar-cap`) is gone: counts on the checkboxes, unplaced/located counts, fleet state and failed answers in the header, endpoints and the range rule in "about this view". `web/ui/radar.js`, `radar.css`, `index.html`; `web/tests/test_radar.c` (`test_radar_sources_js`), `test_prefs.c`.
- 2026-11-18 — [[cli-reference]] § sloth-rf `--no-sdr-trim`, [[deployment]] §11, `packaging/default/sloth-rf` (owner-approved fail-open guard on the startup trim): with no SDR on USB, a trim candidate whose input file was modified recently is kept, since something other than a local USB SDR may feed it (Dire Wolf on a sound-card TNC, readsb net-only writing `aircraft.json`, rtl_433 on `rtl_tcp` / SoapyRemote). Windows by writer cadence: 10 min for `--adsb` (readsb rewrites it about every second), 24 h for `--aprs` and `--rtl433` (written only on a decode; four times APRS's 6 h silence default). An mtime ahead of the clock is kept; so is a file `stat()` fails on for a reason other than absence (`EACCES` under the unit's sandbox or the file's modes), so its reader reports the real cause; a missing (`ENOENT`, `ENOTDIR`) or older file is trimmed as before. `stat()` only, through `rf_trim_test_set_mtime()` for tests; one `… kept: …` stderr line per kept input. No JSONL change. `src/rf_trim.{c,h}`, `tests/test_rf_trim.c`.
- 2026-11-18 — [[slothweb]] § The restyle (owner: "use that palette throughout the ui for all wifi devices and ssids and mac addresses depending on the current or last read channel", then "try to find a solution that works for both"): every Wi-Fi MAC and SSID the page writes is in its channel's colour (`SlothChan.mark()` in `web/ui/chan.js`): an AP its own channel, a station the one it was last heard on, an SSID its most recently heard AP's, from the new read-only `GET /api/wifi/lastch` (`web_sdb_last_channels()`: `beacon_aps`, `assocs`, `probe_clients`; out of scope under Local), else the record's channel, else the ink; the SSID's hash colour is no longer text's (the TUI unchanged). `web/tools/palette.c` `chan_check()` now holds each channel colour at 4.5:1 as text on `--bg`, `--panel`, `--panel-2` and their stripes as well as the chip's ink at 4.5:1, both themes, one set re-picked (CIEDE2000 drift at most 6.4 dark, 5.4 light, every floor kept). The greenbar's cost to text: the light theme's data colours are derived on the stripes too and a stripe row takes `--gb-*` for `--muted`, `--brass`, `--phosphor-mid` (`theme.css` untouched), so nothing light reads under 4.5:1; the dark data colours stay the TUI's, `--tui-dim` 3.95 and seven others 4.02 to 4.48 on a stripe, reported. `web/tests/test_chan.c`, `test_scope.c`, `test_tui_colors.c`, `test_iso.c`.
- 2026-11-18 — [[slothweb]], [[sdr-sweep]], `web/README.md` Reference, Spectrum, The WiFi view (owner: "move all source and description text that is usually in light grey to dialogs behind info buttons"; "expand the scale on the bottom of the spectrum map to show a full frequency chart and color code the bands ... make spectrums for each ham band with common ham frequencies and local repeaters mapped"; "on the wifi tab move the spectrum to the top"; "make the table with the scan 2 columns ... this table now becomes the key to the spectrum"; "range for the spectrum also controls the tables"): `web/ui/info.js` hides each view's static notes behind an `i` button and a dialog; the Spectrum tab's band strip is an allocation chart of ten service lanes, and `web/ui/hambands.js` draws a chart per US amateur band (plan, common frequencies, the newest sweep's level and peaks) with the operator's marks from `--spectrum-marks FILE` (`GET /api/spectrum?marks=1`); the WiFi view opens on the channels panel, the card's scan is two columns and the waterfall's key, and the window filters the tables.
- 2026-11-18 — `web/README.md` The WiFi view (owner: "move the client tracing to the clients table"): the trace the waterfall's key had as its Clients buttons is each clients-table row's key button; the clients the waterfall names that the table lacks are asked for by MAC and listed first.
- 2026-11-18 — [[pack-schema]] §6, [[architecture-split]] §3.4, [[jsonl-schema]] 2.6.0, `README.md` Build (#231, Stage 2 of #184): sloth consumes the intel pack. `intel/` holds the six packs it uses (`oui-builtin`, `attacker-ouis`, `camera-vendor`, `surveillance-endpoints`, `tool-fingerprints`, `ble-watchlist`) from sloth-comint pack 1.0.0 and `intel/LOCK`; sloth's own generator (`tools/intel_gen.c`, `tools/intel_read.c`, written against the public pack schema) verifies every pack against its manifest and LOCK and writes `build/intel/*.inc`, which `src/oui.c`, `src/wifi_oui_attacker.c`, `src/camera_vendor.c`, `src/vendor_watchlist.c`, `src/tool_fingerprint.c` and `src/ble_watchlist.c` include; lookups unchanged; parity with the hand-kept rows proved by `make intel-parity`. `intel_pack` `{"version","hash"}` on every `sensor_health` and on the alerts whose rule consulted a table (`fire_stage_intel()`); not in the fleet export. `make update-intel PACK=<dir>`. `tests/test_intel_pack.c`.
- 2026-11-19 — `web/README.md` Reference, the detail column (owner: "the UI has a column that is 1/4 of the width for the same view ... when you click something that opens a detail view it creates a new row of that detail view in the scroll view"): the device, BLE, SSID and KARMA drawers open as cards in a docked quarter-width column (`web/ui/dock.js`), each minimised to a line, closed, and kept current; Esc closes only the card the focus is in.
- 2026-11-19 — [[contract]] *parity/* (sloth#233, Stage 3 of #184): the contract grows, additively and still `contract_format` 1, what slothweb's suite read out of this tree and sloth-mesh may not: `schema/sqlite-schema.md` (the SQL box's recipes), `fixtures/jsonl_ptr_fixture.h`, and `parity/` (`constants.tsv`, `akm-names.tsv`, `ip-color.tsv`, `literals.tsv`, `pins.tsv`, `fire-sites.tsv`), written by `tools/contract_parity.c` from `tests/contract/literals.txt` and `tests/contract/pins.tsv`. A pin that no longer holds stops `make contract`; `make contract-check` regenerates every `parity/` file from the tree and compares. The detail audit and the TUI colour captures stay sloth's side until Stage 4.
- 2026-11-19 — [[architecture-split]] §3.5 (#233, Stage 3 of #184): `SpaceTrucker2196/sloth-mesh` (the README-only `sloth-dash` renamed) created from this tree at `56d9c7f2` with `git filter-repo` (web/ less web/data/, the web specs, the screenshots, slothweb.service, the three slothweb fuzz harnesses), merged onto its initial commit as an unrelated history. It builds against contract 1.8.7 from `b4f4eb96` and sloth-comint pack 1.0.1; binary, unit and store keep their names, deployment is unchanged until Stage 5, and later `web/` commits are ported by its `tools/port_from_sloth.sh` until Stage 4. §5 item 2 and §6's libsloth-wire question answered by [[contract]] *parity/*.
- 2026-11-19 — [[slothweb]] (owner: "for the larger graphs in the ui when there is a time domain express that in the isometric waterfall graph format like we have for spectrum using color coding where appropriate"; "all 4"): `web/ui/isochart.js` (`window.SlothIsoChart`) draws the Overview's now vs normal, the WiFi clients chart, deauth and probe-flood rugs, the Activity band and all-keys charts and the device drawer's week through `SlothIso.grid`; a series against its band folded into rows and coloured above, within or below it (a day-folded tooltip on the sensor's clock, as its columns), lanes as columns with time receding; an `isometric` checkbox per panel, kept only when off (`nvn.iso`, `wrug.iso`, `wprobe.iso`, `act.iso`, `drweek.iso`). No data, route or API change. `web/tests/test_isochart.c`.
- 2026-11-19 — [[post-protocol]] (new, vendored from sloth-ios at `ver=1.0`), [[slothweb]] § Sensor posts, [[cli-reference]], [[fleet]] (#205 slice 1, owner rulings 2026-11-19): slothweb reads sloth-ios sensor posts. `--post HOST:PORT` (repeatable, tailnet only unless `--post-allow-outside-tailnet`, refused under `--strict`), one read-only reader per post, `/api/posts` roster with the `ios_post` identity and per-type counts; only `ble_contact` may travel to a peer (`web_post_type_travels()`). `web/src/web_posts.c`, `web/tests/test_posts.c`.
- 2026-11-19 — [[capture-scope]] § The joined network (#234, owner request 2026-11-19, ruling the same day: alerts stay): under Monitor slothweb leaves the managed card's joined network out of the inventory (APs, clients, probes, SSID detail, devices, arrivals, radar, live records); Hybrid shows it. The network is learned from the stream (`wifi_sta`, `wifi_ap`, `beacon`, `assoc`, `eapol`) in `web/src/web_own.c`; list answers carry `own_hidden`. `web/README.md` Capture scope.
- 2026-11-19 — [[architecture-split]] §3.6, [[architecture]], [[deployment]], [[slothweb]], [[slothweb-mcp]], [[vendor-research]], [[cli-reference]], [[index]], `README.md` (#235, Stage 4 of #184, owner: "continue with architecture changes"): `web/` is removed from this tree, with the Makefile's slothweb section, the `web*` targets, the three `fuzz_web_*` harnesses, `slothweb.service`, `/etc/default/slothweb`'s template and slothweb's half of `make install` / `install-service`. slothweb installs from sloth-mesh (its `make install` and `make install-service`, with the same refusals); `sloth-migrate-sensor --with-slothweb` reads slothweb's unit from `SLOTH_MESH_SRC`. The contract's contents are unchanged (`CONTRACT_WIRE_SRCS`, `tools/contract_palette.c`), and CI's `mesh-against-contract` builds and tests sloth-mesh against each commit's contract. The `vendors` count marker is gone with the entry files; the pages state 276 as of the cut. The system map names three repositories.
- 2026-11-19 — [[contract]] (#235 review): the archive's source list named as `CONTRACT_WIRE_SRCS` and `palette.json`'s writer as `tools/contract_palette.c`; the web-ui, web-visual and web-frrs specs carry a where-it-lives note (sloth-mesh); one dead link into `../web/README.md` repointed.
- 2026-11-19 — [[deployment]] §12, §12.1, [[architecture-split]] §3.7 (#236, Stage 5 of #184, owner: "Go"): one host, three packages. The sloth account's sysusers line is carried byte for byte by sloth, sloth-mesh (`slothweb.conf`, new) and sloth-comint; no unit requires another; slothweb's `--comintd` (loopback only, bounded, cached, snapshot fallback; `/api/health` `intel_source`); the five degraded modes and where each is tested; `tests/deploy/test_three_repos.sh` and CI's `three-repos` job (`debian:trixie`); the migration note: nothing renamed, where each piece now comes from.
- 2026-11-19 — [[architecture-split]] §3.7 (#236 review): slothweb's `--comintd` JSON reader refused a string with no room left for its NUL (a write past its text buffer, fixed in sloth-mesh); CI's `three-repos` fetches sloth-comint's whole history and verifies only the three packages' units.
- 2026-11-20 — [[alerts]] § A weak label read off one beacon (new), [[cli-reference]] `twin.crit_min_beacons`, `docs/views/alerts.md`, `alert-assessments/EVIL_TWIN.md` (#232): `EVIL_TWIN`'s weak/strong branch raised three CRIT rows at 85 % in a day on sensor B, both pairs dual-band car hotspots (locally administered BSSIDs one octet apart, one SSID, opposite bands), each `WEP` side a single 5 GHz beacon at -86 dBm with the Privacy bit set and no RSN IE that parsed — which is exactly what `beacon_parse_ies()` labels `WEP`. That branch starts at `TWIN_W_WEAK_CLONE` (85) and does not gate on `twin_evidence_score()`'s return value, so it had none of #188's guards: no beacon floor, no fuzz-counter check, no sibling context. Three changes. `enc` is **upgrade-only within a beacon-table entry** (`beacon_record_ev()`, `src/beacon_snoop.c`): it was written at slot creation and never again, so the first beacon decided it for the entry's life; a later beacon whose RSN or WPA IE parses now replaces a Privacy-only guess, a weaker parsed posture never replaces a stronger one, and a weaker *inferred* one (OPEN, WEP) is refused outright so a flipped Privacy bit cannot hide an `OPEN_SETUP_AP` finding — a real per-BSSID downgrade stays `ssid_akm_history`'s to record. One rank table (`beacon_enc_rank()`) now serves this and `rule_ssid_confusion`'s downgrade score, which had a copy of it. And the branch demotes, relabels and takes `TWIN_C_WEAK_UNPROVEN` (65) off the confidence for three shapes: `ev.sibling` (`dual-band sibling, weak/strong split`), a weak half with `fuzz_truncated_rsn` or `fuzz_ie_overruns` ever counted (`weak side's IEs malformed, enc unread`), and a weak half under `twin.crit_min_beacons` beacons (`single weak beacon, enc unconfirmed`) — the knob #188 added, reused rather than a second number. None suppresses, on the inventory-approved precedent already in that branch; a hard signal exempts the two enc tests (on a sibling pair the only hard signal reachable is an inventory mismatch, since the sibling return clears the rest). A clone heard in earnest on clean beacons under a protected SSID is still CRIT. `frame_count` 0 stays "cannot say". No JSONL, schema, contract or fleet change. Tests: `tests/test_alerts.c` suite "the weak/strong branch's own guards (#232)" and `tests/test_beacon_snoop.c` "`enc` is upgrade-only"; nine mutations recorded in the tests' comments. The assessment page's inline anchors below "Branch 1" were already ~380 lines stale from #188/#227 and are flagged there rather than renumbered by arithmetic.
- 2026-11-20 — [[alerts]] § A weak label read off one beacon, `docs/views/alerts.md`, `alert-assessments/EVIL_TWIN.md` and the 20 `rules_twin.c` `rule_file` anchors (+9) (#232 review): the malformed-IE demotion now applies to a `WEP` weak half only. `OPEN` is read off a clear Privacy bit, which a lost or cut-short RSN IE on a protected AP never produces (802.11-2020 §9.4.1.4), and `fuzz_truncated_rsn` / `fuzz_ie_overruns` are the transmitter's to set, so as shipped an OPEN clone heard in earnest could put one tag-48 element of length 3 in its beacons and drop from CRIT at `suspected impersonation` to WARN at 30 %. Test `test_twin_open_clone_cannot_buy_a_demotion_with_bad_ies`, seen red on the shipped code.
- 2026-11-20 — [[retention]] § 2b (new), § 2.3, [[sqlite-schema]] (schema v17, `random_devices_daily`, § Planner statistics), [[cli-reference]] `retention.random_repeat_s` (#239, owner ruling of that day): a locally administered address last heard more than 7 days ago, heard for no longer than `retention.random_repeat_s` (600 s) and grouped with no SSID is purged from `devices` with its own `probe_clients`, `pnl_clients`, `pnl_ssids`, `device_positions` and `wifi_merged` rows and counted into `random_devices_daily` (day UTC, `sources`), which is never pruned; one bounded batch per maintenance and per tick. The hourly maintenance runs `PRAGMA analysis_limit=400; PRAGMA optimize`; `sqlite_stat1` holds names and integers only and no `sqlite_stat4` is collected. On the sensor A copy the first pass took `devices` from 87,224 to 42,229 rows.
- 2026-11-20 — [[retention]] § 2b (#239 review): a random-purge pass still walking when the next hourly maintenance comes continues from its cursor instead of restarting, so a long `db.interval_secs` over a large table cannot starve the tail; and grouping by an observation-tier row (`seqnum_correlations`, `eapol_events`) lasts only `db.retain_days`, stated.
- 2026-11-20 — [[data-socket-exposure]] § 4.1 (#240): a client the idle or stall rule closes gets one stderr line naming the rule, how long nothing moved, the limit, the connection's age, bytes sent, records dropped and bytes queued; a client that hangs up writes none.
- 2026-11-20 — [[ubertooth]] § BLE: trusted length, and the CRC sloth checks, [[jsonl-schema]] 2.7.0 (`btcap_crc_bad`, `btcap_crc_ok`, `btcap_crc_unchecked`), `research/bluetooth/ubertooth-link-types-and-core-clauses.md` §3.1.1 (#144, owner decision of that day): `ubertooth-btle -n` checks no CRC, so bit-errored advertisements became near-duplicate advertiser rows on sensor B. sloth now computes the Core Specification v5.4 Vol 6 Part B §3.1.1 CRC-24 (CRCInit 0x555555) over every advertising packet whose CRC octets are in the record and inside the Ubertooth's 50, and drops a mismatch before decoding it, into its own bucket `btcap_crc_bad` (not `btcap_drop`). A record without its CRC is decoded as before and counted `btcap_crc_unchecked`; a match is `btcap_crc_ok`, the denominator of the bit-error share. Data-channel PDUs and BR/EDR unchanged; DLT 192 checked the same way.
- 2026-11-23 — [[collection-cycle]] (new page, #252): how sloth processes data over time, cycle by cycle (frame, tick, minute, hour, day, week, session/sweep/handoff, release), each step marked `today` or with the issue that proposes it, mapped to the FM 2-0 (2004) intelligence process; links added from [[index]], [[retention]], [[alerts]] § 2.2, [[direction-finding]] and [[fleet]] (sloth-mesh #19, open work). Two rows corrected against the tree while building the page: "Planner statistics" and "Intel pack pinned... in `sensor_health`" are `today`, not `#239` / `Stage 2 of #184` as the issue's draft text had them — both landed (`db_maintain`'s `PRAGMA optimize`, 2026-11-20; `jsonl_intel_pack()` unconditionally on `sensor_health`, #184 Stage 2/#231, 2026-11-18) before this page was written.
- 2026-11-23 — [[coverage-assessment]] (new page, #242 slice 1): each alert kind declares its input, 802.11 frame classes, band, evidence shape and needed configuration in `include/sloth_alert_inputs.def`; `cov_rule_status()` derives `observable`, `partly` or `blind` with a reason word. No output yet: no record, report section or view shows it.
- 2026-11-23 — [[coverage-assessment]] § 4 (new), [[jsonl-schema]] 2.8.0 (#242 slice 2): both daemons derive each tick which of their alert kinds can fire and write `rule_status` (per kind, change-only) and `coverage` (the summary), with `rules_observable`, `rules_partly`, `rules_blind` on `sensor_health`; a `--replay` run is not assessed.
- 2026-11-23 — [[coverage-assessment]] § 6 (new), [[jsonl-schema]] 2.9.0, [[sqlite-schema]] v18, [[retention]] (#242 item 2): sloth-wifi writes `coverage_interval` once a minute (time and frames per radio and channel from the hop scheduler's dwell accounting, radio time by band and its share, frames by class counted in the monitor path under its existing lock, capture and monitor drops, sources at the end) and a `coverage_intervals` row, observation tier; v17 → v18 creates the table; a `--replay` run writes none.
- 2026-11-23 — [[coverage-assessment]], [[jsonl-schema]], [[sqlite-schema]], [[retention]] (#242 item 2 review): v18 needs sloth-mesh's `WEB_SDB_SCHEMA_MAX` 18 installed first (the current slothweb refuses a v18 file whole); an overflowed channel's time stays in the band totals; the sampler reads the clock after the hop stage; the record's nested members and what slothweb's decoder keeps; the retention tier table lists the 22 observation and 24 entity tables `src/db.c` walks.
- 2026-11-23 — [[coverage-assessment]] § 7 (new), [[alerts]], [[cli-reference]], [[jsonl-schema]], `alert-assessments/SENSOR_SUPPRESSED.md`, `docs/views/alerts.md` (#242 item 4): the own-state alert `SENSOR_SUPPRESSED` (first exemption form, appended to `include/sloth_alerts.def`, `ty` 100; `sloth-wifi` only, WARN): one incident per signal, `suppressed:evict` (a synthesis table evicting `suppress.evict_per_min`, 600, or more a minute; flow rings and `evidence_frame` not judged), `suppressed:drop` (a capture handle dropping `suppress.drop_pct`, 1 %, of `ps_recv` and at least `suppress.drop_min`, 100, in a minute) and `suppressed:silent` (a channel heard earlier silent for `suppress.silent_intervals`, 3, coverage intervals while its band is heard), held and closed `recovered` after 120 s clear; never on `--replay`. Thresholds from a 115 s look at the reference sensor's live stream (busiest table 42 evictions a minute, no drops, no silent channel), no source. While open, the kinds whose evidence it costs read `partly` with the new reason word `suppressed` (`cov_env_t.suppressed`, `suppressed_frames`, filled from the open incidents by the capture filler; `cov_rule_status()` stays pure). JSONL stays 2.9.0 (a new `ty` value and reason word, no field). Tests `tests/test_sensor_suppressed.c` with hand-built probe requests; every absence assertion seen red under a mutation.
- 2026-11-23 — [[coverage-assessment]] § 7, [[alerts]], [[jsonl-schema]], [[alert-remediation]], [[what-sloth-does]], `alert-assessments/SENSOR_SUPPRESSED.md` (#242 item 4 review): an operator's clear keeps the channels `SENSOR_SUPPRESSED` has heard, so a channel jammed before it can raise the signal again; the silent-channel default is stated as unmeasured (the look's `hop_silent_channels` counts never-heard channels); hand-written kind counts follow the build (96 in sloth-wifi; 24 / 37 / 35 in the § 4 example) under count markers; `recovered` lists `SENSOR_SUPPRESSED`; slothweb withholds its detail until sloth-mesh audits it; the 2.9.0 rationale cites the unreleased bump, not a rule against value bumps.
- 2026-11-23 — [[coverage-assessment]] § 8 (new) and § 5, [[posture-report]], [[cli-reference]], `docs/views/stats.md` (#242 item 3): `--report` gains a "Collection coverage" section and `--report-json` a last member `coverage` (the three counts, the blind and partly kinds grouped by reason with their inputs, the radio figures, the newest coverage interval, open `SENSOR_SUPPRESSED` incidents, the two limits, verbatim from § 5 and held to it by a test; "not assessed" and why, no count, before the first sample and on `--replay`); the Stats view (`6`) gains a "Collection gaps" section with the same grouping, word-wrapped to the terminal. sloth-rf has no report and no view. No stream or schema change.
- 2026-11-23 — [[coverage-assessment]] § 8, [[cli-reference]] (via `--help`), `docs/views/stats.md` (#242 item 3 review): the gap groups hold every blind and partly kind (a reason missing from the order fails the build; a pairing it does not name is listed after it), "every rule is observable" follows the counts; the Stats view shortens the gaps to one line of counts when the full list would push the traffic sections off a short screen; `sloth-wifi --help` names the collection coverage under `--report` and `--report-json`, as cli-reference.md already did.
- 2026-11-23 — [[preflight]] (new), [[cli-reference]], [[coverage-assessment]], [[index]] (#247): `sloth --preflight [options]` checks the command line's set-up and exits, starting nothing: interfaces and monitor mode (a read-only nl80211 `GET_WIPHY` says whether a phy supports it), the regulatory domain (`GET_REG`), the clock against the intel pack's date (`intel_pack_date()`, intel/LOCK's date, now compiled in) and `adjtimex`, a loopback gpsd (connect and read its greeting, nothing sent), free space under each output path against `db.max_mb`, the `--db` schema (opened `immutable=1`, never migrated), the pack's age (warn past 90 days), the BLE and replay sources, under-voltage and temperature through `sys_status`'s readers, the passive contract, the data socket's directory, the notification path (`n/a`: sloth has none; sloth-mesh#18) and the rule statuses the configuration would have (an expectation, by `cov_rule_status()`). Exit 0 / 1 / 2; `--json` the same as one object. A test runs it with every output path in a fresh directory and asserts nothing appears (seen red); sloth-rf gets it later.
- 2026-11-23 — [[preflight]], [[cli-reference]], [[coverage-assessment]] (#247 review): `--monitor-only` with no monitor radio fails (the run refuses, exit 1); a `--df-iface` or further `--monitor-iface` not in monitor mode is left out, not a passive failure, and a named radio that is absent is not described as in monitor mode; a phy-sharing interface that is down is listed, not warned, and the ok line names the active monitor flag as not checked; storage fails an existing output path the run refuses (`sfile_validate_stat()`: symlink, type, group/other bits, links) and `--pcap-dir` = `--eapol-dir`, and warns on one owned by another account; a `schema_version` row with no version fails; the netdev listing (128) reports its cut and named interfaces are read by their own path; every `--iface` (32) reaches the checks; `--json` writes non-UTF-8 bytes as `\ufffd`; no "enabled" opt-in notice under `--preflight`; the `gnss` row and the service-unit note (no `SuccessExitStatus=` for `ExecStartPre=`) corrected; the dates of the #247 lines are the commit's, 2026-11-23; the Synopsis names `--preflight`. `tests/replay/preflight_cli.sh` drives the linked binary.
- 2026-11-23 — [[coverage-assessment]] § 9 (new), [[jsonl-schema]] 2.10.0, [[sqlite-schema]] v19, [[posture-report]], `docs/views/alerts.md` (#246): every finding carries `complete` (`full` or `partial` with `complete_why`: `source_down`, `source_stale`, `suppressed`, `drops`, `hop`), `latency_ms`, `corroboration` and `src_state` on `alert` and every `alert.*` record, each omitted while not known; evidence only, no rule fires differently. The hop state over a finding's evidence window comes from a bounded dwell history (`src/cov_timeline.c`, 1024 retunes, fed by both hop service paths), not the minute record; drops from a per-tick sample of the monitor handle. The evidence ring records each frame's radio. `alert_incidents` gains the five columns (v18 → v19, five ALTERs). The TUI's alert detail and `--report` show them on one line, and a partial finding's title line there says `(partial: WORD)`; the alert's `title` field does not change. Not built: `rx`, corroboration by another source kind or site.
- 2026-11-23 — [[coverage-assessment]] § 9, [[jsonl-schema]], [[cli-reference]], [[posture-report]], `docs/views/alerts.md` (#246 review): a finding whose cited frames have partly or wholly left the evidence ring is not stamped `full` (no latency either); a `full` incident keeps `full` when a later evaluation cannot judge, as sloth.db does; a `--replay` carries no `corroboration`; `--help` and cli-reference name the report's finding quality and `findings`; the sloth-mesh consumers named (`web_live.c`, `web_slothdb.c`).
- 2026-11-24 — [[exposure-report]] (new), [[jsonl-schema]] 2.11.0, [[posture-report]], [[coverage-assessment]] § 10, [[cli-reference]] (and `--help`), [[index]] (#243): "What this site reveals" in `--report` / `--report-json` and the change-only `exposure_summary` record (sloth-wifi's). `include/sloth_exposure.def` puts each alert kind in at most one of six groups (network names, device makes and presence, clear-text credentials, self-announcing devices, weak encryption lanes, setup mode), held row for row to `sloth_alerts.def`; each grouped kind's fix is the first Fix step of [[alert-remediation]], held to the page by a test. Scope is the designated networks and rostered devices, tied through the alert key; with nothing designated the section names the flags and lists nothing. Each group states its rules' observable / partly / blind counts and reasons, so an empty group reads "Nothing found, rules observable." or "Not observable: <reason>". The record carries kinds, counts, words and times only and does not reach sloth-mesh's fleet export.
- 2026-11-24 — [[exposure-report]] § 2, § 3, § 4, § 6, [[jsonl-schema]], [[coverage-assessment]] Status, [[cli-reference]] Last updated (#243 review): with BSSIDs designated a twin beaconing the designated SSID is not the site and an address in the key decides; a raw SSID is matched only in `SAE_PSK_REGRESSION`'s key position; a camera keyed by UUID, USN or instance name is tied to a rostered device by its alert's `match_ip`; § 3's example no longer misdescribes sensor B; `evidence` names its fallback to `count`.
- 2026-11-24 — [[handoff]] (new), [[cli-reference]] (and `--help`), [[index]] (#250): `sloth --handoff DIR` writes the site handoff packet and exits, starting nothing: `config.json`, `preflight.txt` / `.json` with the rule status counts, `networks.tsv` (designations and roster), `baseline.tsv` (the `--baseline-in` file), `snapshot.tsv` (a `# sloth-snapshot v1` file from `beacon_aps` that `--baseline-in` reads), `findings_open.tsv` (open / unclosed), `findings_closed_30d.tsv` (by kind), `interference.md`, an empty `false_positives.txt` (triage is sloth-mesh's) and `README.txt`; DIR new or empty, `0700`, files `0600`. `sloth --interference-report FILE [--from T] [--to T]` writes one section per `RF_DEGRADED`, `RTS_FLOOD` or `GNSS_JAMMING` episode: times, channel or transmitter, the rule's figures, the radios' time on the channel and frames / control frames per minute during and before from `coverage_interval` rows, the APs on the channel with client counts, "not located". sloth.db is read-only (`?mode=ro` when its `-wal` holds frames, else immutable). No packet file holds a column sloth-mesh's `web_secret.h` withholds.
- 2026-11-24 — [[handoff]] § 1, § 4, § 5, [[cli-reference]], [[sqlite-schema]] (#250 review): the line above overstated it: `interference.md` copied `alerts.detail` for its three kinds, which `web_secret.h` withholds; it now parses the figures out and copies no detail text, and of `alert_incidents.key` writes only the channel number and the RTS transmitter's address. The retry figures count frames of every type, not data frames. "Before" takes only coverage intervals that closed before the episode opened, so an episode inside one interval no longer reads the same rate twice. The AP list is by overlap, not span, and a channel number heard on two bands is said to be. At most 200 episodes, the latest, and each coverage scan bounded on the `last_seen` index. GNSS_JAMMING is reported from sloth-rf's own database (`--db /var/lib/sloth-rf/sloth-rf.db`), and the report no longer infers which daemon wrote a file's GNSS rows. `--interference-report` refuses a FILE that is `--db` or its `-wal`, `-shm`, `-journal`; `--to` includes the day or minute it names; `--handoff` announces no opt-in as enabled.
- 2026-11-24 — [[record-integrity]] (new), [[sensor-compromise]] (new), [[jsonl-schema]] 2.12.0, [[cli-reference]] (and `--help` of both daemons), [[preflight]], [[pcap-export]] § 5, [[index]] (#251): step 0 recorded (only the evidence manifests were hashed; the JSONL file, sloth.db and reports were not; nothing is signed). `--jsonl-chain N` writes a `chain` record to the `-o` file after every N records (SHA-256 of the block and of the previous chain record; a genesis per open; seals at exit and at each report) and `pcap_sha256` beside `pcap_path` on `alert.*`; off, no byte changes (replay-check compares both ways). `sloth --verify PATH` checks a chained file or an evidence directory's manifests and names the first break, exit 0 / 1 / 2. `--report` prints the head. No signing key. `--preflight` gains `pcap-dir-at-rest` / `eapol-dir-at-rest`: warn when captures are kept over 7 days on a disk with no dm-crypt under it (read from `/sys/dev/block`, LVM-on-LUKS walked; fscrypt and self-encrypting drives not seen, btrfs / ZFS / tmpfs not checked).
- 2026-11-24 — [[record-integrity]] § 2, § 3, § 4, § 5, [[jsonl-schema]] (`chain`, `pcap_sha256`, the `jsonl_version` row, Sources), [[posture-report]], [[cli-reference]], [[sensor-compromise]] step 3 (#251 review): the `chain` record carries `n`, and `--verify` calls `N` or more unchained lines after a segment's last chain record a break (a segment's chain records removed with its genesis kept used to verify as "not covered"); `--verify` lists every segment's head; `pcap_sha256` is read through the exporter's pinned directory, not the `pcap_path` string; the report's Record integrity section and `jsonl_chain` member are documented; the handoff packet is no longer said to carry the head. Still `2.12.0` (unreleased).
- 2026-11-24 — [[passive-cueing]] (new), [[cli-reference]] (and `--help`), [[jsonl-schema]] 2.13.0, [[coverage-assessment]] Status, § 7, § 11, [[alerts]], [[multi-radio-sensing]], [[index]], `alert-assessments/SENSOR_SUPPRESSED.md` (rule_file repointed), `docs/views/alerts.md`, `MISSION.md` § 2 (a dated note, no rule text) (#248, owner rulings of 2026-11-23): `--cue`, off by default, announced, refused under `--strict` (exit 2), ignored without `--hop`. A new `EVIL_TWIN`, `KARMA_AP`, `KARMA_PROBE_FORGE`, `DEAUTH_FLOOD`, `PMKID_HARVEST` or `HANDSHAKE_HARVEST` incident holds the hop scheduler 4x its normal plan on the channel of its first cited frame for 120 s. Caps: 4 at once, 8 started per 10 min, and per radio the cued dwells may not exceed the uncued ones (cues ≤ 50 %, every other channel ≥ half its normal share, also enforced when each cued dwell is planned). Refusals counted; the cap refusals feed `SENSOR_SUPPRESSED`'s new `suppressed:cue` (`suppress.cue_refused_per_min`, 5, unmeasured). The `cue` record and `sensor_health`'s `cue_*` fields, only under `--cue`. Receive-only test with a tripwire platform; every absence assertion seen red under a mutation. Not built by ruling: `sloth-rf` recordings, cross-site cues.
- 2026-11-24 — [[passive-cueing]] § 4, § 6, § 8, [[jsonl-schema]] (`cue` reason, `cue_*` rows, History, Sources) (#248 review): an incident is offered once for as long as it stays open (the seen set is the open incidents, not a 128-id ring); every `cue` record of a poll is written (flushed per request, the 32-event queue never fills); a share too short for any cue refuses `share_small`, not a limit, so three radios on the default list no longer raise `suppressed:cue` on ordinary findings; `cue_cued_ms` survives a re-deal; the `cue_*` members are written whenever `--cue` is on; `src/cue_live.c` on the Sources line.
- 2026-11-24 — [[passive-cueing]] § 6, [[multi-radio-sensing]], [[cli-reference]] (and `--help`), [[jsonl-schema]] (`cue` reasons) (owner ruling): the `--cue` 50 % limit is over all sensor radios together, with a per-radio floor (rotation at most twice as long); three radios on the default list now run two cues instead of none. One radio unchanged.
- 2026-11-24 — [[alert-remediation]] (`SENSOR_SUPPRESSED` Sources): cites `alerts.md` and `jsonl-schema.md`, which the contract ships, instead of `coverage-assessment.md`, which it does not; sloth-mesh's knowledge-base test requires an own-state kind's sources to be in the contract.
- 2026-11-26 — [[sqlite-schema]] v20, [[retention]] (#228 step 5, owner ruling 2026-11-25): one new table, `twin_evidence_snapshots`, the `twin_evidence_t` vector behind an `EVIL_TWIN` candidate pair's confidence, written every poll from `twins_snapshot()` alongside `twin_episodes`. Local only (no JSONL field, no fleet-share row). On the finding tier beside `karma_candidates` and `rogue_radius`, but — unlike every other table in `src/db_schema.c` — overwritten on conflict rather than latched to a high-water mark, because a future labelled-training pass needs the vector as most recently observed, not the loudest it ever reached. v19 → v20 is `CREATE TABLE IF NOT EXISTS` and its index, additive.
- 2026-11-26 — [[index]], [[what-sloth-does]], [[sloth]] (the Citizen SIGINT mission, operator 2026-11-26; `MISSION.md` §1–§6 rewritten under that authorisation): sloth is an open, receive-only tool for RF signals intelligence. The index opens with the mission and lists ADR 0011; what-sloth-does gains the BLE, GNSS, ADS-B / APRS / rtl_433 and spectrum rows of its sensing table, a one-line version without the stale "~61" count, `MISSION.md` §2 rule 6 ("radios, not people", operator 2026-11-25) and the lawful-use pointer; sloth.md's summary, binaries and never-does list are rebuilt from the tree at v1.8.7 (its "no active scanning, no kernel-state modification" predated the 2026-10-14 charter). No behaviour change.
- 2026-11-27 — [[jsonl-schema]] 2.14.0 (#255, field report from Ursa, Beta-Site): `wifi_csa_event` and `captive_portal_event` each wrote the frame's own time under the key `ts`, a key `start_obj()` had already written once for the line's emit time — every emitted line of both types carried a duplicate key. slothweb's decoder flags a duplicate key and drops the record rather than resolving it last-value-wins, so every `wifi_csa_event` and `captive_portal_event` line was lost (measured on Beta-Site: 139/177,168 lines in 40 s, all `wifi_csa_event`, and 100% of `socket_decode_by.duplicate_key` after 11 minutes of uptime). `src/jsonl.c`'s two emitters now write the frame's own time as a new field, `event_ts`; `ts` keeps the emit-time meaning every other record gives it. The identity key for both records is now `event_ts`, not `ts`. No other field changed.
- 2026-11-25 — [[alerts]] § Finding lifecycle (new), [[jsonl-schema]] 2.15.0 (`alert.preliminary`, `alert_lifecycle`, `state`, `value_period_s`, `prelim_at`, `confirmed_at`, `withdraw_why`, reasons `withdrawn` and `lapsed`, History), [[cli-reference]] (and `--help` in both daemons: `--no-preliminary`, `--value-period`), [[collection-cycle]] § 2.2, § 2.3, § 3, [[sqlite-schema]] (a preliminary is not a row), `alert-assessments/PMKID_HARVEST.md` (first evidence and the withdrawal rate; rule_file repointed), `alert-assessments/HANDSHAKE_HARVEST.md` (rule_file repointed), `research/papers/steube-2018-pmkid.md` § First evidence (#245): the finding lifecycle, on by default, `PMKID_HARVEST` the first kind on the preliminary list.
- 2026-11-25 — [[sqlite-schema]] (v21, built as v20 and renumbered 2026-11-27 over #228's v20: `alert_incidents.state`, `prelim_at`, `confirmed_at`, `withdraw_why`, the v20 → v21 step, a preliminary incident is a row there and never an `alerts` row), [[alerts]], [[jsonl-schema]], `alert-assessments/PMKID_HARVEST.md` (#245): the finding lifecycle in `sloth.db`.
- 2026-11-25 — [[alerts]] § Finding lifecycle, [[cli-reference]], [[jsonl-schema]], [[collection-cycle]] § 2.2, `alert-assessments/HANDSHAKE_HARVEST.md` (first evidence and the withdrawal rate; rule_file repointed), `research/tools/hcxdumptool.md` § First evidence (#245): `HANDSHAKE_HARVEST` joins the preliminary list (a deauth burst before any reconnect, 30 s).
- 2026-11-25 — [[alerts]] § Finding lifecycle, [[cli-reference]] (sloth-rf `--no-preliminary`), [[jsonl-schema]], [[collection-cycle]] § 2.2, `alert-assessments/GNSS_JAMMING.md` (first evidence and the withdrawal rate), `GNSS_TIME_JUMP.md`, `GNSS_POSITION_JUMP.md`, `GNSS_SPOOF_SUSPECT.md` (rule_file repointed), `research/gnss/jamming-detection.md` § First evidence (#245): `GNSS_JAMMING` joins the preliminary list (the indicator before its hold, 30 s).
- 2026-11-25 — [[alerts]] § Finding lifecycle, [[jsonl-schema]] (`withdraw_why`), `alert-assessments/HANDSHAKE_HARVEST.md`, `GNSS_JAMMING.md`, `research/tools/hcxdumptool.md`, `research/gnss/jamming-detection.md`, `research/papers/steube-2018-pmkid.md` (#245 review): a preliminary's window is counted from its newest first evidence, not its first, so a deauth burst that goes on (or a jam run that restarts) is confirmed as the same incident instead of withdrawn `unconfirmed` and reopened confirmed.
- 2026-11-25 — [[alerts]] § Finding lifecycle (the `lapsed` row), [[cli-reference]] (`--value-period`, and `--help`), [[jsonl-schema]] (`value_period_s`) (#245, owner ruling after the review): a standing condition never lapses — sloth's own state and every 802.11 kind of SHAPE `STATE` carry `value_period_s` 0 and stay `confirmed` until the 300 s resolve, so slothweb's default list no longer hides a condition that still holds (`SENSOR_SOURCE_DOWN`, the sensor is blind, was the review's case); `--value-period` refuses them.
- 2026-11-25 — [[wifi-sigint-techniques]] (snapshot file format v2), [[handoff]] (#249, slice 1): `--snapshot-out` writes `# sloth-snapshot v2`: the AP rows as before, then `client` rows (universal addresses) and `ble` rows (public and static random addresses), and counts-only header lines for locally administered client addresses and private BLE addresses (owner ruling 2026-11-25: the baseline lives in this file, private addresses never a row). A v1 reader skips the new rows; `--baseline-in` still diffs APs; the handoff packet copies a v2 baseline.
- 2026-11-25 — [[sweep-session]] (new), [[cli-reference]] (and `--help`), [[jsonl-schema]] 2.16.0 (`sweep_report`), [[retention]] § 2e, [[wifi-sigint-techniques]], [[preflight]], [[posture-report]], [[index]], README (#249): `sloth --sweep LABEL --sweep-minutes N --hop [--sweep-dir DIR]` runs the preflight in process (a `fail` exits 2), visits every 20 MHz channel of 2.4 and 5 GHz (38, DFS included) once for an equal dwell rounded to the poll interval, keeps the inventory for the whole sweep and compares it with `sweep-LABEL.baseline.tsv` (snapshot v2): new, known, missing, unknown strongest first, cameras / setup mode / hidden names, the coverage statement (time, visits, refusals per channel; 6 GHz and sub-GHz never swept) and the limits; writes the inventory, `.md` and `.json` per sweep `O_EXCL` 0600 and one `sweep_report` record (counts and channel numbers only). Refuses `--cue` and `--replay`. The baseline is read, never written: accepting is slothweb's (owner ruling 2026-11-25). FM 2-0 11-18 cited as quoted in the issue, not re-read against the manual.
- 2026-11-25 — [[sweep-session]] § 1, [[cli-reference]] (exit codes) (#249 review): a label baseline that is there and cannot be read is refused with exit `2` before the preflight and before anything opens (it used to reach the run, open the `--db` session and exit `0` with no sweep); a sweep that did not start or did not write its inventory or a report exits `1`; `tests/replay/sweep_cli.sh` under `make replay-check` holds the thirteen refusals to exit `2` with nothing left in the sweep directory.
- 2026-11-25 — [[site-questions]] (new), [[index]] (#244, slice 1): the seven default site questions (`include/sloth_questions.def`: id, priority, question, decision) and the kind-to-question map (`include/sloth_question_map.def`, one row per alert kind in `sloth_alerts.def` order: the questions it answers, or the reason it answers none); Q5 is exactly the exposure report's grouped kinds; `tests/test_questions.c` holds the map to `sloth_alerts.def`, to the exposure table and to the page's table.
- 2026-11-25 — [[site-questions]] § 4 (#244, slice 2): a question's status, `finding` / `no_finding` / `no_finding_partly` / `not_observable` / `not_assessed` (owner ruling 2026-11-25), from the open findings on its indicators and their coverage status; a finding whatever the coverage; each daemon answers for the kinds it raises.
- 2026-11-25 — [[site-questions]] § 5 (#244, slice 3): the operator's questions file format, `id|priority|question|decision|KIND,KIND`, and what refuses it (unknown kind and duplicate id with the line number, fields out of range, over 32 questions, none).
- 2026-11-25 — [[site-questions]] § 6, [[jsonl-schema]] 2.17.0 (`question_status`), [[cli-reference]] (`--questions PATH` in both daemons, and `--help`), [[posture-report]] (Site questions, `questions`), [[coverage-assessment]] § 12, [[collection-cycle]], [[exposure-report]] § 1 (#244, slice 4): each question's answer as a change-only `question_status` record from both daemons (each for the questions it raises a kind of) and a `--report` / `--report-json` section in priority order; `--questions PATH` replaces the defaults and exits 2 naming the line that refuses it; `tests/replay/golden.jsonl` gained seven rows.
- 2026-11-25 — [[sqlite-schema]] v22, [[site-questions]] § 6, [[jsonl-schema]] (#244, slice 5): `sloth.db` gains `question_status` (schema v22, owner ruling 2026-11-25), one row each time a site question's answer changes, on the observation tier; the v21 → v22 step creates it with the stamp in one transaction, tested on a v21 file and on one whose stamp is refused.
- 2026-11-25 — [[views-catalog]], [[cli-reference]] (view keys), [[site-questions]] § 6, `docs/views/questions.md` (new), README (#244, slice 6): the `[!]` Questions view, each question sloth-wifi answers most urgent first with its status and the selected question's decision, coverage and incident ids; 38 views.
- 2026-11-25 — [[site-questions]] § 7, [[cli-reference]] (`--notify-priority N` in both daemons, and `--help`), [[preflight]] (the `notify` row) (#244, slice 7, owner ruling 2026-11-25): notifications above a priority, a line on stderr (the journal under systemd) when a question of priority N or more urgent turns to a finding, gains a kind or stops being one; local only, announced at start; `--preflight` reports it `ok` instead of `n/a`.
- 2026-11-25 — [[site-questions]] § 6, [[jsonl-schema]] (`question_status`'s `ids`) (#244 review): `ids` were taken in the alert snapshot's order, which follows each finding's last observation, so a new observation of an older finding reordered them, changed the answer's signature and wrote a `question_status` record and a `sloth.db` row with nothing new to say. They are now the incidents newest opened first (`first_seen`, then the id). `tests/test_questions.c :: test_record_quiet_on_reobservation`, seen red before the fix (a second Q1 row).
- 2026-11-25 — [[site-questions]] § 7 (#244 review): `--notify-priority` compared a hash of the question's kinds, so a kind closing while the question stayed a finding wrote a second `finding` line naming fewer kinds, though the flag, `--help` and the page promise a line only when a question turns to a finding, gains a kind or stops being one. It now writes a line only for a kind not in the last line's set. `tests/test_questions.c :: test_notify`, seen red before the fix.
- 2026-11-25 — [[site-questions]] § 5, [[cli-reference]] (`--questions`) (#244 review): the `--questions` file's question and decision went to stderr (`--notify-priority`: the journal, or the terminal sloth-wifi draws on) and into the Markdown report as written, so an escape sequence in the file reached them; the JSONL and the TUI escape it, those two did not. A control byte (C0 or DEL) in either field now refuses the file with exit 2 naming the line. `tests/test_questions.c :: test_parse_refusals`, seen red before the fix.
- 2026-11-25 — [[sweep-session]] § 5, [[cli-reference]] (and `--help`) (#249 follow-up, owner ruling: Accept through a shared group): `--sweep-group NAME` shares the sweep directory with slothweb, whose accept writes the label's baseline; the directory must be a real directory in NAME, mode exactly `2770` or `0770`, owned by sloth's account or root; the inventory and reports are created `0640` in NAME against the directory's descriptor; the baseline is read `O_NOFOLLOW`, a regular file with one link, nothing for other, sloth's or NAME's. Without the flag, unchanged (`0600`). The host setup (groupadd, chgrp, chmod 2770, slothweb's `SupplementaryGroups=`) is documented as an operator step, not performed.
- 2026-11-25 — [[sweep-session]] § 3 and § 4, [[jsonl-schema]] 2.18.0, [[retention]] § 2e, [[wifi-sigint-techniques]], research corpus (#249 follow-up, owner ruling: resolve randomised addresses): a locally administered client address that associated (`assoc`, confidence 60), or one heard 900 s or more, or a private BLE address heard 900 s or more (`persistent`, 40), is resolved to itself and compared as new, known or missing; a randomised probe address linked by a strong sequence-number seam to a universal one is counted as linked; the rest stay counted. Never a merge of two addresses. Snapshot v2 gains `# resolved` and the method and confidence columns on resolved rows (older readers skip them). `sweep_report` gains five counts. New research note `research/papers/randomised-address-resolution.md` (Vanhoef et al. 2016, Matte et al. 2016, Martin et al. 2017, Fenske et al. 2021, AOSP, Apple; records and abstracts checked, full texts not re-read).
- 2026-11-25 — [[sweep-session]] § 2 and § 4, [[multi-radio-sensing]], [[jsonl-schema]] (still 2.18.0) (#249 follow-up, owner ruling: 6 GHz sweep plan): when a sensor radio can tune 6 GHz (its wiphy's bands, the preflight's read-only GET_WIPHY, `linux_wifi_iface_bands()`), the plan adds the band's 59 20 MHz channels (97); the 6 GHz channels are dealt only to radios that can tune them (`chanhop_split_caps()`); otherwise 6 GHz is reported not swept, as before, with why. `CHANHOP_MAX` 128.
- 2026-11-27 — [[jsonl-schema]] 2.19.0 (owner request: the Probes tab's waterfall): `sensor_health` gains `evict_probe_hist`, the directed probes the `--db` probe history (`src/probe_hist.h`) did not count because a new (MAC, SSID, 10-minute bucket) key was past its bucket's cap; `tests/replay/golden.jsonl` changed by the field and the version string.
- 2026-11-27 — [[sqlite-schema]] v23, [[retention]] (owner request: the Probes tab's waterfall): `sloth.db` gains `probe_history`, directed probes counted per (MAC, SSID, 10-minute bucket), drained every 60 s and at close, at most 2048 keys a bucket (the rest `evict_probe_hist`), on the observation tier; the v22 → v23 step creates it with the stamp in one transaction, tested on a v22 file and on one whose stamp is refused; the random-address purge keeps an address with a `probe_history` row.
- 2026-11-28 — [[aprs]] § The sample-rate trap (#210, daily triage: field evidence from sensor B, 2026-11-26, against the 2026-11-25 owner ruling): the ruling's recipe (`rx_fm -s 24000 -m 2000000 | direwolf -r 24000`) is documented as the confirmed rate fix — `/proc/<pid>/io` measured 23,756 samples/s against a declared 24,000 — but the ruling's other clause, recording sensor B as "checked, decoding since ~2026-11-15", is not written: the field report shows its decode count collapsed about 2.5 h after the fix went live and stayed collapsed for six days on a separate front-end gain/AGC/antenna fault the rate fix does not touch. Issue stays open on that fault; not closed as the ruling asked.
- 2026-11-28 — [[deployment]] § 6 (#261, slothweb failing at boot when the tailnet address is not up yet): `slothweb.service` gains `After=tailscaled.service`, ordering only, and slothweb itself waits up to 90 s (a bind every 2 s, on "address not available" only) for a `--web-bind` address not on the host yet; both are sloth-mesh's. The `Restart=on-failure` row corrected: a refused or failed start is restarted every 5 s and never reaches the default start limit, where the row said it stops. Not explained: the report's `start-limit-hit`, which the shipped unit cannot produce; the issue stays open for the reporting host's unit and a reboot there.
- 2026-11-28 — [[fleet]] § With one sensor, § The siting check (new), [[collection-cycle]] § 2.4 and § 2.6, [[direction-finding]] (Related pages) (sloth-mesh #19, slices A and B; owner rulings 2026-11-25): slothweb's `/api/fleet/locate` says why nothing is located when fewer than two sites can be paired (`reason`: `one_site`, `no_peer_position`, `no_own_position`, `too_far`; `nearest_only`), and `/api/fleet/siting` gives each designated access point's level at each site, the share heard by two or more sites, and the gaps `one_site` and `none_well` (-75 dBm). Designated is `--my-bssid` and each peer's `own_net` BSSIDs. The figure (the last stored beacon's level) and the window (a day) were left to the build and are stated in the answer. Both are sloth-mesh's; nothing in this tree's code, `sloth.db`, the JSONL or the contract changed. The installation record is not built.
- 2026-11-28 — [[aprs]] § The frame decoders (new), § Pending (#254 slice 1; build queue item 7): `src/aprs_ax25.c/.h`, pure decoders over bytes and nothing else — `aprs_ax25_ui_decode()` (destination, source, 0-8 digipeaters with their H bits, the information field), `aprs_agw_frame_parse()` (the 36-byte AGWPE header, little-endian `DataLen` capped at 4096 and refused from the header alone, the AX.25 offset of a `K` frame), `aprs_agw_build_raw_monitor()` (the one `k` registration frame; a test walks `src/` and fails on any second `aprs_agw_build_*`), `aprs_info_message_decode()`, `aprs_info_weather_decode()` (positionless only) and `aprs_info_third_party()`. Nothing calls them: no socket, no `--aprs` scheme, no struct, record, JSONL, schema or contract change, and the page's "file-only" summary and out-of-scope item 6 still hold. AGW over KISS is an agent's choice flagged for the owner. The five owner questions that gate the reader are listed on the page.
- 2026-11-28 — [[probe-features]] (new), [[mac-randomisation]] § Beyond the sequence number (new), [[index]] (#229 phase 1, slice A1; build queue item 8): `include/probe_feature.h` and `src/probe_feature.c`, the per-burst probe-request feature record and nothing else — `pfeat_ie_extract()` (tag order and the bits of Supported Rates, Extended Rates, HT, VHT, HE, EHT, Extended Capabilities and each Vendor Specific element; masked: the SSID body, the DSSS Parameter Set's channel, and three WPS state attributes, each with its clause; every other vendor body unmasked and said so; truncated and malformed lists rejected whole), `pfeat_agg_observe()` / `_hop()` / `_flush()` (bursts of one address in one band inside 100 ms, a partial flag when a retune cut one, an explicit flush for the caller's tick), directed SSIDs as SipHash digests under a per-run key with no SSID octets in the record, `pfeat_pair()` (element distance in one band only, burst timing, digest overlap, seam gap, sequence step) and `pfeat_cannot_link()` (interleaved, band-matched capability set, no seam; separate results outside any score). Nothing calls it: no `--probe-feature-log`, no file, no call from `src/capture/probe.c`, no JSONL, schema or contract change, and a test fails if any other file under `src/` or `include/` names it. Wording is "possible same radio" only. Held for the owner before the switch: the log's address form, any run outside a shielded bench before the legal opinion, its retention and its line format. The capability rule comparing element presence and not content is the build's choice, flagged.
- 2026-11-30 — [[adsb]] § slothweb (sloth-mesh #15 slice 1; build queue item 13; owner rulings 2026-11-20): the ADS-B detail's registry card, which this page had not described. slothweb asks sloth-comintd for the FAA registry's answer and shows every column of it in sections, the registrant's street, ZIP code and other names included (superseding sloth-mesh #5's display limit), on the one route and card, kept only in a 10-minute in-memory cache: no list, bundle, fleet export, `slothweb.db` row or slothweb log line. Codes are shown in words only where a table from the FAA's record layout exists (MASTER's status code, as built); the rest bare. Nothing in sloth changes: docs only.
- 2026-12-01 — [[ssid-patterns]] (new), [[index]] (#264, first slice; build queue item 23): `src/ssid_pattern.c/.h`, the pattern parser, a list of at most 8 and the matcher, as pure functions called by nothing. No alert kind, rule, switch, file, JSONL record, `sloth.db` or contract change.
- 2026-12-01 — [[remote-id]] (new), [[index]] (#265 slice 1; build queue item 24): `include/remote_id.h` and `src/remote_id.c`, pure decoders for drone Remote ID and nothing else — `remote_id_msg_decode()` (one 25-octet message), `remote_id_ble_decode()` (service data 0xFFFA), `remote_id_beacon_decode()` (vendor element FA-0B-BC type 0x0D). Authentication, Self-ID and Operator ID are recognised and not decoded. Called by nothing, no flag, no record, no store. Layouts from public documents only, each cited; hand-built frames, a fuzz target.
- 2026-12-01 — [[alerts]], [[site-questions]], [[coverage-assessment]] (#263, daily triage): `ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK`, WARN, `rule_dhcp_opt121_vpn_decloak()` in `rules_wired.c`. `dhcp_snoop()` now parses DHCP option 3 (Router) and option 121 (Classless Static Route, RFC 3442) from BOOTREPLYs into bounded fields on `dhcp_event_t`; the rule fires on a `/0` route, a `/32` route to a public host, or an RFC 1918 route whose next hop is not that message's own option-3 gateway — the TunnelVision shape, CVE-2024-3661. No baseline or cross-source correlation yet (the issue's later slices); mapped to Q1. New `research/cve/2024-3661.md` and `docs/wiki/alert-assessments/DHCP_OPT121_VPN_DECLOAK.md` (citations reproduced from the issue's filing, not independently fetched — `nvd.nist.gov` is outside this session's network allow-list). No schema or JSONL field change. `docs/views/alerts.md`, `docs/wiki/site-questions.md` § 2 and the Q1 indicator-count prose, and `tests/replay/golden.jsonl` (Q1's `kinds` 16 → 17) updated for the new kind.
- 2026-12-01 — [[remote-id]] (#265, owner's ruling): builds do not read ASTM F3411; the page now carries a gist of the format in our own words, a bibliography, and what was seen but not cited. Docs only.
- 2026-12-01 — [[jsonl-schema]] 2.20.0, [[direction-finding]] (sloth-mesh#22 part A): each radio's noise floor from radiotap dBm Antenna Noise where the driver reports it (`src/radio_noise.h`), `noise_dbm` on `df_radio`, `monitor_noise_dbm` and `mon_rK_noise_dbm` on `sensor_health`, absent otherwise. Absent on every mac80211 driver, so on every Beta-Site radio; the other-radios on/off measurement is the bench's (sloth#199). `tests/replay/golden.jsonl` changed by the version string.
- 2026-12-01 — [[alerts]] § Finding lifecycle, [[cli-reference]] (and `--help` in both daemons), [[jsonl-schema]] 2.21.0, [[sqlite-schema]], [[collection-cycle]] § 2.2 (#245, owner ruling 2026-11-27: "--no-preliminary does NOT disable lapse; they stay separate"): the flag turns off preliminaries only. `state`, `value_period_s` and the lapse are always on, so the ruling supersedes the issue's acceptance 3 (byte-identical to the pre-#245 stream). `ROGUE_RADIUS` is off the preliminary list (owner, 2026-11-25); `EVIL_TWIN` and `KARMA_AP` wait on a cited source. `tests/replay/golden.jsonl` changed by the version string. #245 stays open.
- 2026-12-02 — [[aprs]] § The channel, § The sample-rate trap, [[cli-reference]] `--aprs-freq` (#210, owner rulings 2026-11-28, all four): the recipe is `rx_fm -s 25000 -m 1990000 | direwolf -r 25000` (`rx_fm` takes floor(m/s)+1 as its factor, so 80 x 25000 = exactly 2,000,000 S/s; 24,985 S/s measured out on sensor B, 2026-11-28). The 24k chain is kept as "worked, about 1% off": 84 x 24000 = 2,016,000 asked, 2,000,000 delivered, 23,756 S/s out, about 4 kHz off the channel; the sentence that called 2,016,000 the device's native rate is withdrawn. `-m` is a local rx_tools patch (2593196), not in upstream `rx_fm`. The gain/AGC explanation of sensor B's decode collapse is replaced by the 2026-11-08 finding as the leading inferred cause, not a confirmed one; the rate and the sweep time-share are ruled out; `rx_fm` runs the SDRplay with AGC off. The collapse is tracked in host notes only. Comments in `src/aprs.h` and `tests/test_aprs.c` follow. Docs and comments only.
- 2026-12-02 — [[research-corpus]], research corpus (#220, owner ruling 2026-11-28: "a cited note goes into `research/` first ... Nothing is built before then"): `research/tools/responder.md` compares the two candidate rules for telling a name-resolution poisoner from a host, (a) one responder answering N or more distinct names within T and (b) the answered name differing from the responder's own known name, from Responder's source, Inveigh's README, mitm6, RFC 4795, RFC 1001 / 1002, RFC 6762, ATT&CK T1557.001 / DET0462 and CISA AA23-278A / AA23-349A; new rows `research/rfc/4795.md`, `research/rfc/1002.md`, `research/rfc/6762.md`, `research/mitre/T1557-001.md`; `research.db` regenerated. The answer windows are sourced (1.1 s, 250 ms, 500 ms); N = 3 and T = 900 s are judgements and said to be. It recommends (a) as the firing rule with (b) as a mark, and the choice is the owner's. Docs only: no source file, alert kind, schema, JSONL or contract interface change.
- 2026-12-02 — [[adsb]] § `--db` (sloth-mesh #15 slice 2; build queue batch 3): slothweb's `/api/adsb/aircraft?hex=` gains a `history` member that reduces every `adsb_sightings` row the file still holds of the address, whatever the window: how many (the newest 5000 are read; `cut` when there are more), the first and the last, the top altitude and ground speed, the RSSI range, how many carried a position or an emergency word other than `none`, and the newest 16 distinct callsigns and squawks with when each was first and last recorded and in how many sightings; `null` on a file without the table. The ADS-B card draws it as a "recorded" section under the inventory figures. It is what `--db` kept of the aircraft's own broadcasts: retention bounds it and nothing of a registry is in it. Docs only in this tree: no source file, schema, JSONL or contract change.
- 2026-12-02 — [[aprs]] § The AGW reader, new (#254 slice 2 of 4): `src/capture/aprs_agw_reader.c`, a receive-only AGW socket client as a module. Loopback only (owner ruling 2026-11-30); it writes the one 36-byte `k` registration per connection and nothing else, frames with `aprs_agw_frame_parse()`, hands `K` frames to a callback, and backs off 2 s to 60 s. Nothing calls it: no flag, no daemon loop, no record, no schema or JSONL change, and `--aprs` is still file-only. § The frame decoders now records the owner's five rulings of 2026-11-30; AGW rather than KISS is still the agent's choice awaiting the owner. `tests/test_aprs_agw_reader.c` uses a listener inside the test; `tests/test_aprs_ax25.c` gains the 67 / 68-byte message text boundary.
- 2026-12-07 — [[architecture]] § Capture pipeline, `docs/views/interfaces.md` § Data-stream selection (#272, daily triage): `decode_frame()`'s new `DLT_RAW` arm for macOS's `pktap`-backed `any` device (no cooked-capture header, so the IP version nibble stands in for the ethertype at offset 0). Code change (`src/capture/capture.c`), hand-built tests in `tests/test_capture_path.c`, and the fuzz harness's DLT table widened from four entries to five. No CLI flag, schema or JSONL change. Not built or run on Linux here beyond this suite; the field evidence (3,603 packet records decoded where none were before) is the macOS checkout that filed the issue.
- 2026-12-08 — [[aprs]] § The agw:// source, new; § The frame decoders, § Pending; [[non-ip-sensors]] § APRS; [[cli-reference]] § sloth-rf (#254 slice 3 of 4, daily triage): `--aprs-agw [HOST[:PORT]]` and `--allow-active` (sloth-rf's own opt-in, src/rf/rf_args.c), gated by the owner's 2026-12-06 ruling that settles AGW over KISS. `src/capture/aprs_agw_source.c/.h` steps the AGW reader (#254 slice 2) on its own thread and feeds each raw AX.25 UI frame into the existing station/packet table via `aprs_feed_packet()`: source, the one heard hop (the nearest repeated digipeater, else direct) and the information field's first byte, nothing else — no new field, no schema, JSONL or contract change. `--aprs-agw` needs `--aprs` (supplements the log, owner ruling 2026-11-30) and `--allow-active`; refused under `--strict` through the same mutual refusal `sloth`'s own `--strict --allow-active` is (`src/observe.c`). New `aprs_agw_spec_parse()` (`src/aprs.c`) for the `[HOST[:PORT]]` syntax; loopback-and-numeric stays `aprs_agw_reader_init()`'s to check. Tests: `tests/test_aprs_agw_source.c` (a loopback listener, driven through the new `aprs_agw_source_step_once()` seam); `tests/test_rf_args.c` gains `test_allow_active` and `test_aprs_agw`, and `--allow-active` leaves the "capture flags are unknown" list; `tests/test_aprs_agw_reader.c`'s wired-to-nothing contract is now wired-to-its-one-source (`aprs_agw_source.*` only); `tests/replay/rf_refusals.sh` gains a cross-binary `--strict --allow-active` case and an `--aprs-agw` acceptance case, and drops `--allow-active` from sloth-rf's unknown-argument list. The tocall, full digipeater path, igate marker, weather and messages stay slice 4.
- 2026-12-09 — [[aprs]] § Slice 4, new; § The agw:// source; `## Pending`; [[sqlite-schema]] v24; [[jsonl-schema]] 2.22.0; [[cli-reference]] `--aprs-agw` (#254 slice 4 of 4, daily triage): `on_frame()` (`src/capture/aprs_agw_source.c`) now also decodes the AX.25 destination (`tocall`), the full digipeater path (`path`, `*` on a repeated digi), `aprs_info_third_party()`'s success as `is_igate` (sticky on the station, like `heard_direct`; APRS101 ch.17 — the only over-the-air igate evidence), `aprs_info_weather_decode()`'s fields (`wx_has` bitmask plus ten value columns, packet-only, APRS101 ch.12) and `aprs_info_message_decode()`'s kind and addressee (`msg_kind`, `msg_addressee`; never the text or id — owner ruling 2026-11-30, addressee and counts only — with a running `messages` count on the station). New fields on `aprs_packet_t` / `aprs_station_t` (`include/sloth.h`); `APRS_MSG_ADDR_LEN` moved there from `src/aprs_ax25.h` so the two structs share one constant instead of two that could drift. `src/aprs.c`'s `merge()` sets `is_igate` (sticky OR) and increments `messages`, both before the object/item early return since they describe the sender regardless; `aprs_station_sig()` gained `is_igate`. `--db`: schema v23 → v24, eighteen additive `ALTER TABLE`s on `aprs_stations` (`is_igate`, `messages`) and `aprs_packets` (`tocall`, `path`, `is_igate`, `msg_kind`, `msg_addressee`, ten `wx_*`), gated on both tables already existing (`TABLES_APRS`) since — unlike v23 — they predate this step; `write_aprs()` binds all eighteen, a `wx_*` value NULL unless its bit is set. JSONL: `aprs_packet` and `aprs_station` gain the same fields, each omitted at its absent/zero default exactly as any other optional field already is; `jsonl_version` 2.21.0 → 2.22.0. Tests: `tests/test_aprs_agw_source.c` (four new, each seen red with its `on_frame()` decode call removed), `tests/test_aprs.c` (`test_jsonl_agw_fields`), `tests/test_db.c` (`test_aprs_tables_written_v24_fields`; the v23 → v24 migration pair, `PRE_V24_SQL`, added to every older-version fixture that starts from a current file). `make replay-check` green unchanged (the replay fixture carries no `--aprs-agw` traffic); `make contract-check` green at schema_version 24. No TUI view (still `## Pending`, with the objects/items view). Not installed: build and test only, no Beta-Site change.
- 2026-12-10 — [[alerts]], [[site-questions]] (#220, daily triage): `ALERT_TYPE_NR_POISON`, WARN, `rule_nr_poison()` in `rules_wired.c` — rule (a) of the Responder/Inveigh/mitm6 LLMNR/NBT-NS/mDNS poisoning detector researched and ruled on 2026-11-28/2026-12-02 (`research/tools/responder.md`): one IPv4 responder answering `nr.poison_n` (new `--tune` registry row, default 3, capped at `NAME_RES_MAX_NAMES`) or more distinct names within `name_res_feed.c`'s fixed 900 s window, read via the new `name_res_feed_responders()` enumeration plus the existing `name_res_feed_count()`. No schema or JSONL change — the alert rides the existing generic alert record; `name_res_feed.c`'s sender-IP plumbing (shipped 2026-12-05) is otherwise unchanged. Rule (b) (the answered name differs from the responder's own known name, a confidence mark per the same ruling) and the follow-up `NR_RELAY`/`WPAD_POISON` alert kinds from the original design are not built. New `docs/wiki/alert-assessments/NR_POISON.md`; `docs/views/alerts.md`, `docs/wiki/site-questions.md` § 2 (mapped to Q1) and `tests/replay/golden.jsonl` (Q1's `kinds` 17 → 18) updated for the new kind. Seven new tests in `tests/test_alerts.c` (fire at threshold, no-fire below it, window expiry, two responders key separately, match_ip/detail, and the new tune knob both lowered and raised), each mutation-proved; five new tests in `tests/test_name_res_feed.c` for the new enumeration call. Inserting into `rules_wired.c` shifted every later function's line number, so every `docs/wiki/alert-assessments/*.md` whose `rule_file` cites that file was repointed to its function's new definition line (frontmatter only, checked against the suite's own citation test; deeper body prose in those files that also cites internal helper line numbers was not audited — flagged as a follow-up).
- 2026-12-12 — [[eap-tls-reassembly]] (new), [[index]] (#273, daily triage, week-1 slice only): `src/eap_tls_reassemble.c/.h`, a bounded `(station_mac, bssid)` session table that reassembles TLS-record bytes across fragmented EAP-TLS/TTLS/PEAP packets (RFC 5216 §3.1's S/M flags on the Flags octet) into whole flights, so a certificate chain spanning more than one fragment can be handed to `src/eap_parse.c :: tls_scan_handshake()` whole instead of one fragment at a time. At most `EAP_TLS_REASM_MAX_SESSIONS` (128) pairs held, least-recently-fed eviction; a flight over `EAP_TLS_REASM_MAX_BYTES` (4 KiB) is capped and flagged, never wrapped. Pure module, wired to nothing: no switch, rule, alert kind, JSONL record, schema or contract change; `tests/test_eap_tls_reassemble.c :: test_nothing_calls_the_module` enforces it the same way `tests/test_ssid_pattern.c` and `tests/test_probe_feature.c` do. Fourteen hand-built tests (RFC-5216 fragment bytes, never a capture — mutation-proved: the Start reset, the empty-ACK no-op, the truncation flag and its clearing on the next flight, and the LRU eviction order each confirmed red under a targeted mutation, then restored) plus `tests/fuzz/fuzz_eap_tls_reassemble.c`. `x509_leaf.c` (leaf-certificate field decode), the three alert rules, the JSONL record and the operator baseline are week 2/3 and not built — see the issue's own effort estimate and the 2026-12-07 triage comment on #273.
- 2026-12-13 — [[x509-leaf-decode]] (new), [[index]] (#273, daily triage, week-1 slice, second module): `src/x509_leaf.c/.h`, a hand-rolled bounds-checked DER reader (no recursion — X.509's nesting is fixed and shallow, so every level is a bounded sibling loop) that reads a leaf certificate's issuer/subject commonName, `subjectAltName` dNSName entries (capped at 8), serial number (capped at 20 bytes, RFC 5280 §4.1.2.2's own ceiling), and validity dates (UTCTime/GeneralizedTime converted to Unix seconds via a hand-rolled civil-date calculation), plus a byte-for-byte self-signed check on the issuer/subject Name TLVs. Pure module, wired to nothing — same `test_nothing_calls_the_module` pattern as the sibling. Seventeen hand-built tests built from a small DER encoder in the test file itself (never a capture, never the decoder under test); four mutations (self-signed detection, the SAN cap, the CN-absence guard, the date arithmetic's exact value) each confirmed red then reverted. `tests/fuzz/fuzz_x509_leaf.c`'s first run found a real bug within seconds: a certificate that parsed `serialNumber` and then failed on the next (mandatory) field returned 0 with the serial number still sitting in `*out`, breaking the documented "failure leaves `*out` all-zero" contract — fixed by writing every field into a local scratch struct and copying to `*out` only at the single success return; `test_failure_after_partial_fields_leaves_out_zeroed` pins the exact 11-byte input the fuzzer found and is itself mutation-proven. `sloth_eap_session_t`'s lifecycle, the `eap_baseline` store, the three cert alert rules, the JSONL record and `--preflight --learn-eap` remain week 2/3, unbuilt; #273 stays open.
- 2026-12-14 — [[ssid-patterns]], [[alerts]], [[cli-reference]], [[site-questions]] (#264, owner ruling 2026-12-14 "File on sensor, label in alert"): `ALERT_TYPE_SSID_WATCH`, WARN, `rule_ssid_watch()` in `rules_twin.c`: a beaconing SSID that matches one of the owner's patterns. `--ssid-patterns FILE` (`src/ssid_watch.c`) reads up to 8 patterns with optional labels from a file that must be the owner's alone (mode 600); a fault exits 2 and names the line number, never its text. The alert carries the SSID heard and the label, never the pattern. No technique, no default question, no exposure group; basis `research/ieee/802.11-2020-9.4.2.2-ssid.md`; assessment `alert-assessments/SSID_WATCH.md`. The kind is to be withheld from fleet exports in sloth-mesh.
- 2026-12-14 — [[sqlite-schema]] § Site epochs (new), v25; [[cli-reference]] (#256 step 1, owner rulings 2026-11-28): `sites` and `device_sites`, `site_id` on `sessions`, `alerts` and `alert_incidents`, the per-table v24 → v25 step (`migrate_sited()`), the writer's stamps, a changed `--site-label` opening an epoch, and the offline `--site-epoch DB WHEN=LABEL`. The detector, the baseline reset and the mesh filter are later steps. An install waits for the owner's OK, and sloth-mesh must accept schema 25 first.
- 2026-12-14 — [[alert-remediation]] (#264): a section for `SSID_WATCH` (investigate, fix, no vendor fix; basis `research/ieee/802.11-2020-9.4.2.2-ssid.md`). The type had none, and sloth-mesh's knowledge base holds every type to a section, so the contract from #264 could not be vendored there.
- 2026-12-14 — [[eap-tls-reassembly]] (#273, daily triage, week-2 first step): `src/eap_parse.c :: tls_extract_leaf_cert()`, a bounds-checked walk (reusing `tls_scan_handshake()`'s record scan) that finds a TLS Certificate handshake message and returns the first (leaf) entry's raw DER bytes — the bridge between a reassembled flight ([[eap-tls-reassembly]], week 1) and the leaf field decoder ([[x509-leaf-decode]], week 1's other module). Pure addition to an existing file, called by nothing (no switch, rule, record, schema or contract change). Nine hand-built tests in `tests/test_eap_track.c` beside the existing `tls_scan_handshake()` tests, covering a single-entry list, picking the leaf out of a multi-cert chain, a Certificate message found after a ServerHello in the same record, and five ways a malformed or truncated input must return 0 rather than guess. Three bounds checks and the Certificate-message-type match each mutation-proven (confirmed red under a targeted mutation, then reverted). `make test`: parent `0df6b72` 186538 assertions vs shipped 186560, +22, 0 new failures (same two pre-existing root-uid sandbox skips). `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` all rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror`. `make cppcheck` clean, `make docs-counts` 0 files rewritten, `make replay-check` 73/73, `make contract-check` green (schema_version 25 unchanged). `sh agents/risk_score.sh` → RISK 0/50 advisory (no new/deleted file, churn under the 300-line band, no contract/forensic file touched). `sloth_eap_session_t`, the `eap_baseline` store, the three cert alert rules, the JSONL record and `--preflight --learn-eap` remain unbuilt; #273 stays open.
- 2026-12-14 — [[sqlite-schema]] § Site epochs, [[alerts]], [[alert-remediation]], [[cli-reference]], [[site-questions]] (#256 step 2, owner rulings 2026-11-28 and 2026-12-14 "each daemon, own file"): the move detector. With `--gps` and `--db`, each daemon holds its session's first sensor position against the last one its own file has from before the session; past `site.move_m` (`--site-move-km`, 1 km, `0` off) a site epoch opens from the session's start (`how` `move`, with the new position) in the transaction `--site-epoch` uses, and `ALERT_TYPE_SENSOR_RELOCATED`, LOW, own state, fires once in that daemon. No schema change. The detail has no position.
- 2026-12-15 — [[remote-id]] (#265, owner 2026-12-15 "yes" to go ahead): a second source for each value that rested on FMT alone, as the 2026-12-01 ruling asks before the decoder is connected: ODIDC (opendroneid-core-c `opendroneid.c`, `wifi.c`, 9af94af) and RXA (opendroneid receiver-android, a2d8e03) agree on the direction and ground-speed scales, the BLE application code 0x0D and its counter, and the beacon FA-0B-BC type 0x0D, counter and pack. Read, not copied. Docs only; the decoder is still called by nothing.
- 2026-12-15 — [[remote-id]] (#265 slice 2): `src/drone.c`, the drone table. `ble_hci.c` passes each advertisement with Service Data 0xFFFA, and `capture/probe.c` each beacon element region, to it; it keeps the newest Basic ID, Location and System message per transmitter (16 rows), in memory only. The owner ruled the same day that the operator position is stored in sloth.db and always withheld from the fleet export; the store is the next slice. `drone_clear` is in `SLOTH_RESETS`.
- 2026-12-15 — [[pack-schema]] §6, [[architecture-split]] §3.4, [[threat-intel]], [[jsonl-schema]], [alert assessment DGA_DOMAIN](alert-assessments/DGA_DOMAIN.md) (#225, owner ruling 2026-12-15 "Use the standard list"): `DGA_DOMAIN`'s score gains FANCI feature #20, the mean trigram log-probability of a sub-label against sloth-comint's `domain-ngrams` pack (trigram counts of the labels of Tranco list Q2ZV4; the list itself is not shipped). Worth 2 below -3.40. `intel/` moves to bundle 3.2.0 and holds seven packs; `tools/intel_read.c` reads and checks the table, `tools/intel_gen.c` writes `build/intel/domain_ngrams.inc`. `rankhydwgovdetm` now fires; recall on 20,000 uniform `[a-z]` labels of 12-16 is 94.3% with the table and 58.5% without; the eight #222 false-positive names stay quiet; a CloudFront id still fires (a parent-domain layer is the follow-up). `intel_pack` is not added to the alert (a stream change of its own).
- 2026-12-15 — [[sqlite-schema]] § Drones (new), v26; [[retention]]; [[remote-id]] (#265 slice 3, owner ruling 2026-12-15 "Store it, never share"): sloth-wifi's tick writes the drone table to sloth.db. `drones` holds each Remote ID transmitter's newest state, with the operator position (`op_*`); `drone_track` one point per transmitter and second of a Location with a position. Both on the observation tier. The v25 → v26 step creates them. A tick with no new Location or System message keeps the row's values; a Location without a position makes no point. sloth-rf writes neither. slothweb must accept schema 26 before this sloth is installed; its fleet export reads no drone table. No JSONL record and no view yet.
- 2026-12-15 — [[jsonl-schema]] § `drone` (new), `jsonl_version` 2.24.0; [[remote-id]] (#265 slice 4): sloth-wifi writes the drone table to the stream, one `drone` line per transmitter, change-only per MAC with the heartbeat; the position and motion ride each line unsigned, so a drone in flight writes at most one line per 10 s. The operator position is never in the stream (owner ruling 2026-12-15 "Store it, never share"); `op_seen` says when a System message came. sloth-rf writes none. No view yet.
- 2026-12-16 — [[eap-tls-reassembly]] § The session assembler (new), [[x509-leaf-decode]], [[index]] (#273, daily triage, week-2 second step): `src/eap_session.{c,h}`, the first caller of `eap_tls_reasm_feed()`, `tls_extract_leaf_cert()` and `x509_leaf_parse()`. `sloth_eap_session_t`, one per `(station_mac, bssid)`, holds the outer identity (and the same anonymous/`@realm` leak classification `eap_track.c` already uses) plus, once a flight decodes, the server leaf certificate's subject/issuer commonName, SAN DNS entries, validity, self-signed flag and a SHA-256 of the leaf DER (`src/sha256.h` — nothing earlier in this chain had reason to hash). A fragment that only grows a flight, completes with no Certificate message, or whose DER fails to parse leaves a session's existing cert fields exactly as they were (same "no new message keeps the row's values" rule `src/db.c :: write_drones()` uses), returning 0. Pure module, wired to nothing itself: no switch, rule, alert kind, JSONL record, schema or contract change. `tests/test_eap_tls_reassemble.c` and `tests/test_x509_leaf.c` each had their own `test_nothing_calls_the_module` removed — `eap_session.c` is now a legitimate caller of both — and `tests/test_eap_session.c` carries the same guard for itself (one needle collision found and fixed along the way: the bare prefix `eap_session_` also matched `src/eap_track.c`'s pre-existing, unrelated `eap_session_t` from #65/CVE-2023-52160, so the guard matches the four call sites by name instead). Fifteen hand-built tests (TLS records and a minimal DER certificate built the same way the two sibling test files do, never a capture); seven mutations each confirmed red then reverted: the "leave prior cert unchanged on failure" rule, the self-signed flag, the SHA-256 input span, the least-recently-seen eviction order, the identity-leak classification, and the incomplete-flight / no-certificate-message return codes. Plus `tests/fuzz/fuzz_eap_session.c`. `make test`: parent `7aeabd7` 186898 assertions vs shipped 186949, +51 net new, same two pre-existing root-uid sandbox skips, 0 new failures. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` all rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror`. `make cppcheck` clean, `make docs-counts` 0 files rewritten, `make replay-check` 73/73 (nothing here touches a JSONL record). `sloth_eap_session_t`'s lifecycle is now built, but the `eap_baseline` store, the three cert alert rules, the JSONL record and `--preflight --learn-eap` remain week 2/3, unbuilt; #273 stays open.
- 2026-12-16 — [[sqlite-schema]] § Site epochs (#256 step 3, sloth side): `db_previous_session_end()` and the new-device count read per site epoch. The previous session is the newest earlier session of the open epoch (NULL `site_id` sessions belong to the first epoch), and a device is new by its `device_sites` row for that epoch, so a device first heard at another site shows as new here. No schema, JSONL or contract change. The anomaly baseline reset and the site filter are sloth-mesh's steps.
- 2026-12-17 — [[eap-baseline]] (new), [[sqlite-schema]] § EAP baseline (new) and § Schema (v27), [[eap-tls-reassembly]], [[index]] (#273, daily triage, week-2 third step): `eap_baseline` and its three child tables (`eap_baseline_certs`, `eap_baseline_san`, `eap_baseline_bssid_allow`), the operator's per-SSID EAP/802.1X reference — expected leaf-cert SHA-256(es), expected SAN DNS names, an outer-identity policy (`free` / `realm_only` / `must_be_anonymous`), an optional BSSID allow-list. Primary data, outside every retention tier, same reasoning as `sites`; the v26 → v27 step creates the four tables (a stamp-only step, `EAP_BASELINE_DDL` the same DDL the unconditional schema carries). `db_eap_baseline_write()` replaces an SSID's rows wholesale on each call (a value still present keeps its `first_seen`, a dropped one is deleted, a new one gets both timestamps at the write) rather than merging; `db_eap_baseline_read()` and `db_eap_baseline_delete()` round it back out. Validation rejects an empty SSID, an out-of-range array count, an unknown identity policy or an empty SAN entry before any SQL runs, leaving the file unchanged — each rejection mutation-proven (`eap_baseline_valid()` made to accept the bad input, the row confirmed to then appear, reverted). Pure schema + store, wired to nothing outside tests: no rule, no JSONL record, no CLI flag. Thirteen hand-built tests (`tests/test_db.c`) plus the standard pair of migration tests (`test_v26_file_migrates_additively`, `test_v26_migration_failure_leaves_file_unchanged`). `make test`: parent `3040e8d` 186963 assertions vs shipped 187046, +83 net new, same two pre-existing root-uid sandbox skips, 0 new failures. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` all rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror`. `make cppcheck` clean, `make docs-counts` 0 files rewritten (no view/alert count change), `make replay-check` 73/73, `make contract-check` green (schema_version 27, 68 tables). `sh agents/risk_score.sh` → RISK 30/50 advisory (no new files, 854-line churn; no `agents/` touch). The `eap_baseline` store is now built, but the three cert alert rules, the JSONL record and `--preflight --learn-eap` remain week 2/3, unbuilt; #273 stays open.
- 2026-12-18 — [[alerts]] § `NR_POISON`, [alert assessment NR_POISON](alert-assessments/NR_POISON.md), `research/tools/responder.md` § Field data update (#288, daily triage): `rule_nr_poison()` splits its distinct-name count by protocol. One CHD sensor's field data (19 WARN incidents in ~3.8 days) found 16 an honest mDNS multi-name host (14 one LAN client, 2 the sensor's own avahi traffic) and 0 an LLMNR/NBT-NS answer — the single counter research/tools/responder.md's own "Benign causes" section had already flagged as a risk. `nbns_snoop`/`mdns_snoop`/`llmnr_snoop` now tag each fed name with its protocol (`name_res_proto_t`, `include/name_res.h`); `rule_nr_poison()` fires on the existing `nr.poison_n` (3) against the non-mDNS count alone (unchanged for a genuine Responder/Inveigh run) or the new `nr.poison_n_mdns` (8, `NAME_RES_MAX_NAMES`'s own ceiling) against the all-protocol count. `detail` now names the non-mDNS count too. Not fixed here (flagged follow-ups, dark-factory §4.2): the sensor's own traffic (2/19 incidents) is not excluded by address — no sensor-own-IPv4 roster exists, only the MAC-only self roster (#183) — and `alert_incidents`' missing `detail` column (misread by the issue as an NR_POISON bug) is a cross-cutting schema question, not this rule's. `make test`: parent `d71f7a2` 187049 assertions vs shipped 187076, +27 net new, same two pre-existing root-uid sandbox skips, 0 new failures. Each new/changed assertion mutation-proven (three mutations: reverting to the old single-threshold check, disabling the mDNS-inclusive branch, and disabling the mDNS-exclusion filter — each reddened exactly the tests that claim the behaviour it removes). `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_SQLITE=0` / `embedded` all rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror`. `make cppcheck` clean, `make docs-counts` 0 files rewritten, `make replay-check` 73/73 (no JSONL record touched). `sh agents/risk_score.sh` → RISK 15/50 advisory (no new files, 677-line churn, no `agents/` touch). 14 stale `rule_file:` line citations across other alert-assessment pages (shifted by this file's edit, unrelated to #288's own fix) were also repointed to their functions' new definition lines.
- 2026-12-19 — [[eap-cert-verdict]] (new), [[eap-tls-reassembly]], [[eap-baseline]], [[index]] (#273, daily triage, week-2/3 next step): `src/eap_cert_verdict.{c,h}`, the pure comparison the issue's `EAP_CERT_CN_MISMATCH` and `EAP_CERT_SELF_SIGNED` rules still need between a decoded `sloth_eap_session_t` and its SSID's `eap_baseline` row — `cn_mismatch` (neither subject CN nor any SAN dNSName matched, BSSID not allow-listed, only evaluated when the baseline names something to compare against — "nothing recorded" is not "everything differs") and `self_signed` (leaf self-signed and a baseline exists at all, independent of CN/SAN). No severity, no confidence, no corroboration with `EVIL_TWIN`/`KARMA_AP`, no `fire()` — that stays the rule file's job, #273's next slice. Lives in `SQLITE_CORE_SRCS` (needs `eap_baseline_t`, which only exists under `WITH_SQLITE`), not `CORE_BASE_SRCS`. Thirteen hand-built tests (`tests/test_eap_cert_verdict.c`); eight mutations each confirmed red then reverted: the nothing-to-compare gate, the SAN-overlap check, a surgical allow-list-only mutation (isolated from a first attempt that collapsed the whole condition and reddened three unrelated tests for the wrong reason), the baseline-NULL guard (removing it crashes rather than failing cleanly, confirmed and noted rather than hidden), self-signed propagation, the have-cert guard, introduced stdio output, and a simulated external caller. `make cppcheck` caught a real ordering bug before it shipped: `memset(out, ...)` ran before the `!out` null check — fixed by checking first. `make test`: parent `7fa5759` 187076 assertions vs shipped 187114, +38 net new (two more than the module's own 36 assertions — a wiki-link consistency test counts the new page), same two pre-existing root-uid sandbox skips (`test_live_write_failure_keeps_the_old_file`, `test_sweep_counts_a_failed_delete`), 0 new failures; also green under `-fsanitize=address,undefined` (187112/2, same two skips, no sanitizer report). `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` all rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror`. `make cppcheck` clean (after the fix), `make docs-counts` 0 files rewritten (no view/alert count change), `make replay-check` 73/73, `make contract-check` green (schema_version 27 unchanged — nothing here touches the contract). `sh agents/risk_score.sh --selftest` 17/0; `sh agents/risk_score.sh` → RISK 35/50 advisory (4 new files, 510-line churn — the wiki page and log/index updates count toward it; no `agents/` touch). The three `EAP_CERT_*` alert rules, the JSONL record and `--preflight --learn-eap` remain unbuilt; #273 stays open.
- 2026-12-21 — [[eap-tls-reassembly]], [[eap-cert-verdict]] (#273, daily triage, week-3 first step): `src/eap_track.c :: eap_track_observe()` now feeds the session assembler from the live capture path — `eap_session_identity()` on every EAP-Response/Identity, `eap_session_tls_fragment()` on every AP-sourced TLS-based fragment (never the client's own, same exclusion the file's own CVE-2023-52160 tracking already draws) — and a new `eap_track_eap_session()` read accessor copies a `(bssid, sta)` row out under the module's existing lock. `tests/test_eap_session.c` lost its own `test_nothing_calls_the_module`, the same way the two sibling test files lost theirs when `eap_session.c` became a caller of them. Seven new hand-built tests in `tests/test_eap_track.c` (reused `build_cert()`/`tls_cert_record()`-style DER and TLS-record builders, never a capture): a real identity reaching the session, the anonymous/`@realm` case staying unleaked, no row for a `sta == NULL` call, no row for a never-seen pair, an AP certificate decoded end to end through `eap_track_observe()`, the same certificate split across two fragments (the actual value this closes — `tls_scan_handshake()` alone cannot see a chain split across a fragment boundary), and a client-direction certificate confirmed *not* reaching the session's cert fields. Three mutations each confirmed red then reverted: removing the identity call, removing the TLS-fragment call, and removing the `from_ap` gate (which also reddened the pre-existing client-certificate CVE-2023-52160 test, confirming both old and new behaviour share the same gate). A known, unfixed gap, stated in the code and here rather than silently left: a bare `EAP_TLS_FLAG_START` frame carrying no TLS bytes is never fed to the reassembler, so a flight abandoned mid-fragment and restarted without a data-bearing Start keeps its old partial bytes. `make test`: parent `8439c03` 187114 assertions vs shipped 187128, +14 net new, same two pre-existing root-uid sandbox skips, 0 new failures. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` all rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror`. `make cppcheck` clean, `make docs-counts` 0 files rewritten (no view/alert count change), `make replay-check` 73/73, `make contract-check` green (schema_version 27 unchanged — nothing here touches the contract). `sh agents/risk_score.sh --selftest` 17/0. The three `EAP_CERT_*` alert rules, the JSONL record and `--preflight --learn-eap` remain unbuilt; #273 stays open. Also corrected two broken 2026-12-19 issue comments on #273 (a prior run passed a file path literally to `gh issue comment` instead of its contents) with the real retroactive report.
- 2026-12-23 — [[alerts]] § `ISO_PORT_STEAL`, [alert assessment ISO_PORT_STEAL](alert-assessments/ISO_PORT_STEAL.md), [[jsonl-schema]] § `evict_iso_sta` (JSONL 2.25.0), [[site-questions]] (#277, daily triage): the client-isolation port-stealing primitive from AirSnitch (NDSS 2026, §V-B) and MacStealer (CVE-2022-47522, same class) — `src/iso_port_steal.c`, a per-station table keyed on the non-AP MAC tracking only its single most recent ToDS data frame (BSSID, channel, RSSI, sequence number, evidence-ring id); a new frame naming a different, related BSSID (`bssid_related()`, at most 2 of 6 octets differ, the same bound EVIL_TWIN's dual-band sibling check uses, without its band requirement — a judgement call, flagged) within `ISO_OVERLAP_MS` (2000 ms) of the last one fires an overlap. `rule_iso_port_steal()` (`src/alerts/rules_wifi_mgmt.c`) reports WARN by default (sloth has no key or location fix, so it reports the overlap, never an accusation against either half), CRIT only when either BSSID is `--my-bssid` designated, the same discipline `PM_FORGE` already uses for its own power-management contradiction. Hooked into the capture path's ToDS data-frame branch beside `pm_forge_observe_frame()` and `queue_evict_observe_downlink_frame()`. Scoped to the port-steal primitive alone, per the prior triage's identified smallest shippable slice (2026-12-15 comment on #277): AirSnitch's GTK-abuse, broadcast-WNM-Sleep and gateway-MAC-spoof primitives are not built, and the sequence-number-split / RSSI-split corroboration the issue describes as confidence-only is deliberately not gating (the last-seen seq/RSSI per BSSID are kept and shown in the detail, not checked) — all tracked as follow-up on #277, not silently dropped. New `SH_EVICT_ISO_STA` eviction kind appends `evict_iso_sta` to `sensor_health`'s breakout (additive, JSONL 2.25.0, `tests/replay/golden.jsonl` regenerated); `include/sloth_alert_value.def`, `sloth_alert_inputs.def`, `sloth_exposure.def` and `sloth_question_map.def` each gained a row (ISO_PORT_STEAL maps to Q1, impersonation, raising its indicator count from 18 to 19 — `docs/wiki/site-questions.md`, `tests/test_questions.c`, `tests/test_questions_view.c`, `tests/test_db.c` and the golden fixture all updated to match). Eleven hand-built tests (`tests/test_iso_port_steal.c`, raw 802.11 ToDS data-frame headers per IEEE 802.11-2020 §9.3.2.1/§9.2.4.1, never a pcap file): the positive overlap case, an ordinary (BTM-steered-shaped) sequential roam that must not fire, an in-window but unrelated-BSSID pair that must not fire, repeated frames to one BSSID, A/B/A/B bouncing firing on every transition, the ToDS/FromDS direction guard, the data-type guard, per-station isolation and the 128-entry LRU eviction. Five mutations each confirmed red then reverted: forcing `bssid_related()` to always return true (reddened only the unrelated-BSSID negative), forcing the overlap window check to always pass (reddened only the sequential-roam negative), inverting the "different BSSID" gate (reddened four tests whose claims all rest on it), removing the ToDS/FromDS direction guard, and inverting the LRU eviction's oldest-selection comparison. Also repointed 21 stale `rule_file:` line citations across other `rules_wifi_mgmt.c` alert-assessment pages, shifted by this file's own insertion (the same AGENTS.md integration trap named for #183 and #273's prior slices), and added `SH_EVICT_ISO_STA` to `rules_sensor.c`'s `evict_scope()` switch so `SENSOR_SUPPRESSED`'s coverage-loss mapping covers it. `make test`: parent `3c63024` 187278 assertions (2 pre-existing root-uid sandbox skips: `test_live_write_failure_keeps_the_old_file`, `test_sweep_counts_a_failed_delete`, confirmed identical via `git stash`) vs shipped 187313, +35 net new, same two skips, 0 new failures; also green under `-fsanitize=address,undefined -fno-sanitize-recover=all` and under `-fsanitize=thread` (no sanitizer report either run), and under `make test-capture-path`. `make`, `WITH_NCURSES=0`, `WITH_PCAP=0`, `WITH_WIFI=0`, `WITH_SQLITE=0` and `embedded` each rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror` (libpcap-dev/libsqlite3-dev/cppcheck/shellcheck/libclang-rt-18-dev were missing fresh in this sandbox; installed via apt, versions matching CI's Ubuntu 24.04 where checked — libpcap 1.10.4, cppcheck 2.13.0, shellcheck 0.9). `make cppcheck` clean, `make docs-counts` 0 files rewritten after this change (views=38, rules=106: sloth-wifi 101, sloth-rf 7), `make replay-check` 73/73 (golden regenerated for the additive field and version bump), `make contract-check` green (alert-daemons.tsv 106 kinds, sloth-wifi 101/sloth-rf 7), `make fuzz FUZZ_SECONDS=1` clean (0 crashes/leaks across every harness), `make deploy-test` clean (436+317+22+33+85 passed, 0 failed). `sh agents/risk_score.sh --selftest` 17/0; `sh agents/risk_score.sh` → RISK 100/50 (advisory; `agents/risk_enforce` absent) — every contributing factor reviewed and benign: the `agents/AGENTS.md` +40 is `make docs-counts`'s mechanical rule-count marker rewrite (105→106, 100→101), not an operating-procedure edit; the `+10` is this filing's own documented, additive JSONL field; the file/churn weight reflects 5 new files (module, header, test, research citation, alert assessment) and the 21 repointed `rule_file:` citations plus doc updates this slice's own conventions require. No `MISSION.md` §2 change, no injection, no active probing — every signal is receive-only 802.11 header fields already in the capture path. #277 stays open: the GTK-abuse, WNM-Sleep-broadcast and gateway-MAC-spoof primitives, and the sequence/RSSI corroboration, remain unbuilt follow-ups.
- 2026-12-24 — [[alerts]] § `EAP_CERT_CN_MISMATCH`, [alert assessment EAP_CERT_CN_MISMATCH](alert-assessments/EAP_CERT_CN_MISMATCH.md), [[eap-tls-reassembly]], [[eap-baseline]], [[eap-cert-verdict]], [[enterprise-rogue]], [[site-questions]], `research/cve/2023-52160.md` (#273 week 4, daily triage): the issue's own "smallest real version" — `EAP_CERT_CN_MISMATCH` alone, deferring `EAP_CERT_SELF_SIGNED`, `EAP_CERT_DEFAULT`, the JSONL record and `--preflight --learn-eap`. New `src/alerts/rules_eap_cert.c :: rule_eap_cert_cn_mismatch()`: walks every live `(station, bssid)` EAP-TLS/PEAP/TTLS session with a decoded certificate (a new `eap_track_sessions_snapshot()` iterator beside the existing single-key `eap_track_eap_session()`), resolves the BSSID's SSID from `s->beacon_aps` (no beacon heard, no SSID, no check — fail closed), reads that SSID's `eap_baseline` row and compares through [[eap-cert-verdict]]'s `eap_cert_check()`. A `cn_mismatch` fires CRIT, confidence 95 if the BSSID already carries `EVIL_TWIN` (`evil_twin_bssid_is_tainted()`) or a `KARMA_AP` candidate row, 80 otherwise — the issue's own numbers, both CRIT per `PEAP_NO_SERVER_CERT`'s precedent that an uncorroborated enterprise-cert mismatch is still dangerous. `eap_cert_verdict.c` and `eap_baseline_t` are SQLite-only (`SQLITE_CORE_SRCS`, no stub in `db.h`'s `#else` branch); the new rule file supplies that missing stub itself — real logic under `#ifdef WITH_SQLITE`, a silent no-op under `WITH_SQLITE=0` — so it needed no conditional registration in `rules_table.c`, the same always-compiles shape `db_akm_regressions()`'s own stub already gives its caller. `tests/test_eap_cert_verdict.c :: test_nothing_calls_the_module` removed — this rule is a real caller of `eap_cert_check()` now — the same way the two sibling test files lost theirs when `eap_session.c` and `eap_track.c` became callers in weeks 2 and 3. Eight hand-built tests in `tests/test_alerts.c` (a duplicated minimal DER-cert/TLS-record builder, same convention `tests/test_eap_track.c`'s own comment names): fires uncorroborated at confidence 80, confidence 95 via an `EVIL_TWIN` taint, confidence 95 via a `KARMA_AP` row, quiet when the CN matches, quiet with no baseline learned (fail-closed, not guessed), quiet when the BSSID never beaconed (no SSID to check against), quiet with no database open at all, and a no-op empty-state pass that runs under every `WITH_SQLITE` setting. New row in `include/sloth_alerts.def` (107th kind) and its four coverage/exposure/value/question-map `.def` siblings (`DOT11`/`COV_F_EAPOL`/`EXCHANGE`, same shape as `ROGUE_RADIUS`/`PEAP_NO_SERVER_CERT`; `NONE` exposure; `QM(Q1)|QM(Q3)`, raising Q1's indicator count 19→20 — `docs/wiki/site-questions.md`, `tests/test_questions.c`, `tests/test_questions_view.c`, `tests/test_db.c` and the golden fixture all updated to match). Corrected, in the same commit, three now-false "sloth does not reassemble EAP-TLS fragments" / "wired to nothing" sentences this slice's own existence falsified, in `research/cve/2023-52160.md`, `docs/views/alerts.md`'s `PEAP_NO_SERVER_CERT` row, and the three dependency wiki pages' own stale claims — the same AGENTS.md integration-trap class named for prior #273 slices, caught this time before push rather than after. `make test`: parent `4ded808` 187313 assertions (2 pre-existing root-uid sandbox skips, confirmed identical via `git stash`) vs shipped 187425, +112 net new, same two skips, 0 new failures; also green (187423/2, no sanitizer report) under `-fsanitize=address,undefined -fno-sanitize-recover=all`. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` each rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror` (libpcap-dev/libsqlite3-dev/cppcheck/shellcheck installed via apt — this sandbox had none at session start). `make cppcheck` clean; `make docs-counts` 0 files rewritten after this change (views=38, rules=107: sloth-wifi 102, sloth-rf 7); `make replay-check` 73/73 (`make replay-golden` regenerated it for the Q1/Q3 `kinds` count change — no new JSONL field); `make contract-check` green (schema_version 27 unchanged, `alert-daemons.tsv` 107 kinds, sloth-wifi 102/sloth-rf 7). Not run locally (per-slice minimum used): `make fuzz`, `make deploy-test`, `make test-capture-path`, the TSan leg; CI runs the full matrix. `sh agents/risk_score.sh --selftest` 17/0; `sh agents/risk_score.sh` → RISK 90/50 (advisory) — reviewed and benign: the `agents/AGENTS.md` +40 and the `docs/wiki/jsonl-schema.md` +10 "contract widening" are both `make docs-counts`'s mechanical rule-count badge rewrite (106→107, 101→102), not an operating-procedure or JSONL-schema edit; +10 is two new files (`src/alerts/rules_eap_cert.c`, the alert assessment); +30 is 928 lines of churn, most of it the four `.def` siblings, the assessment page and the dependency-wiki corrections this slice's own honesty rule requires. No `MISSION.md` §2 change, no injection, no active probing, no DB schema change — every signal is a frame the capture path already decodes and an operator-written baseline row already on disk. #273 stays open: `EAP_CERT_SELF_SIGNED`, `EAP_CERT_DEFAULT`, the JSONL record, `--preflight --learn-eap`, and the issue's own cross-rule note (withdrawing `PEAP_NO_SERVER_CERT` once a cert *was* seen) all remain unbuilt.
- 2026-12-25 — [[alerts]] § `EAP_CERT_SELF_SIGNED`, [alert assessment EAP_CERT_SELF_SIGNED](alert-assessments/EAP_CERT_SELF_SIGNED.md) (new), [[eap-cert-verdict]], [[site-questions]], `research/cve/2023-52160.md` (#273 week 4, second rule, daily triage): the second of the issue's three cert rules, picked up where 2026-12-24's slice left off. `rule_eap_cert_self_signed()` (`src/alerts/rules_eap_cert.c`) reuses the same live-session walk `rule_eap_cert_cn_mismatch()` does, reads `eap_cert_check()`'s `self_signed` output (built #273 week 2/3, never called until now) and fires WARN, or CRIT on the same `EVIL_TWIN`/`KARMA_AP` corroboration `EAP_CERT_CN_MISMATCH` uses — a softer floor than that rule's unconditional CRIT, because a self-signed leaf alone cannot distinguish `eaphammer`'s or `hostapd-wpe`'s out-of-the-box default from a legitimate internal-CA enterprise deployment. 108th alert kind; its four `.def` siblings added (`DOT11`/`COV_F_EAPOL`/`EXCHANGE`, `NONE` exposure, `QM(Q1)|QM(Q3)`, Q1's indicator count 20→21 — `docs/wiki/site-questions.md`, `tests/test_questions.c`, `tests/test_questions_view.c`, `tests/test_db.c` and the golden fixture all updated). Eight hand-built tests in `tests/test_alerts.c` reusing the CN_MISMATCH fixture builders, plus a same-issuer/subject-CN helper for a genuinely self-signed leaf: fires WARN uncorroborated, CRIT via `EVIL_TWIN`, CRIT via `KARMA_AP`, quiet when the leaf is CA-issued (not self-signed), quiet with no baseline, quiet with no beacon, quiet with no database, and the empty-state pass under every `WITH_SQLITE` setting. Two mutations each confirmed red then reverted, cleanly separated: inverting the `self_signed` guard reddened the three firing tests and the not-self-signed negative; collapsing the severity ternary to always-WARN reddened only the two CRIT tests, leaving the WARN and negative tests green. `rule_file:` line citations on the sibling `EAP_CERT_CN_MISMATCH.md` page, shifted by this file's own top comment edit, repointed in the same commit — the same AGENTS.md integration trap named for #183/#273's prior slices. **Also found, not fixed by this session**: #291 (CI's `mesh-against-contract` red on `main` since `4ded808`) already explains itself fully in its own filed body; its first follow-up comment (2026-12-24) is broken — it posted the literal string `@/tmp/issue291_comment.md` rather than that file's contents, the identical `gh issue comment --body` vs `--body-file` bug #287's 2026-12-20 triage and #273's 2026-12-21 triage each found and fixed before. It recurred at least three more times since (#273 on 12-19 ×2 and 12-24, #291 on 12-24): the daily routine is evidently still invoking `gh` the broken way on some runs and not others. This run's own issue comment below uses `gh api ... -f body="$(cat file)"` (command substitution reads the file before `gh` ever sees the flag) specifically to avoid repeating it, and the pattern is worth fixing at the source — in whatever script or habit keeps reaching for the broken form — rather than re-discovering it each day. `make test`: parent `348e726` 187425 assertions (2 pre-existing root-uid sandbox skips, confirmed identical via `git stash`) vs shipped 187543, +118 net new, same two skips, 0 new failures. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` each rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror` (libpcap-dev/libsqlite3-dev/shellcheck/cppcheck installed via apt — this sandbox had none at session start, versions matching CI's Ubuntu 24.04 where checked: libpcap 1.10.4, shellcheck 0.9.0, cppcheck 2.13.0). `make cppcheck` clean; `make docs-counts` 0 files rewritten after this change (views=38, rules=108: sloth-wifi 103, sloth-rf 7); `make replay-check` 73/73 (`make replay-golden` regenerated it for the Q1/Q3 `kinds` count change — no new JSONL field); `make contract-check` green (schema_version 27 unchanged, `alert-daemons.tsv` 108 kinds, sloth-wifi 103/sloth-rf 7). Not run locally (per-slice minimum used): `make fuzz`, `make deploy-test`, `make test-capture-path`, the TSan leg; CI runs the full matrix. `sh agents/risk_score.sh --selftest` 17/0; `sh agents/risk_score.sh` → RISK 70/50 (advisory) — reviewed and benign: the `agents/AGENTS.md` +40 and `docs/wiki/jsonl-schema.md` +10 are both `make docs-counts`'s mechanical rule-count badge rewrite (107→108, 102→103), not an operating-procedure or JSONL-schema edit; +15 is 584 lines of churn, most of it the four `.def` siblings, the new assessment page and this log entry; +5 is one new file (the assessment page; the rule file itself landed inside an existing file). No `MISSION.md` §2 change, no injection, no active probing, no DB schema change — every signal is a frame the capture path already decodes and the same operator-written baseline row `EAP_CERT_CN_MISMATCH` already reads. #273 stays open: `EAP_CERT_DEFAULT`, the JSONL record, `--preflight --learn-eap`, and withdrawing `PEAP_NO_SERVER_CERT` once a cert *was* seen all remain unbuilt.
- 2026-12-26 — [[alerts]] § `EAP_CERT_DEFAULT` (new row), [alert assessment EAP_CERT_DEFAULT](alert-assessments/EAP_CERT_DEFAULT.md) (new), [[eap-cert-verdict]], [[enterprise-rogue]], [[site-questions]], `research/cve/2023-52160.md` (#273 week 4, third rule, daily triage): the last of the issue's three cert rules, picked up where 2026-12-25's slice left off. First re-verified CI: `mesh-against-contract` is still red on `main` at the current tip (`2e5e7a5`), for exactly the reason #291 already names — sloth-mesh's alert-kind mirror (`web_akb_n`/`web_scope_alerts_n`) is still built for an older kind count (now 105 vs 109) — confirmed by reading the job log directly rather than trusting the issue's stated number, which has grown since filing; no new verdict needed, the fix is outside this session's GitHub access (private repo, dark-factory.md §4.3). New `src/eap_cert_default.{c,h}`: a small, baseline-free table (`eap_default_cn_t`) matched against a decoded session's Subject CN or Issuer CN — no SSID, no beacon, no `eap_baseline` row needed, unlike its two siblings. Re-verified the issue's own six proposed default strings against public sources rather than transcribing them (converge.md step 1): only two held up — "Example Certificate Authority" and "Example Server Certificate", both FreeRADIUS's `raddb/certs/bootstrap` script defaults, vendored unmodified into `hostapd-wpe`'s own bootstrap script (corroborated independently by an RSM Security write-up and a Red Hat Bugzilla report). The other four did not: "anonymous" names the EAP *outer identity* field, not a certificate commonName at all; "wpe", "hostapd-wpe" and a distinct "FreeRADIUS default CA" string were not found in any reachable source; `eaphammer`'s own cert wizard takes `--cn` as a *mandatory* argument (confirmed from its wiki), so it has no default CN to table in the first place. Both shipped rows ship `unverified = 1` (documentation-sourced, no rig capture), the same cap `tool_fingerprint.c`'s two existing rows carry. `rule_eap_cert_default()` (`src/alerts/rules_eap_cert.c`) walks the same live session snapshot its siblings do, checks Subject CN then Issuer CN, and fires a fixed `ALERT_SEV_WARN` with no corroboration ladder — the issue's own design gives this rule none, since a documented default string is already stronger uncorroborated evidence than a bare self-signed flag. `ssid_for_bssid()` moved out of the `#ifdef WITH_SQLITE` guard (it touches no SQLite symbol) so this rule — needing none of eap_cert_verdict.c's or db.h's SQLite-only machinery — could sit outside that guard entirely, unlike its two siblings, with no `#else` stub needed. 109th alert kind; its four `.def` siblings added (`DOT11`/`COV_F_EAPOL`/`EXCHANGE`, `NONE` exposure, `QM(Q1)|QM(Q3)`, Q1's indicator count 21→22, Q3's 12→13 — `docs/wiki/site-questions.md`, `tests/test_questions.c`, `tests/test_questions_view.c`, `tests/test_db.c` and the golden fixture all updated). Nine hand-built tests in `tests/test_alerts.c`: fires on a Subject CN match and on an Issuer CN match (both with no beacon and no open database at all, proving the baseline-free design), quiet when neither field matches, fires regardless of an unrelated SSID's learned baseline (proving the baseline is never consulted), and the empty-state pass that runs in every `WITH_SQLITE` setting — the four substantive tests stay inside the existing `WITH_SQLITE` guard only because the DER/TLS fixture builders they reuse are themselves declared there, not because the rule needs SQLite. Two mutations confirmed red then reverted: inverting the match guard (`if (!hit) continue` → `if (hit) continue`) crashed the whole suite with a null-pointer dereference on `hit->cn` the moment any other test's fixture certificate was fed through the rule — strong, if blunt, confirmation the guard is load-bearing; requiring a non-NULL `ssid` reddened exactly the two no-beacon tests and nothing else, cleanly separating the baseline-free claim from the match-logic claim. Corrected, in the same commit, now-false "not yet built" / "would make but this rule does not" sentences in `src/eap_cert_verdict.h`, `docs/views/alerts.md`'s two sibling rows, `docs/wiki/eap-cert-verdict.md`, `docs/wiki/enterprise-rogue.md` and both sibling alert-assessment pages — the same AGENTS.md integration-trap class named for every prior #273 slice, caught this time before push. `rule_file:` line citations on both sibling assessment pages, shifted by this file's own restructuring (moving `ssid_for_bssid()` and adding the new rule), repointed in the same commit. `make test`: parent `2e5e7a5` 187545 assertions (2 pre-existing root-uid sandbox skips, confirmed identical via `git stash`) vs shipped 187652, +107 net new, same two skips, 0 new failures. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` each rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror` (libpcap-dev/shellcheck/cppcheck installed via apt — this sandbox had none at session start, versions matching CI's Ubuntu 24.04: libpcap 1.10.4, shellcheck 0.9.0, cppcheck 2.13.0). `make cppcheck` clean; `make docs-counts` 0 files rewritten after this change (views=38, rules=109: sloth-wifi 104, sloth-rf 7); `make replay-check` 73/73 (`make replay-golden` regenerated it for the Q1/Q3 `kinds` count change — no new JSONL field); `make contract-check` green (schema_version 27 unchanged, `alert-daemons.tsv` 109 kinds, sloth-wifi 104/sloth-rf 7). Not run locally (per-slice minimum used): `make fuzz`, `make deploy-test`, `make test-capture-path`, the TSan leg; CI runs the full matrix. `sh agents/risk_score.sh --selftest` 17/0; `sh agents/risk_score.sh` → RISK 80/50 (advisory) — reviewed and benign: the `agents/AGENTS.md` +40 and `docs/wiki/jsonl-schema.md` +10 are both `make docs-counts`'s mechanical rule-count badge rewrite (108→109, 103→104), not an operating-procedure or JSONL-schema edit; +15 is three new files (module, header, alert assessment); +15 is 768 lines of churn, most of it the four `.def` siblings, the new research citations and the dependency-wiki corrections this slice's own honesty rule requires. No `MISSION.md` §2 change, no injection, no active probing, no DB schema change — every signal is a frame the capture path already decodes. #273 stays open: the JSONL record, `--preflight --learn-eap`, and withdrawing `PEAP_NO_SERVER_CERT` once a cert *was* seen all remain unbuilt — the issue's three cert rules are now all shipped.
- 2026-12-27 — [[alert-remediation]] §§ `ISO_PORT_STEAL`, `EAP_CERT_CN_MISMATCH`, `EAP_CERT_SELF_SIGNED`, `EAP_CERT_DEFAULT` (#291): the four types landed without a section, so sloth-mesh could not vendor the contract. `tests/test_docs_consistency.c :: test_every_alert_type_has_a_remediation_section` now fails here first.
- 2026-12-27 — [[alerts]] § `EAP_OUTER_IDENTITY_LEAK` (new row), [alert assessment EAP_OUTER_IDENTITY_LEAK](alert-assessments/EAP_OUTER_IDENTITY_LEAK.md) (new), `research/mitre/T1040.md`, [[alert-remediation]] § (new), [[site-questions]], [[exposure-report]] (#273 week 4, fourth and last signal, daily triage): the issue's outer-identity signal, the one the issue itself calls an exposure finding rather than a rogue-AP one. Re-verified the premise against the tree first (converge.md step 1): the issue's own design table and its Test Plan §4 disagree on when the rule should fire (any non-anonymous identity, versus only under a `must_be_anonymous` baseline); the tree has moved past both since filing — `eap_baseline_t.identity_policy` (shipped 2026-12-17, `24a8846`) already models three policy levels (`FREE`/`REALM_ONLY`/`MUST_BE_ANONYMOUS`) built for exactly this rule and unused until now, so this slice builds the baseline-gated version consistent with what the tree actually ships, flagged per dark-factory.md §4.2. Checked for duplication before building: `rule_rogue_radius` already fires `ROGUE_RADIUS` WARN on any non-anonymous identity on any BSSID with no baseline and no exposure classification (`NONE`/`NA` in `sloth_exposure.def`) — an AP-trust signal; this rule is baseline-gated and classified `CREDS`/`AIR`, a posture/compliance signal for the exposure report, not a duplicate. `rule_eap_outer_identity_leak()` (`src/alerts/rules_eap_cert.c`) walks the same live session snapshot its three cert-rule siblings read, skips a session with no recorded outer identity, looks up the SSID's learned baseline (fail-closed: no baseline, not checked, same rule as its siblings), and fires a fixed `ALERT_SEV_WARN` — no corroboration ladder, since an `EVIL_TWIN`/`KARMA_AP` finding on the BSSID adds nothing to a claim about the client's own identity. 110th alert kind; its four `.def` siblings added (`DOT11`/`COV_F_EAPOL`/`EXCHANGE`, `CREDS`/`AIR` exposure — the first of the four EAP rules in a group — `QM(Q3)|QM(Q5)`, Q3's indicator count 13→14, Q5 unchanged in count but gains the kind by definition). Seven hand-built tests in `tests/test_alerts.c`, with their own small EAP-Response/Identity frame builder (`eoil_resp_id()`) rather than the TLS/certificate builders the cert-rule tests use, since this signal needs no certificate at all: fires under `MUST_BE_ANONYMOUS` on a real identity, quiet when the identity is anonymous, `REALM_ONLY` accepts a bare `@realm`, `REALM_ONLY` fires on a full identity, `FREE` never fires, quiet with no baseline, quiet with no beacon, and the empty-state pass in every `WITH_SQLITE` setting. Three mutations in the policy switch confirmed red then reverted (FREE forced to fire, REALM_ONLY's `&&` loosened to `||`, MUST_BE_ANONYMOUS's `!=` inverted to `==`), each reddening exactly the test(s) whose claim it removes. Two further mutations, tried and found not to isolate the case they named, documented in the tests' own comments rather than claimed as coverage (AGENTS.md's rule that an absence assertion is worthless until seen to fail, and converge.md step 5's "where a case provably cannot be isolated, say so"): removing the beacon gate left `db_eap_baseline_read()`'s own `!ssid` early return (which happens before that function's own `memset`) holding the "no beacon" case quiet by a different mechanism than the rule's explicit gate; removing the baseline-read gate left the function's own zero-initialisation of its out parameter (before the "not found" check) defaulting `identity_policy` to `EAP_IDENTITY_FREE`, which can never fire regardless of the gate. Repointed the three sibling assessments' `rule_file:` line citations, shifted by this file's own insertion (the same AGENTS.md integration trap named for every prior #273 slice). `make test`: parent `4cf185f` 188298 assertions (2 pre-existing root-uid sandbox skips, confirmed identical via `git stash`) vs shipped 188431, +133 net new, same two skips, 0 new failures. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` each rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror` (libpcap-dev/cppcheck/shellcheck installed via apt — this sandbox had none at session start, versions matching CI's Ubuntu 24.04: libpcap 1.10.4, cppcheck 2.13.0, shellcheck 0.9.0). `make cppcheck` clean; `make docs-counts` 0 files rewritten after this change (views=38, rules=110: sloth-wifi 105, sloth-rf 7); `make replay-check` 73/73 (`make replay-golden` regenerated it for the Q3/Q5 `kinds`/`rules` count change — no new JSONL field, no schema bump); `make contract-check` green (schema_version 27 unchanged, `alert-daemons.tsv` 110 kinds, sloth-wifi 105/sloth-rf 7). `sh agents/risk_score.sh --selftest` 17/0; `sh agents/risk_score.sh` → RISK 70/50 (advisory) — reviewed and benign: the `agents/AGENTS.md` +40 and `docs/wiki/jsonl-schema.md` +10 are both `make docs-counts`'s mechanical rule-count badge rewrite (109→110, 104→105), not an operating-procedure or JSONL-schema edit; +15 churn is 581 lines, most of it the four `.def` siblings, the new assessment page, the new remediation section and the `test_rule_coverage*`/`test_rf_rules.c` pinned-count updates the new DOT11 rule requires; +5 is one new file (the assessment page). No `MISSION.md` §2 change, no injection, no active probing, no DB schema change — every signal is a frame the capture path already decodes and the same operator-written baseline row the three cert rules already read. #273's four detection-design signals are now all shipped; the issue stays open for the JSONL record, `--preflight --learn-eap`, withdrawing `PEAP_NO_SERVER_CERT` once a cert was seen, and the slothweb/site-handoff UI surface named in its own "UI surface" section.
- 2026-12-28 — [[ubertooth]] § The live packet view (new), [[jsonl-schema]] § `bt_packet` (new, JSONL 2.26.0), [[views-catalog]] and [[cli-reference]] (the `^` BT packets row), [bt-packets.md](../views/bt-packets.md) (new): the newest packets off the `--bt-capture` stream as a view of `sloth-wifi` and as a record on the data socket for slothweb. No payload octet, nothing from a CRC-failed packet, a LAP and never an address for BR/EDR; the record is never written to the `-o` file.
- 2026-12-29 — `docs/views/beacons.md` § Beacon Protection (BIGTK/MME) state (new), [[wifi-state-of-the-art]] (#300 slice 2, daily triage): a pure UI surface over the per-BSSID `bp_capable`/`bp_state`/`bp_consec_mme`/`mme_mic_len` state slice 1 (`d5f2a70`, 2026-12-28) already learns from a beacon's own Extended Capabilities bit 84 and Management MIC Element — no rule reads this state yet, so no new alert kind, no schema change, no JSONL field. Checked first whether the next literal step (`BCN_PROT_FORGED`) was buildable today: it is not — a new `ALERT_TYPE_*` would be sloth's 111th kind, and #297 (today's other triage finding, unchanged) already shows `mesh-against-contract` red on `main` because sloth-mesh's private alert-kind mirror has not caught up past the 110th; shipping another kind with no way to fix that mirror from this session (private repo, outside this session's GitHub access, `agents/dark-factory.md` §4.3) would only widen a gap already flagged, repeating exactly what slice 1 itself avoided for the same reason. Picked the one piece of the issue's own "UI surface" section that needs neither a rule nor a schema/JSONL change: the `[b]` detail screen's new `Beacon prot:` line (`src/views/beacon.c`, right below `MFP`), three states (`off` / `capable  (N/M consecutive beacons)` / `PROTECTED  (BIGTK/MME, MIC-8|16)`), no colour heat since it reports a capability, not a finding. `PROTECTED` renders sticky even when the latest beacon's `bp_capable` bit has gone back to 0, matching slice 1's own never-demote invariant. Integration trap caught before push (`agents/converge.md` step 4's class): the new line shifted the detail screen's row budget by one, reddening two of `test_beacon_stack_detail.c`'s terminal-height boundary tests (`test_stack_block_drawn_when_it_fits`, `test_stack_block_worst_case_does_not_wrap`) plus the "gives way" test — all three asserted an exact row height where the `STACK MEASUREMENTS` block does or does not fit; repointed 41→42 and 40→41 (and the "29 view rows" comment to 30) rather than touching any assertion's content. Four new hand-built tests in `tests/test_beacon_bp_detail.c`, seeding `beacon_ap_t` directly the same way `test_beacon_stack_detail.c` does: off-by-default, capable-but-learning with the live `tune_val(TUNE_BP_CONSEC_MME)` denominator, `PROTECTED` with its MIC length, and the sticky-despite-cleared-bit case. Two mutations confirmed red then reverted: the `BP_STATE_PROTECTED` equality flipped to `BP_STATE_UNPROTECTED` reddened both `PROTECTED`-asserting tests; `else if (ap->bp_capable)` inverted to `!ap->bp_capable` reddened the off-by-default and capable-but-learning tests. `make test`: parent `65771c0` 188661 assertions (2 pre-existing root-uid sandbox skips, confirmed identical via `git stash`) vs shipped 188674, +13 net new, same two skips, 0 new failures; also green under `-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all -Werror` (188672/2, the 2-assertion gap from the plain run is `test_sensor_health.c`'s own pre-existing sanitizer-conditional skip, unrelated to this change) and under `-fsanitize=thread`. `make` / `WITH_NCURSES=0` / `WITH_PCAP=0` / `WITH_WIFI=0` / `WITH_SQLITE=0` / `embedded` each rc=0, 0 warnings under `EXTRA_CFLAGS=-Werror` (libpcap-dev/shellcheck/cppcheck installed via apt — this sandbox had none at session start, versions matching CI's Ubuntu 24.04: libpcap 1.10.4, shellcheck 0.9.0, cppcheck 2.13.0). `make cppcheck` clean. `make docs-counts` 0 files rewritten (no new view/alert kind: still 39/110). `make replay-check` 73/73 (no JSONL field touched). `make contract-check` green (schema_version 27, 110 kinds unchanged, `sloth-wifi`/`sloth-rf --print-schema` identical). `sh agents/risk_score.sh --selftest` 17/0; `sh agents/risk_score.sh` → RISK (recorded in the issue comment) advisory, reviewed by hand. No `MISSION.md` §2 change, no injection, no active probing or scanning — every field this line reads was already in `beacon_ap_t` before this slice. #300 stays open: `BCN_PROT_FORGED`/`REPLAY`/`DOWNGRADE`, the posture/exposure-report line, the JSONL record, SQLite persistence and the slothweb surface all remain unbuilt.
- 2026-12-30 — [[jsonl-schema]] § `eap_session` (new, JSONL 2.27.0), [[enterprise-rogue]] (#273 week 5, daily triage): one line per live (station, bssid) row `src/eap_track.c` holds — the outer identity and decoded server-certificate facts `EAP_CERT_CN_MISMATCH`, `EAP_CERT_SELF_SIGNED` and `EAP_CERT_DEFAULT` already compare against the operator's baseline, carried as observed facts, never a verdict (no baseline comparison, no `EAP_CERT_*` name on the record). Deliberately not a new alert kind, so it does not widen #297/#291's existing sloth-mesh alert-kind mirror lag. `last_seen` folded into the change-only signature only as a 10 s bucket (the `drone` record's own rule), not raw, so an open handshake does not write a line every tick. `jsonl_version` 2.26.0 → 2.27.0; schema_version and alert-kind counts unchanged.
- 2026-12-31 — [[vdl2]] (new), [[jsonl-schema]] § eviction breakout (`evict_vdl2`, new, JSONL 2.28.0), [[index]], [[cli-reference]] (the `sloth-rf` table, the `source_status` row count, the daemon's own file list) (#301 slice 1, daily triage): `sloth-rf`'s fifth SDR-decoder flag, `--vdl2` — a local, already-running `dumpvdl2`'s JSON (VDL Mode 2, the VHF aircraft datalink on 136.650-136.975 MHz), tailed the same way `--rtl433`'s JSON is. Verified the issue's field-name citations against dumpvdl2's own upstream source (`szpajder/dumpvdl2` `src/fmtr-json.c`'s `la_vdl2_format_json()`, `src/avlc.c`'s `avlc_format_json()`) before writing a line of the parser, rather than trusting the issue's prose: the nesting (one top-level `"vdl2"` object, `"avlc"` nested inside it, `"src"`/`"dst"` nested inside that), every field name and the three closed sets (`addrtype_descr[]`, `status_ag_descr[]`, `status_cr_descr[]`) all matched. `src/vdl2.{c,h}` (the nested-object line parser, a hand-rolled JSON cursor kept separate from `src/rtl433.c`'s own copy for the same reason that file's comment gives) and `src/capture/vdl2_reader.{h,c}` (the tailing reader, a rename of `src/capture/rtl433_reader.c`'s mechanism, nothing behavioural changed). The station table is keyed by one 24-bit AVLC address, not `--rtl433`'s `(model, id)` pair, and a usable frame updates **two** rows (`src` and `dst` both), since an address heard only as a frame's destination is still a station on the air; `frame_type`/`cr`/`cmd` are the frame's property and are not carried onto either station row. Built on the enforced `stab_t` table convention (`src/stab.h`, #110: "a table either reaches an `evict_<name>` tally or its loss is unmeasured") rather than a hand-rolled ring, which is why this slice carries one JSONL side effect despite deferring the `vdl2` record itself to slice 2: `jsonl_core.c`'s eviction-breakout loop is unconditional over every `sh_evict_t` kind, so the new `SH_EVICT_VDL2` surfaces as `evict_vdl2` in both daemons' `sensor_health` regardless of `--vdl2`, an additive one-field bump precedented by `evict_probe_hist` (2.19.0) and `evict_iso_sta` (2.25.0). Flagged scope cuts (dark-factory.md §4.2), both deliberately narrower than the issue's own file list suggested nothing beyond: not wired into `src/rf_trim.h`'s no-SDR startup trim (`--victron` already sets this precedent — not every decoder input needs it), and not registered in the `sensor_t` registry (`poll_st_sensors_rf`) the way `--adsb`/`--aprs`/`--rtl433`/`--victron` are — the issue's slice-1 list names only "`sensor_health` source row" (the `sys_status` row, `SYS_SRC_VDL2`), not the separate registry mechanism. `--vdl2` is refused by `sloth-wifi` through the ordinary `unknown argument` path (exit 2), not folded into `src/rf_moved.c`'s six-flags message: that mechanism specifically names flags that *moved out of* the unified binary at the #216 cutover, and `--vdl2` never existed there, so adding it would overload "since the split" wording pinned by `tests/test_rf_moved.c` and `tests/replay/rf_refusals.sh` across a dozen lines for no behavioural gain (both paths already exit 2). Seventeen hand-built tests in `tests/test_vdl2.c` built from the verified upstream field shapes (never a capture — no pcap/JSON fixture exists for this protocol): every reject reason, the two-rows-per-frame merge, sticky `type`/`status`, eviction under `STAB_OLDEST`, the `app`/`station`/`t`/`hdr_bits_fixed` and S/I housekeeping-bit skip set, and everything nested below `avlc` stepped over by depth. `tests/fuzz/fuzz_vdl2.c`. Mutation-checked: flipping the `have_src_addr`/`have_dst_addr` requirement, the `addr_ok()` hex-digit check and the `STAB_OLDEST` eviction key each confirmed red then reverted. `--vdl2` row added to `tests/test_rf_build.c`'s `WIFI_FORBID_DEF_PATTERNS` witness table (`vdl2_[a-z0-9_]+` / `vdl2_health_poll`) and to `tests/test_sys_status.c`'s pinned `SYS_SRC_*` id and `sloth-wifi`-has-no-RF-row tests (`SYS_SRC_VDL2` = 9, `SYS_SRC_COUNT` = 10).
- 2026-12-31 — [[vdl2]] (new), [[jsonl-schema]] (JSONL 2.29.0), [[cli-reference]], [[deployment]] §11, [[architecture-rf-split]] §12, [[what-sloth-does]], [[non-ip-sensors]], [[alerts]], [[architecture]] (#301 slice 1): sloth-rf `--vdl2 SPEC` tails the JSON file a local, already-running dumpvdl2 writes, the same tail as `--rtl433` (`src/vdl2.c`, `src/capture/vdl2_reader.c`). A nested, depth-bounded, non-recursive line parser keeps the AVLC link layer and the burst's radio metadata per `(address, type)` station (512 rows, oldest evicted, `evict_vdl2`) and never reads the payload, the site's `station` name or the address-database members. Adds the `vdl2` sensor kind, the `vdl2` `source_status` row and `sensor_health`'s `vdl2_*` block; trimmed at startup as `--rtl433` is; refused by sloth-wifi with the other decoder flags. No station record, no database table, no alert and no view in this slice.
- 2026-12-31 — [[vdl2]], [[cli-reference]], [[deployment]] §11.4 (#301 slice 1, review): `sloth-wifi --vdl2`'s refusal no longer says the flag moved "since the split" (it was never that daemon's; `src/rf_moved.c`); [[vdl2]] says where dumpvdl2 takes `status` and `cr` from, that a number of more than 40 digits refuses the line, that a repeated object is read member by member, and no longer says 64 KiB holds every line dumpvdl2 writes or gives a VDL2 band edge it had no source for; the stale "six flags" counts are seven.
- 2026-12-31 — [[vdl2]], [[jsonl-schema]], [[cli-reference]] (#301 slice 1, merge): two slice-1 builds met on `main`. The one kept keys a station by `(address, type)`, counts a frame for its sender only and starts the reader (`033f44e` accepted `--vdl2` and never read the file); JSONL 2.29.0 is what it adds over that commit's 2.28.0.
- 2026-12-31 — [[vdl2]], [[jsonl-schema]] (`vdl2_station`, new, JSONL 2.30.0), [[sqlite-schema]] (v28, `vdl2_stations`), [[retention]], [[index]], [[what-sloth-does]], [[architecture-rf-split]] (#301 slice 2): one change-only record and one upserted row per `(address, type)` station; the level in the signature is a held 3 dB band with a 1.5 dB margin.
- 2027-01-01 — [[enterprise-rogue]] § "The honest limit: fragmentation" and § "The cert that *was* seen", [[eap-cert-verdict]] § "What is deliberately not here", [[alerts]] rows `PEAP_NO_SERVER_CERT`/`EAP_CERT_CN_MISMATCH`/`EAP_CERT_SELF_SIGNED`/`EAP_CERT_DEFAULT` (#273, daily triage): withdrawing `PEAP_NO_SERVER_CERT` for a session the session assembler confirmed had a certificate — the issue's own cross-rule note, open since the four cert/identity rules shipped on 2026-12-24/25/26/27. `eap_track_observe()`'s EAP-Success handler (`src/eap_track.c`) now checks `eap_session_find()`'s `have_cert` for the same `(bssid, sta)` before counting a session as certless: `tls_scan_handshake()`'s single-packet scan refuses a continuation fragment by design, so a Certificate split across an EAP-TLS fragment boundary is invisible to it even though the reassembler (`src/eap_tls_reassemble.c`/`src/eap_session.c`, #273 week 1) decoded it; and since a Certificate message is never sent outside a flight that began with a ServerHello, a certificate confirmed this way withdraws the finding outright, not only the certificate half of it. Also corrected, in the same change, four now-stale "not built"/"does not reassemble" sentences these dependency pages carried past the `eap_session` JSONL record's own 2026-12-30 ship (#273 week 5) — the same AGENTS.md integration-trap class named for every prior #273 slice.
- 2027-01-02 — [[deployment]] §3.2: `packaging/bin/sloth-monitor-up` left a radio alone when it was type 803, also when it was down, so a sensor whose desktop had switched Wi-Fi off and on stayed deaf through each restart. It now sets such a radio up, and exits 1 if it does not come up (`tests/deploy/test_monitor_up.sh`, new).
- 2027-01-02 — [[alerts]], [[alert-remediation]], [[site-questions]], [[where-exploits-happen]], [[wifi-state-of-the-art]], `docs/views/alerts.md`, `docs/views/beacons.md`, three alert assessments and `research/papers/beacon-protection-wisec2020.md` (new) (#300 slice 3): `BCN_PROT_FORGED`, `BCN_PROT_REPLAY` and `BCN_PROT_DOWNGRADE` over the learned beacon protection state; `bp.min_hold_s`. The posture line, the JSONL record and the SQLite columns are not built.
- 2027-01-02 — [[exposure-report]] § 4, [[jsonl-schema]] (`beacon.bp`, JSONL 2.31.0), `docs/views/beacons.md` § The `BP` column (#300): the learned beacon protection state in the `[b]` list, in the `beacon` record and, for the operator's own access points, in the exposure report. The event record and the SQLite columns are not built.
