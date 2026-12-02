# The research corpus

**Issue:** [#73](https://github.com/SpaceTrucker2196/sloth/issues/73) ·
**Built by:** `make research-index` · **Guard:** `tests/test_research_corpus.c`

**Last updated**: 2026-12-02 (#220: `research/tools/responder.md`, the note comparing the candidate rules for name-resolution poisoning, with `research/rfc/4795.md`, `1002.md`, `6762.md` and `research/mitre/T1557-001.md`, no alert kind); 2026-11-25 (#249 follow-up: `research/papers/randomised-address-resolution.md`, the sweep's resolution of randomised addresses, no alert kind); 2026-11-16 (the gate compares `research.db` by content, since its header carries the SQLite version); 2026-11-11 (#192 I7: `research/adsb/multi-receiver-verification.md`, the basis of slothweb's fleet aircraft cross-check, no alert kind); 2026-11-09 (#187 S4: `research/papers/mbssid-per-bss-ie-variation.md` for `KARMA_AP`'s IE-fingerprint collapse — and a worked example of a document whose job is to say what its sources do *not* support); 2026-11-08 (#186: `research/adsb/emergency-squawks.md` for `ADSB_EMERGENCY`); 2026-11-03 (the four GNSS kinds landed: each document's `alert_kinds` uncommented); 2026-11-02 (four GNSS documents, kinds pending; the BLE device-class document, no alert kind); 2026-10-26 (the RSSI distance document, no alert kind); 2026-10-21 (#144 slice 4: three BLE documents); 2026-10-15 (#137: corpus opened as an untrusted database)

`agents/AGENTS.md` § Discipline says every detector names its basis. The
citations exist — in issue bodies, wiki pages and the rule table — but
they are prose scattered across three places, so an operator looking at
a CRIT cannot ask *"what backs this"* without a browser and the git log.

This is the machine-readable version of that habit: one curated markdown
document per source, indexed into SQLite FTS5, queryable at runtime.

## Layout

```
research/
  cert/vu-871675.md              CERT/CC advisories
  cve/2023-52160.md              NVD records
  mitre/T1557.md                 ATT&CK techniques
  ieee/802.11-2020-9.6.14.md     clause-annotated summaries
  papers/bl0ck-2302.05899.md     academic sources
  bluetooth/ubertooth-link-types-and-core-clauses.md
                                 Bluetooth link types and Core Spec clauses
  gnss/spoofing-detection.md     GNSS spoofing, jamming, time/position
                                 integrity, ATT&CK mapping
  adsb/emergency-squawks.md      ADS-B emergency codes and status, and
                                 why the alert is flag only
  adsb/multi-receiver-verification.md
                                 ADS-B position claims checked against a
                                 second receiver (the fleet cross-check)
  tools/                         tool documentation
```

Each document opens with frontmatter:

```yaml
---
source_url: https://www.kb.cert.org/vuls/id/871675
retrieved: 2026-08-31
topics: [wpa3, dragonblood, pmf]
alert_kinds: [ALERT_TYPE_WPA_DOWNGRADE]
citation: CERT/CC VU#871675
---
```

`source_url` and `retrieved` are **required**. Without them a search hit
says "something backs this" and cannot say what or when, which is not a
citation. `topics`, `alert_kinds` and `citation` are optional.

## Why a YAML subset, not YAML

The parser accepts scalars and single-line bracketed lists, nothing
else. A full YAML parser is a large dependency and a large attack
surface for a format we control at both ends — and the failure mode of a
permissive parser here is specific and bad: a document that silently
indexes under the wrong alert kind, or under none, with nothing
downstream to notice.

So the parser **refuses rather than half-accepts**. A line inside the
frontmatter with no colon is an error, not an ignored line — because a
typo'd `alert_kinds` key means a document that never surfaces for any
detector, and that failure is invisible. Likewise an over-long list is
refused rather than truncated: a silently dropped alert kind is a
document that covers fewer detectors than it claims.

`research_ingest` exits non-zero on any unparseable document, so
`make research-index` fails loudly rather than quietly shipping a corpus
missing the file you just added.

## Sections, not files

Documents are split on `## ` headings, one FTS5 row per section, with
anything before the first heading attributed to the `# ` title. A BM25
hit on a 400-line advisory should point at the paragraph that matched,
not at the file.

## Why the index is committed

`research.db` is in the repository. That is unusual for a generated
artifact and it is deliberate: it is small, it is **byte-for-byte
reproducible** (documents are visited in sorted path order, so repeated
builds are identical — verified, not assumed), and committing it means
the runtime query works from a fresh clone with no build step.

Reproducible **with one SQLite**: the file header carries the version of
the library that wrote it (bytes 96 to 99), so a rebuild on a host with
another SQLite differs in those bytes and nowhere else. `make gate`
therefore compares the rebuild with the committed file by content (a
`.dump` of each) and keeps the committed bytes when the content is the
same; a rebuild whose content differs still turns the gate red.

Regenerate with `make research-index` after editing anything under
`research/`. `.gitattributes` marks it binary so git does not attempt
line diffs or CRLF conversion on it.

## The guard

`tests/test_research_corpus.c` checks two directions. **Both are
enforced.**

**No document cites an alert kind that does not exist.** Frontmatter
names kinds as strings, so a renamed or deleted `ALERT_TYPE_*` leaves
documents pointing at nothing and the runtime query returns zero hits
with no indication why.

**Every alert kind that can be cited is.** Enforced since the content
pass. A new detector arrives uncited and turns the suite red until
someone writes down what it detects *from* — the rule
`agents/AGENTS.md` § Discipline states, with a mechanism behind it.

*"Can be cited"* is doing work. `alert_technique()` returns `""` for a
rule reporting sloth's own operational state rather than an adversary,
and there is no CVE, advisory or clause to cite for one. Those are
excluded rather than counted as gaps — see below.

The suite prints coverage every run:

```
    corpus coverage: 59/59 citable alert kinds cited (1 have no external basis)
```

and names the offenders when it fails, so the fix is obvious from the
output rather than requiring a query.

### The tokenizer trap, again

This check used `alert_kinds MATCH <kind>` from slice 1 until the
content pass, and that was **wrong for three slices**.

FTS5's `unicode61` tokenizer splits on underscores, and a bare sequence
of terms is a *phrase* query. So `MATCH 'ALERT_TYPE_EVIL_TWIN'` is
satisfied by a document naming only `ALERT_TYPE_EVIL_TWIN_PROXIMITY` —
the shorter kind's tokens are a consecutive prefix of the longer one's.

It is the same trap `rq_for_alert` hit in slice 2 and was fixed for; the
guard was simply never updated to match. It happened to report the same
number as an exact query, because every kind that is a token-prefix of
another is also independently cited — but that is luck, not correctness,
and a guard that is right by luck is not a guard.

Now delimiter-wrapped `LIKE`, identical to the query layer's, with
`test_coverage_query_is_exact_not_fts_match` asserting both that the
exact form rejects the prefix case and that `MATCH` accepts it. The
second half matters: without it the test documents a preference rather
than a bug.

## Adding a document

1. Write `research/<class>/<slug>.md` with the frontmatter above.
2. `make research-index`.
3. `make test` — the guard will reject an alert kind that does not
   exist, and the coverage line will tick up.
4. Commit both the document and the regenerated `research.db`.

## Querying it

`research/query.c` implements the four operations #73 specifies —
`search`, `for_alert`, `cite`, `recent` — as a **library**, not only as
an MCP server. sloth links it directly:

```
sloth --with-research research.db
```

That is a departure from the issue, which has sloth spawn a subprocess
and speak JSON-RPC to ask about its own data file. One implementation,
two front doors: sloth links it, and the MCP server below is a transport
wrapper for the external consumers MCP is actually for — Claude sessions
and scheduled tasks querying a corpus they did not build.

**Additive by construction.** A corpus that is missing, unreadable or
carrying the wrong schema logs one line and leaves sloth running with no
research context:

```
sloth: research corpus unavailable: cannot open /nope/x.db — continuing without it
```

Every entry point tolerates a NULL handle and returns zero results, and
the no-SQLite build stubs the whole layer to no-ops. Nothing in the
capture path may depend on research context.

### The corpus file is untrusted bytes (#137)

`--with-research` names a file, and a SQLite file carries its own
schema, which is SQL that sqlite parses and runs on the reader's behalf.
`rq_open()` therefore follows sqlite's own guidance for an untrusted
database before it runs a single statement:

| Setting | Value | What it closes |
|---------|-------|----------------|
| `SQLITE_OPEN_NOFOLLOW` | on (#134) | a symlinked `--with-research` path |
| `SQLITE_DBCONFIG_DEFENSIVE` | on | `writable_schema`, shadow-table writes |
| `SQLITE_DBCONFIG_TRUSTED_SCHEMA` | off | non-innocuous functions called from the file's views, triggers or generated columns |
| `SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION` | off | `load_extension()` |
| `SQLITE_LIMIT_LENGTH` | 1 MiB | one value forcing a huge allocation |

Each one is set and then read back, and a mismatch refuses the corpus
(`cannot harden sqlite for …`) rather than opening it on the assumption
that the setting took. FTS5 is `SQLITE_VTAB_INNOCUOUS`, so `MATCH` still
works with the schema untrusted; `tests/test_research_query.c` proves
that on the same handle it reads the settings from.

The schema probe checks the catalogue as well as the columns:
`research` must be a `CREATE VIRTUAL TABLE … USING fts5` entry, and the
file must hold **neither a view nor a trigger** — ingest writes neither. A
column-compatible `VIEW` named `research` used to pass the probe and
would have put the file author's SQL behind every query. Either case is
reported as `… is not a research corpus`.

sloth's own `--db` gets `DEFENSIVE` too (see [[sqlite-schema]]), but not
`TRUSTED_SCHEMA=0`: that file's schema is the one sloth writes.

### Two things the tokenizer forces

**Alert-kind lookup cannot use FTS5 MATCH.** `unicode61` splits on
underscores, so `alert_kinds MATCH 'ALERT_TYPE_EVIL_TWIN'` needs only
the tokens *alert*, *type*, *evil*, *twin* to be present — and a
document naming **only** `ALERT_TYPE_EVIL_TWIN_PROXIMITY` contains every
one. The References block for one alert would cite a document about a
different one, which is worse than citing nothing because it looks
right. `rq_for_alert` and `rq_cite` use delimiter-wrapped `LIKE`
against the stored list instead, which is exact.

Free-text `search` still goes through MATCH — fuzzy is the point there.
Only its *filter* is exact.

**`for_alert` returns documents, not sections.** The index stores a row
per heading, so a document with four matching sections would otherwise
appear four times in a References block and read as four citations.

### Ordering is stable on purpose

`for_alert` and `cite` order by retrieved date and path, never by BM25.
A `--report` regenerated tomorrow must be byte-identical to today's, and
relevance scores shift as the corpus grows.

## The MCP server

`sloth-research-mcp` exposes the same four functions over MCP, for
consumers that are not sloth. It is not part of `all`:

```
make research-mcp
./sloth-research-mcp --db research.db
```

Register it with an MCP client:

```json
{ "mcpServers": {
    "sloth-research": {
      "command": "/path/to/sloth/sloth-research-mcp",
      "args": ["--db", "/path/to/sloth/research.db"]
    } } }
```

Four tools: `research_search`, `research_for_alert`, `research_cite`,
`research_recent`. Their descriptions say explicitly that `for_alert`
wants the enum name and not the display title, because that distinction
already cost three bugs on sloth's own side of the same query layer.

**A missing corpus is not a startup failure.** The server still answers
`initialize` and `tools/list`, and every tool call reports why it has
nothing. A client that cannot start its server sees a connection error,
which says far less than "the corpus is not built".

### Where the code lives, and why it is split

| file | what it owns |
|---|---|
| `research/mcp/json.c` | reading JSON |
| `research/mcp/mcp.c` | one request → one response |
| `research/mcp/main.c` | the pipe, and nothing else |

`mcp_handle()` is a pure function of (corpus, request, clock), so the
protocol has real tests. A dispatcher that only existed inside a read
loop could only be tested by spawning a process and talking to it —
slower, flakier, and it catches less.

### The JSON reader

This tree had no JSON *parser*: `jsonl.c` writes and cannot read. The
two options were vendoring one into a codebase that has carried no
third-party source, or scanning the raw text for `"key":`.

The scan is wrong in a way that matters here. A request whose
*arguments* contain the string `"name"` — a search for `alert "name"
field`, say — would have its tool name read out of the user's own query.
Input arriving over a pipe from something other than us is exactly where
that stops being hypothetical. So: a bounded recursive-descent parser,
no allocation, ~300 lines, with the subset MCP needs.

What it deliberately refuses rather than accepts loosely:

- `\u` escapes above U+00FF — refused, not folded to `?` or split into
  a broken byte pair.
- Raw control characters inside strings. The transport is
  newline-delimited, so a raw newline would let one request masquerade
  as two.
- Leading zeros, `+1`, `nan`, `inf` — all of which `strtod` accepts and
  JSON does not.
- Trailing content after the root value. `{...} {...}` on one line means
  the framing already went wrong upstream.
- Anything past the node, text or depth caps — an error, never a
  truncation.

A half-parsed request answered as if it were whole is the failure mode
worth engineering against.

### Errors: protocol vs tool

| situation | shape |
|---|---|
| unparseable, no method, unknown method, unknown tool | JSON-RPC `error` |
| missing argument, corpus unavailable | `result` with `isError: true` |
| nothing matched | `result` with `isError: false` |

The middle row is the MCP convention and it is the useful one: the model
sees the reason and can correct itself, instead of the transport
failing. The last row matters just as much — reporting "no results" as a
failure would train a client to retry a query that will never succeed.

A message with no `id` is a notification and draws no reply at all.

## `--report` References

With a corpus loaded, the report gains a References section listing the
sources behind each alert that fired:

```markdown
## References

**BTM_ABUSE**

- [IEEE 802.11-2020 §9.6.14 — BSS Transition Management](https://…) — retrieved 2026-08-31
```

The lookup key is `alert_type_name()`, **not** the alert's display
title. Titles are capped at `ALERT_TITLE_LEN` and abbreviated to fit —
`BLOCKACK_ATK` for `ALERT_TYPE_BLOCKACK_ATTACK`, `PEAP_NO_CERT` for
`ALERT_TYPE_PEAP_NO_SERVER_CERT` — so keying on them silently loses
citations for every alert whose title was shortened, and a partly-empty
References block looks exactly like a complete one.

An alert with no documents emits nothing rather than an empty heading.
That is most of them: 59 of 60 kinds are cited.

## The `[f]` Research view

Slice 3. One row per alert kind that has fired, with the sources behind
it — a companion to `[v]` Alerts, answering the question that view
raises: *why should I believe this?*

The uncited rows are the point. A `CRIT` with no document behind it is a
behavioural threshold with no cited basis, which `agents/AGENTS.md` says
is indistinguishable from a guess — and the operator deciding whether to
act needs to know which they are looking at. A view that showed only the
covered kinds would answer the easy half of the question.

`research/coverage.c` builds the table after `alerts_update()` on each
poll, through the same `rq_for_alert()` the References block uses. With
no corpus loaded it still lists every fired kind with no sources, and
the header says *not loaded* rather than leaving the reader to infer it:
"nothing is cited" and "no corpus is loaded" look identical if the table
is simply empty.

Full write-up in [`docs/views/research.md`](../views/research.md).

## The kind that will never be cited

`ALERT_TYPE_NO_MONITOR_MODE` reports that sloth has no monitor-mode
radio. It is sloth's own operational state, not a claim about an
adversary, and there is no CVE, advisory, technique or clause to cite
for it.

`alert_technique()` already said so — it returns `""` for exactly this
case — so that is where the fact lives, and `research/coverage.c` reads
it rather than keeping a second list the two could disagree about.

The distinction matters to the number. Counted as a gap, coverage reads
59 of 60 forever and a target that cannot be met stops being read. The
`[f]` view therefore shows **`n/a`** for such a kind rather than `-`,
and excludes it from both halves of the ratio: *nothing to cite* and
*nothing cited* are different claims and must not be coloured the same.

Any future detector that reports sloth's own state rather than the
network's gets this treatment automatically, by having no technique.
`ALERT_TYPE_BT_OWN_TRANSMIT` (#144 slice 2) is the second: it reports
that the Bluetooth host controller sloth listens through was told to
transmit, which is a fact about sloth's own host. The commands it reads
are spec opcodes and are listed with their clauses in [[ble]], but there
is no adversary behaviour to cite a source *for*.

Sources need not back an alert kind. The Bluetooth capture parsers
(#144 slice 3) cite theirs in
`research/bluetooth/ubertooth-link-types-and-core-clauses.md` — the
tcpdump.org link types 256, 251, 192 and 255, the Link Layer and
Baseband clauses read, and the Ubertooth firmware and tool facts the
allowed/forbidden list in [[ubertooth]] rests on — with no
`alert_kinds`, because no rule read the stream then.

#144 slice 4 adds three that do back kinds:
`research/bluetooth/ble-spam-flood.md` (`BLE_ADV_FLOOD`: the Flipper
coverage, the BLE Spam tool's own source for the payload keys, Apple
HT214035), `research/cve/2023-45866.md` (`BLE_HID_UNEXPECTED`: NVD,
HT214035, the PoC README, the SIG appearance and service numbers) and
`research/bluetooth/ble-watchlist-categories.md` (`BLE_WATCHLIST`: the
SIG member-UUID registry and what each candidate row still needs).
Each states what it does not establish — chiefly, that no threshold in
these rules has a cited basis.

The RSSI distance data point (2026-10-26) cites its model in
`research/papers/rssi-distance-estimation.md` — ITU-R P.1238-10 eq. (1)
with its Table 2 coefficients and Table 4 shadow fading, P.1238-13's
site-general fit, the Bluetooth TX Power Level AD type and the extended
report's TX_Power, and two published measurements of how wrong RSSI
ranging is indoors — with no `alert_kinds`, because no rule reads the
estimate. See [[rf-distance]].

The sweep's resolution of randomised addresses (2026-11-25, #249
follow-up) cites its basis in
`research/papers/randomised-address-resolution.md` — Vanhoef et al.
(ASIA CCS 2016), Matte et al. (WiSec 2016), Martin et al. (PoPETs 2017),
Fenske et al. (PoPETs 2021), the AOSP MAC randomisation page and Apple's
private Wi-Fi address page — with no `alert_kinds`: no rule reads it.
Its records and abstracts were checked; the full texts were not
re-read, and it says which claims are its own reasoning. Its job is
mostly to say why the techniques that *link* two addresses are not used
for a baseline's identity. See [[sweep-session]] § 3.

The name-resolution poisoning note (2026-12-02, #220, owner ruling
2026-11-28: "a cited note goes into `research/` first") is
`research/tools/responder.md`: what Responder (source read at 3.2.2.0),
Inveigh (README only) and mitm6 (README and source) send, against what
RFC 4795, RFC 1001 / 1002 and RFC 6762 let an honest host send
(`research/rfc/4795.md`, `1002.md`, `6762.md`), ATT&CK T1557.001 with
detection strategy DET0462 (`research/mitre/T1557-001.md`) and CISA
AA23-278A and AA23-349A. It compares two separating rules, a count of
distinct names answered and a mismatch with the responder's own name,
says which thresholds have a source (the answer windows) and which do
not (N and T), lists what only a capture can settle, and ends with the
question for the owner. None of the five has `alert_kinds`: no rule
exists, and none is built before the owner chooses. Microsoft's
statements of Windows defaults and Inveigh's source were not read, and
the note says so.

The BLE Devices view's classes (2026-11-02) cite theirs in
`research/bluetooth/ble-device-classes.md` — Celosia & Cunche 2020 and
Martin et al. 2019 for the Apple Continuity types, the Eddystone
specification, the SIG Appearance values and member-UUID assignments
(Tile, CHIPOLO), Microsoft's MS-CDP beacon, Google Fast Pair, and the
BLE spam tool's own Samsung packets — and say there why iBeacon,
AltBeacon, Find My and SmartTag are left out. It has no `alert_kinds`:
it backs slothweb's display classes (`web/src/web_bledev.c`), not a
rule. See [[slothweb]].

The GNSS observation layer's four detectors cite theirs (written ahead
of the code on 2026-11-02), in `research/gnss/`:
`spoofing-detection.md` (Psiaki & Humphreys 2016, Humphreys et al.
2008, what a u-blox 7 lacks against the M8's `spoofDetState`),
`jamming-detection.md` (DHS 2017, u-blox 7 MON-HW `jamInd` and what
gpsd 3.27 passes through, FCC jammer enforcement, GPSJam's method),
`time-and-position-integrity.md` (chrony `trust`/`maxchange`, the gpsd
time HOWTO, the 2019 week rollover) and `attack-mapping.md` (Mobile
T1464 for jamming; no technique for spoofing). The documents went in
with their `alert_kinds` lines commented out, because the guard's first
direction fails on a kind the enum lacks; the commit that added the four
`X()` entries (2026-11-03, `src/alerts/rules_gnss.c`) uncommented them:
`jamming-detection.md` cites `GNSS_JAMMING`, `spoofing-detection.md`
`GNSS_SPOOF_SUSPECT`, `time-and-position-integrity.md` both jumps, and
`attack-mapping.md` names the four in prose only. `GNSS_JAMMING` takes
Mobile T1464 (owner ruling 2026-11-03) and the coverage guard holds it;
the other three are on the cited-basis list in
`test_uncitable_kinds_with_a_real_basis_are_still_cited`. See [[gnss]].

`ADSB_EMERGENCY` (#186) cites `research/adsb/emergency-squawks.md`:
SERA.13005 (EU 923/2012) for the meaning of 7500 / 7600 / 7700, readsb's
`README-json.md` for the squawk and the DO-260B emergency/priority
status as the decoder reports them, and Costin & Francillon (Black Hat
USA 2012) and Schäfer, Lenders & Martinovic (ACNS 2013, the "False
Alarm Attack") for why it is flag only. Each was read first-hand on
2026-11-08; ICAO Doc 8168 / 4444, FAA AIM 4-1-20 and RTCA DO-260B were
not, and the document says so. Empty technique, on the cited-basis
list. See [[adsb]].

## What is not here yet
- **Coverage.** 59 of 60 alert kinds have a document, and the sixtieth
  never will — see below. The guard can now be flipped from
  warning-only whenever you want it enforcing.

The view key is **`[f]`**, not the `[q]` the issue proposed: `q` is the
quit key, checked before the view switch as an absolute global. `c` and
`f` are the only free letters.
