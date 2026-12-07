# Interfaces  `[1]`

Per-interface stats: RX/TX rates, errors/drops, MTU, link speed,
NIC vendor (via OUI lookup), link-layer mode (ETH / WIFI / MON),
and rolling history sparklines.

## Source

`/sys/class/net/<iface>/statistics/*` for the byte/packet/error counters,
`/sys/class/net/<iface>/{mtu,speed}` for capacity,
`/sys/class/net/<iface>/address` for the MAC address (fed to
`src/oui.c` for vendor), and `/sys/class/net/<iface>/type` for the
ARPHRD_* value that classifies mode (`803`/`804` = monitor mode).
BSD/macOS reads MAC via `AF_LINK` `sockaddr_dl` and probes monitor
mode via `SIOCGIFMEDIA` (`IFM_IEEE80211_MONITOR` mediaopt). The
Linux and BSD paths produce identical `IFACE_MODE_*` classifications
so `NO_MONITOR_MODE` fires the same way on both.

Rates are computed by diffing poll-to-poll. The 30-sample (= 30
seconds at 1 Hz) history feeds the sparkline graphs.

## View

```
 ── Interfaces ─────────────────────────────────────────────────
 iface      Mode Vendor        rx/s        tx/s      rx history        rx total   tx total
 eth0       ETH  Intel Corp    1.0 MB/s    200 KB/s  ▂▃▄▅▆▇█▇▆▅▃▂▂▁_   5.0 GB     1.0 GB
 wlan0      WIFI Apple         500 KB/s    50 KB/s   __▁_▁▁▂▂▁__▁_▁    200 MB     50 MB    ssid: HomeNet
 wlan0mon   MON  Alfa Networks 2.0 MB/s    0 B/s     _▁▂▃▄▅▆▇█▆▄▂▁_    600 MB     0 B     [monitor]
 lo         ETH  -             0 B/s       0 B/s     ________________  0 B        0 B
                 ^                                   ^
                 OUI-derived NIC vendor              heat-graded: cool→peak red
```

Below the full width rows are cut at the screen edge rather than wrapped (#150): at the 100-column minimum `Total TX` is not shown, and a cut row ends with `›`. The sensor-health strip under the table is not cut: it is broken onto as many rows as it needs, so every fault stays readable.

Monitor-mode rows render bright and carry a trailing `[monitor]`
marker — the operator can see at a glance whether at least one
radio is available for WiFi SIGINT. A managed Wi-Fi station carries a
trailing `ssid: <network>` while associated, so the joined network is
visible without opening the WiFi view.

With a monitor radio present, the first poll hides the wired /
loopback / virtual noise (issue #25) but keeps **every Wi-Fi netdev**
visible — the monitor radio and the managed station sit side by side
by default. `t` un-hides anything.

Each sparkline stretches across the available row width (`HIST_LEN`
samples mapped to as many cells as fit). Heat colours scale per
interface: a quiet wlan still shows usable shape next to a saturated
eth.

## Keybindings

| Key | Action |
|-----|--------|
| `↑`/`↓` | Navigate |
| `Enter` | Open detail panel (sparkline graph, errors, drops) |
| `m`     | Retarget the 802.11 monitor radio onto this iface — refused, with the reason reported as the probe error, when a non-empty allow-list excludes it |
| `t`     | Toggle iface **visibility** (display-only; data still flows) |
| `y`     | Toggle iface **data-stream selection** (drops packets pre-decode) |

## What's normal

- One or two interfaces with real traffic; loopback usually idle.
- Errors / drops counters at 0 or growing very slowly.

## What's suspicious

- **Sudden saturation** of an iface that's normally quiet — could be
  legitimate (backup running), or exfiltration / DDoS amplifier.
- **High drop count** — link issues OR pcap can't keep up (overflow
  in the capture ring).
- **Promiscuous mode unexpectedly set** on an iface — something
  external put your card into capture mode. Check with `ip link
  show`. Common after misconfigured Docker bridges; less common,
  meaningful indicator of a sniffer running locally.
- **MTU mismatch** between paired interfaces in the same VLAN —
  performance hit, also a misconfig that's easy to miss.
- **No monitor-mode radio at startup** — the `NO_MONITOR_MODE` alert
  fires once at first-poll if no iface reports ARPHRD_IEEE80211_RADIOTAP
  (Linux type 803). Doesn't mean an attack; means WiFi SIGINT views
  (Probe, Beacons, EAPOL, Deauth) will stay empty this session. See
  [`alerts.md`](alerts.md).

## Data-stream selection (`y`) — issue #17

Independent of the hide election, `y` toggles whether the interface's
packets contribute to the capture pipeline. A deselected iface's
frames are dropped in the pcap callback *before* any decode / log /
alert runs — Connections, Packets, DNS, TLS, HTTP, QUIC, ICMP, NTP,
the JSONL log, and the alert engine all lose that iface's traffic
until it's toggled back.

Rows carry a `d` prefix and a trailing `(deselected)` marker so the
election is visible at a glance.

**How the filter works.** Ingress interface attribution requires
`DLT_LINUX_SLL2` (cooked capture v2) — its header carries an
`sll2_if_index` at offset 4. sloth opens `any` with `pcap_create` +
`pcap_activate`, then calls `pcap_set_datalink(handle,
DLT_LINUX_SLL2)`. libpcap ≥ 1.10 accepts this; ≥ 1.11 defaults to it
for `any`.

`pcap_activate` reports failure with a *negative* return; positive
returns are warnings on an otherwise usable handle. The `any` device
has no promiscuous mode, so it routinely activates with
`PCAP_WARNING_PROMISC_NOTSUP`. Only negative returns close the handle
— treating warnings as fatal silently downgraded every capture to
SLL v1 and disabled the filters below (issue #46).

If the datalink call fails (older libpcap, kernel refuses), sloth
falls back to `DLT_LINUX_SLL` v1 or `DLT_EN10MB` — capture still
works, but the header doesn't identify an ingress iface, so the
data-stream toggle becomes a UI-only marker with no filter effect.
The iface view still shows the marker for consistency across
platforms. A launch-time `--iface` / `--monitor-only` scope on such a
datalink is refused at startup instead (#85, below).

On macOS, `any` is `pktap`, which hands back `DLT_RAW` — raw IP with
no cooked-capture header at all, so `pcap_set_datalink(SLL2)` is never
reached and there is no ingress-iface field to read (#272). The IP
version nibble stands in for the ethertype at offset 0 so the capture
still decodes; `--iface` filtering on this datalink is the same
UI-only no-op the SLL1/EN10MB fallback above gets on Linux.

**Scope.** Applies to the IP/TCP capture path only. The 802.11
monitor capture is a separate pcap handle bound to a specific
monitor interface — WiFi SIGINT views are already governed by the
`m` (monitor-iface) selection.

## Channel scan bar retune confirmation — issue #91

With `--hop`, the monitor radio's row carries a scan bar — `ch: 1 6
[11] 36 44` — showing the hop list and the channel currently dwelt on.
Advancing that bracket used to mean only "sloth asked the radio to
retune here", not "the radio is actually here": `chanhop_drive()` threw
away `set_channel()`'s return code, so a retune that failed (no
`CAP_NET_ADMIN`, `EBUSY`, an unsupported frequency) left the UI
indistinguishable from a healthy, quiet channel.

The bracket now distinguishes the two: `[11]` means the platform
acknowledged the retune to channel 11; `[11?]` means sloth requested 11
but the last `set_channel()` call failed, so the radio may still be
parked on whatever channel was last confirmed. `chan_requested`,
`chan_confirmed`, and a lifetime `chan_retune_failures` count live on
`sloth_state_t` for anything else that wants to consume the same
signal (see `src/wifi_chanhop.c :: chanhop_record_retune()` for the
pure bookkeeping, kept hardware-free and unit-tested the same way as
the rest of the scheduler).

**The reason, and no credit for a refused retune (#91 close-out).**
`set_channel()` now returns the errno the nl80211 ack carried instead of
a bare `-1` (`-EPERM`, `-EBUSY`, `-EINVAL`; `-ENODEV`, `-EOPNOTSUPP` and
`-ETIMEDOUT` from the platform layer itself), and the hopper keeps the
last one as `chan_retune_last_errno`. The scheduler also stopped
stamping the dwell before the retune was answered: `chanhop_tick()`
proposes a channel and `chanhop_confirm_retune()` commits it. A refused
channel gets a refusal and nothing else — no visit, no dwell, no frames;
the radio stays where it was, its open dwell keeps running (so the
measured dwell includes the time lost), frames keep attributing to it,
and the next attempt skips to the channel after the refused one after
`min_dwell_ms` (100 ms). One channel the driver always rejects cannot
wedge the rotation, and a radio refusing everything retries at a bounded
rate. Before the first acknowledged retune nothing is marked on the scan
bar and no frame is attributed to any channel. The bracket now always
sits on the acknowledged channel, so `[1?]` reads "on 1, and the last
request to leave it was refused". Hop defaults are
unchanged: no DFS, no 6 GHz.

## Sensor health strip — issue #91 slices 2-3

Under the interface rows, above the key hints, sits one line describing
the *capture behind* every row rather than any single interface:

```
  health: cap up  mon down (iface_gone)  mon drop 12  retune-fail 2  evict 5
```

A fully healthy sensor renders exactly:

```
  health: cap up  mon up
```

**Everything after the two liveness words is a fault**, and appears only
when its counter is non-zero. That is deliberate: a strip that prints
`drop 0  ifdrop 0  evict 0` every second trains the operator to stop
reading it, and then it is worse than nothing. The line is structural
rather than colour-coded, so it reads the same on an inverted row and in
the ANSI build — the same choice the scan bar's `?` marker made.

### The two streams

`cap` is the IP data-stream handle (the `any` device); `mon` is the
802.11 monitor radio. Each reads one of three ways:

| Word | Meaning |
|------|---------|
| `off` | no pcap handle — capture was never opened, or the build has no libpcap |
| `up` | the handle exists and its worker thread is dispatching |
| `down (<reason>)` | the handle exists but the worker has ended |

`off` and `down` are different words on purpose. Capture that was never
opened and capture that *died* need different operator responses, and
issue #91 exists because they looked identical from outside.

### Why "down" was previously invisible

Both workers loop on `pcap_dispatch()` and `break` on a negative return.
Until this slice they then simply returned: the handle stayed open,
`capture_is_open()` kept saying yes, and the tables stopped growing. On a
channel-hopping radio an empty dwell is *normal*, so a dead monitor
thread and a quiet channel produced the same picture indefinitely.

Each worker now classifies why it stopped and publishes the verdict plus
libpcap's own error text. The classification
(`src/capture/capture.c :: capture_classify_exit()`) is pure — no handle,
no radio — so it is unit-tested from hand-written return codes and error
strings, the same treatment `capture_activate_failed()` gets:

| `<reason>` | Cause |
|------------|-------|
| `stopped` | shutdown was requested — a clean exit, not a fault |
| `iface_gone` | the adapter went away (unplug, `ip link set down`) |
| `perm_lost` | `CAP_NET_RAW` / `CAP_NET_ADMIN` revoked under a running capture |
| `not_activated` | dispatch on a handle that was never activated |
| `error` | any other `PCAP_ERROR` — the raw libpcap text still travels in the JSONL record |

`error` is the honest fallback, not a gap: libpcap's wording is not a
kernel contract, so an unrecognised message is reported as-is rather
than guessed into a specific bucket.

### Drops and evictions

`cap drop` / `mon drop` are libpcap's buffer drops and `cap ifdrop` /
`mon ifdrop` the NIC's, polled with `pcap_stats()` once per tick. The
strip shows lifetime totals; the JSONL record carries per-tick deltas
beside them, because "am I dropping *now*" is the operator question and a
lifetime total only answers it by differencing two samples. Sloth
accumulates its own totals from those deltas rather than echoing
libpcap's 32-bit counters, so a counter that resets cannot make the
exported total run backwards.

`mon rt-reject` (#123) counts frames the monitor radio delivered whose
radiotap header `radiotap_parse()` refused — shorter than the 8-octet
fixed part, an `it_len` below 8 or past the captured length, or a
truncated extended present bitmap. libpcap delivered these, so the drop
counters never see them; without this a radio handing over only garbage
reads as a quiet channel. Lifetime, shown only when non-zero, not in
JSONL.

`gps <state>` (2026-10-27) appears whenever `--location` or `--gps`
is given, unlike the fault-only tokens around it, because the operator
asked for a position and should see whether alerts are getting one:
`gps fix 9sat`, `gps stale 45s`, `gps searching (using --location)`,
`gps fixed`, with ` err <reason>` when the reader's last open, read or
connect failed. See [location](../wiki/location.md).

`retune-fail` is the lifetime `chan_retune_failures` from slice 1 above,
followed by the reason for the most recent failure (`retune-fail 4
EBUSY`): `EPERM` wants capabilities, `EBUSY` wants the radio's other
user stopped, `EINVAL` wants the channel list changed, and the bare
count said none of that. The same reason is `chan_retune_reason` in
[`sensor_health`](../wiki/jsonl-schema.md).

`evict` is the total over every instrumented bounded table — an
observation that did not make it in because the table was full. The
counted tables are **alerts, top hosts, PNL clients, per-client PNL
SSIDs, DHCP events, 802.1X EAP sessions, the device table, the
802.11 tables (beacons, sequence-number clients, both association
tables, WPS sessions, probing clients, retained evidence frames,
PM-bit forgery entries), the per-channel RF-quality table, the HTTP
request/response pairing table, and
the six per-protocol flow rings (DNS, TLS, QUIC, HTTP, NTP, ICMP)**;
the device table refuses a *new* entry
rather than evicting an old one, which is a different mechanism with the
same meaning. Listing them is the point: a tally that
silently omitted a table would read as "no loss" when it means "not
measured". The JSONL record breaks the total out per table, and
`sh_evict_t` in `src/sensor_health.h` is the list this one has to
match — `jsonl-schema.md`'s copy is pinned to it by a test.

The flow rings joined last (2026-10-09) and count something narrower
than the rest: each ring's record function exports to the JSONL log and
the data socket *before* touching the ring, so a flow-ring eviction is
the 256-record live view rolling over, not an observation lost. Those
counters rise steadily on a busy segment by design — the same caveat the
evidence ring carries — so a non-zero `evict` on a healthy sensor is
normal once any flow ring has filled. `jsonl-schema.md` has the per-field
detail. More than twenty bounded tables are still uncounted — the
protocol snoopers, the deauth tables, the DNS reverse cache and others
listed there — so `evict` reads as "loss on the instrumented tables",
never as all loss.

`scope degraded 1/2` means a launch-time `--iface`/`--monitor-only`
scope is not being fully served: one of the two requested interfaces
was absent at start or has failed closed since (unplug, rename, index
reuse; see *Headless scoping* below). `scope no-capture` means a scope
was requested but no live data-stream worker exists — no handle, or the
capture thread has died behind a still-open one
(`health: cap down (<reason>)` on the same line names why). Until
2026-10-19 a dead worker with its handle still open read as enforced.
Neither ever means out-of-scope traffic is being collected on the IP
stream. Both mean in-scope traffic is not. An enforced scope and an
unscoped run add nothing to the line.

The same state feeds the `sensor_health` JSONL record — see
[`../wiki/jsonl-schema.md`](../wiki/jsonl-schema.md).

`probe: <reason>` is the last probe-radio open or `[m]`-retarget
failure — a monitor-mode interface that doesn't exist, a libpcap open
error, a non-radiotap datalink, or an `[m]` press on an interface
outside the `--iface`/`--monitor-only` allow-list (#85). It was already
surfaced in the Probe, EAPOL and dashboard monitor-radio panels, but not
here — the one view where an `[m]` keystroke actually lands. Cleared on
the next successful open or retarget.

**Still hardware-dependent, still open on #91:** the measured
adapter/driver/kernel/band/width support matrix, and comparing hopping
against an independent reference receiver. Neither can be produced from
a dev box with no radio, and neither is faked here.

## Headless scoping (`--iface` / `--monitor-only`) — issue #35

The launch-time complement to `y`, for deployments where no operator
is present to work the interactive controls (systemd units, `script`
ptys, appliance sensors):

```sh
sloth --iface wlan1 --hop --data-socket tcp:100.64.0.5:8765 --data-socket-allow-remote
sloth --monitor-only --hop --data-socket unix:/run/sloth/sloth.sock
```

- `--iface NAME` (repeatable) — allow-list: only the named
  interfaces feed the capture pipeline; every other iface's frames
  are dropped in the pcap callback before decode, exactly like a
  `y`-deselect set at launch.
- `--monitor-only` — sugar for `--iface <monitor radio>`: resolves
  the monitor-mode Wi-Fi interface sloth discovers at startup and
  allow-lists it.

**Fail-closed (#85).** Capture scope is an authorisation boundary, so
a scope sloth cannot enforce is a startup error, not a warning. sloth
prints the reason to stderr and exits 1 — before opening any JSONL,
DB, data socket or mDNS record — when:

- `--monitor-only` is given and no monitor-mode interface is present
  (e.g. the radio lost the boot race; `Restart=` re-resolves on the
  next start);
- `--iface` was given but no usable name was installed (`--iface ""`);
- the data-stream datalink cannot attribute frames to an interface
  (anything but SLL2/276 — older libpcap, the `open_live` fallback).

If packet capture could not be opened at all (no root, no devices)
the run continues with a warning: no data stream means nothing out of
scope is collected. There is no unrestricted fallback flag — omit
`--iface`/`--monitor-only` to capture everything.

**Pinned by index (#85 slice 2).** Immediately before the capture
thread is created, each allow-listed name is resolved once
(`if_nametoindex()`) and pinned as an `(ifindex, name)` pair. With an
allow-list active the callback admits a frame only when its SLL2
ingress index is a pinned, still-valid one. A name that resolves to
something else later, or an index the name cache remembers, does not
count. The name cache no longer grants anything.

Once per tick the main thread asks what each pinned index names now
(`if_indextoname()`). If the lookup fails, or it returns any other
name, the pin **fails closed for the rest of the run**. That covers
unplug, rename, a different device reusing the index, and a lookup
error. A replugged adapter comes back on a new index, and sloth does
not follow it; restart to re-pin. A name that did not resolve at start
(adapter not present yet) is never pinned. Neither case is silent:
the health strip shows `scope degraded <enforced>/<requested>` and
`sensor_health` carries `scope`/`scope_not_enforced` (see above and
the JSONL schema).

Unresolved names are also named once on stderr, immediately after the
capture thread is created — either

```
sloth: none of the requested interfaces could be resolved (eth9,wlan9): the IP capture stream will admit nothing
sloth: requested interfaces not resolved (eth9): frames arriving on them are refused for the rest of this run; restart to re-pin
```

Both lines say the *IP capture stream* is what admits nothing, and that
wording is exact rather than cautious. In a plain `--iface eth0` run the
802.11 monitor radio sits outside the allow-list entirely (owner
decision, 2026-10-04), so 802.11 keeps arriving however the IP scope
resolved.

`--monitor-only` is the one case where that is NOT true, and an earlier
version of this paragraph picked exactly that case to illustrate it.
`src/main.c` adds `g_state.probe_iface` to the allow-list under
`--monitor-only`, so there the radio is inside the scope rather than
beside it — the mode is named for scoping TO the radio. A
`--monitor-only` run whose allow-list failed to pin is therefore not
"still hearing 802.11"; the radio is the thing that did not pin. The run
continues and the exit code is unchanged — an unpinned name already
suspends that interface's collection, so nothing out of scope is
collected, the same reasoning as a capture that could not be opened at
all (above). Neither line is printed when there is no capture handle:
nothing was pinned because there was nothing to pin to, and the
`capture unavailable` warning above has already said so.

An interactive run's line is overwritten by ncurses init a moment
later, so the real audience is a journald or `--headless` deployment,
where the health strip never renders at all.

The one window this leaves is between an index being reused and the
next tick. Linux hands out interface indices in increasing order, so
closing it within one poll interval would need the counter to wrap.

Staying failed closed after a replug is an owner decision (2026-10-19,
#85 close-out): the alternative, re-pinning by name mid-run, was
considered and declined. So is the unresolved-name case above staying
a stderr notice plus `degraded` rather than a startup refusal (same
date).

**Excluded marker.** Interfaces present on the box but absent from a
non-empty allow-list carry an `x` prefix and a dim `(excluded)`
annotation in the interface view, mirroring the `d` / `(deselected)`
treatment — a row marker always means "this iface's frames are being
dropped". Prefix precedence is `h` (hidden) > `d` (deselected) > `x`
(excluded) > `s` (scanning). There is no key to clear it: the
allow-list is launch-time immutable, so `x` rows change only on
restart. An empty allow-list (the default) marks nothing.

The allow-list and the runtime deselect list are independent
elections; the callback drops a frame when *either* rejects its
ingress iface. Both are purely logical — OS interface state
(up/down, monitor mode, addresses) is never touched — and both
require SLL2 ingress attribution (see above). Without it the `y`
deselect is a marker with no filter effect, while a launch-time
allow-list refuses to start (fail-closed, above).

**`m` honours the allow-list.** The monitor stream has no per-frame
scope check of its own, so the retarget itself is the boundary: with a
non-empty allow-list, `m` on an excluded row is refused and the reason
(`<iface> not in --iface allow-list`) becomes the probe error — read it
in the Probe view (`7`), the dashboard's monitor band or the EAPOL view,
and in the `monitor_err` field of the `sensor_health` JSONL record — but
not in this view, which does not render that field. The refusal happens before the
old handle is closed, so a radio that is already capturing keeps
running — landing on an excluded row costs nothing. An empty allow-list
admits every retarget, as before.

This covers the interactive retarget only, and the asymmetry is settled
policy rather than unfinished work. The owner ruled on 2026-10-04 that
the 802.11 monitor stream sits **outside** the `--iface` allow-list: at
startup the monitor handle is opened on whatever monitor-mode interface
the kernel offers, without consulting the list, because narrowing it
would silence 802.11 collection for a plain `--iface eth0` run.

So an allow-list does **not** mean "no out-of-scope frame is ever
collected" — it scopes the IP capture stream, plus this one keystroke.
To scope the radio too, use `--monitor-only`, or run on a host with no
monitor-capable adapter. The `sensor_health` record states the same
limit under `scope_not_enforced` (see [[jsonl-schema]]).

## See also

- Backend: [`src/platform/linux_parse.c`](../../src/platform/linux_parse.c).
- Stats baseline: [`src/views/stats.c`](../../src/views/stats.c).
