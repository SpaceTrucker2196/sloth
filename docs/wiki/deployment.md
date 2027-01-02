# Deployment: `make install` and the shipped systemd unit

**Summary**: Since #139 sloth ships a hardened systemd unit and the
install targets that place everything it references. `sudo make
install` puts the binary, the monitor-mode helper and the research
corpus under `/usr/local`; `sudo make install-service` installs the
unit, a `sysusers.d` fragment for the `sloth` account and a site
defaults file. The service runs as `sloth`, not root, with exactly
`CAP_NET_RAW` and `CAP_NET_ADMIN`, from paths only root can write, with
its state under `/var/lib/sloth`. This page explains why each piece is
the way it is and how to migrate a sensor that is still running out of a
build tree: `packaging/bin/sloth-migrate-sensor` (#153) copies its data,
switches the unit, verifies the result and rolls back on failure. Since
the owner's ruling of 2026-10-26 it also moves a `tcp:` data socket to
the unit's unix socket when told to (`--data-socket-unix`, §4.2), and
installs `slothweb.service` (§6), the web UI as the same `sloth` account
with no capability at all, once the sensor verifies
(`--with-slothweb`, §4.3). slothweb, its unit and its defaults file are
**sloth-mesh**'s since #235 (Stage 4 of #184): they install from that
repository (`make`, `sudo make install`, `sudo make install-service`
there), and `--with-slothweb` reads them from the sloth-mesh checkout
`SLOTH_MESH_SRC` names. For BLE capture, `sloth-ble-scan.service`
(§7) holds a passive LE scan for `--bt-monitor` for as long as the
sensor runs, installed but never enabled by make. Since #215 the RF
decoders have a unit of their own, `sloth-rf.service` (§11): the same
account, no capability, no radio, its own `/run/sloth-rf` and
`/var/lib/sloth-rf`; slothweb reads both daemons, and
`packaging/bin/sloth-migrate-rf` moves the decoder flags from
`/etc/default/sloth` to `/etc/default/sloth-rf` (§11.4).

**Sources**: `packaging/systemd/sloth-sensor.service`,
`packaging/systemd/sloth.sysusers.conf`, `packaging/bin/sloth-monitor-up`,
`packaging/default/sloth`, sloth-mesh's `packaging/systemd/slothweb.service`
and `packaging/default/slothweb`, `packaging/bin/sloth-migrate-sensor`,
`Makefile` (`install`, `install-service`, `deploy-test`),
`tests/test_unit_file.c`, `tests/deploy/test_migrate_sensor.sh`,
`src/secure_file.c`, `src/data_socket.c`, `src/privdrop.c`, `tests/test_privdrop.c`, `MISSION.md` §2,
`packaging/systemd/sloth-ble-scan.service`, `src/ble_scan/main.c`, `src/ble_scan/ble_scan_cmd.c`, `tests/test_ble_scan.c`, `packaging/systemd/sloth-va.service`, `packaging/systemd/sloth-va.sysusers.conf`, `packaging/default/sloth-va`,
`packaging/systemd/sloth-rf.service`, `packaging/systemd/sloth-rf.service.d/gps.conf`, `packaging/default/sloth-rf`,
`packaging/bin/sloth-migrate-rf`, `tests/deploy/test_migrate_rf.sh`, [ADR 0010](adr/0010-wifi-rf-daemons.md).

**Last updated**: 2027-01-02 (§3.2: `sloth-monitor-up` also sets up a radio that is in monitor mode but down), 2026-12-31 (#301 slice 1 review, §11.4: seven refused flags, and `--vdl2`'s own wording of the line), 2026-12-31 (#301 slice 1, §11: `--vdl2` in `/etc/default/sloth-rf`, `-/var/lib/dumpvdl2` among the unit's read-only paths, trimmed at startup as `--rtl433` is, and moved by `sloth-migrate-rf` when found in `/etc/default/sloth`; [[vdl2]]), 2026-11-28 (#261, §6: `After=tailscaled.service`, ordering only, and slothweb's own wait of up to 90 s for a bind address not on the host yet; the `Restart=on-failure` row corrected, a refused start is restarted every 5 s and does not stop), 2026-11-19 (#236, Stage 5: §12, one host with three
packages, one account, each running alone, `tests/deploy/test_three_repos.sh`
and CI's `three-repos` job; §12.1 the migration note: nothing renamed,
where each piece now comes from), 2026-11-19 (#235: slothweb, `slothweb.service` and
`/etc/default/slothweb` install from sloth-mesh, whose `make install` and
`make install-service` carry the refusals this tree's had; sloth's two
targets no longer touch them; `--with-slothweb` needs `SLOTH_MESH_SRC`;
§2, §4.3, §4.4, §6), 2026-11-18 (§11: the trim keeps a decoder whose file was written recently, 10 min for `--adsb`, 24 h for `--aprs` / `--rtl433`, is dated ahead of the clock, or cannot be checked for a reason other than absence), 2026-11-18 (§11: sloth-rf trims its decoder inputs to the SDRs on USB at start; `--no-sdr-trim`; nothing left runs on idle), 2026-11-16 (§3.2: further sensor radios go in `SLOTH_ARGS` as `--monitor-iface NAME`, after the unit's own; the helper prepares `SLOTH_IFACE` only; [[multi-radio-sensing]]), 2026-11-15 (#216 review: `install-service` refuses a pre-cutover install with no `bin/sloth-wifi` and notes a `--gps` that sloth-rf lacks; §11.4 says what a `--gps`-only host loses without sloth-rf, that pre-cutover RF history stays in `sloth.db` and is not shown, the serial-GPS order when a decoder flag is present, and what the RF tabs say with sloth-rf masked), 2026-11-15 (#216, the cutover: `make install` places the Wi-Fi daemon as `/usr/local/bin/sloth-wifi` with `/usr/local/bin/sloth` a symlink to it, and `sloth-sensor.service` runs `sloth-wifi`; `sloth-wifi` refuses the six decoder flags with exit 2, so §11.4 is now the upgrade every host with a decoder flag in `/etc/default/sloth` takes before restarting the sensor, and `make install-service` warns when that file still has one; `sloth-migrate-sensor` accepts a unit that runs `sloth` or `sloth-wifi` and needs `bin/sloth-wifi` installed), 2026-11-15 (#215 review: `Wants=sloth-rf.service` starts sloth-rf with slothweb, enabled or not, and `sloth-rf.service` is installed only beside its binary; `make install` and `install-service` refuse a slothweb that lacks a flag `slothweb.service` passes; `sloth-migrate-rf` refuses any `--gps /…`, a symbolic link, and reads `SLOTH_ARGS = …`), 2026-11-15 (§11: `sloth-rf.service` key by key, its inert `gps.conf` drop-in, reading other services' files, and moving the RF decoders with `sloth-migrate-rf`; §2 and §6: slothweb's `--rf-socket` / `--rf-db`, `ReadOnlyPaths=-/var/lib/sloth-rf`, `Wants=sloth-rf.service`; #215), 2026-11-13 (§9: `sloth-sdrsweep.{service,path}`, its account and defaults file, and the drop-in for a receiver another service holds; `make` now builds the helpers it names, `sloth-ble-scan` included), 2026-11-12 (the unit's `snapshot.live.txt` and `report.retain_days`, #190), 2026-11-11 (§5.1: the beacon memory's state on `sys_status`, JSONL 1.2.0), 2026-11-11 (§6: `RuntimeDirectory=slothweb`, mode `0711`, for the agent secret, and `fchown` given back to slothweb's filter, for `--web-agent-group`; [[slothweb-mcp]] §7), 2026-11-11 (§5.1: host status under the unit; no unit key changes), 2026-11-02 (§7.2: uncomment the whole block, the `[Service]` line included, and what the one-line mistake looks like; §7.3: GPS time into the host clock through gpsd and ntpsec's SHM refclock, as done on the reference host); 2026-11-02 (§6: `slothweb.service` passes `--web-assessments` the copy `make install` puts in `share/sloth/alert-assessments`); 2026-10-27 (§6: `--pcap-dir /var/lib/sloth/pcap` for the alert page's capture, an example in `/etc/default/slothweb`); 2026-10-27 (§7.2: the inert `gps.conf` drop-in for `--gps`, why `PrivateDevices=true` hides the receiver, `dialout`, the gpsd variant); 2026-10-26 (§2, §7.1 integration: `/etc/default/sloth` no-clobber like slothweb's, units still replaced; `[Service]` of the scan unit an allow-list; the reference host's hand-made `10-bluetooth-monitor.conf` removed in §7.1 and after §4.4's migration, so one drop-in grants `AF_BLUETOOTH`); 2026-10-26 (§7 review: the sensor's `AF_BLUETOOTH` moved to an opt-in drop-in; `Conflicts=` in both directions and the mask required; what stopping bluetoothd sends; `WantedBy=` pulls the scan in, `PartOf=` carries restarts, measured; the boot-time bind wait; the journal check); 2026-10-26 (§7 BLE capture: `sloth-ble-scan.service`, `AF_BLUETOOTH` for `--bt-monitor` in the sensor's unit, the migration carries `--bt-monitor`); 2026-10-26 (#153 third review: the shared uid's signal exposure stated and the signal syscalls denied, `ReadOnlyPaths=-`, `make install` refuses a stale slothweb, a failed backup is not an incomplete rollback); 2026-10-26 (#153 owner ruling: `--data-socket-unix`, `slothweb.service`, `--with-slothweb`); 2026-10-26 (#153, second review fixes: EPERM/EACCES verify, `/run/sloth` on rollback, radio and dropped-key checks); 2026-10-23 (#153, review fixes)

**Last updated**: 2026-11-15 (§10: `sloth-va.service`, its account, credentials and defaults file, one controller for it and another for `sloth-ble-scan`, the BlueZ settings, the reference host's commands and the undo), 2026-11-15 (§9: `sloth-sdrsweep-auto.timer`, a sweep every 5 minutes for the Spectrum ranges, §9.2; the helper's default cooldown 600 s to 150 s; `SuccessExitStatus=3`; the run's `history/` records), 2026-11-13 (§9: `sloth-sdrsweep.{service,path}`, its account and defaults file, and the drop-in for a receiver another service holds; `make` now builds the helpers it names, `sloth-ble-scan` included), 2026-11-12 (the unit's `snapshot.live.txt` and `report.retain_days`, #190), 2026-11-11 (§5.1: the beacon memory's state on `sys_status`, JSONL 1.2.0), 2026-11-11 (§6: `RuntimeDirectory=slothweb`, mode `0711`, for the agent secret, and `fchown` given back to slothweb's filter, for `--web-agent-group`; [[slothweb-mcp]] §7), 2026-11-11 (§5.1: host status under the unit; no unit key changes), 2026-11-02 (§7.2: uncomment the whole block, the `[Service]` line included, and what the one-line mistake looks like; §7.3: GPS time into the host clock through gpsd and ntpsec's SHM refclock, as done on the reference host); 2026-11-02 (§6: `slothweb.service` passes `--web-assessments` the copy `make install` puts in `share/sloth/alert-assessments`); 2026-10-27 (§6: `--pcap-dir /var/lib/sloth/pcap` for the alert page's capture, an example in `/etc/default/slothweb`); 2026-10-27 (§7.2: the inert `gps.conf` drop-in for `--gps`, why `PrivateDevices=true` hides the receiver, `dialout`, the gpsd variant); 2026-10-26 (§2, §7.1 integration: `/etc/default/sloth` no-clobber like slothweb's, units still replaced; `[Service]` of the scan unit an allow-list; the reference host's hand-made `10-bluetooth-monitor.conf` removed in §7.1 and after §4.4's migration, so one drop-in grants `AF_BLUETOOTH`); 2026-10-26 (§7 review: the sensor's `AF_BLUETOOTH` moved to an opt-in drop-in; `Conflicts=` in both directions and the mask required; what stopping bluetoothd sends; `WantedBy=` pulls the scan in, `PartOf=` carries restarts, measured; the boot-time bind wait; the journal check); 2026-10-26 (§7 BLE capture: `sloth-ble-scan.service`, `AF_BLUETOOTH` for `--bt-monitor` in the sensor's unit, the migration carries `--bt-monitor`); 2026-10-26 (#153 third review: the shared uid's signal exposure stated and the signal syscalls denied, `ReadOnlyPaths=-`, `make install` refuses a stale slothweb, a failed backup is not an incomplete rollback); 2026-10-26 (#153 owner ruling: `--data-socket-unix`, `slothweb.service`, `--with-slothweb`); 2026-10-26 (#153, second review fixes: EPERM/EACCES verify, `/run/sloth` on rollback, radio and dropped-key checks); 2026-10-23 (#153, review fixes)

---

## 1. Why a shipped unit

Until #139 the repo shipped no unit (`agents/FACTORY.md` §7 said "keep
deployment under operator control") and the one actually running on the
reference sensor had grown by hand into this shape:

```ini
User=root
WorkingDirectory=/home/<uid 1000>/Projects/sloth
ConditionPathExists=/home/<uid 1000>/Projects/sloth/sloth
ExecStart=/home/<uid 1000>/Projects/sloth/sloth --headless --hop ...
```

Three consequences, each observed rather than hypothetical:

- **`make clean` takes the sensor down.** `ConditionPathExists` on the
  build artefact means a rebuild is an outage; on 2026-10-14 the sensor
  sat for about an hour with no binary on disk, and because a failed
  *condition* is not a failed *start*, `Restart=always` did nothing.
- **uid 1000 can replace the binary root executes.** Anything able to
  write the checkout — an agent worktree, a compromised editor plugin,
  the user's own shell — writes a file that the next restart runs as
  uid 0. That is CWE-426 (untrusted search path), CWE-732 (incorrect
  permission assignment for a critical resource) and CWE-250 (execution
  with unnecessary privileges) in one unit.
- **Root for the whole process lifetime.** sloth needs two capabilities
  for about a second at startup (opening the capture handle) and one
  more each time `--hop` retunes. It never needs uid 0, and running the
  parser surface — radiotap, 802.11, EAPOL, DNS, TLS, QUIC, all fed by
  the air — as root turns any parser bug into a root bug.

The shipped unit removes uid 0 from the process **with no code change**:
`User=sloth` plus `AmbientCapabilities=` gives an unprivileged account
the two capabilities at `exec`, and the bounding set keeps it from ever
getting more. The in-process privilege drop (#140, §3.3) is defence in
depth on top of this, not a prerequisite for it.

## 2. What gets installed

| Target | File | Installed as | Mode | Why there |
|---|---|---|---|---|
| `install` | `sloth-wifi` | `/usr/local/bin/sloth-wifi` | 0755 | the Wi-Fi daemon (#216), what `sloth-sensor.service` runs; root-owned, so the running binary cannot be swapped by the build user |
| `install` | a symlink | `/usr/local/bin/sloth` → `sloth-wifi` | link | the same program under its old name, kept with no end date (owner ruling 2026-11-15) so anything that runs or names `/usr/local/bin/sloth` keeps working. `ln -sfn`: a pre-cutover `/usr/local/bin/sloth`, a regular file and the old binary, is replaced by the link rather than left to run pre-split code under the old name |
| `install` | `packaging/bin/sloth-monitor-up` | `/usr/local/sbin/sloth-monitor-up` | 0755 | the only thing that touches link state; runs as root from `ExecStartPre=+` |
| `install` | `research.db` | `/usr/local/share/sloth/research.db` | 0644 | `--with-research` opens it `SQLITE_OPEN_READONLY`; read-only data, so `secure_file.c`'s ownership rule does not apply |
| `install-service` | `packaging/systemd/sloth-sensor.service` | `/etc/systemd/system/sloth-sensor.service` | 0644 | the unit below, with `/usr/local/` rewritten to `$(PREFIX)/` if you changed it |
| `install-service` | `packaging/systemd/sloth.sysusers.conf` | `/usr/lib/sysusers.d/sloth.conf` | 0644 | declares the `sloth` account; `systemd-sysusers` creates it, make never does |
| `install-service` | `packaging/default/sloth` | `/etc/default/sloth` | 0644, only if absent | the site's `SLOTH_ARGS`; never replaced, so a later `make install-service` (§7.1) keeps the flags. A new default in `packaging/default/sloth` is merged by hand |
| `install` | `sloth-ble-scan` (built by `make` on Linux) | `/usr/local/sbin/sloth-ble-scan` | 0755 | the passive-scan helper `sloth-ble-scan.service` runs (§7); an operator tool like `sloth-monitor-up`, never started by sloth |
| `install-service` | `packaging/systemd/sloth-ble-scan.service` | `/etc/systemd/system/sloth-ble-scan.service` | 0644 | §7, rewritten as for the others; installed, **not enabled** |
| `install-service` | `packaging/systemd/sloth-sensor.service.d/bt-monitor.conf` | `/usr/local/share/sloth/sloth-sensor-bt-monitor.conf` | 0644 | the sensor's `AF_BLUETOOTH` for `--bt-monitor` (§7); placed **inert**, copied into `sloth-sensor.service.d/` only by the operator or by `sloth-migrate-sensor` for a unit with the flag |
| `install-service` | `packaging/systemd/sloth-sensor.service.d/gps.conf` | `/usr/local/share/sloth/sloth-sensor-gps.conf` | 0644 | the serial device or `AF_INET` for `--gps` (§7.2); every directive commented, so even a copy nobody edited changes nothing |
| `install` | `sloth-rf`, when the tree has built one | `/usr/local/bin/sloth-rf` | 0755 | what `sloth-rf.service` runs (§11); `[ ! -x sloth-rf ] ||`, so a tree without the binary still installs |
| `install` | `packaging/bin/sloth-migrate-rf` | `/usr/local/sbin/sloth-migrate-rf` | 0755 | moves the RF decoder flags between the two defaults files (§11.4); an operator tool, run by hand |
| `install-service` | `packaging/systemd/sloth-rf.service` | `/etc/systemd/system/sloth-rf.service` | 0644 | §11, rewritten as for the others; **only where `/usr/local/bin/sloth-rf` is installed** (`[ ! -x … ] ||`, and install-service says when it skipped it), and **not enabled**. `slothweb.service` (sloth-mesh's) `Wants=` it, so a unit with no binary would fail `203/EXEC` at every start of slothweb |
| `install` | `docs/wiki/alert-assessments/*.md` (not `README.md`) | `/usr/local/share/sloth/alert-assessments/` | 0644 | what `slothweb.service` passes as `--web-assessments` (§6); they are the research corpus's, so this tree installs them |

slothweb itself is not in this table since #235: sloth-mesh's `make
install` places `/usr/local/bin/slothweb` and its `make install-service`
`slothweb.service` and, only if absent, `/etc/default/slothweb`, each with
the refusals this tree's targets had (no `./slothweb`, one older than its
inputs, a binary that lacks a flag the unit passes). Its
`tests/deploy/test_install.sh` holds them.
| `install-service` | `packaging/default/sloth-rf` | `/etc/default/sloth-rf` | 0644, only if absent | the site's `SLOTH_RF_ARGS`, shipped empty; never replaced |
| `install-service` | `packaging/systemd/sloth-rf.service.d/gps.conf` | `/usr/local/share/sloth/sloth-rf-gps.conf` | 0644 | `AF_INET` for gpsd and for `--adsb sbs://` / `beast://`, or a serial receiver (§11.3); placed **inert**, every directive commented |

**After an upgrade across the cutover (#216)**, `install-service`
prints a warning, before its summary and again as its last lines, when
the `/etc/default/sloth` already on the host (under `DESTDIR` too)
still passes `--adsb`, `--aprs`, `--aprs-freq`, `--aprs-silent-hours`,
`--rtl433`, `--victron` or `--vdl2` on an uncommented line: it lists the flags it
found, says the sensor will not start with them, and names
`sloth-migrate-rf --apply` (§11.4). It does not edit the file and does
not fail: the units are installed either way, and moving the flags is
the operator's one command. `tests/deploy/test_install_service.sh` holds
the warning, that the shipped file (which names the flags only in
comments) does not raise it, and that a look-alike flag does not.

Two more checks came with #216's review. `install-service` **refuses,
before writing anything, on a pre-cutover install**: `bin/sloth`
present and `bin/sloth-wifi` not. The unit it would write runs
`sloth-wifi`, so replacing the unit without `make install` (or after
one that failed) would leave a sensor that fails `203/EXEC` at its
next restart; with neither file present (a staged tree, a first
install) there is nothing to disagree with and it goes ahead. And it
prints a **`NOTE` when `/etc/default/sloth` has `--gps` and
`/etc/default/sloth-rf` has none**: the sensor starts, but the
`GNSS_*` alerts and the `gnss_*` records and tables are sloth-rf's and
stop without it (§11.4). Both are held by the same test.

The units, the sysusers fragment and the inert drop-in are the shipped
artefact and are replaced on every `make install-service`: a site's
change to a unit belongs in a drop-in (`systemctl edit`), which make
never touches. The two defaults files are the site's and are written
only where there is none (`[ -e … ] || install`). `/etc/default/sloth`
used to go in with `install -b`, which put the stock file over the
site's and kept the edit only as `sloth~`: the next restart ran the
sensor without its flags. `tests/test_unit_file.c` holds the guard and
the absence of `install -b` on both lines.

Both targets honour `DESTDIR`, so `make install install-service
DESTDIR=/tmp/stage` lays the whole tree out under a scratch root for
inspection or `systemd-analyze verify`. `PREFIX`, `UNITDIR`,
`SYSUSERSDIR` and `DEFAULTDIR` are overridable the same way.

**Make never runs `useradd`.** The account is declared in a
`sysusers.d(5)` fragment and created by `systemd-sysusers`, which is
idempotent, assigns a system-range uid, and is the same mechanism every
distribution package uses. A Makefile creating accounts is how two
installs on one host end up with two different uids owning the state
directory. `tests/test_unit_file.c` fails if `useradd`, `adduser` or
`groupadd` appears in either install recipe.

The account:

```
u sloth - "sloth passive sensor" /var/lib/sloth /usr/sbin/nologin
```

System user, kernel-assigned id, home is the state directory, no shell.

## 3. The unit, key by key

The full file is `packaging/systemd/sloth-sensor.service`; every key
below is asserted by `tests/test_unit_file.c`, so the page and the file
cannot drift apart silently.

### 3.1 Identity and state

| Key | Value | Why |
|---|---|---|
| `User=` / `Group=` | `sloth` | the point of the slice; given once, so a later `User=` line cannot override it |
| `StateDirectory=` | `sloth` (mode `0700`) | systemd creates `/var/lib/sloth` owned by `sloth`; nothing depends on a checkout existing |
| `RuntimeDirectory=` | `sloth` (mode `0750`) | `/run/sloth` for the data socket; cleaned up on stop |
| `WorkingDirectory=` | `/var/lib/sloth` | every relative path, should one slip in, lands in the private state dir |
| `UMask=` | `0077` | belt and braces: `secure_file.c` already refuses group/other-accessible outputs, this makes sure it never has to |
| `Environment=` / `EnvironmentFile=-/etc/default/sloth` | defaults, then the site file | `SLOTH_IFACE` and `SLOTH_ARGS`; the `-` means a missing file is not an error, and the `Environment=` defaults apply then |

`secure_file.c` is what makes a missed `chown` during migration a loud
failure rather than silent degradation: `--db`, `--pcap-dir`,
`--report`, `--report-json` and `--snapshot-out` all go through it, and
it refuses any file or directory not owned by the effective uid with
`owned by another user — refusing`. A state directory still root-owned
from the old unit stops the service at its first write, with that
message in the journal.

### 3.2 Starting

```ini
ExecStartPre=+/usr/local/sbin/sloth-monitor-up ${SLOTH_IFACE}
ExecStart=/usr/local/bin/sloth-wifi \
    --headless \
    --monitor-iface ${SLOTH_IFACE} \
    --hop \
    --db /var/lib/sloth/sloth.db --db-interval-secs 1 \
    --pcap-dir /var/lib/sloth/pcap \
    --data-socket unix:/run/sloth/sloth.sock --no-discovery \
    --with-research /usr/local/share/sloth/research.db \
    --report /var/lib/sloth/report.md \
    --report-json /var/lib/sloth/report.json \
    --report-interval 300 --report-history \
    --snapshot-out /var/lib/sloth/snapshot.txt \
    --baseline-in /var/lib/sloth/snapshot.txt \
    $SLOTH_ARGS
```

- **`ExecStartPre=+…`** The `+` runs the helper with full privileges and
  outside the sandbox: putting a radio into monitor mode needs
  `CAP_NET_ADMIN` as root and writes through `iw`, which the service's
  own filter would refuse. sloth never does this itself — the operator
  prepares the radio ([[monitor-mode]], `MISSION.md` §2) — which is
  exactly why it is a separate script and a separate privilege level.
  The helper is idempotent: if `/sys/class/net/$IF/type` is already
  `803` and the link is up it exits 0 without touching it, so a restart
  does not flap the radio. A radio that is `803` but down is only set up
  (2027-01-02): turning Wi-Fi off and on in a desktop takes monitor
  interfaces down and does not bring them back, and sloth does not open
  a radio that is down.
- **`--monitor-iface ${SLOTH_IFACE}`** Open exactly the radio the
  helper just prepared. Without it sloth takes the first type-803
  interface in `/sys/class/net` readdir order, and a second radio in
  monitor mode on the same host (a bench attacker beside the sensor)
  can be that one. A pinned radio that is missing or not in monitor
  mode is not replaced by discovery: the run continues without 802.11
  capture and `sensor_health.monitor_err` says why. `${…}` braces keep
  it one word. It is not `--iface`: the allow-list scopes the IP
  stream and, by the owner's 2026-10-04 ruling, does not reach the
  monitor radio ([[cli-reference]]).

  **More sensor radios** ([[multi-radio-sensing]]): the flag is
  repeatable and the unit's is the first on the command line, so
  `SLOTH_IFACE` stays radio 0. Add the others to the site file:

  ```
  # /etc/default/sloth
  SLOTH_IFACE=alfa0
  SLOTH_ARGS=--site-label sensor-b --monitor-iface alfa1 --monitor-iface alfa2
  ```

  Up to three. `sloth-monitor-up` prepares `${SLOTH_IFACE}` and nothing
  else: each further radio must already be type 803 when the service
  starts (unmanaged by NetworkManager and put in monitor mode by the
  operator, [[monitor-mode]]). One that is absent or not in monitor mode
  is named in the journal and left out; the service still starts. One
  that drops off the bus later stops alone and stays out until
  `systemctl restart sloth-sensor`. A radio named here cannot also be a
  `--df-iface` radio: sloth exits 2 with one line saying so, and the
  unit's `Restart=always` repeats that every 10 s until the file is
  fixed. Each radio is one more thread against the unit's `TasksMax=16`.
  Check with
  `journalctl -u sloth-sensor | grep monitor-iface` and the `mon_rK_*`
  members of `sensor_health`.
- **`--headless --hop`** No TUI; retune the receiver across channels
  (needs `CAP_NET_ADMIN` per retune, which is why the capability stays
  for the lifetime of the process rather than being dropped after
  startup).
- **`--db … --db-interval-secs 1`** The retained artefact
  ([[sqlite-schema]], [[retention]]). This is the *db-only profile*: no
  `-o` JSONL sink, because the JSONL emitters re-dump every table every
  poll and filled a disk once (148 GiB, 2026-09-26).
- **`--pcap-dir`** Per-alert pcaps ([[pcap-export]]). `secure_file.c`
  creates it `0700` if absent.
- **`--data-socket unix:/run/sloth/sloth.sock --no-discovery`** A
  `unix:` socket, created `0600` inside the `0750` runtime directory, so
  `SO_PEERCRED` is the authentication and nothing listens on a port
  ([[data-socket-exposure]]). `--no-discovery` because a unix socket has
  nothing to advertise.
- **`--with-research`** The embedded corpus ([[research-corpus]]),
  read-only.
- **`--report`, `--report-json`** Written on `SIGTERM`
  ([[posture-report]]) — which is why `KillSignal=SIGTERM` and
  `TimeoutStopSec=60`.
- **`--report-interval 300 --report-history`** (#190) The `SIGTERM`
  report alone is stale for as long as the service has been up, and the
  next restart replaces it. Every five minutes the running session is
  written to `report.live.md` / `report.live.json` (whole-file rename,
  marked `(running)`; `systemctl kill -s USR1 sloth-sensor` writes it at
  once), and each clean stop also leaves `report.<UTC start>.md` /
  `.json`, never replaced by a later run. They are a few KiB per restart
  and are deleted after `report.retain_days` (default 90 days; add
  `--tune report.retain_days=N` to `$SLOTH_ARGS` to change it, `0` to
  keep them all). See [[cli-reference]].
- **`--snapshot-out` / `--baseline-in`** The same path: each run writes
  the site snapshot it will compare against next time. Because the unit
  also passes `--report-interval`, the running inventory is kept in
  `snapshot.live.txt` on the same five-minute cadence; `snapshot.txt`
  itself, the baseline, moves only at a clean stop (#190).
- **`$SLOTH_ARGS`** Unquoted, so it word-splits. The site's `--my-ssid`,
  `--my-bssid` and `--site-label` live in `/etc/default/sloth`
  ([[inventory]] explains why the own-AP identity is configuration and
  never learned over the air), as does any `--inventory FILE`.

Not present, deliberately: **`--eapol-dir`**. Since #87 it is refused
without `--collect-handshakes`, and a refused start under
`Restart=always` is a restart loop. The test asserts that if one appears
the other does too.

### 3.3 Privilege

| Key | Value |
|---|---|
| `AmbientCapabilities=` | `CAP_NET_RAW CAP_NET_ADMIN` |
| `CapabilityBoundingSet=` | `CAP_NET_RAW CAP_NET_ADMIN` |
| `NoNewPrivileges=` | `true` |

`CAP_NET_RAW` opens the `AF_PACKET` capture handle; `CAP_NET_ADMIN` is
what `--hop`'s nl80211 retunes need. Ambient capabilities are the
mechanism that lets an unprivileged `User=` receive them at `exec`
without a setcap'd binary; the bounding set means no child or
`execve` can regain anything else. The test asserts the bounding set is
a subset of `{CAP_NET_RAW, CAP_NET_ADMIN}`, that ambient is a subset of
bounding, and that each is given exactly once (a second
`CapabilityBoundingSet=` line *merges*, it does not replace).

**Inside the process (#140).** The unit hands sloth both capabilities
at `exec`; sloth gives back what it no longer needs once the capture
handles are open. `CAP_NET_RAW` is used once — `pcap_activate()`
creates the `AF_PACKET` sockets and reading them needs nothing — so it
is shed with `capset` before any sink or thread exists. `CAP_NET_ADMIN`
is kept only when the run writes nl80211 for its whole life: `--hop`
(every retune opens a fresh netlink socket) or `--allow-active` (scan
triggers, likewise). The shipped `ExecStart=` has `--hop`, so the
steady state is `CapEff: 0000000000001000`. The ambient and inheritable
sets are cleared and `no_new_privs` is set on every run, and each step
is read back; a mismatch is exit `2`, never a half-dropped run.

The same code runs for a hand start outside systemd. `sudo sloth ...`
**drops by default** (owner ruling 2026-10-15, "only use root when
necessary"): to the `sloth` account the sysusers fragment creates, or
`--user NAME`; with no such account it keeps uid 0 and sheds every
capability it does not need, and says so. `--no-privdrop` is the
announced escape for a dev box. Because the drop happens *before* the
sinks open, `--db`, `--pcap-dir`, `-o`, `--eapol-dir` and the
`--data-socket` path are created as the target account, and
`secure_file.c`'s ownership check holds against that account — a
`data/` owned by your login user is refused when the run drops to
`sloth`. Either `chown` it (as the migration below already does for
`/var/lib/sloth`), point the run at `/var/lib/sloth`, pass `--user
<you>`, or pass `--no-privdrop`. → [[cli-reference]] "Privilege".

### 3.4 Filesystem

`ProtectSystem=strict` makes the entire filesystem read-only except the
two directories systemd created; `ProtectHome=true` removes `/home`
entirely, which is the direct answer to "it ran from a checkout".
`PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables/Modules/Logs`,
`ProtectControlGroups`, `ProtectClock`, `ProtectHostname` are all `true`
and all free: sloth touches none of those. `ProtectProc=invisible`
hides other users' processes, which disables the root-only pid map in
the process views — fine headless, where no view is drawn.

### 3.5 Kernel surface

| Key | Value | Why |
|---|---|---|
| `RestrictAddressFamilies=` | `AF_UNIX AF_NETLINK AF_PACKET` | capture, rtnetlink/nl80211/INET_DIAG, the data socket. **No `AF_BLUETOOTH`**: `--bt-monitor` gets it from an opt-in drop-in (§7), because with the family allowed a compromised sensor could make an up `hciN` transmit. **No `AF_INET`**: the db-only profile opens no Internet socket. Add `AF_INET AF_INET6` only for a `tcp:` `--data-socket` or `--allow-active`; the test enforces that pairing in both directions |
| `SystemCallFilter=` | `@system-service`, then `~@privileged @resources`, then `capset` | the standard service allow-list minus privilege changes and resource-limit calls, with `capset` alone re-allowed for the in-process drop (#140). A later allow line adds back to the filter. `capset` can only shed here: it never grows the permitted set, and growing the inheritable set needs `CAP_SETPCAP`, which the bounding set excludes. The test asserts the re-allow sits after the deny |
| `SystemCallErrorNumber=` | `EPERM` | a blocked call fails with an error sloth already handles, instead of `SIGSYS` |
| `SystemCallArchitectures=` | `native` | no 32-bit syscall table |
| `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute` | `true` | none needed; SQLite does not JIT |

`capset` is in `@privileged`, so without that third line every start
fails closed at the drop with `capset: Operation not permitted` and
exit `2`. Measured on systemd 261 (2026-10-15) with a probe that only
calls `capset` to lower its sets, run via `systemd-run --user` under the
unit's three filter lines: `EPERM` with the first two alone, `0` with
the third added. **Upgrade the binary and the unit together** (`sudo
make install install-service`): a #140 binary under a pre-#140 unit
will not start. `setresuid`/`setgroups` stay denied — the unit already
starts as `sloth`, so the account switch never runs under it.

### 3.6 Resources and lifecycle

`MemoryMax=1G` / `MemoryHigh=768M` is a ceiling until the memory-growth
item (M0) closes: an OOM kill plus `Restart=always RestartSec=10` bounds
a leak to one restart instead of a host OOM. `TasksMax=16` is generous
for a process with a capture thread and a poll loop.
`StartLimitIntervalSec=300` / `StartLimitBurst=5` stop a hot loop when
the radio is present but unusable.

`BindsTo=` / `After=sys-subsystem-net-devices-alfa0.device` wait for
the radio rather than racing it, and stop the service when it is
unplugged. A dependency stop is not a failure, so `Restart=` does not
re-arm it — hence the second `WantedBy=` on the device unit in
`[Install]`, which starts the service again when the device returns
(the reference sensor's Realtek 8812AU re-enumerates under USB load;
one such event left it dead for 19 h before that line existed). The
device name is spelled out because systemd cannot read an
`EnvironmentFile` in `[Unit]`; pin it by MAC in a `.link` file so probe
order cannot swap it with the uplink:

```ini
# /etc/systemd/network/10-alfa-monitor.link
[Match]
MACAddress=00:c0:ca:xx:xx:xx
[Link]
Name=alfa0
```

### 3.7 Score

`systemd-analyze security --offline=true packaging/systemd/sloth-sensor.service`
reports **1.6 OK** on systemd 261 (2026-10-14). The number is recorded,
not gated: it moves with the systemd version's checklist, and the
remaining exposure is the two capabilities and the `AF_PACKET` family,
which are the job. `systemd-analyze verify` on the file passes; on a
host without `/usr/local/bin/sloth-wifi` installed yet it warns that the
command is not executable, which is the expected state before `make
install`.

## 4. Migrating a build-tree sensor

For a sensor still running the hand-written unit (root, out of a
checkout, state under `data/`), `packaging/bin/sloth-migrate-sensor`
(#153) does the whole move and can undo it. The owner runs it, as root,
on the sensor host; nothing in the repo runs it, and its downtime is the
owner's to schedule. Dry run first, always, and inside `tmux` or
`screen`: verification can take seven minutes, and although a HUP, INT
or TERM after the stop rolls back rather than leaving the hardened unit
half-checked, a session that survives is still better than a rollback.

```sh
cd /path/to/checkout
make                                                # as yourself
sudo make install                                   # binary, helper, research.db
tmux new -s migrate                                 # or screen
sudo packaging/bin/sloth-migrate-sensor --dry-run   # prints every action, changes nothing
sudo packaging/bin/sloth-migrate-sensor             # does them, verifies, or rolls back
journalctl -u sloth-sensor -f
```

Two options, each opt-in and each printed by the dry run:
`--data-socket-unix` (§4.2) moves an old `tcp:` data socket to the
unit's unix socket, and `--with-slothweb` (§4.3) installs, starts and
verifies `slothweb.service` after the sensor. Exit status: 0 migrated
(or already migrated), 1 failed and rolled back, 2 refused with nothing
changed, 3 the sensor migrated and verified but slothweb failed and was
rolled back alone. The reference host's exact sequence is §4.4.

**Do not run `make install-service` first.** It overwrites
`/etc/systemd/system/sloth-sensor.service` with no backup, which leaves
the tool nothing to roll back to; the tool installs the unit, the
sysusers fragment and `/etc/default/sloth` itself. Run against a unit
that is already the hardened one (byte-identical to
`packaging/systemd/sloth-sensor.service` after the `PREFIX`
substitution), it only re-verifies — so a second run is safe and is
how to re-check a migrated host. A matching unit is not proof the data
moved, though (`install-service` places the same bytes, and the sensor
then starts on an empty `/var/lib/sloth` and verifies fine with a fresh
db), so the re-verify also needs a
`sloth-sensor.service.bak-migrate-<stamp>` backup (a rollback renames
its backup to `.rolled-back-<stamp>`, so a remaining `.bak-migrate-`
means a migration that stood) and `/var/lib/sloth/sloth.db`. Without
both it refuses, exit 2, and says the data was never copied, naming
the old `--db` from the backup when there is one. If `install-service`
already ran, put the build-tree unit back and rerun, or follow §4.1.

What it does, in order:

1. **Preflight**, which changes nothing and must pass whole: the
   installed `sloth`, `sloth-monitor-up` and `research.db` from `make
   install`; the current unit's single `ExecStart=` and its flags (below);
   the source data dir, derived from `--db` (override `SRC_DATA=`), holds
   only regular files and directories (`db.c` refuses symlinks); no
   drop-ins under `sloth-sensor.service.d/`; `/var/lib/sloth` absent or
   empty, and neither it nor `/var/lib` a symlink (the copy would land
   in whatever it names); free space for the copy plus 10 % and 64 MiB.
   The monitor radio: the device the hardened unit's `BindsTo=` names
   (`alfa0`) becomes `SLOTH_IFACE`, and the old unit's
   `ExecStartPre=… sloth-monitor-up <if>` (every one), a `MON_IFACE=`
   override and a carried `--iface` allow-list must all agree with it —
   a different radio, an argument that is not a plain name, or an
   allow-list leaving the radio out is refused, because systemd cannot
   take the `BindsTo=` device from `/etc/default/sloth` and the defaults
   file would contradict the unit. Every other `[Service]` key of the
   old unit (`Environment=`, another `ExecStartPre=`, `Nice=`,
   `LimitNOFILE=`, …; all but `ExecStart`, `WorkingDirectory`, `User`,
   `Group`, `Restart` and the monitor-up line) is printed as
   `not carried`, in the dry run too, since the hardened unit's own
   replace them. When the old socket is under `/run/sloth`, that
   directory's mode and owner are recorded for the rollback (below); a
   socket in a subdirectory of it, or a symlinked `/run/sloth`, is
   refused.
   Entries with group/other bits are listed as a note: the copy drops
   them (below), the source keeps them.
2. **Account**: installs `/usr/lib/sysusers.d/sloth.conf` and runs
   `systemd-sysusers` before anything is stopped.
3. **Data**: backs up the unit (and `/etc/default/sloth`, if present) as
   `*.bak-migrate-<stamp>`, stops the service, **copies** (`cp -pR`,
   never `mv`) the data dir into `/var/lib/sloth`, `chown -R
   sloth:sloth`, `chmod -R go-rwx`, `chmod 0700`, and compares every
   file's SHA-256 and the directory list against the source. A mismatch
   rolls back before the unit is touched. The `go-rwx` is not tidiness:
   `cp -p` carries the source modes, and `src/secure_file.c` refuses any
   file or private directory with group/other bits, so a 0644 report or
   a 0755 `pcap/` would stop the hardened sensor from starting.
4. **Unit**: writes `/etc/default/sloth` from `packaging/default/sloth`
   with the carried `SLOTH_ARGS`, installs the hardened unit,
   `daemon-reload`, `reenable` (so the device `WantedBy=` link exists),
   and starts it.
5. **Verify**: the service is active; `/proc/<MainPID>/status` shows
   `CapEff: 0000000000001000` (CAP_NET_ADMIN only, because the unit has
   `--hop`; 0 without) and `NoNewPrivs: 1`; `sensor_health` records on
   `unix:/run/sloth/sloth.sock` over a further `SETTLE_SECS` (default
   90) show no retune failure whose `chan_retune_reason` is `EPERM` or
   `EACCES` (or is absent, from a binary that cannot say), and at least
   one has a non-zero `chan_confirmed`; and the MainPID is unchanged at the end,
   so it did not restart-loop. One record is not enough: connecting
   changes `socket_clients`, which is in the record's signature
   (`src/jsonl.c`), so the first record is emitted the moment the
   reader connects, usually before any retune has been tried, and the
   failure this migration risks (no CAP_NET_ADMIN, every retune EPERM)
   shows only later. The window covers one hop rotation (11 channels
   (`DEFAULT_CHANNELS`) at the 2 s maximum dwell, about 22 s,
   `src/wifi_chanhop.c`), and the first failure, each new failure
   reason and the first confirmed channel each emit a record of their
   own (`retune_fail_any`, `retune_reason_mask` and
   `chan_ever_confirmed` are in the signature), so none can hide
   between heartbeats. Why only `EPERM`/`EACCES`: they are what a
   missing CAP_NET_ADMIN returns, and nl80211 checks the capability
   before the channel, so without it every retune fails that way. A
   channel the regdomain or driver will not take fails with `EINVAL`
   (`src/jsonl.c` calls it the normal case, #91), under the root unit
   just the same; the default hop list includes 149–161, which some
   regdomains refuse, so failing on any non-zero count would roll a
   healthy sensor back on every attempt. Those reasons are printed as
   a note and do not fail verify; the confirmed-channel check still
   catches a radio that never retunes at all. The socket
   reader starts before the service does, because `sensor_health` is
   change-only with a 300 s heartbeat, and reconnects until its
   deadline, because a stale socket left by the old unit refuses the
   first connect; the budget for the first record (`HEALTH_SECS`,
   default 330) covers a full heartbeat besides.

**Any failure after the stop rolls back**, and so does a HUP, INT or
TERM from just before the stop onwards (a dropped SSH session is the
likely one; the trap is set before the stop so that a signal during it
is acted on once it returns, rather than leaving the sensor stopped,
and further signals are ignored while the rollback runs): the previous
unit and defaults file are restored (a defaults file that did not exist
is removed), the unit backup is renamed `.rolled-back-<stamp>`,
`daemon-reload` and `reenable`, the copy is renamed to
`/var/lib/sloth.rolled-back-<stamp>` (not deleted — the new sensor may
have written to it), and the old service is started on its old data
path. It is reported as rolled back only if it is still active on the
same MainPID after `ROLLBACK_SETTLE_SECS` (default 15, past the
hardened unit's `RestartSec=10`): with `Restart=always` a unit that
dies on startup reads active between attempts. Otherwise the tool
prints `ROLLBACK INCOMPLETE`. One way that would happen is handled:
the hardened unit's `RuntimeDirectory=sloth` removes `/run/sloth` when
it stops, and `src/data_socket.c` never creates a socket's directory,
so an old unit whose socket lived there (the bare `--data-socket`
default since #136) with nothing of its own to make the directory
could not bind and would restart-loop. The rollback therefore
recreates `/run/sloth` with the mode and owner preflight recorded
(`install -d -m <mode> -o <uid> -g <gid>`) before it starts the old
unit, when the directory existed then and is gone now. **The old data is never
modified, in either outcome**; delete
`data/` by hand once the migrated sensor has run long enough to
satisfy you. Exit status: 0 migrated or already migrated, 1 failed and
rolled back, 2 refused by preflight with nothing changed.

How the old flags are carried. The rule is "refuse rather than guess":
the hardened unit sandboxes the process (`ProtectHome`,
`ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK
AF_PACKET`), so a flag naming a path under `/home` or a `tcp:` socket
would fail there, and a silently dropped flag changes what the sensor
does.

| Old flag | What happens |
|---|---|
| `--my-ssid`, `--my-bssid`, `--site-label`, `--site`, `--known-mac`, `--iface`, `--db-interval-secs`, `--db-retain-days`, `--db-max-mb`, `--correlate-retain` | carried verbatim into `SLOTH_ARGS` |
| `--bt-monitor` | carried into `SLOTH_ARGS`, with `sloth-sensor.service.d/bt-monitor.conf` written beside the unit for its `AF_BLUETOOTH` and removed again on rollback (§7); the scan it reads is `sloth-ble-scan.service`'s, which the migration does not enable |
| `--db`, `--pcap-dir`, `--report`, `--report-json`, `--snapshot-out`, `--baseline-in` | already in the hardened `ExecStart` under `/var/lib/sloth`; accepted only when the old path is the same name under the data dir (`sloth.db`, `pcap`, `report.md`, `report.json`, `snapshot.txt`), so the copy lands where the new unit looks; any other name is refused |
| `--with-research` | replaced by `$(PREFIX)/share/sloth/research.db` from `make install` |
| `--data-socket unix:…` (or bare) | replaced by `unix:/run/sloth/sloth.sock`; a different old path is reported so its readers can be repointed |
| `--headless`, `--hop`, `--no-discovery` | already in the hardened `ExecStart` |
| `--no-privdrop` | dropped — removing it is the point of #153 |
| `--data-socket tcp:…`, `-o`/`--out`, `--eapol-dir`, `--collect-handshakes`, `--inventory`, `--allow-active`, anything else | refused, exit 2: each is an owner decision in the hardened profile (§3), not a migration step |

Relative paths resolve against the old unit's `WorkingDirectory=`; a
path containing `..` is refused.
Quoting, `$VAR`, `%` specifiers and `;` in the old `ExecStart` are
refused too: `SLOTH_ARGS` is split on whitespace, so a value with a
space cannot survive the move, and the tool says so instead of
mangling it.

Every path and command is an environment variable (`ROOT` prefixes
every host path; `SYSTEMCTL`, `SYSUSERS`, `GETENT`, `CHOWN`, `CP`,
`SOCAT`, `TIMEOUT`, `PREFIX`, `SRC_DATA`, `MON_IFACE` (must equal the
`BindsTo=` device), `VERIFY_SECS`,
`HEALTH_SECS`, `SETTLE_SECS`, `ROLLBACK_SETTLE_SECS`), which is how `make deploy-test` runs it unprivileged:
`tests/deploy/test_migrate_sensor.sh` builds a scratch root holding a
fake build-tree unit (written by the test, never read from `/etc`), a
data dir, a `/proc/<pid>/status`, and stub `systemctl`,
`systemd-sysusers`, `getent`, `chown` and `socat` that log every call.
It covers: a dry run leaves the scratch root's tree hash and the call
log untouched; the flags above carried exactly, `--no-privdrop` and
every `/home` path absent; the copy's files 0600 and directories 0700
even where the source had 0644/0755, with the source's modes left
alone; a corrupted copy caught by checksum before the unit switches; a
failed verify rolled back to the old unit, defaults and data path, the
old unit re-enabled and its backup renamed, for each check in turn
(`chan_retune_failures` 3 `EPERM`; CapEff `0000000000003000`;
`NoNewPrivs` 0; a MainPID that changes; a unit never active; a 0 record
followed 2 s later by a 5 `EPERM`; `EACCES`; a count with no reason
field; `EINVAL` followed by `EPERM`; no confirmed channel), with no
defaults file left where there was none; `EINVAL` refusals alone
passing verify with a note; a rollback recreating a `/run/sloth`
(0750) the hardened unit's stop removed, so an old unit with its
socket there comes back; an old unit that restart-loops after a
rollback reported as `ROLLBACK INCOMPLETE`; old `[Service]` keys
named as not carried; an `--iface` list including `alfa0` carried; a HUP mid-verify, then a second HUP
during the rollback, rolling back exactly once with the socket reader
gone; a socket reader that reconnects after a refused first connect; a
second run that only verifies; a rerun after a rollback; and refusals
(unknown flag, `-o`, `tcp:` socket, quoting, a renamed `--db`, a `..`
path, `--eapol-dir`, low space, a non-empty target, a missing `make
install`, a drop-in, two `ExecStart=`, a non-sloth binary, a symlink in
the data dir, a symlinked target or `/var/lib`, the hardened unit
placed by `install-service` with no backup, a backup but no copied
db, another radio in `sloth-monitor-up` (in the only or a second
`ExecStartPre=`), a `${SLOTH_IFACE}` argument, a `MON_IFACE=` override,
an `--iface` list without `alfa0`, a socket below `/run/sloth/`), each
changing nothing; a dry run on a migrated host makes no mutating call. Each absence check was seen to fail under
a mutation of the tool (`docs/wiki/log.md`, #153 entries).
`TOOL_SH="busybox sh"` or `"bash --posix"` runs the tool under another
shell. `shellcheck -s sh` runs first when it is installed and is clean
on all three scripts (0.11.0, 2026-10-26); CI does not run `make
deploy-test` yet.

### 4.1 By hand

The same move without the tool, for a host it refuses. It follows the
same rules: back up before changing, stop before copying, **copy, never
move**, verify the copy before switching, and leave the old data where
it is.

```sh
cd /path/to/checkout
sudo make install                                    # binary, helper, research.db
stamp=$(date +%Y%m%d-%H%M%S)
u=/etc/systemd/system/sloth-sensor.service
sudo cp -p "$u" "$u.bak-migrate-$stamp"              # the way back
[ -f /etc/default/sloth ] && sudo cp -p /etc/default/sloth /etc/default/sloth.bak-migrate-$stamp
sudo install -D -m 644 packaging/systemd/sloth.sysusers.conf /usr/lib/sysusers.d/sloth.conf
sudo systemd-sysusers                                # creates the sloth account
sudo systemctl stop sloth-sensor
sudo install -d -m 0700 /var/lib/sloth
sudo cp -pR data/. /var/lib/sloth/                   # the whole dir: db + -wal/-shm, pcap/, report.*, snapshot, v5 backup
sudo chown -R sloth:sloth /var/lib/sloth
sudo chmod -R go-rwx /var/lib/sloth                  # secure_file.c refuses group/other bits
sudo chmod 0700 /var/lib/sloth
sudo sh -c 'cd data && find . -type f -exec sha256sum {} + | LC_ALL=C sort -k2' > /tmp/src.sums
sudo sh -c 'cd /var/lib/sloth && find . -type f -exec sha256sum {} + | LC_ALL=C sort -k2' \
    | diff /tmp/src.sums - && echo "copy verified"   # stop here unless this prints
sudo install -m 644 packaging/systemd/sloth-sensor.service "$u"   # PREFIX=/usr/local; else sed it as install-service does
sudo install -m 644 packaging/default/sloth /etc/default/sloth
sudoedit /etc/default/sloth                          # SLOTH_IFACE, SLOTH_ARGS=--my-ssid/--my-bssid/--site-label
sudo systemctl daemon-reload
sudo systemctl reenable sloth-sensor
sudo systemctl start sloth-sensor
journalctl -u sloth-sensor -f
```

Then check it as §5 describes. To go back: `sudo systemctl stop
sloth-sensor`, copy `$u.bak-migrate-$stamp` (and the defaults backup)
back, `daemon-reload`, `start`; `data/` was never touched.

Notes:

- `make install-service` is not used here: it overwrites the unit with
  no backup. Naming the backup `.bak-migrate-<stamp>` is deliberate —
  it is what lets a later `sloth-migrate-sensor` run recognise the host
  as migrated and only re-verify it.
- Copy with the service stopped, so the db and its `-wal`/`-shm` side
  files are consistent; copying the whole directory keeps them together.
  SQLite gives the side files the main file's mode and `db.c` refuses a
  permissive or symlinked one rather than repairing it (#87, "validated,
  never repaired"), which is what the `go-rwx` is for.
- A missed `chown` is loud: the first write fails with `owned by another
  user — refusing` and the unit restarts until you fix it. It does not
  degrade quietly.
- The old unit's `ConditionPathExists=` is gone on purpose. If the
  binary is missing the unit now fails and says so, instead of being
  silently skipped.
- `make clean` in the checkout no longer affects the service. `make
  install` is the deploy step.
- `data/` stays in place as the fallback. Delete it by hand once the
  migrated sensor has run long enough to satisfy you.

### 4.2 A `tcp:` data socket: `--data-socket-unix`

The hardened unit streams on `--data-socket unix:/run/sloth/sloth.sock
--no-discovery` only (`RestrictAddressFamilies=AF_UNIX AF_NETLINK
AF_PACKET`; the socket is `0600 sloth` in the `0750 sloth`
`RuntimeDirectory`, and `SO_PEERCRED` is the authentication). An old
unit that streams on `tcp:` — the reference host's
`--data-socket tcp:127.0.0.1:8765`, which every local account could
read — is therefore refused by default, with the message it has always
had:

```
sloth-migrate-sensor: REFUSED: --data-socket tcp:127.0.0.1:8765: the hardened unit allows AF_UNIX only (RestrictAddressFamilies); a tcp: socket is an owner decision, not a migration
```

The owner made that decision on 2026-10-26 (#153): the live sensor
moves to the unix socket. `--data-socket-unix` is how it is made on the
command line, not guessed by the tool:

- the `tcp:` spec is not carried anywhere: the hardened `ExecStart`
  already names `unix:/run/sloth/sloth.sock` and keeps `--no-discovery`
  (the bare `--data-socket` default, spelled out), and nothing of it
  reaches `SLOTH_ARGS`;
- the dry run prints the conversion (`data socket: --data-socket
  tcp:127.0.0.1:8765 becomes --data-socket unix:/run/sloth/sloth.sock
  --no-discovery`) and the summary line (`socket: tcp:127.0.0.1:8765 ->
  unix:/run/sloth/sloth.sock`);
- verify reads `sensor_health` from the new unix socket, as the user
  running the tool — root, or `sloth`, the only two the `0600` socket
  admits — never from `tcp:`;
- a rollback restores the old unit byte for byte, `tcp:` socket and
  all, from `sloth-sensor.service.bak-migrate-<stamp>`;
- a second run on the migrated host, with or without the flag, only
  re-verifies.

Every reader of the old stream has to move with it: `slothweb --socket
tcp:127.0.0.1:8765` loses its stream, and a slothweb running as another
account cannot read the new socket at all. `--with-slothweb` (§4.3)
installs one that can.

### 4.3 slothweb: `--with-slothweb`

`--with-slothweb` adds a sixth step, run only once the sensor has
verified: install `slothweb.service` (§6), start it and verify it. Its
preflight runs with the sensor's, before anything changes, and refuses
(exit 2) when `SLOTH_MESH_SRC` names no sloth-mesh checkout holding
`packaging/systemd/slothweb.service` and `packaging/default/slothweb`
(slothweb's since #235), when sloth-mesh's `make install` did not place
`/usr/local/bin/slothweb`,
when `curl` is missing, when `slothweb.service.d/` holds drop-ins, when
`SLOTHWEB_ARGS` uses quoting or variables or names `--socket`,
`--sloth-db` or `--store` (the unit fixes those three; a second one
would win, and the sandbox admits no other path), or when something
already listens on the port and `slothweb.service` is not running — a
slothweb started by hand, which reads the old socket; stop it first.
That last one is the only refusal a dry run does not make: the dry run
comes before the hand-started slothweb is stopped (§4.4), so it prints
`note: a real run would REFUSE: port … already has a listener` and
carries on, and the real run refuses if it is still there.

The step:

1. back up an existing `slothweb.service` that differs from the shipped
   one (`.bak-migrate-<stamp>`), install the shipped one;
2. install `/etc/default/slothweb` from sloth-mesh's `packaging/default/slothweb`
   **only if there is none** — an existing one, with the operator's
   bind and allowed peers, is used as it is and never replaced;
3. `daemon-reload`, `enable`, `restart`;
4. verify: active; `/api/health` on the bound address answers within
   60 s with `"db":"open"`, `db_mode` `wal` or `immutable` (slothweb, as
   `sloth`, opened the sensor's `sloth.db` read-only — `wal` with the
   sensor running) and `"socket":"connected"` (it reads the unix
   socket); the same MainPID at the end. The request is made from
   `127.0.0.1` (`curl --interface 127.0.0.1`, or `::1` for a v6 bind):
   a connection from loopback to one of the host's own addresses is a
   loopback peer, which slothweb's allow-list always admits, so a
   Tailscale bind with a single `/32` in `--web-allow` verifies with no
   extra entry.

A failure in step 6 rolls back **slothweb only**: it is stopped, its
previous unit is put back (or the one installed is removed), a defaults
file this run wrote is removed, and its enabled and active state are
restored. The sensor, verified already, is not stopped, restored or
restarted. Exit status 3 says exactly that: the sensor migrated, slothweb
did not. A second run with `--with-slothweb` verifies an installed,
enabled, active slothweb and changes nothing.

`make deploy-test` covers both flags against the scratch root: the
`tcp:` refusal without the flag, word for word; the dry run printing the
conversion and changing nothing; the conversion (unit, `SLOTH_ARGS`
without `tcp:`, verify on the unix socket and never `TCP`); a rollback
restoring the `tcp:` unit verbatim; the idempotent second run; the
slothweb dry run; the install with its order after the sensor's start
and the health request from loopback; the idempotent slothweb rerun;
five slothweb failures (db not open, stream not connected, a
`rollback` db_mode, never active, no answer) each rolled back alone
with the sensor untouched after its verify; an operator's unit and
defaults put back and kept, the Tailscale bind asked on its own
address; and four refusals (no binary, the port busy, a fixed path in
`SLOTHWEB_ARGS`, quoting), the busy port said but not refused by a
dry run.

### 4.4 The reference host, command by command

The live sensor today runs the build-tree unit with
`--data-socket tcp:127.0.0.1:8765`, and slothweb runs by hand as the
login user, reading that socket and a `sloth-snap.db` copy (#168). The
owner's commands, on that host, in order — every `sudo` step is the
owner's, and nothing in the repo runs them:

```sh
cd /path/to/sloth-mesh && make && sudo make install   # slothweb (make as yourself)
cd /path/to/checkout
make                                                # as yourself
sudo make install                                   # sloth, helper, research.db
export SLOTH_MESH_SRC=/path/to/sloth-mesh            # where --with-slothweb reads slothweb's unit
tmux new -s migrate

# Only for the Tailscale bind (otherwise slothweb is loopback-only and
# the tool installs the template): write the site file first, from the
# template, and fill in the two addresses.
sudo install -m 644 "$SLOTH_MESH_SRC/packaging/default/slothweb" /etc/default/slothweb
sudoedit /etc/default/slothweb
#   SLOTHWEB_ARGS=--web-bind <this host's tailscale ip>:8770 --web-allow-remote --web-allow <the viewer's tailscale ip>/32

# 1. Dry run. Read every line: the socket conversion, the copy, the
#    unit, the slothweb unit and the URL its health is read on. With
#    the slothweb started by hand still up, it also says the real run
#    would refuse until that one is stopped (it holds the port).
sudo SLOTH_MESH_SRC="$SLOTH_MESH_SRC" packaging/bin/sloth-migrate-sensor --dry-run --data-socket-unix --with-slothweb

# 2. Stop the slothweb started by hand (its stream goes away with the
#    tcp: socket, and it holds the port the unit binds).
pkill -x slothweb

# 3. The migration.
sudo SLOTH_MESH_SRC="$SLOTH_MESH_SRC" packaging/bin/sloth-migrate-sensor --data-socket-unix --with-slothweb
echo "exit $?"     # 0 done; 1 sensor rolled back; 2 refused; 3 sensor done, slothweb rolled back

journalctl -u sloth-sensor -u slothweb -f
```

Afterwards the snapshot is not needed: slothweb reads
`/var/lib/sloth/sloth.db` in place as a WAL reader, and its DB-backed
views say "database as of HH:MM" from the file's own mtime, with the
date in front when it is not today's (#168).
`~/sloth-snap.db` and the old `slothweb.db` in the home directory can be
deleted by hand once the new one has filled; the old `data/` stays
until you delete it, as §4 says.

**The hand-made Bluetooth drop-in.** This host also has
`/etc/systemd/system/sloth-sensor.service.d/10-bluetooth-monitor.conf`
(`RestrictAddressFamilies=AF_BLUETOOTH`), made by hand and not from the
repo. The migration replaces the unit but not its drop-in directory, so
that file survives it. When the migrated `SLOTH_ARGS` carries
`--bt-monitor` the tool writes `bt-monitor.conf` beside it, granting
the same family; after an exit 0, remove the hand-made one so there is
exactly one drop-in to undo:

```sh
sudo rm /etc/systemd/system/sloth-sensor.service.d/10-bluetooth-monitor.conf
sudo systemctl daemon-reload      # the family is still granted: no restart needed
systemctl show -p DropInPaths sloth-sensor.service    # bt-monitor.conf the only sloth-sensor.service.d/ file
```

Not before the migration: a rollback restores the old unit and removes
`bt-monitor.conf`, and the old sensor's `--bt-monitor` needs the family
from somewhere. Without `--bt-monitor` in the migrated arguments remove
it all the same, and restart the sensor so the family is dropped. §7.1
does this as one of its steps.

## 5. Verifying a deployment

```sh
systemctl show -p User,AmbientCapabilities,CapabilityBoundingSet sloth-sensor
# User=sloth
# AmbientCapabilities=cap_net_admin cap_net_raw
# CapabilityBoundingSet=cap_net_admin cap_net_raw
ps -o user,cap_eff -C sloth                 # not root
grep -E 'CapEff|CapAmb|NoNewPrivs' /proc/$(pidof sloth)/status
# CapEff: 0000000000001000   (CAP_NET_ADMIN only, for --hop; 0 without)
# CapAmb: 0000000000000000
# NoNewPrivs: 1
journalctl -u sloth-sensor -b | grep 'capabilities dropped'
ls -la /var/lib/sloth /run/sloth            # sloth:sloth, 0700 / 0750
systemd-analyze security sloth-sensor
```

And for the repo side, `make test` runs `tests/test_unit_file.c`, which
scans the shipped files: `User=sloth`, the two capabilities and nothing
else, `ProtectSystem=strict`, `ExecStart=/usr/local/bin/sloth`, no
`/home/` anywhere in the unit, no `--eapol-dir` without
`--collect-handshakes`, no `AF_INET` on a `unix:` profile, the sysusers
record, the helper's idempotency check preceding its `iw` call, and the
Makefile never calling `useradd`. Each absence check was seen to fail
under a mutation before it shipped (`docs/wiki/log.md`, #139 entry).

### 5.1 Host status under the unit

Since 2026-11-11 the sensor reports the host's own state and the
receivers attached to it once a minute (`sys_status`, `sys_sensor`,
`source_status`, `receiver_hw`; [JSONL schema](jsonl-schema.md)), read
from `/proc` and `/sys` only. **Nothing in the unit changes for it**,
and each hardening key was checked against what it reads:

| Key | Effect on the readings |
|---|---|
| `ProtectProc=invisible` | hides other users' processes; `/proc/stat`, `/proc/loadavg`, `/proc/meminfo`, `/proc/uptime` and `/proc/self/status` stay readable |
| `ProtectKernelTunables=true` | makes `/sys` read-only, which is all a reader needs |
| `PrivateDevices=true` | removes device nodes from `/dev`; sloth opens none for this, and the sysfs entries describing the devices are not under `/dev` |
| `ProtectSystem=strict`, `StateDirectory=sloth` | the free space reported (`disk_free_mb`) is the filesystem under `--db`, i.e. `/var/lib/sloth` |

A reading the board does not expose is absent from the record, not
zero: no `undervolt` off a Raspberry Pi, no `sys_sensor` rows in a VM.
Since JSONL 1.2.0 the same record also says whether `EVIL_TWIN`'s
late-arrival signal is working (`beacon_recall_*`: the memory of dropped
BSSIDs it reads goes quiet for up to a day after it overflows), and
slothweb's Sensor health page shows it as one line under the sources.
To see what a host will report without starting sloth:

```sh
cat /sys/class/thermal/thermal_zone*/type /sys/class/thermal/thermal_zone*/temp
grep . /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/in*_lcrit_alarm 2>/dev/null
grep . /sys/bus/usb/devices/*/idVendor /sys/bus/usb/devices/*/idProduct
```

## 6. slothweb.service

sloth-mesh's `packaging/systemd/slothweb.service` runs the web UI beside
the sensor. sloth-mesh's `make install-service` installs it (this tree's
installed it with the sensor's unit until #235);
`sloth-migrate-sensor --with-slothweb` (§4.3) installs, starts and
verifies it on a migrated host.

```ini
User=sloth
Group=sloth
Environment=SLOTHWEB_ARGS=
EnvironmentFile=-/etc/default/slothweb
StateDirectory=slothweb             # /var/lib/slothweb, 0700
RuntimeDirectory=slothweb           # /run/slothweb, 0711: the agent secret
ExecStart=/usr/local/bin/slothweb \
    --socket unix:/run/sloth/sloth.sock \
    --sloth-db /var/lib/sloth/sloth.db \
    --rf-socket unix:/run/sloth-rf/sloth-rf.sock \
    --rf-db /var/lib/sloth-rf/sloth-rf.db \
    --store /var/lib/slothweb/slothweb.db \
    --web-assessments /usr/local/share/sloth/alert-assessments \
    $SLOTHWEB_ARGS
CapabilityBoundingSet=
AmbientCapabilities=
ReadOnlyPaths=-/var/lib/sloth
ReadOnlyPaths=-/var/lib/sloth-rf
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallFilter=~kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal
SystemCallFilter=fchown fchown32
```

| Key | Why |
|---|---|
| `User=sloth`, `Group=sloth` | The sensor's state is `/var/lib/sloth`, `0700 sloth`, and its stream `/run/sloth/sloth.sock`, `0600 sloth`. slothweb reads both, so it is that account rather than a second one granted access to them; the sensor's files keep their modes. |
| What the shared uid costs | A process may signal any process of its own uid, so a compromised slothweb — it serves HTTP, and may be reachable over Tailscale — could `SIGSTOP` or `SIGKILL` the sensor and end capture. Accepted for now because the `0600` socket and the `0700` state directory admit only that account, and a second account needs both widened. It is narrowed rather than left open: the signal syscalls are denied (`SystemCallFilter=~kill …`, below); ptrace is already refused, because the sensor keeps `CAP_NET_ADMIN` in its permitted set; and the read-only mounts keep slothweb from writing `sloth.db` or `/run/sloth`. The lasting fix is a `slothweb` account in group `sloth`, the socket `0660` and a group-readable view of `sloth.db`. |
| `After=`, `Wants=sloth-sensor.service` | Starting slothweb starts the sensor; `Wants=`, not `Requires=`, so a sensor restart (or its radio unplugged) leaves the UI serving history and saying the stream is retrying. |
| `--socket unix:/run/sloth/sloth.sock` | The sensor's unix socket (§4.2). `connect()` on a socket in a read-only mount works: the read-only check covers files, directories and links, not sockets. |
| `--sloth-db /var/lib/sloth/sloth.db` | Read in place, never copied. With the sensor running both `-wal` and `-shm` exist, so slothweb opens it as a WAL reader with `readonly_shm=1` and never creates a file beside it (sloth-mesh's `src/web_slothdb.h`); `/api/health` says `"db_mode":"wal"`. sloth-mesh's `tests/test_slothdb.c :: test_same_uid_reader_beside_a_writing_sloth` holds the deployment's shape: a `0700` directory and `0600` files, made `0500` and `0400` for the reads (the read-only mount, by mode), a writer of the same uid committing between them, each commit seen. It does not pin `readonly_shm`: with the `-shm` unwritable SQLite opens it read-only either way, as under the mount; `test_crashed_sloth_restarts_beside_a_reader` goes red without it. |
| `After=`, `Wants=sloth-rf.service` (#215) | The RF daemon the same way. Starting slothweb starts sloth-rf wherever `sloth-rf.service` is installed, **enabled or not**: `Wants=` starts any unit that is loaded, and `systemctl enable sloth-rf` only adds a start at boot of its own. A sloth-rf nobody configured runs with the empty `SLOTH_RF_ARGS` of `/etc/default/sloth-rf` and creates `/run/sloth-rf` and `/var/lib/sloth-rf`; `systemctl mask sloth-rf` is what keeps it off. `Wants=` on a unit that is not installed is ignored, and `make install-service` installs `sloth-rf.service` only beside its binary (§2), so slothweb starts unchanged on a host with no sloth-rf. No `Requires=`, `BindsTo=`, `Requisite=` or `PartOf=` towards either daemon; sloth-mesh's `tests/deploy/test_install.sh` fails on any of them. |
| `--rf-socket unix:/run/sloth-rf/sloth-rf.sock`, `--rf-db /var/lib/sloth-rf/sloth-rf.db` (#214, #215) | sloth-rf's stream and database (§11), fixed in the unit like the sensor's. The unit assumes what #214 specifies ("the same checks as `--socket` / `--sloth-db`"): a socket that is not there is retried and a database that is not there is reported missing, so slothweb serves on a host where sloth-rf is not installed or not running. With `--rf-socket` given, the ADS-B, APRS, rtl_433 and GNSS pages are fed from sloth-rf alone (#214), which is why a host whose decoders are still on the sensor's command line migrates them in the same sitting as it installs this unit (§11.4). A slothweb that does not know a flag exits on it, so the unit and the binary are replaced together or not at all: `make install` refuses a `./slothweb` that lacks any `--flag` on this unit's `ExecStart`, and `make install-service` refuses, before writing anything, where the installed `/usr/local/bin/slothweb` lacks one (sloth-mesh's `make install` and `make install-service`; its `tests/deploy/test_install.sh` stages both). The test is that the flag's text is in the binary. |
| `ReadOnlyPaths=-/var/lib/sloth-rf` | As for `/var/lib/sloth`, on a line of its own: read-only, and the `-` because the directory does not exist until `sloth-rf.service` has started once. |
| `--store /var/lib/slothweb/slothweb.db` | slothweb's own file, in its own `StateDirectory`, never inside the sensor's. |
| `RuntimeDirectory=slothweb`, `RuntimeDirectoryMode=0711` | Where the agent secret goes when `/etc/default/slothweb` asks for one (`--web-agent-secret /run/slothweb/agent.secret --web-agent-group slothweb-agent`, [[slothweb-mcp]] §7). The state directory is `0700`, so the operator's user could not reach a file in it whatever the file's mode; `0711` lets anyone pass through to a name they already know, and nobody but `sloth` list or create in it, so the file's own `0640` and its group are the boundary. Empty without the flag. systemd removes it at every stop, so a killed slothweb leaves no secret behind. |
| `--web-assessments /usr/local/share/sloth/alert-assessments` | The per-type research assessments (`docs/wiki/alert-assessments/<TYPE>.md`, the generated `README.md` left out) that `make install` copies there, `0644`, read-only data; "follow recommended" on the alert pages reads their front matter. Under `ProtectSystem=strict` `/usr` is readable. An install without them (the directory absent) answers "no recommendation yet", as with the flag left out; something there that is not a directory refuses the start (exit 2). |
| `--pcap-dir /var/lib/sloth/pcap` (in `$SLOTHWEB_ARGS`, not the unit) | Optional: the alert page's packet capture, decoded, hash-checked against the sensor's manifests and downloadable (sloth-mesh's `README.md`, "An alert's proof"). The sensor's own `--pcap-dir` (§3), read in place under the read-only `/var/lib/sloth`, so the sandbox needs nothing more. Opened per request through the directory's descriptor, so a directory the sensor creates later is read once it exists; only sloth's alert pcap names are opened, never a handshake pcap or `eapol.22000`. Off in the shipped `/etc/default/slothweb`, which shows it as an example. |
| `$SLOTHWEB_ARGS` | From `/etc/default/slothweb`: the bind and the allowed peers. Empty (the shipped file), slothweb listens on `127.0.0.1:8770` and admits loopback only. The paths above are not overridable there: the sandbox admits no others. |
| `CapabilityBoundingSet=`, `AmbientCapabilities=` (empty) | No capability at all: it binds a port above 1024 and never captures. An absent `CapabilityBoundingSet=` would be the full set, so the empty one is written out. |
| `NoNewPrivileges=true` | Nothing it executes can gain privilege. |
| `ProtectSystem=strict`, `ReadOnlyPaths=-/var/lib/sloth`, `ProtectHome=yes` | Everything read-only but `/var/lib/slothweb`. `/var/lib/sloth` is read-only under `strict` already; `ReadOnlyPaths=` says so, so a later `ReadWritePaths=` cannot widen it by accident. The `-`: where the sensor has never started, `/var/lib/sloth` is not there, and without it the start fails with `226/NAMESPACE` instead of slothweb serving its own history and saying `sloth.db` is missing. No `/home` at all. |
| `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible` | As for the sensor (§3.4). |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` | The data socket and HTTP; no packet or netlink socket. |
| `SystemCallFilter=@system-service`, `~@privileged @resources`, `MemoryDenyWriteExecute`, `LockPersonality` | As for the sensor, without the sensor's `capset` exception: slothweb holds nothing to shed. |
| `SystemCallFilter=fchown fchown32` | `--web-agent-group` gives the secret file its group with `fchown`, which is in `@chown`, inside `@privileged`, which the line before denies: under the unit it failed with `EPERM`. Given back after the deny lines (a later allow line adds back, as the sensor's `capset`). Unprivileged it can only give a file `sloth` owns a group `sloth` is in. sloth-mesh's `tests/deploy/test_install.sh` holds the line's place and, where a user manager runs, applies the unit's own filter lines to a process that calls `fchown`: allowed with the line, `EPERM` without it. |
| `SystemCallFilter=~kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal` | No signal to any process (the shared uid, above). `tgkill` is denied with the rest because `tgkill(pid, pid, sig)` reaches any process, not only a thread of slothweb; slothweb sends no signal, not even to itself (its shutdown is a write to a pipe from the handler), and `abort()` still ends the process when its `raise()` is refused. A future `pthread_kill()` or `raise()` would get `EPERM`. |
| `MemoryMax=512M`, `TasksMax=32` | Four threads, two SQLite page caches and the HTTP buffers; the store is capped on disk by `--web-max-mb` (256 MB by default). |
| `After=tailscaled.service` (#261) | Ordering only, for a host that binds its Tailscale address (below): no `Wants=` or `Requires=`, so a host with no tailscaled starts slothweb unchanged (`After=` on a unit that is not installed is ignored). It does not wait for the address: tailscaled counts as started before the address is on the interface, which is how a boot ended in `bind: Cannot assign requested address`. The wait is in the binary: slothweb tries the bind again every 2 s for up to 90 s, on that one error only (`address not on this host yet, waiting up to 90 s` in the journal, then `bound after N s`), and fails as before when the time is up; nothing listens during the wait, though the unit shows `active`. No `ExecStartPre=` loop over `ip addr`: the address is the site's, not the shipped unit's, and `RestrictAddressFamilies=` refuses the netlink socket `ip` needs. sloth-mesh's `src/web_server.c` (`web_server_bind_wait()`), `tests/test_server.c` and `tests/deploy/test_install.sh` hold it, the last failing on a `Wants=`/`Requires=` towards tailscaled or any `ExecStartPre=`. What the tests cannot reach is the address arriving during the wait; that is checked by rebooting a host that binds its tailnet address. |
| `Restart=on-failure`, `RestartSec=5` | A clean stop stays stopped. A start that fails, whether refused (a bad `SLOTHWEB_ARGS`, exit 2) or failed (the bind, the store; exit 1), says why in the journal and is started again 5 s later, for as long as it fails: one start every 5 s never reaches systemd's default limit of five starts in 10 s, and the unit sets no `StartLimit*` key and no `RestartPreventExitStatus=`. (This row used to say a refused start stops instead of looping; it loops.) A bind address that is never on the host loops more slowly, about every 95 s: the 90 s wait above, then the 5 s. |

`/etc/default/slothweb` (`packaging/default/slothweb`) documents the
Tailscale bind with its example values commented out and placeholder
addresses from `100.64.0.0/24`, never a real host's:

```sh
SLOTHWEB_ARGS=--web-bind 100.64.0.10:8770 --web-allow-remote --web-allow 100.64.0.20/32
```

Each of the three is needed and each is refused alone: a non-loopback
`--web-bind` needs `--web-allow-remote`, and `--web-allow-remote` admits
no peer that `--web-allow` does not name. Name one viewer, as a `/32`.
No `tailscale serve`, no funnel. `make install-service` installs the
file only where there is none (`[ -e … ] || install`), so an edited one
is never replaced and needs no backup; `tests/test_unit_file.c` holds
both the guard and the absence of `install -b` on that line.

Checking it:

```sh
systemctl show -p User,CapabilityBoundingSet,AmbientCapabilities slothweb
# User=sloth
# CapabilityBoundingSet=
# AmbientCapabilities=
grep -E 'CapEff|NoNewPrivs' /proc/$(systemctl show -p MainPID --value slothweb)/status
# CapEff: 0000000000000000
# NoNewPrivs: 1
curl -s --interface 127.0.0.1 http://127.0.0.1:8770/api/health | grep -o '"db_mode":"[a-z]*"\|"socket":"[a-z]*"\|"sloth_db_age_s":[0-9]*'
systemd-analyze security slothweb
```

`tests/test_unit_file.c` scans the shipped unit: `User=sloth` and
`Group=sloth` once each, both capability sets present and empty, no
`CAP_` anywhere, no `/home/` anywhere, the sandbox keys, the address
families exactly within `AF_UNIX AF_INET AF_INET6`, the six signal
syscalls denied, `ReadOnlyPaths=` naming `-/var/lib/sloth`, no
`ReadWritePaths=` token at or under `/var/lib/sloth` and
`StateDirectory=` not naming it, the
`ExecStart` paths and no `--web-bind`, `--web-allow`,
`--web-allow-remote` or `--web-allow-sql` in it; and the defaults file:
`SLOTHWEB_ARGS` once and empty, no live `--web-allow-remote`, the
commented recipe present with a `/32`, every IPv4 literal loopback or a
`100.64.0.0/24` placeholder.

## 7. BLE capture: `sloth-ble-scan.service`

The owner's request of 2026-10-26: BLE capture for the whole life of the
sensor, on a host where nothing else uses Bluetooth, so `bluetoothd` may
stay off. `sloth --bt-monitor` only listens to the HCI monitor channel
and sends no HCI command ([[ble]]); something else has to hold the
**passive** scan it decodes. BlueZ has no passive scan a service can
hold — `bluetoothctl scan on` and MGMT discovery are active, and on the
reference host (kernel 7.0, Intel 8087:0aaa) `hcitool lescan --passive`
fails with `Input/output error` even with `bluetoothd` masked, because
the kernel refuses raw commands on the normal HCI socket while it
manages the device. `sloth-ble-scan` takes the controller over the HCI
user channel instead and sends it a fixed, passive-only command set
([[ble]], "Holding the scan: sloth-ble-scan").

`packaging/systemd/sloth-ble-scan.service`, installed by `make
install-service` and **not enabled** by it:

| Key | Why |
|---|---|
| `DynamicUser=yes` | The helper owns and reads no file. A transient uid can reach nothing of the `sloth` account's (`/var/lib/sloth`: the db, the pcaps); `User=sloth` would have handed it all of that for no use. |
| `AmbientCapabilities=`, `CapabilityBoundingSet=CAP_NET_ADMIN` | The kernel's check for binding `HCI_CHANNEL_USER` and for `HCIDEVDOWN` (`net/bluetooth/hci_sock.c`). Not `CAP_NET_RAW`: that is the monitor channel's, and the monitor channel is sloth's. |
| `ExecStartPre=/usr/local/sbin/sloth-ble-scan --down ${SLOTH_BLE_HCI}` | The user channel is refused (`EBUSY`) while the device is up. The helper's own `HCIDEVDOWN` ioctl — what `hciconfig hciN down` did — rather than `hciconfig` (deprecated, gone from current BlueZ packaging) or `btmgmt power off` (a MGMT client a host may not ship), so no external tool can be missing. It needs only `CAP_NET_ADMIN`, which the sandbox grants, so it runs inside it, without the `+` that would make it full root. A device already down, or not registered yet, is not an error. |
| `ExecStart=… --delay 3 ${SLOTH_BLE_HCI}` | Three seconds for a sensor started in the same transaction to open its monitor channel, so sloth sees the Reset and the passive parameters. There is no ordering on the controller itself: at boot `hciN` may not be registered yet (`ENODEV`) or may still be in setup (`EBUSY`), and the helper waits those out, once a second for up to 30 s, rather than spending the unit's start limit on them. `${SLOTH_BLE_HCI}` is always exactly one argument, so an empty setting is a usage error (exit 2, not restarted), not `hci0`. |
| `Environment=SLOTH_BLE_HCI=hci0` | The controller; `systemctl edit sloth-ble-scan` to change it. There is no defaults file. |
| `Conflicts=bluetooth.service` | bluetoothd holds the controller. `Conflicts=` works in both directions (`systemd.unit(5)`; measured on systemd 262 with two user units, 2026-10-26): starting this unit stops bluetoothd, and **starting bluetoothd stops the scan** — including by D-Bus activation, which any `org.bluez` client (`bluetoothctl`, a desktop applet) triggers through `dbus-org.bluez.service`, bluetooth.service's alias. That stop is clean (exit 0), so `Restart=on-failure` does not bring the scan back. Masking bluetooth.service (§7.1) is therefore **required**, not belt-and-braces. |
| `After=sloth-sensor.service`, `PartOf=sloth-sensor.service`, `WantedBy=sloth-sensor.service` | `WantedBy=` is what pulls the scan in whenever the sensor starts or is restarted, once the scan is enabled; `After=` orders it behind; `PartOf=` starts nothing — it passes the sensor's stop and restart on, including systemd's automatic restart of a crashed sensor (measured on systemd 262, 2026-10-26: a `Restart=always` unit killed with SIGSEGV restarted its `PartOf=` dependant too). "For the duration of the sloth daemon". The sensor names the scan nowhere, so it starts and runs without it. |
| `RestrictAddressFamilies=AF_BLUETOOTH` | Nothing else. No `PrivateNetwork=` and no `PrivateUsers=`: AF_BLUETOOTH exists only in the initial network namespace (`bt_sock_create` returns `EAFNOSUPPORT` elsewhere; measured under `PrivateNetwork=yes`), and a capability held in a private user namespace does not satisfy the kernel's check. |
| `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `ProcSubset=pid`, `NoNewPrivileges`, `SystemCallFilter=@system-service` then `~@privileged @resources`, `MemoryDenyWriteExecute`, `IPAddressDeny=any` | As for the sensor, without its `capset` exception: the helper sheds nothing. `systemd-analyze security --offline=true`: 1.3 OK. |
| `MemoryMax=16M`, `TasksMax=4` | One thread, one socket, a 1 KiB read buffer. |
| `Restart=on-failure`, `RestartPreventExitStatus=2` | A lost controller or a scan lost five times in a minute exits 1 and restarts (bounded by the start limit); a usage error does not loop. |

**The sensor's `AF_BLUETOOTH` is a drop-in, not the shipped list.**
libpcap's `bluetooth-monitor` is an AF_BLUETOOTH socket, refused with
`EAFNOSUPPORT` without the family (measured 2026-10-26 with
`systemd-run --user` under the old and new lists). Its bind needs
`CAP_NET_RAW`, which the unit already grants and sloth holds until the
#140 drop: `bt_monitor_open()` runs before `privdrop_apply()` in
`src/main.c`, and the bound socket keeps receiving afterwards. But the
family is not only what sloth's code does with it: with it allowed, a
compromised sensor with no capabilities could still bind a raw HCI
socket and send what the kernel's `hci_sec_filter` admits — Inquiry and
Remote Name Request among them — or `connect()` an L2CAP socket, and
either puts frames on the air whenever an `hciN` is up under the kernel
stack (bluetoothd running, the scan unit not enabled, a second
controller). The sensor parses hostile traffic, so a sensor without
`--bt-monitor` does not get the family. `packaging/systemd/sloth-sensor.service.d/bt-monitor.conf`
holds `RestrictAddressFamilies=AF_BLUETOOTH` alone (an allow-list given
twice is merged — measured on systemd 262 with `AF_INET` in a user
unit's drop-in over an `AF_UNIX`-only list: `socket(AF_INET)` succeeded
with it and failed `EAFNOSUPPORT` without it); `make install-service` places it inert in
`share/sloth`, §7.1 copies it into place, and `sloth-migrate-sensor`
writes it itself, and removes it on rollback, when it carries
`--bt-monitor` into `SLOTH_ARGS`.

**What stopping bluetoothd sends.** On SIGTERM bluetoothd powers its
adapters off (MGMT Set Powered 0), and the kernel then sends
HCI_Disconnect for every live link and stops any advertising: that puts
LL_TERMINATE_IND / LMP_detach on the air. It is bluetoothd, not the
helper, and only if links exist; the owner's host has none. **On a host
with paired devices connected, disconnect or unpair them first**, before
`mask --now` or the unit's `Conflicts=` stops bluetoothd.

**Both directions, in practice.** A sensor restart (by hand or by its
own `Restart=always`) pulls the enabled scan in again, and the scan's
start stops a bluetoothd the operator had started, with no prompt.
Starting bluetoothd — `unmask` and `start`, or D-Bus activation on an
unmasked unit — ends the scan until the sensor next starts. sloth sees
the latter: the helper is stopped with SIGTERM and sends Scan Enable
`00 00` across the monitor channel, so `sensor_health` reads
`ble_scan_enabled` 0 from that moment.

### 7.1 The owner's commands

```sh
# Build as yourself, install as root (binary, helper, both new units).
# install-service replaces the units and leaves /etc/default/sloth as it
# is (only written where absent). slothweb is sloth-mesh's (#235).
make
sudo make install install-service
sudo systemctl daemon-reload

# bluetoothd off for good: masked, so no org.bluez client can D-Bus
# activate it, which would stop the scan (Conflicts= runs both ways) for
# good. (`mask --runtime` would undo itself at the next boot.) With
# paired devices connected, disconnect or unpair them first: bluetoothd's
# power-off sends their disconnects.
sudo systemctl mask --now bluetooth.service

# --bt-monitor in the site file, beside the flags already there:
#   SLOTH_ARGS=--site-label sloth-sensor --bt-monitor
sudoedit /etc/default/sloth

# Reference host only: it carries a hand-made drop-in,
# sloth-sensor.service.d/10-bluetooth-monitor.conf
# (RestrictAddressFamilies=AF_BLUETOOTH), that is not from the repo.
# Remove it with this step, so bt-monitor.conf is the one drop-in that
# grants the family and the one "Undoing it" below removes. -f: a host
# without it has nothing to remove.
sudo rm -f /etc/systemd/system/sloth-sensor.service.d/10-bluetooth-monitor.conf

# AF_BLUETOOTH for the sensor, which --bt-monitor needs and nothing else
# does (the shipped unit leaves it out on purpose, §7 above).
sudo install -D -m 644 /usr/local/share/sloth/sloth-sensor-bt-monitor.conf \
    /etc/systemd/system/sloth-sensor.service.d/bt-monitor.conf
sudo systemctl daemon-reload
# Exactly one drop-in, and the family from it:
systemctl show -p DropInPaths -p RestrictAddressFamilies sloth-sensor.service
#   DropInPaths: bt-monitor.conf is the only sloth-sensor.service.d/ file
#     (a distribution's own service.d/ drop-ins may be listed too)
#   RestrictAddressFamilies: AF_UNIX AF_NETLINK AF_PACKET AF_BLUETOOTH, in any order

# Enable the scan and restart the sensor; the sensor's start pulls the
# scan in through WantedBy= (PartOf= only carries stops and restarts).
sudo systemctl enable sloth-ble-scan.service
sudo systemctl restart sloth-sensor.service
```

Verifying it:

```sh
systemctl is-active sloth-sensor sloth-ble-scan        # active, active
journalctl -u sloth-ble-scan -b -o cat --no-pager | grep '^sloth-ble-scan:' | tail -n 2
# sloth-ble-scan: hci0 is down
# sloth-ble-scan: passive LE scan held on hci0 (legacy commands, interval = window = 60 ms; passive: no SCAN_REQ is sent)
journalctl -u sloth-sensor -b --no-pager | grep 'Bluetooth HCI monitor open'
# One sensor_health record: a new client changes socket_clients, which
# is in the record's signature, so one arrives within a tick of
# connecting. Run it twice, ten seconds apart: ble_adv_reports climbing,
# ble_own_tx "never", ble_scan_mode "passive", ble_own_tx_baseline 1.
sudo timeout 15 socat -u UNIX-CONNECT:/run/sloth/sloth.sock STDOUT \
  | grep -m 1 '"type":"sensor_health"' \
  | grep -o '"ble_adv_reports":[0-9]*\|"ble_own_tx":"[a-z]*"\|"ble_scan_mode":"[a-z]*"\|"ble_own_tx_baseline":[0-9]*'
```

`ble_own_tx_baseline` = `1` and `ble_scan_mode` = `passive` need sloth to
have seen the helper's Reset and parameters, which the ordering and the
three-second delay arrange. A sensor that restarts on its own (its
`Restart=always`) restarts the scan with it — systemd ≥ 254 carries an
automatic restart to `PartOf=` units, measured on 262 — so the restarted
sensor sees the Reset and the parameters again. On an older systemd the
scan may keep running under the new sensor, which then reads `unknown` /
`0` until `sudo systemctl restart sloth-ble-scan`; reports keep arriving
either way. If `ble_scan_mode` ever reads `active` or `BT_OWN_TRANSMIT` fires,
something other than this helper is driving the controller.

Undoing it:

```sh
sudo systemctl disable --now sloth-ble-scan.service
sudo rm /etc/systemd/system/sloth-sensor.service.d/bt-monitor.conf && sudo systemctl daemon-reload
sudo systemctl unmask bluetooth.service && sudo systemctl start bluetooth.service
# and drop --bt-monitor from /etc/default/sloth if the sensor should stop listening
```

`tests/test_unit_file.c` scans the unit: `DynamicUser=yes` and no
`User=`, `Group=`, `SupplementaryGroups=` or writable path, both
capability sets exactly `CAP_NET_ADMIN`, no `/home/`, exactly the two
`Exec` lines, each the installed helper with no prefix, and no other
`Exec*` key; the sandbox keys, each given **once** (systemd applies the
last of a single-value key, so a second line would override the one
read); `RestrictAddressFamilies` exactly `AF_BLUETOOTH`; exactly the two
`SystemCallFilter=` lines and no empty reset; no `PrivateNetwork=` or
`PrivateUsers=`; `[Service]` an allow-list of keys (a `DeviceAllow=` or
any other key nobody refused by name is red), with one `Environment=`,
`SLOTH_BLE_HCI=` and nothing else; `Conflicts=bluetooth.service`; `After=` / `PartOf=` on
the sensor and an `[Install]` allow-list — `WantedBy=` naming only the
sensor, no `RequiredBy=`, `UpheldBy=`, `Alias=` or `Also=` — and nothing
in the sensor's unit depending on the scan. It checks the sensor's unit
has no `AF_BLUETOOTH`, the drop-in is that one directive, and the
Makefile: the helper to `sbin` on Linux only, the unit installed, the
drop-in to `share/sloth` and never into a `.service.d`, no `systemctl`
in either install recipe.

### 7.2 `--gps`: the `gps.conf` drop-in

`--location LAT,LON[,ALT]` needs nothing: add it to `SLOTH_ARGS`. `--gps`
needs one of two openings the shipped unit does not have ([[location]]).

**A serial NMEA receiver** (`--gps /dev/ttyACM0`; the no-network
option, and the one to prefer). The unit's `PrivateDevices=true` gives
the service a private `/dev` holding only the pseudo-devices: the
receiver's node does not exist inside it, so `DeviceAllow=` alone
cannot help. The drop-in turns that off and keeps the cgroup's device
allow-list closed and read-only to the one device:

```ini
[Service]
PrivateDevices=false
DevicePolicy=closed
DeviceAllow=/dev/ttyACM0 r
SupplementaryGroups=dialout
```

The unit runs `User=sloth` from the start, so the open needs the
device's group; check it with `ls -l /dev/ttyACM0`. sloth opens the
device before its own privilege drop, `O_RDONLY`, and never writes to
it. A receiver that enumerates under a different name on each plug-in
wants a udev symlink (`/dev/gps0`), named in both `DeviceAllow=` and
`--gps`.

**gpsd** (`--gps gpsd://`, loopback port 2947 by default). gpsd has
no Unix data socket, so the drop-in adds the IP families; the unit sets
no `IPAddressDeny=`, and sloth itself refuses a non-loopback gpsd
without `--gps-allow-remote` (and under `--strict`, always):

```ini
[Service]
RestrictAddressFamilies=AF_INET AF_INET6
```

To enable either:

```sh
sudo install -D -m 644 /usr/local/share/sloth/sloth-sensor-gps.conf \
    /etc/systemd/system/sloth-sensor.service.d/gps.conf
sudoedit /etc/systemd/system/sloth-sensor.service.d/gps.conf   # uncomment ONE block, its [Service] line included
sudoedit /etc/default/sloth          # SLOTH_ARGS gains --gps /dev/ttyACM0 (or --gps gpsd://127.0.0.1:2947)
sudo systemctl daemon-reload && sudo systemctl restart sloth-sensor
systemctl show sloth-sensor -p RestrictAddressFamilies --value   # gpsd variant: AF_INET listed
journalctl -u sloth-sensor -n 20 | grep -- '--gps'
```

Each block in the shipped file carries its own commented `[Service]`
line. Uncomment the whole block: a directive uncommented on its own
sits outside any section, systemd logs `Assignment outside of section.
Ignoring.` at `daemon-reload`, the unit keeps its old family list, and
`--gps gpsd://` then runs with no way to open a TCP socket (seen on the
reference host, 2026-11-02: `gps_state` stayed `searching` with
`gps_src` set, which is what that failure looks like from the stream).
The two results, in full:

```ini
[Service]
PrivateDevices=false
DevicePolicy=closed
DeviceAllow=/dev/ttyACM0 r
SupplementaryGroups=dialout
```

```ini
[Service]
RestrictAddressFamilies=AF_INET AF_INET6
```

The startup line names what was opened (`sloth: --gps reading NMEA
0183 from /dev/ttyACM0 (receive-only: ...)`); `sensor_health`'s
`gps_state` reads `fix` once the receiver has one. `sloth-migrate-sensor`
does not carry `--gps`: a unit with it is refused and moved by hand,
because the drop-in needs the device name only the operator knows.

### 7.3 GPS time for the host's clock (reference host, 2026-11-02)

sloth does not set the clock; the host's time daemon does, from gpsd.
What was done on the reference host (u-blox 7 on `/dev/ttyACM0`, no
PPS line, gpsd 3.27, ntpsec 1.2.5), for a box that may run with no
network at all:

```sh
sudoedit /etc/default/gpsd        # DEVICES="/dev/ttyACM0"  GPSD_OPTIONS="-n"
sudoedit /etc/ntpsec/ntp.conf     # append:
#   refclock shm unit 0 refid GPS time1 0.085
sudo systemctl restart gpsd ntpsec
sleep 70; ntpq -p                 # a SHM(0) .GPS. row; * selected, + candidate, # excess
```

`-n` makes gpsd read the receiver with no client attached, so the time
feed does not stop when sloth is restarted. gpsd exports the sentence
time through System V shared memory unit 0 (`ipcs -m` shows keys
`0x4e545030`, `0x4e545031`, …; unit 1 would be a PPS line this
receiver has not got), and ntpsec's `shm` refclock reads it. Without
PPS the time arrives over USB serial some tens of milliseconds late and
jitters by a few: `time1` is that latency, read off the `offset` column
of the SHM row against the pool servers (−84.5 ms here, so 0.085) and
re-trimmed once `reach` reaches 377. Expect the GPS row to be a
backup (`#` or `+`) while the pool is reachable and to carry the clock
alone, to within those tens of milliseconds, when it is not. For a
tenth of that, the receiver needs a PPS output on a GPIO or a serial
control line; a USB-only u-blox 7 has none.

Then sloth's own position comes from the same gpsd (`--gps
gpsd://127.0.0.1:2947`, the gpsd block of §7.2): `sensor_health`
`gps_state` `fix`, `gps_sats` 13 and `gps_hdop` 0.9 on the reference
host within a minute of the restart.

## 8. What this does not do

- It does not shed `CAP_NET_ADMIN` while `--hop` is on. Every retune
  opens a fresh nl80211 socket, so the capability is needed for the
  whole run; sloth drops everything else (#140, §3.3).
- It does not run fully unprivileged or through a privsep helper (track
  X "do not" list: not now).
- It does not put TLS or bearer tokens on the data socket; the `unix:`
  path and `SO_PEERCRED` are the authentication (owner decision
  2026-09-25, #100).
- It does not chmod or chown anything the operator owns. The migration
  (§4) does that, once, run by the owner — and to a copy, never to the
  original `data/`.

## 9. SDR sweep: `sloth-sdrsweep`

The helper behind slothweb's Spectrum tab ([[sdr-sweep]] has what it
does and why it is consistent with MISSION.md §2). It is built only
where `pkg-config` finds SoapySDR (`libsoapysdr-dev`; `WITH_SOAPY=0`
skips it, `WITH_SOAPY=1` makes a missing library an error), so `sudo
make install` places `/usr/local/sbin/sloth-sdrsweep` only then. `sudo
make install-service` installs, and never enables:

- `sloth-sdrsweep.service` - a oneshot under the `sloth-sdrsweep`
  account, no capability, `ProtectSystem=strict`, `PrivateDevices=true`
  (the private `/dev` keeps the host's `/dev/shm`, which is all the
  SDRplay API's client needs: it talks to the root `sdrplay_apiService`
  through POSIX shared memory, and that service does the USB),
  `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`. It writes
  `/var/lib/sloth-sdrsweep` (0755, files 0644, so slothweb's `sloth`
  account can read it). `TimeoutStopSec=60`: the helper deactivates and
  closes the stream and releases the device on `SIGTERM`, and a
  `SIGKILL` in the middle of that wedges the SDRplay API service until
  `systemctl restart sdrplay`. No `[Install]`: the path unit and the
  timer start it. `SuccessExitStatus=3`: a start the helper refuses
  inside its cooldown ran nothing and is not a failure.
- `sloth-sdrsweep.path` - `PathExists=/run/slothweb/sdrsweep.request`,
  the file `POST /api/spectrum/run` creates in slothweb's own runtime
  directory; the service removes it (as root, `ExecStartPre=+`) before
  it runs, which re-arms the path.
- `sloth-sdrsweep-auto.timer` - starts the same service every 5
  minutes (§9.2).
- `/usr/lib/sysusers.d/sloth-sdrsweep.conf` - the account. Its own, not
  `DynamicUser=` (a dynamic user's state directory sits under the 0700
  `/var/lib/private`, where slothweb cannot read it) and not `sloth`
  (the helper has no business in the sensor's `/var/lib/sloth`).
- `/etc/default/sloth-sdrsweep`, only where there is none - the device,
  the antenna port, the gain, the span, the duration and the cooldown
  (150 s by default; 600 s before 2026-11-15),
  one `SLOTH_SDRSWEEP_*` variable each (an antenna is called
  "Antenna A", and systemd splits `$VAR` on spaces).

slothweb needs no change to its unit: it reads the state directory
under `ProtectSystem=strict` and writes the request inside its own
`RuntimeDirectory=slothweb`. Its defaults are the paths above
(`--spectrum-dir`, `--spectrum-request`).

```
sudo make install                    # after `make` as yourself
sudo make install-service
sudo systemd-sysusers
sudo systemctl daemon-reload
sudoedit /etc/default/sloth-sdrsweep # optional: device serial, antenna, gain
sudo systemctl enable --now sloth-sdrsweep.path
# optional, once, with nothing on the second port: the receiver's own spurs
sudo systemctl start sloth-sdrsweep  # or by hand, as the account:
sudo -u sloth-sdrsweep /usr/local/sbin/sloth-sdrsweep --calibrate --out /var/lib/sloth-sdrsweep
```

### 9.1 A receiver another service holds

An SDR can be opened by one client at a time. Where a decoder already
holds it - the reference host's `aprs.service` (rx_fm into Dire Wolf on
the same RSPdx-R2) - a drop-in makes the sweep take it and give it back.
The shipped unit names no such service; which one shares the radio is
the site's business:

```
sudo systemctl edit sloth-sdrsweep.service
```
```
[Unit]
# Starting the sweep stops the decoder (and waits for it to stop);
# the SDRplay API service must be up for either.
Conflicts=aprs.service
After=aprs.service sdrplay.service
Requires=sdrplay.service

[Service]
# Whatever happened to the run, the decoder comes back. --no-block:
# a stop job must not wait on another unit's start.
ExecStopPost=+/usr/bin/systemctl --no-block start aprs.service
```

`Conflicts=` works both ways: starting `aprs.service` during a sweep
stops the sweep (cleanly, by `SIGTERM`). The decoder is gone for about
a minute plus its own restart; the Spectrum tab's confirmation says so.
The helper waits up to 10 s for the device after the decoder stops, in
case the API service has not released it yet.

### 9.2 A sweep every 5 minutes

The Spectrum tab's 1 h to 24 h ranges draw one row per run from the
helper's `history/` ([[sdr-sweep]], "History"); without a schedule they
hold only the runs someone asked for. `sloth-sdrsweep-auto.timer`
starts `sloth-sdrsweep.service` at :00, :05, :10, ... It starts the
service, not the path unit, so a drop-in from §9.1 applies to the
scheduled runs exactly as to the button's.

```
sudo make install-service            # installs the timer (never enables it)
sudo systemctl daemon-reload
grep COOLDOWN /etc/default/sloth-sdrsweep   # nothing set, or a value <= ~200
sudo systemctl enable --now sloth-sdrsweep-auto.timer
systemctl list-timers sloth-sdrsweep-auto.timer
ls /var/lib/sloth-sdrsweep/history/  # a record per run after the next slot
```

The cooldown counts from the end of one run to the next start, so it
must stay under the 5-minute period less a run (50-90 s): the default
is 150 s. A file that still sets `SLOTH_SDRSWEEP_COOLDOWN=600` makes
the helper refuse every other slot (exit 3; with a §9.1 drop-in each
refused slot still stops and restarts the decoder for a moment). The
Run button keeps its own floor: slothweb refuses a press within 120 s
of the last run's end whatever the cooldown.

The trade: a receiver shared with a decoder is taken about a minute in
every five, ~20% of the time. Disable with `sudo systemctl disable
--now sloth-sdrsweep-auto.timer`; the history then ages out within 25 h
(the helper prunes it after each run, so a last run's records stay
until the next run prunes them).

## 10. Victron: `sloth-va`

The Victron reader ([[victron]]; why a transmitting helper is allowed
beside a passive sloth: [ADR 0011](adr/0011-sloth-va-transmits.md)).
Built where `pkg-config` finds libsystemd (`libsystemd-dev`;
`WITH_SDBUS=0` skips it, `WITH_SDBUS=1` makes a missing library an
error), so `sudo make install` places `/usr/local/sbin/sloth-va` only
then. `sudo make install-service` installs, and never enables:

- `sloth-va.service` - `User=sloth-va`, no capability,
  `RestrictAddressFamilies=AF_UNIX` and `PrivateNetwork=true` (it only
  talks to bluetoothd over the system bus; it never opens a Bluetooth
  socket), `Requires=`/`After=bluetooth.service`,
  `LoadCredential=` for `/etc/sloth/victron-va.conf` and
  `/etc/sloth/victron.keys` (the files stay root 0600; the service gets
  private copies), `StateDirectory=sloth-va` 0755 with `UMask=0022` so
  sloth's account can read `victron.jsonl`. `WantedBy=multi-user.target`.
- `/usr/lib/sysusers.d/sloth-va.conf` - the account.
- `/etc/default/sloth-va`, only where there is none -
  `SLOTH_VA_ADAPTER`, the controller by address.

### 10.1 One controller for sloth-va, another for sloth-ble-scan

sloth-va drives its controller through BlueZ, so bluetoothd must run.
`sloth-ble-scan` takes its controller away from the kernel stack
through the HCI user channel and, as shipped, `Conflicts=bluetooth.service`
(§7). They cannot share one controller, and today they cannot run at
the same time at all: starting sloth-va starts bluetooth, which stops
sloth-ble-scan. That is the state on the reference host on 2026-11-15
(sloth-ble-scan stopped and disabled by the owner; a second adapter is
planned for it).

- **sloth-va** is pinned by address: `SLOTH_VA_ADAPTER=AA:BB:CC:DD:EE:FF`
  in `/etc/default/sloth-va` (`bluetoothctl list` prints each
  controller's address). hciN follows probe order and can change across
  a reboot or a replug; an address cannot. With no match sloth-va exits
  1 and systemd retries.
- **sloth-ble-scan** takes `hciN` only (`SLOTH_BLE_HCI`, §7). Running it
  on the second adapter beside bluetoothd needs two changes that are not
  made yet, and are the follow-up when that adapter arrives: an address
  option for the helper (the HCIGETDEVINFO ioctl gives each index's
  address, no capability needed), and its unit's `Conflicts=bluetooth.service`
  replaced by keeping bluetoothd off that controller (`AutoEnable=false`
  below leaves a controller unpowered; the user-channel bind then takes
  it from the management interface). Until then, check the pairing by
  hand after every boot: `bluetoothctl list` shows which address
  bluetoothd holds.

sloth's `--bt-monitor` reads every controller's monitor channel, so it
sees sloth-va's controller as well as the scan controller.

### 10.2 BlueZ settings

In `/etc/bluetooth/main.conf` (back it up first):

```
[General]
# The AdvertisementMonitor API sloth-va uses for a passive scan is
# marked experimental in BlueZ (org.bluez.AdvertisementMonitorManager1).
Experimental = true
# LE only: a dual-mode controller otherwise page-scans for BR/EDR,
# which sloth reports as BT_OWN_TRANSMIT scan_enable, standing.
ControllerMode = le

[Policy]
# Leave controllers off until a client powers one (sloth-va powers
# its own). Keeps bluetoothd from bringing up a second adapter meant
# for sloth-ble-scan.
AutoEnable = false
```

### 10.3 The owner's commands (reference host, hci0 = 00:00:5E:00:53:04)

```
make                                              # as yourself
sudo make install && sudo make install-service
sudo systemd-sysusers && sudo systemctl daemon-reload

# the secrets: both files, root 0600 (an empty victron.keys = GATT only)
sudo install -m 600 -o root -g root /dev/null /etc/sloth/victron.keys   # only if absent
sudoedit /etc/sloth/victron.keys                  # MAC KEY lines
sudoedit /etc/sloth/victron-va.conf               # SERIAL PIN [MAC]; the dongle needs its MAC
sudo /usr/local/sbin/sloth-va --check --config /etc/sloth/victron-va.conf \
     --keys /etc/sloth/victron.keys               # counts and bad line numbers, no secrets

# BlueZ
sudo cp -a /etc/bluetooth/main.conf /etc/bluetooth/main.conf.bak-$(date +%F)
sudoedit /etc/bluetooth/main.conf                 # §10.2
sudo systemctl disable --now sloth-ble-scan       # already done on 2026-11-15
sudo systemctl unmask bluetooth.service
sudo systemctl restart bluetooth
bluetoothctl list                                 # note the controller's address

echo 'SLOTH_VA_ADAPTER=00:00:5E:00:53:04' | sudo tee /etc/default/sloth-va
sudo systemctl enable --now sloth-va
journalctl -u sloth-va -f                         # "advertisement monitor active", sessions
tail -f /var/lib/sloth-va/victron.jsonl

# rotation: sloth-va opens the file for every record, so a plain
# rename rotation needs no signal, and sloth's reader follows the new file
sudo tee /etc/logrotate.d/sloth-va >/dev/null <<'EOF'
/var/lib/sloth-va/victron.jsonl {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    su sloth-va sloth-va
    create 0644 sloth-va sloth-va
}
EOF

# sloth reads the file (no unit change: ProtectSystem=strict leaves /var
# readable, and the directory is 0755, the file 0644)
sudo cp -a /etc/default/sloth /etc/default/sloth.bak-$(date +%F)-victron
sudoedit /etc/default/sloth            # SLOTH_ARGS += --victron /var/lib/sloth-va/victron.jsonl
sudo systemctl restart sloth-sensor
```

What to expect: within a minute, `readout` records for the two devices
in `victron.keys`; a `learn` session for each whose name BlueZ has not
seen; then a `gatt` record per configured device every five minutes —
`ok` with values if the device has the 65970000 service, else
`no_supported_service` and its service list. In sloth (with
`--bt-monitor`): `ble_scan_mode` `passive`, and `BT_OWN_TRANSMIT` WARN
`le_connect` on the controller, re-asserted by each session (ADR 0011
says why it is meant to fire). The first session with each device pairs;
the bond is kept in `/var/lib/bluetooth`.

### 10.4 Undoing it

```
sudo systemctl disable --now sloth-va
bluetoothctl devices Paired                       # then, per Victron device:
bluetoothctl remove 00:00:5e:00:53:01             # drops the bond
sudo cp -a /etc/bluetooth/main.conf.bak-YYYY-MM-DD /etc/bluetooth/main.conf
sudo systemctl stop bluetooth && sudo systemctl mask bluetooth.service
sudo systemctl enable --now sloth-ble-scan        # back to §7's passive scan on hci0
sudo cp -a /etc/default/sloth.bak-YYYY-MM-DD-victron /etc/default/sloth  # drop --victron
sudo systemctl restart sloth-sensor
sudo rm -f /etc/logrotate.d/sloth-va
sudo rm -rf /var/lib/sloth-va                     # readings and learned.map; no secret
```

The secret files are the owner's and stay. `/etc/default/sloth-va` and
the account may stay (`sudo userdel sloth-va` removes the account).
## 11. The RF daemon: `sloth-rf.service`

[ADR 0010](adr/0010-wifi-rf-daemons.md) makes the sensor two daemons.
`sloth-rf` reads what other programs on the host already decode
(readsb, Dire Wolf, rtl_433) and a GNSS receiver, and has its own
database and its own data socket; the Wi-Fi sensor, `sloth-wifi`
(`sloth-sensor.service` keeps its unit name), keeps the capture, the
monitor radio and BLE. This section is the packaging (#215): the
unit, its defaults file, its drop-in, and the tool that moves a host's
decoder flags across. The binary is #213's and slothweb's second source
is #214's. **Since the cutover (#216) the Wi-Fi sensor refuses the
decoder flags** (exit 2, one line naming the flag, `sloth-rf` and
`sloth-migrate-rf`), so a host whose `/etc/default/sloth` has one
migrates at the upgrade, in the same sitting, before the sensor is
restarted: §11.4.

`make install` places `/usr/local/bin/sloth-rf` when the tree has built
one, and `sloth-migrate-rf` in `/usr/local/sbin`. `make install-service`
installs the unit where that binary is installed (so `make install`
comes first) and, only where there is none, `/etc/default/sloth-rf`.
**The unit is never enabled by make**, but enabling is not the only
thing that starts it: `slothweb.service` `Wants=` it (§6), so on a host
that runs slothweb, sloth-rf starts whenever slothweb does, reading
whatever `/etc/default/sloth-rf` names (nothing, as shipped).
`systemctl mask sloth-rf` keeps it off. Neither daemon needs the other:
a host with only SDRs, or only a GPS, enables `sloth-rf.service` alone.

**It trims itself to the host at start (2026-11-18).** One
`/etc/default/sloth-rf` can name all three decoders on every host:
sloth-rf reads `idVendor` / `idProduct` under `/sys/bus/usb/devices`
once at startup, and with no known SDR there it does not start a file
`--adsb`, `--aprs`, `--rtl433` or `--vdl2`. The journal says so, one line each
(`sloth-rf: --rtl433 /var/lib/rtl_433/events.jsonl not started: no SDR
on USB at startup …`), and their `source_status` rows read
`not_installed` ("no SDR attached" on slothweb's health page), never
down, so `SENSOR_SOURCE_DOWN` stays quiet. A GPS-only host such as
sensor A keeps `--gps`; `--adsb sbs://` / `beast://` and `--victron` are
never trimmed. **A decoder file written recently is kept anyway**
(owner, 2026-11-18): Dire Wolf on a sound-card TNC, readsb net-only
writing `aircraft.json` from another machine's receiver, or rtl_433 fed
by `rtl_tcp` / SoapyRemote need no SDR on this host's USB, and the
file's mtime shows them where the USB list cannot. sloth-rf `stat()`s
each trim candidate (nothing opened) and keeps it when it was written
within 10 minutes (`--adsb`: readsb rewrites `aircraft.json` about
every second while it runs) or 24 hours (`--aprs`, `--rtl433`, `--vdl2`: written
only on a decode, and a quiet channel can be silent all night), or when
its mtime is ahead of the clock; the journal says `… kept: no SDR on
USB but its file was written N s ago (another feed writes it; …)`. A
missing file, or one older than its window, is trimmed. A file
`stat()` cannot check for another reason (`EACCES`: a directory the
`sloth` account cannot search, or a `/home` path under
`ProtectHome=true`) is kept too, with `… could not be checked
(Permission denied); its reader reports it`: its source row then says
down with the real cause, where a trim would have called it "no SDR".
A host whose
SDR was unplugged less than a window ago keeps that input once and its
row goes stale, as before the trim. When the trim leaves nothing to read, sloth-rf logs why
and runs on idle, as with an empty `SLOTH_RF_ARGS`, so slothweb still
reads its socket and shows the rows `no SDR attached` rather than an rf
socket stuck retrying. **Startup only**:
after plugging an SDR in, `systemctl restart sloth-rf`. A host whose
SDR's USB ID sloth does not know adds `--no-sdr-trim`
([[cli-reference]] § sloth-rf). The sandbox does not get in the way:
`PrivateDevices=` replaces `/dev` only, and `ProtectKernelTunables=`
and `ProtectSystem=strict` leave `/sys` readable (checked 2026-11-18
with a transient unit carrying those keys: `/sys/bus/usb/devices` listed
and its `idVendor` read, under a private `/dev`); the receiver
inventory has read the same files under this unit since #215.

### 11.1 The unit, key by key

The full file is `packaging/systemd/sloth-rf.service`. It is the
sensor's unit (§3) with everything capture needs taken out; every key
below is asserted by `tests/test_unit_file.c`.

```ini
User=sloth
Group=sloth
Environment=SLOTH_RF_ARGS=
EnvironmentFile=-/etc/default/sloth-rf
StateDirectory=sloth-rf             # /var/lib/sloth-rf, 0700
RuntimeDirectory=sloth-rf           # /run/sloth-rf, 0750
WorkingDirectory=/var/lib/sloth-rf
ExecStart=/usr/local/bin/sloth-rf \
    --db /var/lib/sloth-rf/sloth-rf.db \
    --data-socket unix:/run/sloth-rf/sloth-rf.sock \
    $SLOTH_RF_ARGS
CapabilityBoundingSet=
AmbientCapabilities=
ReadOnlyPaths=-/run/readsb -/var/lib/direwolf -/var/lib/rtl_433 -/var/lib/sloth-va -/var/lib/dumpvdl2
RestrictAddressFamilies=AF_UNIX
Restart=on-failure
```

| Key | Why |
|---|---|
| `User=sloth`, `Group=sloth` | The same account as the Wi-Fi sensor and slothweb, not one of its own: slothweb runs as `sloth` and reads this daemon's `0600` socket and `0700` state directory exactly as it reads the sensor's (§6). The shared uid's cost is the one §6 states, and slothweb's signal syscalls are denied there. |
| `RuntimeDirectory=sloth-rf`, `StateDirectory=sloth-rf` | Its own, never the sensor's `sloth`. systemd removes a unit's runtime directory when the unit stops; two units naming `/run/sloth` would have a stop of either one delete the other's socket. Each key is given once, and the test fails if `sloth` appears on either. |
| no `After=`, `BindsTo=`, `Wants=`, `Requires=` | Nothing in `[Unit]` but the start limit. It is bound to no network device (it has no radio: unplugging the monitor adapter must not stop the SDR records) and names no other sloth unit. The decoders it reads are other people's units with names that differ by host; a reader whose file or socket is not there yet reports its source down and keeps looking, so an ordering would only be a guess. A site that wants one adds `After=` in a drop-in. |
| no `ExecStartPre=` | There is no radio to prepare; `sloth-monitor-up` is the Wi-Fi sensor's. Nothing in this unit runs as root. |
| `ExecStart=/usr/local/bin/sloth-rf --db … --data-socket unix:… $SLOTH_RF_ARGS` | The two paths are fixed because the sandbox admits no others. A `unix:` socket for the same reason as the sensor's (§3.2): `SO_PEERCRED` is the authentication, and a `tcp:` one would need an IP family. The inputs (`--adsb`, `--aprs`, `--rtl433`, `--gps`, `--location`) are the site's and live in `/etc/default/sloth-rf`; the test fails if one appears in the unit. |
| `CapabilityBoundingSet=`, `AmbientCapabilities=` (empty) | No capability at all. `CAP_NET_RAW` is for the `AF_PACKET` handle and `CAP_NET_ADMIN` for `--hop`'s retunes (§3.3), and this daemon has neither. Present and empty, because an absent bounding set is the full set. |
| `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp`, `PrivateDevices=true`, `ProtectKernel*`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible` | As for the sensor (§3.4). `PrivateDevices=true` costs nothing here: the SDRs belong to the decoders, not to sloth-rf. |
| `ReadOnlyPaths=-/run/readsb -/var/lib/direwolf -/var/lib/rtl_433 -/var/lib/sloth-va -/var/lib/dumpvdl2` | The conventional places the three decoders write, sloth-va's directory, and the directory this page uses for dumpvdl2's JSON file (`--vdl2`, #301; dumpvdl2 itself has no default output path, so another place needs no key unless it is under `/home`). Under `strict` they are read-only already; the key says so, so a later `ReadWritePaths=` cannot widen them by accident. The `-` on each: a host without that decoder has no such directory, and without the `-` the start fails `226/NAMESPACE` instead of the reader reporting its source down. A decoder that writes elsewhere needs no key unless the place is under `/home` (relax `ProtectHome=` in a drop-in). This grants the mount, not the permission: §11.2. |
| `RestrictAddressFamilies=AF_UNIX` | The data socket and nothing else: no packet socket, no netlink, no IP. `AF_INET` / `AF_INET6` come only from the opt-in drop-in (§11.3), so a daemon that only tails files cannot open an IP socket. |
| `SystemCallFilter=@system-service`, `~@privileged @resources`, `capset` | As for the sensor (§3.5). `capset` is given back after the deny because sloth's privilege drop (`src/privdrop.c`) ends in a `capset` to the set it keeps and fails the start closed when that is refused; with both capability sets empty the call has nothing to keep and nothing to gain. This assumes sloth-rf uses the same drop (#213 says "privilege drop"); if it turns out not to call `capset`, the line can go. |
| `MemoryMax=512M`, `MemoryHigh=384M`, `TasksMax=16` | A reader thread per source and the socket's; no capture rings. |
| `Restart=on-failure` | Not `always`: there is no device whose return has to restart it, a clean exit is the operator's, and a bad `SLOTH_RF_ARGS` stops and says why in the journal instead of looping (`StartLimitBurst=5` in 300 s bounds a crash loop). |
| `WantedBy=multi-user.target` | Started at boot once enabled; not by the radio's device unit, as the sensor also is. |

`systemd-analyze security` scores it 1.1 (the sensor's unit: 2.2),
measured offline (`systemd-analyze security --offline=true`) on systemd 262 on 2026-11-15.

### 11.2 Reading files another service owns

`ReadOnlyPaths=` makes a directory visible; whether the `sloth` user may
read a file in it is the file's mode and group, and that is a decision
for the host, not for the shipped unit.

- readsb's `aircraft.json` is commonly `0644` in a `0755` directory
  (the reference host's, checked 2026-11-08): nothing to do.
- A log another service writes `0640` to its own group needs `sloth` in
  that group. Either `sudo usermod -aG GROUP sloth` (systemd reads the
  account's groups at each start), or, kept beside the unit:

  ```ini
  # systemctl edit sloth-rf.service
  [Service]
  SupplementaryGroups=GROUP
  ```

- Or the decoder's own unit is told to write group- or world-readable
  (`UMask=0027` or `0022` in its drop-in).

Check with `sudo -u sloth head -c1 FILE`. What the unit does not do,
and what should not be added to make a read work: a capability
(`CAP_DAC_READ_SEARCH` reads every file on the host), `User=root`, or a
writable path. The shipped unit sets no `SupplementaryGroups=` at all,
because a group that does not exist on a host fails the start.

### 11.3 The `gps.conf` drop-in: gpsd, SBS / Beast, or a serial receiver

`make install-service` places the drop-in at
`/usr/local/share/sloth/sloth-rf-gps.conf`, inert: every directive is
commented. It has two blocks, and the operator uncomments one, **its
`[Service]` line included** (§7.2 has what the one-line mistake looks
like).

**gpsd, and a decoder's TCP output.** `--gps gpsd://`, `--adsb sbs://`
and `--adsb beast://` open a loopback TCP socket, which the unit's
`AF_UNIX` does not allow:

```ini
[Service]
RestrictAddressFamilies=AF_INET AF_INET6
```

**A serial receiver read directly** (`--gps /dev/ttyACM0`), only where
sloth-rf is the receiver's one reader: a host without the Wi-Fi sensor,
or one whose sensor runs without `--gps`. Both daemons read GNSS
(ADR 0010) and a serial device opens once, so a host where both want it
uses gpsd and the block above.

```ini
[Service]
PrivateDevices=false
DevicePolicy=closed
DeviceAllow=/dev/ttyACM0 r
SupplementaryGroups=dialout
```

To enable either:

```sh
sudo install -D -m 644 /usr/local/share/sloth/sloth-rf-gps.conf \
    /etc/systemd/system/sloth-rf.service.d/gps.conf
sudoedit /etc/systemd/system/sloth-rf.service.d/gps.conf   # uncomment ONE block, its [Service] line included
sudo systemctl daemon-reload && sudo systemctl restart sloth-rf
systemctl show sloth-rf -p RestrictAddressFamilies --value   # gpsd variant: AF_INET listed
```

### 11.4 Moving the RF decoders to sloth-rf

For a host whose `/etc/default/sloth` carries `--adsb`, `--aprs`,
`--aprs-freq`, `--aprs-silent-hours`, `--rtl433`, `--victron` or
`--vdl2` (never the one binary's; moved all the same, since `sloth-wifi`
refuses it with the line that names this tool).
`sloth-migrate-rf` edits the two defaults files and nothing else; it
never starts, stops or restarts a service, and prints the commands
instead.

**This is not optional after the cutover (#216).** `sloth-wifi`
refuses each of those seven flags: with one still in `SLOTH_ARGS`,
`sloth-sensor.service` exits 2 at start and stays down, and the
journal has one line for it:

```
sloth-wifi: --adsb is sloth-rf's flag since the split (JSONL 2.0.0): this daemon reads no SDR decoder. Run 'sloth-migrate-rf --apply' to move it from /etc/default/sloth to /etc/default/sloth-rf, then start sloth-rf (docs/wiki/deployment.md section 11.4)
```

(For `--vdl2`, which the one binary never took, the line reads `and was
never this daemon's` in place of `since the split (JSONL 2.0.0)`.)

The order that never leaves the sensor down: install (step 1 below,
whose `install-service` warns when the file still has a decoder flag),
migrate (steps 2 and 3), and only then restart the sensor (step 5). A
sensor that is already running keeps running on the old binary until
it is restarted, so nothing is lost by doing the steps in order; a
sensor restarted between step 1 and step 3 fails to start until step 3
is done and it is started again. A host with no decoder flag **and no
`--gps`** in `/etc/default/sloth` has nothing to migrate and just
installs and restarts.

**A host with `--gps` and no decoder flag still has something to
copy.** `--gps` and `--location` are not among the six: both daemons
take them, and sloth-wifi starts with them as before. But what the
receiver *produces* was divided at the cutover: sloth-wifi keeps the
position stamp, `device_positions`, `sensor_positions` and the
receiver's health, and the `GNSS_JAMMING`, `GNSS_SPOOF_SUSPECT`,
`GNSS_TIME_JUMP` and `GNSS_POSITION_JUMP` alerts, the `gnss_fix` /
`gnss_sky` / `gnss_sat` records and the `gnss_fixes` /
`gnss_sightings` tables are sloth-rf's alone. A sensor with `--gps`
beside a sloth-rf with none therefore stops raising and recording
those, and nothing fails: slothweb's GNSS tab keeps its header (from
sloth-wifi's health) and its fix history, sky and satellite table stay
empty. `make install-service` prints a `NOTE` when
`/etc/default/sloth` has `--gps` on an uncommented line and
`/etc/default/sloth-rf` has none (held by
sloth-mesh's `tests/deploy/test_install.sh`). The fix is the same tool:
`sloth-migrate-rf` copies `--gps`, `--gps-allow-remote`, `--gps-baud`
and `--location` to `SLOTH_RF_ARGS` whether or not there is a decoder
flag to move; then `systemctl enable --now sloth-rf`. The receiver has
to be on gpsd for that (a serial device opens once; below).

**History recorded before the cutover stays in `sloth.db` and is not
shown on the RF pages.** Nothing is deleted or moved: the
`adsb_aircraft` / `adsb_sightings`, `aprs_stations` / `aprs_packets`,
`victron_devices` / `victron_readings` and `gnss_fixes` /
`gnss_sightings` rows the single binary wrote stay in
`/var/lib/sloth/sloth.db` and age out under the ordinary retention.
But slothweb reads those tables from one database, and with `--rf-db`
(which the shipped `slothweb.service` always passes) that is
`/var/lib/sloth-rf/sloth-rf.db`. So after the upgrade the ADS-B, APRS,
Victron and GNSS history, tracks and "seen" tables start empty and
show only what sloth-rf has recorded since it first ran; the older
rows are reachable with `sqlite3 -readonly /var/lib/sloth/sloth.db`
until they age out. `sloth-migrate-rf` moves flags, not rows, and no
tool copies them.

What it does to `SLOTH_ARGS`:

| Flags | What happens | Why |
|---|---|---|
| `--adsb`, `--aprs`, `--aprs-freq`, `--aprs-silent-hours`, `--rtl433`, `--victron`, `--vdl2` | **moved** to `SLOTH_RF_ARGS` in `/etc/default/sloth-rf`, value included, as `--flag value` or `--flag=value`, whichever the file has | the decoders are sloth-rf's (ADR 0010) |
| `--gps`, `--gps-allow-remote`, `--gps-baud`, `--location` | **copied**: they stay in `SLOTH_ARGS` and are added to `SLOTH_RF_ARGS` | both daemons read GNSS (owner ruling 2026-11-15): the sensor for location stamps, sloth-rf for the GNSS records and the APRS region check |
| everything else | stays where it is | not this tool's; flags `/etc/default/sloth-rf` already has are kept too |

Its rules, each held by `tests/deploy/test_migrate_rf.sh`:

- **Dry run by default.** Without `--apply` it prints the before and
  after of both files and writes nothing.
- **Backups first.** `--apply` copies each file that exists to
  `<file>.bak.<YYYYMMDD-HHMMSS>` beside it, and never overwrites a
  backup.
- **Both files or neither.** Each is written to a temporary beside it
  and renamed over the original, sloth-rf's first (until the second
  rename the flags are in both files, which loses nothing). If anything
  fails, including the second rename, both files are left as they were
  and the temporaries and this run's backups are removed (exit 1).
- **Idempotent.** A second run finds nothing to do, says so, and writes
  nothing, not even a backup.
- **A serial GPS is refused**, in the dry run too: any `--gps` value
  that starts with `/`, since sloth reads every such value as a device
  (`src/gps.c`), under `/dev` or not. After the split both daemons read
  GNSS and a serial device opens once. The fix is gpsd: it holds the
  receiver and serves both. Change
  the sensor's `SLOTH_ARGS` to `--gps gpsd://127.0.0.1:2947` first
  (dropping `--gps-baud`, and swapping the serial block of the sensor's
  `gps.conf` for its gpsd block, §7.2), then run the tool again. §7.3
  has gpsd set up on the reference host. **Where `SLOTH_ARGS` also has
  a decoder flag, do not restart the sensor to confirm the fix in
  between**: since the cutover sloth-wifi refuses the decoder flag and
  would not start, and the tool that moves the flag is the one that is
  waiting. Check gpsd itself (`gpspipe -w -n 5` shows TPV objects with
  `"mode":3`), run the tool with `--apply`, restart as it prints, and
  confirm the sensor's fix then. A sensor that is still running on the
  old binary keeps its serial receiver until that restart, so gpsd can
  only take the device once the sensor has let it go: stop the sensor,
  start gpsd, `--apply`, start the sensor. That is the one case in
  which the sensor is down for the length of the migration. A host with
  `--gps /dev/...` and no decoder flag can restart the sensor on gpsd
  and confirm the fix before running the tool, as before.
- **A different `/etc/default/sloth-rf` is refused** unless `--force`:
  one that already has one of these flags with another value, or a
  decoder flag `/etc/default/sloth` does not have while it has others
  to move. `--force` merges; where both files name a flag,
  `/etc/default/sloth`'s value wins, and what only sloth-rf's file has
  is kept.
- **Refused under `--apply`:** no `/usr/local/bin/sloth-rf` or no
  `sloth-rf.service`. Moving the flags to a daemon that is not there
  would stop the decoders' records at the sensor's next restart. The
  dry run says it would refuse.
- **Refused, because it cannot be split the way systemd splits it:**
  quoting or a backslash inside the value (one pair of quotes around
  the whole value is kept), a flag given twice, a flag with no value,
  two `SLOTH_ARGS=` lines. `SLOTH_ARGS = …`, with blanks before the
  `=`, is read as systemd reads it (the line is live) and written back
  without them.
- **A symbolic link is refused**, for either file. The rename would put
  a regular file where the link was and leave the file it points to
  (in a config-managed tree, say) with the old flags, to return at the
  next sync. Name that file to the tool instead:
  `sudo env DEFAULTS=/path/to/the/file sloth-migrate-rf` (`RF_DEFAULTS=`
  for sloth-rf's).

Exit status: 0 migrated, already migrated, nothing to migrate or a dry
run; 1 failed, both files as they were; 2 refused, nothing changed.

The steps, in one sitting. `slothweb.service` as shipped passes
`--rf-socket`, and with it slothweb takes the ADS-B, APRS, rtl_433,
Victron and GNSS pages from sloth-rf alone (#214): between installing
the new units and step 5 those pages have no source, so do not stop
halfway. Do not restart `sloth-sensor` before step 3 (above).

```sh
# 1. Build as yourself, install as root, in this order: install-service
#    installs sloth-rf.service only beside the binary install placed,
#    and refuses a slothweb.service the installed slothweb cannot run.
#    It replaces the units and leaves the /etc/default files that exist
#    as they are. /usr/local/bin/sloth becomes a symlink to the new
#    /usr/local/bin/sloth-wifi; a sensor already running is not touched.
#    If install-service ends with "WARNING: /etc/default/sloth still
#    passes an SDR decoder flag", steps 2 and 3 are for this host.
#    slothweb updates from sloth-mesh (make && sudo make install &&
#    sudo make install-service there, #235).
make
sudo make install && sudo make install-service
sudo systemd-sysusers          # the sloth account, if this host is new

# 2. Dry run. Read the before and after of both files.
sudo sloth-migrate-rf

# 3. Write them. Note the backup names it prints.
sudo sloth-migrate-rf --apply

# 4. Only for --gps gpsd://, --adsb sbs:// or --adsb beast:// (the tool
#    says when): the AF_INET block of the drop-in, §11.3.
sudo install -D -m 644 /usr/local/share/sloth/sloth-rf-gps.conf \
    /etc/systemd/system/sloth-rf.service.d/gps.conf
sudoedit /etc/systemd/system/sloth-rf.service.d/gps.conf

# 5. The commands the tool printed.
sudo systemctl daemon-reload
sudo systemctl enable --now sloth-rf.service
sudo systemctl restart sloth-sensor.service
sudo systemctl restart slothweb.service

# 6. Check.
systemctl is-active sloth-rf sloth-sensor slothweb
journalctl -u sloth-rf -n 30          # each source it opened, or why not
sudo -u sloth test -r /var/lib/sloth-rf/sloth-rf.db && echo db-readable
```

If a source reads as down in the journal, §11.2 (the file's group) and
§11.3 (the address family) are the two usual reasons.

Undoing it: copy each backup back over its file (where
`/etc/default/sloth-rf` had no backup, empty its `SLOTH_RF_ARGS=`),
`sudo systemctl disable --now sloth-rf.service`, and restart
`sloth-sensor` and `slothweb` (which starts sloth-rf again through
`Wants=`, with nothing to read; `sudo systemctl mask sloth-rf` if it is
to stay down). **Since the cutover (#216) that undo is only for the
defaults files of a host that also goes back to a pre-cutover build**:
`sloth-wifi` refuses the decoder flags, so a restored
`/etc/default/sloth` that has one stops the sensor from starting.
There is no configuration of this build in which the Wi-Fi daemon
reads the decoders. To run without sloth-rf on this build, leave the
flags out of `/etc/default/sloth` and mask sloth-rf; slothweb's unit
still passes `--rf-socket`, so the RF tabs then read as a daemon with
no decoder (`ADS-B: no decoder`, `no decoder: the sensor has not
reported --rtl433 on this connection`), not as "not configured": that
wording is only for a slothweb started without `--rf-socket`. That
sloth-rf's socket is not connected is on the health view (the
sloth-rf row under the two daemons) and nowhere on the RF tabs.

## 12. One host, three packages (#236)

Stage 5 of #184. A host may carry three packages, each from its own
repository, each installed with that repository's `make install` (and
`make install-service` for the two that have it), each honouring
`DESTDIR` and `PREFIX`:

| Package | Repository | Installs | Unit | Account |
|---|---|---|---|---|
| sloth, the sensor | `SpaceTrucker2196/sloth` (public) | `sloth-wifi` (and `sloth` beside it), `sloth-rf`, the helpers, the research corpus | `sloth-sensor.service`, `sloth-rf.service` and the helpers' units (§3, §7, §9 to §11) | `sloth`, `sloth.conf` |
| slothweb, the dashboard | `SpaceTrucker2196/sloth-mesh` (private) | `slothweb` | `slothweb.service` (§6) | `sloth`, `slothweb.conf` |
| sloth-comintd, the pack server | `SpaceTrucker2196/sloth-comint` (private) | `sloth-comintd`; its `comint.db` and pack tar are placed by hand under `/var/lib/sloth-comint` (its README, "Install") | `sloth-comintd.service` | `sloth`, `sloth-comint.conf` |

- **One account.** The three `sysusers.d` fragments carry this tree's
  line byte for byte (`u sloth - "sloth passive sensor" /var/lib/sloth
  /usr/sbin/nologin`): whichever package `systemd-sysusers` meets first
  creates the account, the same account, and the others' lines are
  no-ops. A host with only the dashboard or only comint still has the
  user its unit runs as. A fragment cannot depend on another, which is
  why each carries the line rather than naming this one.
- **No unit requires another.** `slothweb.service` orders `After=` and
  `Wants=` the sensor and sloth-rf; `sloth-comintd.service` orders
  against nothing. A stopped or absent sensor or comint never stops the
  dashboard (ADR 0005).
- **Each runs alone.** The sensor is exactly the CLI, TUI, JSONL and
  `sloth.db` it always was. slothweb with no sensor keeps retrying its
  socket (sensor state `unknown`; `not_observing` is the word for a
  sensor that reports no capture handle open) and browses whatever
  `sloth.db` it is given, a copy included. sloth-comintd serves
  `/v1/health` and `/v1/pack` to any loopback client. slothweb without
  sloth-comintd, or without `--comintd`, answers OUI lookups from its
  compiled snapshot (`/api/health`: `"intel_source":"snapshot"`); with
  `--comintd http://127.0.0.1:8780` in `/etc/default/slothweb` and the
  daemon answering, it asks that first (`"intel_source":"comintd"`, the
  pack's version and hash under `comintd.pack`). That client is
  loopback only and bounded (150 ms an exchange, answers cached, 30 s
  before a failed daemon is asked again): sloth-mesh's README,
  "sloth-comintd".
- **The test.** `tests/deploy/test_three_repos.sh SLOTH MESH COMINT`
  clones the three checkouts at their HEADs, builds this tree's
  contract and sloth-mesh against it, installs all three, runs
  `systemd-analyze verify` over every installed unit, `systemd-sysusers`
  over the fragments (exactly one `sloth` user and group), and the five
  modes above with the binaries started directly on loopback and unix
  sockets. CI's `three-repos` job runs it in a `debian:trixie` container
  as root, into `/` (`THREE_REPOS_SYSTEM=1`); anywhere else it installs
  into a scratch `DESTDIR` and skips, saying so, what needs privilege.

### 12.1 Migrating an existing host

A host installed before #235 has slothweb from this tree; one installed
since has it from sloth-mesh. Either way **nothing is renamed**: the
binary is `/usr/local/bin/slothweb`, the unit `slothweb.service`, its
store `/var/lib/slothweb/slothweb.db` and its defaults
`/etc/default/slothweb` (a rename is not ruled). The sensor's unit is
`sloth-sensor.service` and `/usr/local/bin/sloth` stays a symlink to
`sloth-wifi` (§3, #216). What changes is only where each piece comes
from:

1. **The sensor**, from this tree as before: `make`, `sudo make install
   && sudo make install-service`. Nothing about slothweb is installed
   here any more.
2. **The dashboard**, from a sloth-mesh checkout: `make`, `sudo make
   install && sudo make install-service`. That replaces the binary and
   the unit (the unit is the shipped artefact; a site's changes belong
   in a drop-in), adds `/usr/lib/sysusers.d/slothweb.conf` (the same
   account line as `sloth.conf`, so `systemd-sysusers` changes nothing
   on a host that has the account), and leaves `/etc/default/slothweb`
   and `slothweb.db` as they are. `sudo systemd-sysusers && sudo
   systemctl daemon-reload && sudo systemctl restart slothweb`.
   `sloth-migrate-sensor --with-slothweb` reads the unit from the
   checkout `SLOTH_MESH_SRC` names (§4.3).
3. **sloth-comintd**, optional, from a sloth-comint checkout, only
   with the owner's word on a live host (#236 leaves sensor A and
   sensor B as they are): `make && make db`, `sudo make install`, the
   database and pack into `/var/lib/sloth-comint` (its README,
   "Install"), `sudo systemd-sysusers && sudo systemctl enable --now
   sloth-comintd`. Then, to have the dashboard ask it, add `--comintd
   http://127.0.0.1:8780` to `SLOTHWEB_ARGS` in `/etc/default/slothweb`
   and restart slothweb; `/api/health` says `"intel_source":"comintd"`
   once it has answered. Without this step the dashboard is exactly
   what it was.

One deploy at a time on a live host (`agents/AGENTS.md`); the script in
§12 is run on a clean image first.

## Related pages

- [[architecture-rf-split]], [ADR 0010](adr/0010-wifi-rf-daemons.md) — §11: why the sensor is two daemons, and what each one owns
- [[adsb]], [[aprs]], [[rtl433]], [[victron]], [[gnss]] — what `sloth-rf` reads through the flags in `/etc/default/sloth-rf`
- [[jsonl-schema]] § 1.x to 2.0.0 — what left the Wi-Fi daemon's stream at the cutover, and where it is now
- [[sdr-sweep]] — §9: what `sloth-sdrsweep` does and why it is consistent with MISSION §2
- [[victron]] — §11: what `sloth-va` reads and sends; [ADR 0011](adr/0011-sloth-va-transmits.md) for why it may transmit
- [[data-socket-exposure]] — the `unix:` trust boundary the unit relies on
- [[monitor-mode]] — what `sloth-monitor-up` prepares and why sloth never does
- [[ble]] — what `--bt-monitor` decodes, and why `sloth-ble-scan` is consistent with MISSION §2
- [[sqlite-schema]], [[retention]] — the `--db` artefact under `/var/lib/sloth`
- [[pcap-export]] — the `--pcap-dir` contents
- [[posture-report]] — what `SIGTERM` writes before exit
- [[inventory]] — why `--my-ssid`/`--my-bssid` are configuration
- [[cli-reference]] — every flag in the `ExecStart`
- [[location]] — `--location`, `--gps` and what §7.2's drop-in opens
- [[slothweb]], sloth-mesh's `README.md` — the web UI `slothweb.service` runs, and the sloth.db freshness its DB-backed views show (#168)
- [[architecture-split]] §3.7 — §12: Stage 5 of #184, the three packages on one host
