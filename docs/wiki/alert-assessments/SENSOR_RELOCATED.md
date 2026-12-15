---
type: SENSOR_RELOCATED
technique: ""
rule_file: src/alerts/rules_sensor.c:239 rule_sensor_relocated()
count_semantics: one fire() per epoch the move detector opened - the rule reads db_site_moved(), which answers once per epoch; key `relocated:<sites.id>`. The engine's quiet period closes it.
severity_assessment: agree - LOW: a fact about the sensor, not a finding about the site. It says the baselines and the "new since last visit" answers of the old site no longer apply.
false_positive_risk: low for the move (two GNSS fixes more than site.move_m apart); a receiver that reports a wrong first fix (cold start, multipath, spoofing) would open a wrong epoch, which the operator can see and correct with --site-epoch.
noise_verdict: not measured - written 2026-12-14 with the rule; at most once a session per daemon by construction.
prevalence: not an adversary technique - the sensor was moved between sessions (a car, a carried kit, a sensor taken to another site).
tuning: site.move_m (--site-move-km, default 1 km, 0 off)
researched: 2026-12-14
---
## What the rule checks

The detector is in `src/db.c` (sloth#256 step 2; owner rulings of 2026-11-28 and 2026-12-14). With `--gps` and `--db`, `db_session_begin()` reads the last `sensor_positions` row the file has from before the session. `write_positions()` passes the session's first sensor position to `site_move_judge()`, which judges it once: when the two lie more than `site.move_m` apart (`gps_distance_m()`), a move is pending. After the tick commits, `db_site_move_flush()` opens a site epoch from the session's start, `how` `move`, with the new position, in one `BEGIN IMMEDIATE` transaction that places the sessions, alerts, incidents and devices by time (the same step `--site-epoch` runs). `rule_sensor_relocated()` then reads `db_site_moved()` once and fires.

Each daemon does this in its own file with its own receiver: `sloth-wifi` in its `--db`, `sloth-rf` in its own. Neither file is read by the other daemon (owner ruling 2026-12-14, "each daemon, own file").

## The attack

None. An own-operational-state kind (`tests/test_research_corpus.c :: test_own_state_kinds_are_named`), empty technique.

## Evidence that proves it

- the alert detail: the distance in km, the threshold and the new epoch's id; never a position (owner ruling 2026-11-28: `sites.lat` / `sites.lon` are personal);
- the `sites` row (`how` `move`) and the `sensor_positions` rows on both sides of the session start, in the file.

## Benign causes

Every firing is benign by the rule's own terms: the sensor was moved. A bad first fix after a cold start is the one wrong cause.

## Assessment

**Severity.** LOW. It tells the operator that a new baseline starts.

**Sufficient to act on?** Yes: name the new epoch with `--site-label`, or correct it with `--site-epoch` when the fix was wrong.

## Bibliography

1. src/db.c - `site_move_judge()`, `db_site_move_flush()`, `site_epoch_tx()` (accessed 2026-12-14)
2. docs/wiki/sqlite-schema.md - Site epochs (accessed 2026-12-14)

## Verification notes

Written 2026-12-14 with the rule; verified against the working tree only. The tests are in `tests/test_db.c` (the move opens an epoch, a short move or no earlier position opens none, `site.move_m` 0 turns it off, judged once) and `tests/test_sensor_rules.c`.
