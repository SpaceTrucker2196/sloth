#ifndef SLOTH_VDL2_H
#define SLOTH_VDL2_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "sloth.h"

/* ── VDL Mode 2 (VHF Data Link): --vdl2 (#301, 2026-12-31) ────────
 *
 * sloth tails the JSON a local, already-running dumpvdl2 writes
 * (`--output decoded:json:file:path=...`, one JSON object per decoded
 * AVLC frame) and turns each line into a typed frame (vdl2_msg_t,
 * include/sloth.h) and a per-address station row. It never opens,
 * tunes or runs the SDR, and uses no network: the source is a file
 * path. Receive-only, as the decoder is — MISSION.md §2 is unaffected
 * for the same reason --aprs and --rtl433 are.
 *
 *   --vdl2 /var/lib/dumpvdl2/vdl2.jsonl
 *   --vdl2 file:///var/lib/dumpvdl2/vdl2.jsonl
 *
 * This file is the pure half - the line parser, the spec parser, and
 * the table the reader (src/capture/vdl2_reader.c) feeds and the poll
 * copies out. Nothing here does I/O.
 *
 * Sources, and they are the only two this parser is allowed to claim a
 * field from (szpajder/dumpvdl2):
 *
 *   - src/fmtr-json.c's la_vdl2_format_json(): the "vdl2" object's own
 *     fields - "app" (always present, the decoder's name and version;
 *     skipped), "station" (the receive site's own label, when set;
 *     skipped - neither names a transmitter), "t" ("sec" / "usec",
 *     the burst's own timestamp - NOT used as the row's clock: see
 *     below), "freq" (Hz), "hdr_bits_fixed" (skipped - a per-burst FEC
 *     stat this slice does not store), "burst_len_octets",
 *     "octets_corrected_by_fec", "idx", "sig_level" / "noise_level"
 *     (dBFS) and "freq_skew" (ppm).
 *   - src/avlc.c's avlc_format_json(): the nested "avlc" object -
 *     "src" / "dst", each an object with a 6-hex-digit "addr" string
 *     and a "type" string (addrtype_descr[]); "src" alone also carries
 *     "status" ("Airborne" / "On ground"); "cr" ("Command" /
 *     "Response"); "frame_type" (a one-character string, 'S', 'U' or
 *     'I'); "cmd" (S and U frames only: S_cmd[], U_cmd[], or a hex
 *     placeholder); "pf" / "rseq" / "sseq" / "poll" (S/I housekeeping
 *     bits; skipped). Anything nested deeper than "avlc" itself - a
 *     chained ACARS, CPDLC, X.25 or XID protocol node for an I frame -
 *     is stepped over by depth as an unknown value, never parsed: #301
 *     slice 1 is the AVLC layer only.
 *
 * first_seen / last_seen on a station row are the HOST's clock at the
 * read, never the decoder's "t": output_file-style decoders' own clocks
 * are not cross-checked here (as rtl433.h's "time" field is not), and a
 * burst timestamp is kept on the per-line message only.
 *
 * Every line is hostile: anyone with a VHF transmitter on
 * 136.650-136.975 MHz chooses what the decoder writes, including a
 * "cmd" placeholder string and the address "type" text. A row is a
 * hypothesis about a radio - an AVLC address, aircraft or ground
 * station - never an identification of a person or a specific airframe
 * (#94's rule, which applies here for the same reason the rtl_433 and
 * ADS-B parsers cite it).
 *
 * An OPTIONAL value that is present but out of range leaves its field
 * absent and is counted in bad_values; it is never clamped, and it does
 * not refuse the line, because the key and every other field on that
 * line are still a real observation. Only the line's own structure and
 * a missing src/dst address refuse it: see vdl2_reject_t. */

#define VDL2_POLL_MS     1000   /* the reader checks the file this often */
#define VDL2_POLL_BYTES  (256u * 1024u)  /* read at most this much a poll */
/* A longer line is one bad line, skipped to its newline. dumpvdl2 can
 * attach optional aircraft/ground-station database fields (regnr,
 * typecode, opercode, manuf, model, owner, airport_code, location,
 * details) to src or dst ahead of the fields this parser stores; 2048
 * leaves room for those - each an unknown key, skipped and counted -
 * without admitting an unbounded ACARS/CPDLC payload chained under
 * "avlc" as a single line. */
#define VDL2_MAX_LINE    2048

/* ── One line ──────────────────────────────────────────────────── */

/* Parse one line (no newline; a trailing CR is ignored) into *out.
 * 1 a frame, 0 a line to skip (blank), -1 bad with the reason in *why
 * (a vdl2_reject_t; may be NULL).
 *
 * Bounds are wide sanity bounds, not spec limits: dumpvdl2's source
 * states field semantics, never ranges, so the job of the bound is to
 * refuse a value that cannot be a reading rather than to second-guess a
 * receiver. Locale-free: no strtod. */
int  vdl2_line_parse(const char *line, size_t n, vdl2_msg_t *out, int *why);

/* "oversize", "not_object", "malformed", "no_vdl2_key", "no_addr"; part
 * of the sensor_health contract (`vdl2_rej_<name>`). "" for anything
 * else. */
const char *vdl2_reject_name(int why);

/* ── The --vdl2 SPEC ───────────────────────────────────────────── */

/* An absolute path, or file:///absolute/path (file://HOST/ refused);
 * any other scheme or a relative path is refused. 0 with the path, -1
 * with a reason in err. The same contract as aprs_spec_parse() and
 * rtl433_spec_parse(). */
int  vdl2_spec_parse(const char *spec, char *path, size_t pathsz,
                     char *err, size_t errsz);

/* ── The table ─────────────────────────────────────────────────── *
 * One mutex: the reader feeds, the main thread polls. */

/* Declare the source and its label ("file:/var/lib/dumpvdl2/vdl2.jsonl");
 * the state is WAITING until the file is read. */
void vdl2_set_source(const char *label);

/* One complete line read at host `wall`: counted, parsed, and a frame
 * fed. Returns vdl2_line_parse()'s answer. */
int  vdl2_feed_line(const char *line, size_t n, time_t wall);

/* A parsed frame merged into ITS TWO stations (src and dst), each keyed
 * by `addr`. The table holds VDL2_MAX_STATIONS rows and drops the least
 * recently heard to make room (STAB_OLDEST, tallied as `vdl2`): the key
 * space belongs to whatever is transmitting, so a spray of invented
 * addresses must churn the table and never make sloth allocate. */
void vdl2_feed_msg(const vdl2_msg_t *m, time_t wall);

/* The reader's poll outcome. A good poll clears the error and the
 * missing flag; `missing` is the file not there (dumpvdl2 creates it on
 * its first decode), a state, not an error; a read error counts. */
void vdl2_note_read(time_t wall, uint64_t bytes, int rotated, int truncated);
void vdl2_note_missing(void);
void vdl2_note_read_error(const char *err);
/* An overlong line, skipped by the reader: one bad line, VDL2_REJ_OVERSIZE. */
void vdl2_note_bad_line(void);

/* Copy the health and the station table into s. PH_PLATFORM. Rows are
 * not retired by age - an address heard once and never again is a real
 * observation of the channel, and the only thing that removes a row is
 * the table filling. */
void vdl2_health_poll(sloth_state_t *s, time_t wall);

/* Back to nothing configured. Tests and a reconfigure. */
void vdl2_reset(void);

/* "none", "waiting", "live", "error". */
const char *vdl2_state_name(int state);

#endif /* SLOTH_VDL2_H */
