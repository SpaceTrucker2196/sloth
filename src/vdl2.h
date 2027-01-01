#ifndef SLOTH_VDL2_H
#define SLOTH_VDL2_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "sloth.h"

/* ── VDL Mode 2 stations: --vdl2 (#301 slice 1, 2026-12-31) ───────
 *
 * sloth tails the JSON file a local, already-running dumpvdl2 writes
 * (`--output decoded:json:file:path=FILE`) and turns each line into a
 * typed message (vdl2_msg_t, include/sloth.h) and a per-station row
 * keyed by the frame's source: its 24-bit address and address type. It
 * never opens, tunes or runs the SDR, and uses no network: the source
 * is a file path. Receive-only, as the decoder is — MISSION.md §2 is
 * unaffected for the same reason --rtl433 and --aprs are.
 *
 *   --vdl2 /var/lib/dumpvdl2/vdl2.jsonl
 *   --vdl2 file:///var/lib/dumpvdl2/vdl2.jsonl
 *
 * This file is the pure half - the line parser, the spec parser, and
 * the table the reader (src/capture/vdl2_reader.c) feeds and the poll
 * copies out. Nothing here does I/O.
 *
 * SOURCES. Every name this parser claims was read in dumpvdl2
 * (github.com/szpajder/dumpvdl2, commit 686e87f2294e) and, for the
 * writer underneath it, libacars (github.com/szpajder/libacars, commit
 * 88402846bd05). Nothing is claimed from a sample of output.
 *
 *   The line. libacars `libacars/libacars.c` la_proto_tree_format_json()
 *   opens one object and la_proto_node_format_json() writes each
 *   protocol node as `"<json_key>":{...}` with the NEXT node inside it,
 *   so a line is `{"vdl2":{ ..., "avlc":{ ..., <payload>:{...}}}}`.
 *   dumpvdl2 `src/fmtr-json.c` fmtr_json_format_decoded_msg() puts the
 *   metadata node (json_key "vdl2") first; `src/avlc.c`
 *   proto_DEF_avlc_frame has json_key "avlc".
 *
 *   `vdl2` members, `src/fmtr-json.c` la_vdl2_format_json():
 *     app {name, ver}            object, the decoder itself. NOT STORED.
 *     station                    string, only with --station-id: the
 *                                receiving site's name. NOT STORED.
 *     t {sec, usec}              object, the burst's time. NOT STORED.
 *     freq                       int64, the channel in Hz (uint32_t
 *                                freq, `src/output-common.h`
 *                                vdl2_msg_metadata).
 *     burst_len_octets           int64 (datalen_octets).
 *     hdr_bits_fixed             int64 (synd_weight). Not stored.
 *     octets_corrected_by_fec    int64 (num_fec_corrections).
 *     idx                        int64, the decoder's frame counter.
 *                                Not stored.
 *     sig_level, noise_level     double, dBFS (frame_pwr_dbfs,
 *                                nf_pwr_dbfs; `src/decode.c`
 *                                decode_frame()).
 *     freq_skew                  double, ppm (ppm_error).
 *
 *   `avlc` members, `src/avlc.c` avlc_format_json():
 *     src, dst                   objects, avlc_addr_format_as_json():
 *       addr                     string, sprintf "%06X" of the 24-bit
 *                                address: six upper-case hex digits.
 *       type                     string, addrtype_descr[]: "Aircraft",
 *                                "Ground station", "All stations",
 *                                "reserved".
 *       status                   string, on src only, status_ag_descr[]:
 *                                "Airborne", "On ground". Written on
 *                                every frame, a ground station's too:
 *                                avlc_format_json() takes the air/ground
 *                                bit from the DESTINATION address field
 *                                (f->dst.a_addr.status; "applies to the
 *                                src addr, but it resides in the dst
 *                                address field", its comment says).
 *       regnr, typecode, opercode, manuf, model, owner (an aircraft)
 *       and airport_code, location, details (a ground station), from
 *       addrinfo_format_as_json(), only when dumpvdl2 was given an
 *       address database. A registration and an owner: NOT STORED.
 *     cr                         string, status_cr_descr[]: "Command",
 *                                "Response"; the bit in the SOURCE
 *                                address field (f->src.a_addr.status).
 *     frame_type                 string of one character, la_json_
 *                                append_char(): "S", "U" or "I".
 *     cmd                        string, on S and U frames only:
 *                                S_cmd[] ("Receive Ready", "Receive not
 *                                Ready", "Reject", "Selective Reject")
 *                                or U_cmd[] ("UI", "DM", "DISC", "UA",
 *                                "FRMR", "XID", "TEST", and "(0xNN)"
 *                                for every other function).
 *     pf, poll                   booleans. Not stored.
 *     rseq, sseq                 int64. Not stored - and on an I frame
 *                                avlc_format_json() writes send_seq
 *                                under "rseq" and recv_seq under "sseq",
 *                                so the names cannot be trusted to mean
 *                                what they say.
 *     and then the payload node, whatever it is (avlc_parse(): ACARS,
 *     X.25, XID or an unknown PDU), as one more nested object.
 *
 *   The writer. libacars `libacars/json.c`: la_json_append_int64()
 *   prints "%" PRId64 and la_json_append_double() prints "%f", so no
 *   exponent comes from it - and "%f" of a NaN or an infinity is the
 *   bare word `nan`, `-nan`, `inf` or `-inf`, which is not JSON.
 *   decode_frame() takes 10*log10f() of the frame power, so such a line
 *   is possible; the word is accepted where a number may stand and
 *   counted as a bad value, and the rest of the line is still read.
 *   la_json_escapechars() escapes every byte below 0x20 or above 0x7e,
 *   `"` and `\` (as \b \t \n \f \r \" \\ or \u00NN), so a string from
 *   that writer is printable ASCII. The file is still not trusted to
 *   have been written by it: every string is hostile, and none is kept
 *   - each one sloth reads is matched against a fixed list or parsed
 *   as six hex digits, and becomes a number or an enum.
 *   (One more reason for the list: U_cmd[] has 0x39 entries and
 *   avlc_format_json() indexes it with a value up to 0x3b, so for three
 *   function codes dumpvdl2 itself prints whatever lies past the
 *   table.)
 *
 *   The file. dumpvdl2 `src/output-file.c`: out_file_open() opens the
 *   path with fopen(.., "a+") and out_file_produce_text() writes the
 *   message, one '\n', and fflush()es - one object per line, appended.
 *   With `rotate=hourly` or `rotate=daily` the name is NOT the given
 *   path: out_file_open() inserts "_%Y%m%d_%H" or "_%Y%m%d" before the
 *   extension and out_file_rotate() opens the next name when the hour
 *   or the day changes. --vdl2 takes ONE fixed path, so it reads a
 *   dumpvdl2 run without `rotate=`; a rotating run is not supported
 *   (the reader would wait on a path that never exists, and says so:
 *   "waiting (file not there yet)"). Size is kept down from outside
 *   instead - logrotate's copytruncate or a rename, both of which the
 *   reader follows.
 *
 * WHAT IS NOT STORED, and why (MISSION.md §2 rule 6, radios, not
 * people):
 *
 *   - `station` and `app`: the name of the receiving site and of the
 *     program. sloth already knows its own host.
 *   - Everything under `avlc` that is an object or an array other than
 *     `src` and `dst`: the payload. ACARS text, flight ids and
 *     registrations, X.25 / CLNP / COTP, XID parameters, CPDLC and
 *     ADS-C, positions. It is stepped over by depth, never copied, and
 *     the line is counted in `payloads`. No key name inside it is read.
 *   - The address-database members of `src` and `dst` (above).
 *   - `t`. demod.c stamps the burst with gettimeofday(), but
 *     input-raw_frames_file.c replays a recording's stamps, and nothing
 *     on the line says which it was; a row's first_seen / last_seen
 *     are the host's clock at the read, as rtl433's are.
 *   - `hdr_bits_fixed`, `idx`, `pf`, `poll`, `rseq`, `sseq`: recognised
 *     and skipped, not counted as unknown (they are on every line).
 *
 * An address is a key, never an identification of a person or an
 * operator. An OPTIONAL value that is present but out of range, or a
 * word that is on no list, leaves its field absent and is counted in
 * bad_values; it is never clamped and does not refuse the line. Only
 * the line's structure and its key refuse it: see vdl2_reject_t. */

#define VDL2_POLL_MS     1000  /* the reader checks the file this often */
#define VDL2_POLL_BYTES  (256u * 1024u)  /* read at most this much a poll */
/* A longer line is one bad line, skipped to its newline, never
 * buffered. What sloth keeps is in the first few hundred bytes, but the
 * object is only an object once its last brace is seen, so the whole
 * line has to fit. There is no maximum in the source: a line is one
 * AVLC frame with its decoded payload, a burst is at most 0x3FFF bits
 * (`src/decode.c` MAX_FRAME_LENGTH), about 2 KiB of octets, an
 * undecoded payload is written as an array of integers at up to four
 * bytes an octet (la_json_append_octet_string()), and a decoded one
 * (CPDLC, a reassembled ACARS or X.25 message) is a tree of named
 * members several times its size, each text byte up to six when
 * escaped. 64 KiB is thirty-two times the largest burst; what is longer
 * is a reassembled multi-frame payload, and its line is counted
 * (`vdl2_rej_oversize`) and its frame not seen. */
#define VDL2_MAX_LINE    65536
/* Containers deeper than this make the line malformed. Each protocol
 * layer nests one object inside the last (la_proto_node_format_json()),
 * and an ASN.1 payload adds its own tree; sixty-four is far above
 * either and is the width of the mask the skip keeps its brackets in. */
#define VDL2_MAX_DEPTH   64

/* Wide sanity bounds, not channel plans.
 * The frequency: the VHF aeronautical band, 108 to 137 MHz (ITU RR
 * Article 5: aeronautical radionavigation 108-117.975 MHz, aeronautical
 * mobile (R) 117.975-137 MHz). VDL Mode 2 channels sit at the top of it
 * (dumpvdl2's default is the Common Signalling Channel, CSC_FREQ
 * 136975000 in its src/dumpvdl2.h), but dumpvdl2 decodes whatever
 * channel it is given, and a site's channel list is not sloth's to
 * judge. */
#define VDL2_FREQ_MIN_HZ   108000000u
#define VDL2_FREQ_MAX_HZ   137000000u
/* The burst length field is TRLEN = 17 bits of bits (dumpvdl2.h):
 * at most 16384 octets. */
#define VDL2_BURST_MAX     16384u
#define VDL2_FEC_MAX       16384u   /* cannot correct more than was sent */

/* ── One line ──────────────────────────────────────────────────── */

/* Parse one line (no newline; a trailing CR is ignored) into *out.
 * 1 a message, 0 a line to skip (blank), -1 bad with the reason in
 * *why (a vdl2_reject_t; may be NULL). *out is zeroed on every return,
 * a NULL line's included. Locale-free: no strtod; a number of more than
 * 40 digits (before any exponent) is a syntax error, so that line is
 * VDL2_REJ_MALFORMED and not a bad value. No recursion: four fixed
 * levels (the line, `vdl2`, `avlc`, an address) are walked by four
 * functions, and everything else is skipped by an iterative,
 * depth-bounded walk. A member given twice: the last one wins; an
 * object given twice (`vdl2`, `avlc`) is read over the first, member
 * by member. */
int  vdl2_line_parse(const char *line, size_t n, vdl2_msg_t *out, int *why);

/* "oversize", "not_object", "malformed", "not_vdl2", "no_avlc",
 * "no_src"; part of the sensor_health contract (`vdl2_rej_<name>`).
 * "" for anything else. */
const char *vdl2_reject_name(int why);

/* sloth's own tokens for the enums, lower case, for a record or a log:
 * "", "aircraft", "ground_station", "all_stations", "reserved";
 * "", "airborne", "on_ground"; "", "command", "response";
 * "", "I", "S", "U"; "", "RR", "RNR", "REJ", "SREJ", "UI", "DM",
 * "DISC", "UA", "FRMR", "XID", "TEST", "other". */
const char *vdl2_addr_type_name(int type);
const char *vdl2_status_name(int status);
const char *vdl2_cr_name(int cr);
const char *vdl2_frame_name(int frame_type);
const char *vdl2_cmd_name(int cmd);

/* ── The --vdl2 SPEC ───────────────────────────────────────────── */

/* An absolute path, or file:///absolute/path (file://HOST/ refused);
 * any other scheme or a relative path is refused. 0 with the path, -1
 * with a reason in err. The same contract as rtl433_spec_parse(). */
int  vdl2_spec_parse(const char *spec, char *path, size_t pathsz,
                     char *err, size_t errsz);

/* ── The table ─────────────────────────────────────────────────── *
 * One mutex: the reader feeds, the main thread polls. */

/* Declare the source and its label ("file:/var/lib/dumpvdl2/vdl2.jsonl");
 * the state is WAITING until the file is read. */
void vdl2_set_source(const char *label);

/* One complete line read at host `wall`: counted, parsed, and a message
 * fed. Returns vdl2_line_parse()'s answer; a NULL line is -1 and counts
 * nothing. */
int  vdl2_feed_line(const char *line, size_t n, time_t wall);

/* A parsed message merged into its station, keyed (src_addr, src_type):
 * the AVLC address is 27 bits, three of type and 24 of address, so an
 * aircraft and a ground station may carry the same 24. The table holds
 * VDL2_MAX_STATIONS rows and drops the least recently heard to make
 * room (STAB_OLDEST, tallied as `vdl2`): the key space is whatever
 * transmits, so a spray of invented addresses churns the table and
 * never makes sloth allocate. Sticky merge, as rtl433's. */
void vdl2_feed_msg(const vdl2_msg_t *m, time_t wall);

/* The reader's poll outcome, as rtl433_note_*(). */
void vdl2_note_read(time_t wall, uint64_t bytes, int rotated, int truncated);
void vdl2_note_missing(void);
void vdl2_note_read_error(const char *err);
/* An overlong line, skipped by the reader: one bad line, VDL2_REJ_OVERSIZE. */
void vdl2_note_bad_line(void);

/* Copy the health and the station table into s. PH_PLATFORM, after
 * victron_health_poll(). Rows are not retired by age: only the table
 * filling removes one. */
void vdl2_health_poll(sloth_state_t *s, time_t wall);

/* Back to nothing configured. Tests and a reconfigure. */
void vdl2_reset(void);

/* "none", "waiting", "live", "error". */
const char *vdl2_state_name(int state);

/* ── Change-only (agents/AGENTS.md: a continuous value enters a
 * signature as its band, never itself) ─────────────────────────────
 *
 * A station row's change signature, for the vdl2_station record
 * (src/jsonl_rf.c) and the vdl2_stations row (src/db.c): the key,
 * first_seen (an evicted row that comes back is a new row), the
 * air/ground status, and
 *   - the signal level in VDL2_SIG_STEP_DB steps, rtl433's figure, as
 *     the row's HELD band (st->sig_band, vdl2_sig_hold()): the band
 *     moves only when the level is VDL2_SIG_HYST_DB past the edge of
 *     the band the row holds. Without that a transmitter whose level
 *     sits on an edge (-21.0 dBFS, heard at -20.9 and -21.1 by turns)
 *     changes signature on every frame and the change feed is a
 *     per-frame stream (#301 slice 1 review). With it, a level that
 *     stays inside any span of 2 x VDL2_SIG_HYST_DB = 3 dB moves the
 *     band at most once, wherever the span lies;
 *   - the frequency as its 25 kHz channel (the VHF aeronautical
 *     channel raster; a station that changes channel changed).
 *
 * NEVER: msgs, payloads, last_seen (they move on every frame); cr,
 * frame_type, cmd and the destination (the newest FRAME's, so they
 * alternate while a link is simply in use); noise, skew, the FEC and
 * burst figures (they move with each burst and say nothing about the
 * station). */
#define VDL2_SIG_STEP_DB   3
#define VDL2_SIG_HYST_DB   1.5     /* half a step past the held band's edge */
#define VDL2_CHANNEL_HZ    25000u

uint64_t vdl2_station_sig(const vdl2_station_t *st);

/* The bands themselves, so a record writer and the tests agree on one
 * definition. */
int vdl2_sig_band(double sig_dbfs);
int vdl2_freq_band(uint32_t freq_hz);

/* The band a row holds after a frame at `sig_dbfs`: `held` while the
 * level is inside the held band widened by VDL2_SIG_HYST_DB at each
 * end, the level's own band (vdl2_sig_band()) once it is outside, and
 * always the level's own band when the row had no level (`had` 0).
 * Pure; vdl2_feed_msg() applies it. */
int vdl2_sig_hold(int had, int held, double sig_dbfs);

#endif /* SLOTH_VDL2_H */
