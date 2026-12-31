#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "runner.h"
#include "tmp_dir.h"
#include "sloth.h"
#include "vdl2.h"
#include "capture/vdl2_reader.h"

/* --vdl2 (#301, 2026-12-31).
 *
 * Every line here is written BY HAND to the shape dumpvdl2's JSON
 * formatter gives a decoded AVLC frame - verified against the upstream
 * source (szpajder/dumpvdl2) before writing a line of this file:
 * src/fmtr-json.c's la_vdl2_format_json() (one "vdl2" object: "app",
 * "t" with "sec"/"usec", "freq", "hdr_bits_fixed",
 * "octets_corrected_by_fec", "idx", "sig_level", "noise_level",
 * "freq_skew") and src/avlc.c's avlc_format_json() (the nested "avlc"
 * object: "src"/"dst", each with "addr" and "type", "src" alone also
 * "status"; "cr"; "frame_type"; "cmd" on S/U frames; "pf"/"rseq" on S,
 * "pf" on U, "rseq"/"sseq"/"poll" on I).
 *
 * The addresses, frequencies and levels are INVENTED - no line here
 * came off a receiver, and no parser output is fed back in. */

/* An S frame: Aircraft -> Ground station, Command, Receive Ready,
 * every optional top-level field present. */
#define L_S \
  "{\"vdl2\":{\"app\":{\"name\":\"dumpvdl2\",\"ver\":\"2.3.0\"}," \
  "\"t\":{\"sec\":1735603200,\"usec\":123456},\"freq\":136975000," \
  "\"hdr_bits_fixed\":3,\"burst_len_octets\":17," \
  "\"octets_corrected_by_fec\":0,\"idx\":42,\"sig_level\":-12.5," \
  "\"noise_level\":-45.2,\"freq_skew\":1.3,\"avlc\":{" \
  "\"src\":{\"addr\":\"A1B2C3\",\"type\":\"Aircraft\",\"status\":\"Airborne\"}," \
  "\"dst\":{\"addr\":\"100000\",\"type\":\"Ground station\"}," \
  "\"cr\":\"Command\",\"frame_type\":\"S\",\"cmd\":\"Receive Ready\"," \
  "\"pf\":false,\"rseq\":3}}}"

/* A U frame the other way: Ground station -> Aircraft, Response, UI,
 * no "t", no "app" - both optional per-line, not per-contract. */
#define L_U \
  "{\"vdl2\":{\"freq\":136975000,\"burst_len_octets\":10," \
  "\"octets_corrected_by_fec\":1,\"idx\":43,\"sig_level\":-20.1," \
  "\"noise_level\":-48.0,\"freq_skew\":-0.5,\"avlc\":{" \
  "\"src\":{\"addr\":\"D4E5F6\",\"type\":\"Ground station\"}," \
  "\"dst\":{\"addr\":\"A1B2C3\",\"type\":\"Aircraft\"}," \
  "\"cr\":\"Response\",\"frame_type\":\"U\",\"cmd\":\"UI\",\"pf\":true}}}"

/* An I frame: no "cmd" (I frames carry none), rseq/sseq/poll present,
 * and a chained "acars" node under avlc - the payload layer #301 slice
 * 1 does not parse, stepped over by depth. */
#define L_I \
  "{\"vdl2\":{\"freq\":136975000,\"burst_len_octets\":64," \
  "\"octets_corrected_by_fec\":2,\"idx\":44,\"sig_level\":-8.0," \
  "\"noise_level\":-50.0,\"freq_skew\":0.0,\"avlc\":{" \
  "\"src\":{\"addr\":\"A1B2C3\",\"type\":\"Aircraft\",\"status\":\"Airborne\"}," \
  "\"dst\":{\"addr\":\"D4E5F6\",\"type\":\"Ground station\"}," \
  "\"cr\":\"Command\",\"frame_type\":\"I\",\"rseq\":5,\"sseq\":6," \
  "\"poll\":true,\"acars\":{\"label\":\"H1\",\"text\":\"not parsed\"}}}}"

static vdl2_msg_t g_m;
static int        g_why;

static int parse(const char *s) {
    g_why = -1;
    return vdl2_line_parse(s, strlen(s), &g_m, &g_why);
}

/* ── One line ──────────────────────────────────────────────────── */

static void test_s_frame(void) {
    ASSERT_EQ(parse(L_S), 1);
    ASSERT_STR(g_m.src.addr, "A1B2C3");
    ASSERT_STR(g_m.src.type, "Aircraft");
    ASSERT_EQ(g_m.has_status, 1);
    ASSERT_STR(g_m.status, "Airborne");
    ASSERT_STR(g_m.dst.addr, "100000");
    ASSERT_STR(g_m.dst.type, "Ground station");
    ASSERT_EQ(g_m.has_cr, 1);
    ASSERT_STR(g_m.cr, "Command");
    ASSERT_EQ(g_m.has_frame_type, 1);
    ASSERT_EQ(g_m.frame_type, 'S');
    ASSERT_EQ(g_m.has_cmd, 1);
    ASSERT_STR(g_m.cmd, "Receive Ready");
    ASSERT_EQ(g_m.has_freq, 1);
    ASSERT_EQ(g_m.freq_hz, (int64_t)136975000);
    ASSERT_EQ(g_m.has_burst_len, 1);
    ASSERT_EQ(g_m.burst_len_octets, (int64_t)17);
    ASSERT_EQ(g_m.has_fec, 1);
    ASSERT_EQ(g_m.fec_octets, (int64_t)0);
    ASSERT_EQ(g_m.has_idx, 1);
    ASSERT_EQ(g_m.idx, (int64_t)42);
    ASSERT_EQ(g_m.has_sig, 1);
    ASSERT_NEAR(g_m.sig_level_dbfs, -12.5, 1e-9);
    ASSERT_EQ(g_m.has_noise, 1);
    ASSERT_NEAR(g_m.noise_level_dbfs, -45.2, 1e-9);
    ASSERT_EQ(g_m.has_skew, 1);
    ASSERT_NEAR(g_m.freq_skew_ppm, 1.3, 1e-9);
    /* "app", "t", "hdr_bits_fixed", "pf", "rseq": all known and
     * skipped, none counted. */
    ASSERT_EQ(g_m.other_keys, 0u);
    ASSERT_EQ(g_m.bad_values, 0u);
}

static void test_u_frame_reverse_direction(void) {
    ASSERT_EQ(parse(L_U), 1);
    ASSERT_STR(g_m.src.addr, "D4E5F6");
    ASSERT_STR(g_m.src.type, "Ground station");
    ASSERT_EQ(g_m.has_status, 0);           /* src carried none this time */
    ASSERT_STR(g_m.dst.addr, "A1B2C3");
    ASSERT_STR(g_m.dst.type, "Aircraft");
    ASSERT_STR(g_m.cr, "Response");
    ASSERT_EQ(g_m.frame_type, 'U');
    ASSERT_STR(g_m.cmd, "UI");
    ASSERT_EQ(g_m.other_keys, 0u);
}

static void test_i_frame_no_cmd_and_chained_payload_skipped(void) {
    ASSERT_EQ(parse(L_I), 1);
    ASSERT_EQ(g_m.frame_type, 'I');
    ASSERT_EQ(g_m.has_cmd, 0);               /* I frames carry none */
    ASSERT_STR(g_m.cmd, "");
    /* rseq/sseq/poll: known, skipped, not counted. "acars": unknown,
     * stepped over by depth (a nested object with two string fields),
     * counted exactly once - the key, not its contents. */
    ASSERT_EQ(g_m.other_keys, 1u);
    ASSERT_EQ(g_m.bad_values, 0u);
}

/* dst carrying "status" (dumpvdl2 never writes it there) is not a
 * fault: an unexpected-but-well-formed key, counted. */
static void test_status_on_dst_is_an_unknown_key(void) {
    static const char line[] =
        "{\"vdl2\":{\"avlc\":{"
        "\"src\":{\"addr\":\"A1B2C3\",\"type\":\"Aircraft\"},"
        "\"dst\":{\"addr\":\"D4E5F6\",\"type\":\"Ground station\",\"status\":\"On ground\"},"
        "\"cr\":\"Command\",\"frame_type\":\"S\",\"cmd\":\"Receive Ready\"}}}";
    ASSERT_EQ(parse(line), 1);
    ASSERT_EQ(g_m.other_keys, 1u);
    ASSERT_EQ(g_m.bad_values, 0u);
}

/* Optional database fields (regnr, typecode, ...) on either address:
 * known to exist, named in no field here, counted rather than stored. */
static void test_addrinfo_fields_counted_not_stored(void) {
    static const char line[] =
        "{\"vdl2\":{\"avlc\":{"
        "\"src\":{\"addr\":\"A1B2C3\",\"type\":\"Aircraft\",\"status\":\"Airborne\","
        "\"regnr\":\"N12345\",\"typecode\":\"B738\"},"
        "\"dst\":{\"addr\":\"D4E5F6\",\"type\":\"Ground station\",\"airport_code\":\"EBBR\"},"
        "\"cr\":\"Command\",\"frame_type\":\"S\",\"cmd\":\"Receive Ready\"}}}";
    ASSERT_EQ(parse(line), 1);
    ASSERT_STR(g_m.src.addr, "A1B2C3");
    ASSERT_EQ(g_m.other_keys, 3u);
}

static void test_blank_line(void) {
    ASSERT_EQ(parse(""), 0);
    ASSERT_EQ(parse("   \t  "), 0);
}

static void test_oversize(void) {
    static char big[VDL2_MAX_LINE + 200];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    ASSERT_EQ(parse(big), -1);
    ASSERT_EQ(g_why, VDL2_REJ_OVERSIZE);
}

static void test_not_object(void) {
    ASSERT_EQ(parse("\"just a string\""), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);
    ASSERT_EQ(parse("[1,2,3]"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);
    /* Trailing bytes after a complete, otherwise valid object. */
    static const char trailing[] =
        "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"A1B2C3\"},"
        "\"dst\":{\"addr\":\"D4E5F6\"}}}} garbage";
    ASSERT_EQ(parse(trailing), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);
}

static void test_malformed(void) {
    ASSERT_EQ(parse("{\"vdl2\":{\"avlc\":{"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
    ASSERT_EQ(parse("{\"vdl2\""), -1);
    ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
    ASSERT_EQ(parse("{\"vdl2\":{\"freq\":}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
}

static void test_no_vdl2_key(void) {
    ASSERT_EQ(parse("{}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_VDL2_KEY);
    ASSERT_EQ(parse("{\"foo\":{\"bar\":1}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_VDL2_KEY);
    /* An unknown top-level key beside a real "vdl2" is just counted. */
    static const char line[] =
        "{\"extra\":1,\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"A1B2C3\"},"
        "\"dst\":{\"addr\":\"D4E5F6\"}}}}";
    ASSERT_EQ(parse(line), 1);
    ASSERT_EQ(g_m.other_keys, 1u);
}

static void test_no_addr(void) {
    /* dst missing entirely. */
    ASSERT_EQ(parse("{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"A1B2C3\"}}}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_ADDR);
    /* No "avlc" object at all. */
    ASSERT_EQ(parse("{\"vdl2\":{\"freq\":136975000}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_ADDR);
    /* A malformed addr (lower case: not dumpvdl2's documented format)
     * leaves the field absent rather than refusing outright - it is
     * the absence of BOTH usable addresses that refuses the line. */
    static const char lower[] =
        "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"a1b2c3\"},"
        "\"dst\":{\"addr\":\"D4E5F6\"}}}}";
    ASSERT_EQ(parse(lower), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_ADDR);
    ASSERT_EQ(g_m.bad_values, 1u);
}

static void test_bad_frame_type_and_freq(void) {
    static const char line[] =
        "{\"vdl2\":{\"freq\":50000000,\"avlc\":{"
        "\"src\":{\"addr\":\"A1B2C3\"},\"dst\":{\"addr\":\"D4E5F6\"},"
        "\"frame_type\":\"X\"}}}";
    ASSERT_EQ(parse(line), 1);
    ASSERT_EQ(g_m.has_freq, 0);
    ASSERT_EQ(g_m.has_frame_type, 0);
    ASSERT_EQ(g_m.bad_values, 2u);
}

static void test_reject_name(void) {
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_OVERSIZE), "oversize");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_NOT_OBJECT), "not_object");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_MALFORMED), "malformed");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_NO_VDL2_KEY), "no_vdl2_key");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_NO_ADDR), "no_addr");
    ASSERT_STR(vdl2_reject_name(999), "");
}

static void test_state_name(void) {
    ASSERT_STR(vdl2_state_name(VDL2_NONE), "none");
    ASSERT_STR(vdl2_state_name(VDL2_WAITING), "waiting");
    ASSERT_STR(vdl2_state_name(VDL2_LIVE), "live");
    ASSERT_STR(vdl2_state_name(VDL2_ERROR), "error");
    ASSERT_STR(vdl2_state_name(999), "none");
}

/* ── The --vdl2 SPEC ───────────────────────────────────────────── */

static void test_spec_parse(void) {
    char path[256], err[200];
    ASSERT_EQ(vdl2_spec_parse("/var/lib/dumpvdl2/vdl2.jsonl", path,
                              sizeof(path), err, sizeof(err)), 0);
    ASSERT_STR(path, "/var/lib/dumpvdl2/vdl2.jsonl");
    ASSERT_EQ(vdl2_spec_parse("file:///var/lib/dumpvdl2/vdl2.jsonl", path,
                              sizeof(path), err, sizeof(err)), 0);
    ASSERT_STR(path, "/var/lib/dumpvdl2/vdl2.jsonl");
    ASSERT_EQ(vdl2_spec_parse("relative.jsonl", path, sizeof(path),
                              err, sizeof(err)), -1);
    ASSERT_EQ(vdl2_spec_parse("file://host/path", path, sizeof(path),
                              err, sizeof(err)), -1);
    ASSERT_EQ(vdl2_spec_parse("sbs://127.0.0.1:1", path, sizeof(path),
                              err, sizeof(err)), -1);
    ASSERT_EQ(vdl2_spec_parse("", path, sizeof(path), err, sizeof(err)), -1);
    ASSERT_EQ(vdl2_spec_parse(NULL, path, sizeof(path), err, sizeof(err)), -1);
}

/* ── The table ─────────────────────────────────────────────────── */

static void test_feed_msg_updates_both_stations(void) {
    vdl2_reset();
    vdl2_set_source("file:/var/lib/dumpvdl2/vdl2.jsonl");
    ASSERT_EQ(parse(L_S), 1);
    vdl2_feed_msg(&g_m, 1000);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2_count, 2);
    const vdl2_station_t *src = NULL, *dst = NULL;
    for (int i = 0; i < s.vdl2_count; i++) {
        if (!strcmp(s.vdl2_rows[i].addr, "A1B2C3")) src = &s.vdl2_rows[i];
        if (!strcmp(s.vdl2_rows[i].addr, "100000")) dst = &s.vdl2_rows[i];
    }
    ASSERT(src != NULL);
    ASSERT(dst != NULL);
    ASSERT_STR(src->type, "Aircraft");
    ASSERT_EQ(src->as_src, 1u);
    ASSERT_EQ(src->as_dst, 0u);
    ASSERT_EQ(src->has_status, 1);
    ASSERT_STR(src->status, "Airborne");
    ASSERT_EQ(src->has_freq, 1);
    ASSERT_EQ(src->freq_hz, (int64_t)136975000);
    ASSERT_STR(dst->type, "Ground station");
    ASSERT_EQ(dst->as_src, 0u);
    ASSERT_EQ(dst->as_dst, 1u);
    /* dst never carried "status" - never set, even though src's did. */
    ASSERT_EQ(dst->has_status, 0);
    ASSERT_EQ(s.vdl2.msgs, 1u);
    vdl2_reset();
}

/* Sticky merge: a later line with no "status" does not erase an
 * address's earlier one, and type/status/freq are each replaced only
 * by a line that carries them (the rtl433/aprs precedent). */
static void test_sticky_merge(void) {
    vdl2_reset();
    vdl2_set_source("file:/x");
    ASSERT_EQ(parse(L_S), 1);
    vdl2_feed_msg(&g_m, 1000);
    ASSERT_EQ(parse(L_U), 1);     /* src here is D4E5F6, dst is A1B2C3, no status */
    vdl2_feed_msg(&g_m, 1001);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 1001);
    const vdl2_station_t *a1 = NULL;
    for (int i = 0; i < s.vdl2_count; i++)
        if (!strcmp(s.vdl2_rows[i].addr, "A1B2C3")) a1 = &s.vdl2_rows[i];
    ASSERT(a1 != NULL);
    /* A1B2C3 was src of L_S (status Airborne) and dst of L_U (no
     * status, since only src carries one) - the earlier status must
     * survive, not be erased by the status-free second line. */
    ASSERT_EQ(a1->has_status, 1);
    ASSERT_STR(a1->status, "Airborne");
    ASSERT_EQ(a1->as_src, 1u);
    ASSERT_EQ(a1->as_dst, 1u);
    ASSERT_EQ(a1->msgs, 2u);
    vdl2_reset();
}

/* STAB_OLDEST: the table holds VDL2_MAX_STATIONS rows; a further
 * distinct address displaces the least recently heard one and is
 * tallied, never refused and never grown past the cap. */
static void test_eviction(void) {
    vdl2_reset();
    vdl2_set_source("file:/x");
    char line[256];
    /* One shared "dst" (a ground station, created on the first
     * iteration and merely touched after) so src alone grows the
     * table: VDL2_MAX_STATIONS - 1 distinct aircraft plus that one
     * ground station fills it exactly, oldest aircraft first. */
    for (int i = 0; i < VDL2_MAX_STATIONS - 1; i++) {
        snprintf(line, sizeof(line),
                 "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"%06X\","
                 "\"type\":\"Aircraft\"},\"dst\":{\"addr\":\"FFFFFF\","
                 "\"type\":\"Ground station\"}}}}", i + 1);
        ASSERT_EQ(parse(line), 1);
        vdl2_feed_msg(&g_m, 1000 + i);
    }
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 2000);
    ASSERT_EQ(s.vdl2_count, VDL2_MAX_STATIONS);
    ASSERT_EQ(s.vdl2.evicted, 0u);
    int have_first = 0;
    for (int i = 0; i < s.vdl2_count; i++)
        if (!strcmp(s.vdl2_rows[i].addr, "000001")) have_first = 1;
    ASSERT_EQ(have_first, 1);

    /* One more, distinct, oldest-first address: "000001" (last_seen
     * 1000, the oldest of them all - "FFFFFF" is newer, having been
     * touched every iteration) must be the one displaced. */
    snprintf(line, sizeof(line),
             "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"ABCDEF\","
             "\"type\":\"Aircraft\"},\"dst\":{\"addr\":\"FFFFFF\","
             "\"type\":\"Ground station\"}}}}");
    ASSERT_EQ(parse(line), 1);
    vdl2_feed_msg(&g_m, 1000 + VDL2_MAX_STATIONS);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 3000);
    ASSERT_EQ(s.vdl2_count, VDL2_MAX_STATIONS);     /* still capped */
    ASSERT_EQ(s.vdl2.evicted, 1u);
    have_first = 0;
    int have_new = 0;
    for (int i = 0; i < s.vdl2_count; i++) {
        if (!strcmp(s.vdl2_rows[i].addr, "000001")) have_first = 1;
        if (!strcmp(s.vdl2_rows[i].addr, "ABCDEF")) have_new = 1;
    }
    ASSERT_EQ(have_first, 0);     /* the oldest row is gone */
    ASSERT_EQ(have_new, 1);       /* the new one took its place */
    vdl2_reset();
}

static void test_feed_line_rejects_counted_too(void) {
    vdl2_reset();
    vdl2_set_source("file:/x");
    ASSERT_EQ(vdl2_feed_line("not json", 8, 1000), -1);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2.bad_lines, 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_NOT_OBJECT], 1u);
    ASSERT_EQ(s.vdl2.lines, 1u);
    vdl2_reset();
}

/* ── Health / state ────────────────────────────────────────────── */

static void test_health_poll_unconfigured(void) {
    vdl2_reset();
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2.configured, 0);
    ASSERT_EQ(s.vdl2.state, VDL2_NONE);
    ASSERT_EQ(s.vdl2_count, 0);
}

/* ── The reader: tailing a file ────────────────────────────────── */

static char g_dir[TEST_TMP_MAX];
static char g_file[TEST_TMP_MAX + 48];

static void append(const char *path, const char *body) {
    FILE *fp = fopen(path, "a");
    if (!fp) return;
    fputs(body, fp);
    fclose(fp);
}

static int configure(void) {
    char spec[TEST_TMP_MAX + 48], err[200];
    snprintf(spec, sizeof(spec), "file://%.136s", g_file);
    vdl2_reset();
    return vdl2_reader_configure(spec, err, sizeof(err));
}

/* The first look at a file dumpvdl2 already wrote skips its history;
 * then new lines, a partial line held for the next poll, an overlong
 * line skipped to its newline and counted once, copytruncate and a
 * rename rotation, a missing file (waiting, not an error) and a
 * directory at the path (an error, counted). The same shape
 * tests/test_rtl433.c :: test_reader_tails_a_file holds, since both
 * readers share one mechanism. */
static void test_reader_tails_a_file(void) {
    g_dir[0] = '\0';
    ASSERT(mkdtemp(test_tmp_tpl(g_dir, sizeof(g_dir), "sloth_vdl2_XXXXXX")) != NULL);
    snprintf(g_file, sizeof(g_file), "%s/vdl2.jsonl", g_dir);
    append(g_file, L_S "\n");
    ASSERT_EQ(configure(), 0);
    ASSERT_EQ(vdl2_reader_configured(), 1);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));

    ASSERT_EQ(vdl2_reader_poll_once(1000), 0);        /* at the end */
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2.state, VDL2_LIVE);
    ASSERT_EQ(s.vdl2_count, 0);                       /* history not replayed */
    ASSERT_EQ(s.vdl2.lines, 0u);
    ASSERT_EQ(strncmp(s.vdl2.src, "file:/", 6), 0);

    append(g_file, L_U "\n{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"112233");
    ASSERT(vdl2_reader_poll_once(1001) > 0);
    vdl2_health_poll(&s, 1001);
    ASSERT_EQ(s.vdl2.lines, 1u);           /* the fragment is not yet a line */
    ASSERT_EQ(s.vdl2.msgs, 1u);
    ASSERT_EQ(s.vdl2.bad_lines, 0u);

    append(g_file, "\"},\"dst\":{\"addr\":\"445566\"}}}}\n");
    ASSERT(vdl2_reader_poll_once(1002) > 0);
    vdl2_health_poll(&s, 1002);
    ASSERT_EQ(s.vdl2.msgs, 2u);
    ASSERT_EQ(vdl2_reader_poll_once(1003), 0);         /* nothing new */

    static char big[VDL2_MAX_LINE + 200];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    append(g_file, big);
    ASSERT(vdl2_reader_poll_once(1004) > 0);
    append(g_file, big);
    append(g_file, "\n" L_I "\n");
    ASSERT(vdl2_reader_poll_once(1005) > 0);
    vdl2_health_poll(&s, 1005);
    ASSERT_EQ(s.vdl2.bad_lines, 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_OVERSIZE], 1u);
    ASSERT_EQ(s.vdl2.msgs, 3u);

    ASSERT_EQ(truncate(g_file, 0), 0);
    append(g_file, L_S "\n");
    ASSERT(vdl2_reader_poll_once(1006) > 0);
    vdl2_health_poll(&s, 1006);
    ASSERT_EQ(s.vdl2.truncations, 1u);
    ASSERT_EQ(s.vdl2.msgs, 4u);

    char old[TEST_TMP_MAX + 48];
    snprintf(old, sizeof(old), "%.141s.1", g_file);
    ASSERT_EQ(rename(g_file, old), 0);
    append(g_file, L_U "\n");
    ASSERT(vdl2_reader_poll_once(1007) > 0);
    vdl2_health_poll(&s, 1007);
    ASSERT_EQ(s.vdl2.rotations, 1u);
    ASSERT_EQ(s.vdl2.msgs, 5u);
    unlink(old);

    unlink(g_file);
    ASSERT_EQ(vdl2_reader_poll_once(1008), -1);
    vdl2_health_poll(&s, 1008);
    ASSERT_EQ(s.vdl2.state, VDL2_WAITING);
    ASSERT_EQ(s.vdl2.missing, 1);
    ASSERT_EQ(s.vdl2.read_errors, 0u);
    append(g_file, L_I "\n");
    ASSERT(vdl2_reader_poll_once(1009) > 0);
    vdl2_health_poll(&s, 1009);
    ASSERT_EQ(s.vdl2.state, VDL2_LIVE);
    ASSERT_EQ(s.vdl2.msgs, 6u);

    unlink(g_file);
    ASSERT_EQ(mkdir(g_file, 0700), 0);
    ASSERT_EQ(vdl2_reader_poll_once(1010), -1);
    vdl2_health_poll(&s, 1010);
    ASSERT_EQ(s.vdl2.state, VDL2_ERROR);
    ASSERT_STR(s.vdl2.err, "not a regular file");
    ASSERT_EQ(s.vdl2.read_errors, 1u);
    rmdir(g_file);
    vdl2_reader_stop();
    ASSERT_EQ(vdl2_reader_configured(), 0);
    ASSERT_EQ(vdl2_reader_poll_once(1011), -1);
    rmdir(g_dir);
    vdl2_reset();
}

static void test_reader_refuses_bad_spec(void) {
    char err[200];
    vdl2_reset();
    ASSERT_EQ(vdl2_reader_configure("vdl2.jsonl", err, sizeof(err)), -1);
    ASSERT_EQ(vdl2_reader_configured(), 0);
    ASSERT_EQ(vdl2_reader_poll_once(1000), -1);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2.state, VDL2_NONE);
    ASSERT_EQ(s.vdl2.configured, 0);
    vdl2_reset();
}

void run_vdl2_tests(void) {
    TEST_SUITE("--vdl2: VDL Mode 2 AVLC frames (#301 slice 1)");
    RUN_TEST(test_s_frame);
    RUN_TEST(test_u_frame_reverse_direction);
    RUN_TEST(test_i_frame_no_cmd_and_chained_payload_skipped);
    RUN_TEST(test_status_on_dst_is_an_unknown_key);
    RUN_TEST(test_addrinfo_fields_counted_not_stored);
    RUN_TEST(test_blank_line);
    RUN_TEST(test_oversize);
    RUN_TEST(test_not_object);
    RUN_TEST(test_malformed);
    RUN_TEST(test_no_vdl2_key);
    RUN_TEST(test_no_addr);
    RUN_TEST(test_bad_frame_type_and_freq);
    RUN_TEST(test_reject_name);
    RUN_TEST(test_state_name);
    RUN_TEST(test_spec_parse);
    RUN_TEST(test_feed_msg_updates_both_stations);
    RUN_TEST(test_sticky_merge);
    RUN_TEST(test_eviction);
    RUN_TEST(test_feed_line_rejects_counted_too);
    RUN_TEST(test_health_poll_unconfigured);
    RUN_TEST(test_reader_tails_a_file);
    RUN_TEST(test_reader_refuses_bad_spec);
}
