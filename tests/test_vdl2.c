#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

#include "runner.h"
#include "tmp_dir.h"
#include "sloth.h"
#include "vdl2.h"
#include "capture/vdl2_reader.h"
#include "jsonl.h"
#include "poll.h"
#include "sensors.h"
#include "sensor_health.h"
#include "sloth_clock.h"
#include "rf_profile.h"

/* --vdl2 (#301 slice 1, 2026-12-31).
 *
 * Every line here is written BY HAND to the shape dumpvdl2's
 * src/fmtr-json.c and src/avlc.c give a decoded frame through libacars'
 * json.c (src/vdl2.h cites each function): one object per line, the
 * `vdl2` metadata node with the `avlc` node inside it and the payload
 * node inside that, integers printed "%lld", doubles "%f" (six
 * decimals), strings escaped, no whitespace between tokens. No line
 * came from a decoder or a receiver, and no parser output is fed back
 * in.
 *
 * The addresses are INVENTED. They are taken from D00000-DFFFFF, which
 * no block of ICAO Annex 10 Vol III Table 9-1 ("Allocation of aircraft
 * addresses to States") covers: checked 2026-12-31 against the 196
 * blocks of sloth-comint's transcription of that table at Amendment 92
 * (its allocations pack, 3.4.0), none of which overlaps the range. So
 * none is an address a State has been given to assign; whether ICAO
 * holds the range for anything is not in that transcription, and is
 * not claimed. The "ground stations" use the same range for the same
 * reason, and FFFFFF is all ones, which no block covers either. The
 * station name, the registration, the flight id and the message text
 * are made up, and are there to show that they are NOT kept. The member
 * names inside the payload are illustrative only: the parser reads none
 * of them. */

/* An I frame, aircraft to ground station, with an ACARS-shaped payload
 * and the receiving site's name. */
#define L_ACARS \
  "{\"vdl2\":{\"app\":{\"name\":\"dumpvdl2\",\"ver\":\"0.0.0-test\"}," \
  "\"station\":\"TEST-STN\",\"t\":{\"sec\":1798675200,\"usec\":123456}," \
  "\"freq\":136975000,\"burst_len_octets\":92,\"hdr_bits_fixed\":0," \
  "\"octets_corrected_by_fec\":1,\"idx\":7,\"sig_level\":-18.500000," \
  "\"noise_level\":-43.250000,\"freq_skew\":-1.250000," \
  "\"avlc\":{\"src\":{\"addr\":\"D00001\",\"type\":\"Aircraft\"," \
  "\"status\":\"Airborne\"},\"dst\":{\"addr\":\"D0A001\"," \
  "\"type\":\"Ground station\"},\"cr\":\"Command\",\"frame_type\":\"I\"," \
  "\"rseq\":3,\"sseq\":2,\"poll\":false," \
  "\"acars\":{\"err\":false,\"crc_ok\":true,\"more\":false," \
  "\"reg\":\".XX-TST\",\"mode\":\"2\",\"label\":\"H1\",\"blk_id\":\"5\"," \
  "\"ack\":\"!\",\"flight\":\"XX0000\",\"msg_num\":\"M01\"," \
  "\"msg_num_seq\":\"A\",\"msg_text\":\"INVENTED TEXT {[ 12.34N 056.78W\"}}}}"

/* An S frame the other way: Receive Ready, a response, no payload, and
 * no `station` (it is written only with --station-id). */
#define L_RR \
  "{\"vdl2\":{\"app\":{\"name\":\"dumpvdl2\",\"ver\":\"0.0.0-test\"}," \
  "\"t\":{\"sec\":1798675201,\"usec\":5},\"freq\":136975000," \
  "\"burst_len_octets\":14,\"hdr_bits_fixed\":1," \
  "\"octets_corrected_by_fec\":0,\"idx\":8,\"sig_level\":-9.000000," \
  "\"noise_level\":-43.000000,\"freq_skew\":0.500000," \
  "\"avlc\":{\"src\":{\"addr\":\"D0A001\",\"type\":\"Ground station\"," \
  "\"status\":\"On ground\"},\"dst\":{\"addr\":\"D00001\"," \
  "\"type\":\"Aircraft\"},\"cr\":\"Response\",\"frame_type\":\"S\"," \
  "\"cmd\":\"Receive Ready\",\"pf\":true,\"rseq\":3}}}"

/* A U frame: an aircraft on the ground broadcasting an XID, with a
 * nested payload of objects and arrays. */
#define L_XID \
  "{\"vdl2\":{\"app\":{\"name\":\"dumpvdl2\",\"ver\":\"0.0.0-test\"}," \
  "\"t\":{\"sec\":1798675202,\"usec\":0},\"freq\":136725000," \
  "\"burst_len_octets\":60,\"hdr_bits_fixed\":0," \
  "\"octets_corrected_by_fec\":0,\"idx\":9,\"sig_level\":-30.000000," \
  "\"noise_level\":-44.000000,\"freq_skew\":2.000000," \
  "\"avlc\":{\"src\":{\"addr\":\"D00002\",\"type\":\"Aircraft\"," \
  "\"status\":\"On ground\"},\"dst\":{\"addr\":\"FFFFFF\"," \
  "\"type\":\"All stations\"},\"cr\":\"Command\",\"frame_type\":\"U\"," \
  "\"cmd\":\"XID\",\"pf\":false," \
  "\"xid\":{\"type\":1,\"params\":[{\"name\":\"a\",\"value\":[1,2,3]}," \
  "{\"name\":\"b\",\"value\":{\"lat\":12.5,\"lon\":-56.25}}]}}}}"

/* The least a line can be and still be a message. */
#define L_MIN(addr) \
  "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"" addr "\",\"type\":\"Aircraft\"}}}}"

/* A line around one `avlc` body / one `vdl2` body. */
#define AVLC(body) "{\"vdl2\":{\"avlc\":{" body "}}}"
#define SRC_OK "\"src\":{\"addr\":\"D00001\",\"type\":\"Aircraft\"}"
#define VDL2(body) "{\"vdl2\":{" body ",\"avlc\":{" SRC_OK "}}}"

static vdl2_msg_t g_m;
static int        g_why;

static int parse(const char *s) {
    g_why = -1;
    return vdl2_line_parse(s, strlen(s), &g_m, &g_why);
}

static int feed(const char *s, time_t wall) {
    return vdl2_feed_line(s, strlen(s), wall);
}

/* ── One line ──────────────────────────────────────────────────── */

static void test_acars_line(void) {
    ASSERT_EQ(parse(L_ACARS), 1);
    ASSERT_EQ(g_m.src_addr, 0xD00001u);
    ASSERT_EQ(g_m.src_type, VDL2_ADDR_AIRCRAFT);
    ASSERT_EQ(g_m.src_status, VDL2_STATUS_AIRBORNE);
    ASSERT_EQ(g_m.has_dst, 1);
    ASSERT_EQ(g_m.dst_addr, 0xD0A001u);
    ASSERT_EQ(g_m.dst_type, VDL2_ADDR_GROUND);
    ASSERT_EQ(g_m.cr, VDL2_CR_COMMAND);
    ASSERT_EQ(g_m.frame_type, VDL2_FRAME_I);
    ASSERT_EQ(g_m.cmd, VDL2_CMD_NONE);          /* an I frame has none */
    ASSERT_EQ(g_m.has_freq, 1);
    ASSERT_EQ(g_m.freq_hz, 136975000u);
    ASSERT_EQ(g_m.has_burst, 1);
    ASSERT_EQ(g_m.burst_octets, 92u);
    ASSERT_EQ(g_m.has_fec, 1);
    ASSERT_EQ(g_m.fec_octets, 1u);
    ASSERT_EQ(g_m.has_sig, 1);
    ASSERT_NEAR(g_m.sig_dbfs, -18.5, 1e-9);
    ASSERT_EQ(g_m.has_noise, 1);
    ASSERT_NEAR(g_m.noise_dbfs, -43.25, 1e-9);
    ASSERT_EQ(g_m.has_skew, 1);
    ASSERT_NEAR(g_m.skew_ppm, -1.25, 1e-9);
    /* The payload was there, was stepped over (its text holds a brace
     * and a bracket), and is one flag. */
    ASSERT_EQ(g_m.payload, 1);
    /* app, station, t, hdr_bits_fixed, idx, rseq, sseq and poll are
     * known and skipped: none is an unknown key, none a bad value. */
    ASSERT_EQ(g_m.other_keys, 0);
    ASSERT_EQ(g_m.bad_values, 0);
}

static void test_s_and_u_frames(void) {
    ASSERT_EQ(parse(L_RR), 1);
    ASSERT_EQ(g_m.src_addr, 0xD0A001u);
    ASSERT_EQ(g_m.src_type, VDL2_ADDR_GROUND);
    ASSERT_EQ(g_m.src_status, VDL2_STATUS_ON_GROUND);
    ASSERT_EQ(g_m.dst_type, VDL2_ADDR_AIRCRAFT);
    ASSERT_EQ(g_m.cr, VDL2_CR_RESPONSE);
    ASSERT_EQ(g_m.frame_type, VDL2_FRAME_S);
    ASSERT_EQ(g_m.cmd, VDL2_CMD_RR);
    ASSERT_EQ(g_m.payload, 0);
    ASSERT_EQ(g_m.other_keys, 0);
    ASSERT_EQ(g_m.bad_values, 0);

    ASSERT_EQ(parse(L_XID), 1);
    ASSERT_EQ(g_m.src_addr, 0xD00002u);
    ASSERT_EQ(g_m.dst_addr, 0xFFFFFFu);
    ASSERT_EQ(g_m.dst_type, VDL2_ADDR_ALL);
    ASSERT_EQ(g_m.frame_type, VDL2_FRAME_U);
    ASSERT_EQ(g_m.cmd, VDL2_CMD_XID);
    ASSERT_EQ(g_m.freq_hz, 136725000u);
    ASSERT_EQ(g_m.payload, 1);
    ASSERT_EQ(g_m.other_keys, 0);
    ASSERT_EQ(g_m.bad_values, 0);

    /* Every word of the three command tables, and the unnamed slot. */
    static const struct { const char *w; int cmd; } cmds[] = {
        { "Receive Ready", VDL2_CMD_RR }, { "Receive not Ready", VDL2_CMD_RNR },
        { "Reject", VDL2_CMD_REJ }, { "Selective Reject", VDL2_CMD_SREJ },
        { "UI", VDL2_CMD_UI }, { "DM", VDL2_CMD_DM }, { "DISC", VDL2_CMD_DISC },
        { "UA", VDL2_CMD_UA }, { "FRMR", VDL2_CMD_FRMR }, { "XID", VDL2_CMD_XID },
        { "TEST", VDL2_CMD_TEST }, { "(0x11)", VDL2_CMD_U_OTHER },
        { "(0x3a)", VDL2_CMD_U_OTHER },
    };
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        char line[256];
        snprintf(line, sizeof(line), AVLC(SRC_OK ",\"cmd\":\"%s\""), cmds[i].w);
        ASSERT_EQ(parse(line), 1);
        ASSERT_EQ(g_m.cmd, cmds[i].cmd);
        ASSERT_EQ(g_m.bad_values, 0);
    }
    ASSERT_EQ(parse(AVLC("\"src\":{\"addr\":\"D00003\",\"type\":\"reserved\"}")), 1);
    ASSERT_EQ(g_m.src_type, VDL2_ADDR_RESERVED);
    ASSERT_EQ(parse(AVLC("\"src\":{\"addr\":\"D00003\",\"type\":\"All stations\"}")), 1);
    ASSERT_EQ(g_m.src_type, VDL2_ADDR_ALL);

    ASSERT_STR(vdl2_addr_type_name(VDL2_ADDR_AIRCRAFT), "aircraft");
    ASSERT_STR(vdl2_addr_type_name(VDL2_ADDR_GROUND), "ground_station");
    ASSERT_STR(vdl2_addr_type_name(VDL2_ADDR_ALL), "all_stations");
    ASSERT_STR(vdl2_addr_type_name(VDL2_ADDR_RESERVED), "reserved");
    ASSERT_STR(vdl2_addr_type_name(0), "");
    ASSERT_STR(vdl2_status_name(VDL2_STATUS_AIRBORNE), "airborne");
    ASSERT_STR(vdl2_status_name(VDL2_STATUS_ON_GROUND), "on_ground");
    ASSERT_STR(vdl2_cr_name(VDL2_CR_COMMAND), "command");
    ASSERT_STR(vdl2_cr_name(VDL2_CR_RESPONSE), "response");
    ASSERT_STR(vdl2_frame_name(VDL2_FRAME_I), "I");
    ASSERT_STR(vdl2_frame_name(VDL2_FRAME_S), "S");
    ASSERT_STR(vdl2_frame_name(VDL2_FRAME_U), "U");
    ASSERT_STR(vdl2_cmd_name(VDL2_CMD_RR), "RR");
    ASSERT_STR(vdl2_cmd_name(VDL2_CMD_TEST), "TEST");
    ASSERT_STR(vdl2_cmd_name(VDL2_CMD_U_OTHER), "other");
    ASSERT_STR(vdl2_cmd_name(VDL2_CMD_U_OTHER + 1), "");
    ASSERT_STR(vdl2_cmd_name(-1), "");
}

static void test_blank_lines_skipped(void) {
    ASSERT_EQ(parse(""), 0);
    ASSERT_EQ(parse("   \t"), 0);
    ASSERT_EQ(parse("\r"), 0);
    /* A CR before the newline (a file that passed through a DOS tool). */
    ASSERT_EQ(parse(L_RR "\r"), 1);
    ASSERT_EQ(vdl2_line_parse(NULL, 0, &g_m, &g_why), -1);
    ASSERT_EQ(vdl2_line_parse("x", 1, NULL, &g_why), -1);
    /* `why` is optional. */
    ASSERT_EQ(vdl2_line_parse("x", 1, &g_m, NULL), -1);
}

/* Every refusal, by its reason.
 *
 * Absence assertions, each seen red under a named mutation and
 * restored: the trailing-bytes refusal with `if (c.p != c.e) return
 * reject(.., NOT_OBJECT)` removed (the two-object line became a
 * message); the no-type refusal with parse_addr()'s `x->have_src =
 * have_addr && type` cut to `have_addr` (an address alone became a
 * station); the lower-case refusal with hex24() also taking 'a'-'f'
 * ("d00001" became a station). */
static void test_bad_lines_refused_by_reason(void) {
    ASSERT_EQ(parse("not json"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);
    ASSERT_EQ(parse("[1,2]"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);
    ASSERT_EQ(parse("\"vdl2\""), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);
    /* Two objects on a line, or anything after the object. */
    ASSERT_EQ(parse(L_RR L_RR), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);
    ASSERT_EQ(parse(L_RR " x"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_OBJECT);

    static const char *const malformed[] = {
        "{",
        "{\"vdl2\"",
        "{\"vdl2\":",
        "{\"vdl2\":{",
        "{\"vdl2\":{\"freq\":}}",
        "{\"vdl2\":{\"freq\":-}}",
        "{\"vdl2\":{\"freq\":1e}}",
        "{\"vdl2\":{\"freq\" 1}}",
        "{\"vdl2\":{\"freq\":1 \"x\":2}}",
        "{\"vdl2\":{\"freq\":1,}}",
        "{\"vdl2\":{,}}",
        "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"D00001\"}}",
        "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"D00001}}}}",
        "{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"D00001\\",
        "{vdl2:{}}",
        "{\"vdl2\":{\"x\":tru}}",
        "{\"vdl2\":{\"x\":[1,2}}}",          /* a [ closed by } */
        "{\"vdl2\":{\"x\":{\"a\":1]}}",      /* a { closed by ] */
        "{\"vdl2\":{\"avlc\":{\"p\":[[[}}}",
        "{\"a\":1,\"vdl2\":{}",
    };
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        ASSERT_EQ(parse(malformed[i]), -1);
        ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
    }

    ASSERT_EQ(parse("{}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_VDL2);
    ASSERT_EQ(parse("{\"vdl2\":5}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_VDL2);
    ASSERT_EQ(parse("{\"vdl2\":\"x\"}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_VDL2);
    ASSERT_EQ(parse("{\"vdl2\":[{\"avlc\":{" SRC_OK "}}]}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_VDL2);
    /* Another program's object, however much it looks like one of ours
     * one level down. */
    ASSERT_EQ(parse("{\"other\":{\"avlc\":{" SRC_OK "}}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NOT_VDL2);
    ASSERT_EQ(g_m.other_keys, 1);

    ASSERT_EQ(parse("{\"vdl2\":{}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_AVLC);
    ASSERT_EQ(parse("{\"vdl2\":{\"freq\":136975000}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_AVLC);
    ASSERT_EQ(parse("{\"vdl2\":{\"avlc\":7}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_AVLC);
    /* `avlc` beside `vdl2` is not inside it. */
    ASSERT_EQ(parse("{\"vdl2\":{},\"avlc\":{" SRC_OK "}}"), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_AVLC);

    static const char *const no_src[] = {
        AVLC("\"cr\":\"Command\""),
        AVLC("\"src\":\"D00001\""),
        AVLC("\"src\":{}"),
        AVLC("\"src\":{\"addr\":\"D00001\"}"),                 /* no type */
        AVLC("\"src\":{\"type\":\"Aircraft\"}"),               /* no address */
        AVLC("\"src\":{\"addr\":\"d00001\",\"type\":\"Aircraft\"}"),
        AVLC("\"src\":{\"addr\":\"D0000\",\"type\":\"Aircraft\"}"),
        AVLC("\"src\":{\"addr\":\"D000011\",\"type\":\"Aircraft\"}"),
        AVLC("\"src\":{\"addr\":\"D0000G\",\"type\":\"Aircraft\"}"),
        AVLC("\"src\":{\"addr\":\"\",\"type\":\"Aircraft\"}"),
        AVLC("\"src\":{\"addr\":13631489,\"type\":\"Aircraft\"}"),
        AVLC("\"src\":{\"addr\":\"D00001\",\"type\":\"aircraft\"}"),
        AVLC("\"src\":{\"addr\":\"D00001\",\"type\":\"Helicopter\"}"),
        AVLC("\"src\":{\"addr\":\"D00001\",\"type\":7}"),
        /* A destination is not a source. */
        AVLC("\"dst\":{\"addr\":\"D00001\",\"type\":\"Aircraft\"}"),
        /* `src` beside `avlc` is not inside it. */
        "{\"vdl2\":{\"avlc\":{}," SRC_OK "}}",
    };
    for (size_t i = 0; i < sizeof(no_src) / sizeof(no_src[0]); i++) {
        ASSERT_EQ(parse(no_src[i]), -1);
        ASSERT_EQ(g_why, VDL2_REJ_NO_SRC);
    }

    ASSERT_STR(vdl2_reject_name(VDL2_REJ_OVERSIZE), "oversize");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_NOT_OBJECT), "not_object");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_MALFORMED), "malformed");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_NOT_VDL2), "not_vdl2");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_NO_AVLC), "no_avlc");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_NO_SRC), "no_src");
    ASSERT_STR(vdl2_reject_name(VDL2_REJ_COUNT), "");
    ASSERT_STR(vdl2_reject_name(-1), "");
}

/* Every proper prefix of a good line is refused: a line cut anywhere by
 * a crash or a full disk is never half a message. Each prefix is parsed
 * out of a heap block of exactly its own size, so a read one byte past
 * the end is the sanitizer's to catch. */
static void test_truncated_line_never_a_message(void) {
    const char *full = L_ACARS;
    const size_t len = strlen(full);
    int msgs = 0, bad = 0;
    for (size_t n = 1; n < len; n++) {
        char *buf = malloc(n);
        ASSERT(buf != NULL);
        if (!buf) return;
        memcpy(buf, full, n);
        int why = -1;
        int r = vdl2_line_parse(buf, n, &g_m, &why);
        if (r == 1) msgs++;
        if (r == -1 && (why == VDL2_REJ_MALFORMED || why == VDL2_REJ_NOT_OBJECT))
            bad++;
        free(buf);
    }
    ASSERT_EQ(msgs, 0);
    ASSERT_EQ(bad, (int)len - 1);
    ASSERT_EQ(parse(full), 1);
}

/* A line of VDL2_MAX_LINE bytes is read; one byte more is refused
 * before a byte of it is parsed.
 *
 * Absence assertion, seen red under a named mutation and restored: the
 * refusal with vdl2_line_parse()'s `if (n > VDL2_MAX_LINE) return
 * reject(.., OVERSIZE)` removed (the longer line became a message). */
static void test_oversize_line_refused(void) {
    static const char head[] =
        "{\"vdl2\":{\"avlc\":{" SRC_OK ",\"p\":{\"t\":\"";
    static const char tail[] = "\"}}}}";
    static char line[VDL2_MAX_LINE + 2];
    const size_t hl = sizeof(head) - 1, tl = sizeof(tail) - 1;

    size_t fill = VDL2_MAX_LINE - hl - tl;
    memcpy(line, head, hl);
    memset(line + hl, 'x', fill);
    memcpy(line + hl + fill, tail, tl + 1);
    ASSERT_EQ(strlen(line), (size_t)VDL2_MAX_LINE);
    ASSERT_EQ(parse(line), 1);
    ASSERT_EQ(g_m.payload, 1);

    fill++;
    memcpy(line, head, hl);
    memset(line + hl, 'x', fill);
    memcpy(line + hl + fill, tail, tl + 1);
    ASSERT_EQ(strlen(line), (size_t)VDL2_MAX_LINE + 1);
    ASSERT_EQ(parse(line), -1);
    ASSERT_EQ(g_why, VDL2_REJ_OVERSIZE);
}

/* A value out of range, or a word on no list, leaves its field absent
 * and is counted; it is never clamped and never refuses the line.
 *
 * Absence assertions, each seen red under a named mutation and
 * restored: the frequency bound with `whole_in(d, VDL2_FREQ_MIN_HZ,
 * VDL2_FREQ_MAX_HZ)` widened to `whole_in(d, 0, 4e9)` (137000001 was
 * kept); the word lists with cr_of() returning 1 for any text ("command"
 * was kept as a command). */
static void test_out_of_range_values_absent_not_clamped(void) {
    static const struct { const char *body; } bad[] = {
        { "\"freq\":107999999" },          /* below the band */
        { "\"freq\":137000001" },          /* above it */
        { "\"freq\":136975000.5" },        /* not a whole number of Hz */
        { "\"freq\":-136975000" },
        { "\"freq\":1e30" },
        { "\"freq\":\"136975000\"" },      /* ours, but a string */
        { "\"freq\":null" },
        { "\"freq\":[136975000]" },
        { "\"burst_len_octets\":16385" },
        { "\"burst_len_octets\":-1" },
        { "\"burst_len_octets\":1.5" },
        { "\"octets_corrected_by_fec\":-1" },
        { "\"octets_corrected_by_fec\":99999" },
        { "\"sig_level\":201.000000" },
        { "\"sig_level\":-201.000000" },
        { "\"noise_level\":1e300" },
        { "\"freq_skew\":1000.500000" },
        { "\"freq_skew\":true" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char line[256];
        snprintf(line, sizeof(line), VDL2("%s"), bad[i].body);
        ASSERT_EQ(parse(line), 1);
        ASSERT_EQ(g_m.bad_values, 1);
        ASSERT_EQ(g_m.other_keys, 0);
        ASSERT_EQ(g_m.has_freq, 0);
        ASSERT_EQ(g_m.freq_hz, 0u);
        ASSERT_EQ(g_m.has_burst, 0);
        ASSERT_EQ(g_m.has_fec, 0);
        ASSERT_EQ(g_m.has_sig, 0);
        ASSERT_EQ(g_m.has_noise, 0);
        ASSERT_EQ(g_m.has_skew, 0);
    }
    /* The band's two ends are in it. */
    ASSERT_EQ(parse(VDL2("\"freq\":108000000")), 1);
    ASSERT_EQ(g_m.freq_hz, 108000000u);
    ASSERT_EQ(parse(VDL2("\"freq\":137000000")), 1);
    ASSERT_EQ(g_m.freq_hz, 137000000u);
    ASSERT_EQ(parse(VDL2("\"burst_len_octets\":16384")), 1);
    ASSERT_EQ(g_m.burst_octets, 16384u);

    /* "%f" of a value that is not finite is not JSON, and libacars
     * prints it: the word is a bad value, the line still a message, and
     * the members after it are still read. */
    static const char *const words[] = { "nan", "-nan", "inf", "-inf" };
    for (size_t i = 0; i < 4; i++) {
        char line[256];
        snprintf(line, sizeof(line),
                 VDL2("\"sig_level\":%s,\"noise_level\":-40.000000"), words[i]);
        ASSERT_EQ(parse(line), 1);
        ASSERT_EQ(g_m.has_sig, 0);
        ASSERT_EQ(g_m.bad_values, 1);
        ASSERT_EQ(g_m.has_noise, 1);
        ASSERT_NEAR(g_m.noise_dbfs, -40.0, 1e-9);
    }
    /* The same word inside a payload is stepped over with it. */
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"p\":{\"a\":[nan,-inf,1.5]}")), 1);
    ASSERT_EQ(g_m.payload, 1);
    ASSERT_EQ(g_m.bad_values, 0);

    /* Words on no list: the field stays absent. */
    static const char *const wbad[] = {
        "\"cr\":\"command\"", "\"cr\":\"Maybe\"", "\"cr\":1", "\"cr\":{\"a\":1}",
        "\"frame_type\":\"X\"", "\"frame_type\":\"IS\"", "\"frame_type\":\"\"",
        "\"cmd\":\"Receive ready\"", "\"cmd\":\"(0xZZ)\"", "\"cmd\":\"(0x1A)\"",
        "\"cmd\":\"(0x111)\"", "\"cmd\":\"0x11\"", "\"cmd\":null",
        "\"dst\":{\"addr\":\"D0A001\",\"type\":\"Tower\"}",
        "\"dst\":{\"addr\":\"zzzzzz\",\"type\":\"Aircraft\"}",
        "\"dst\":\"D0A001\"",
        "\"src\":{\"addr\":\"D00001\",\"type\":\"Aircraft\",\"status\":\"Flying\"}",
        "\"src\":{\"addr\":\"D00001\",\"type\":\"Aircraft\",\"status\":1}",
    };
    for (size_t i = 0; i < sizeof(wbad) / sizeof(wbad[0]); i++) {
        char line[256];
        /* SRC_OK first; a later `src` replaces it (the last one wins). */
        snprintf(line, sizeof(line), AVLC(SRC_OK ",%s"), wbad[i]);
        ASSERT_EQ(parse(line), 1);
        ASSERT_EQ(g_m.bad_values, 1);
        ASSERT_EQ(g_m.cr, 0);
        ASSERT_EQ(g_m.frame_type, 0);
        ASSERT_EQ(g_m.cmd, 0);
        ASSERT_EQ(g_m.has_dst, 0);
        ASSERT_EQ(g_m.src_status, 0);
        /* `"cr":{...}` is one of ours in the wrong shape, not a payload. */
        ASSERT_EQ(g_m.payload, 0);
    }
    /* A `status` on the destination is not dumpvdl2's: an unknown key. */
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"dst\":{\"addr\":\"D0A001\","
                         "\"type\":\"Aircraft\",\"status\":\"Airborne\"}")), 1);
    ASSERT_EQ(g_m.has_dst, 1);
    ASSERT_EQ(g_m.other_keys, 1);
    ASSERT_EQ(g_m.bad_values, 0);
}

/* Strings are hostile: whoever transmits chooses the frame, and the
 * file is not trusted to be the writer's. Nothing here is kept as
 * text, so the test is that a hostile string is never mistaken for a
 * word and never overruns a buffer. */
static void test_hostile_strings(void) {
    /* An escape where a digit should be: "D0000A" spelt with \u0041 is
     * not six hex digits as written. */
    ASSERT_EQ(parse(AVLC("\"src\":{\"addr\":\"D0000\\u0041\","
                         "\"type\":\"Aircraft\"}")), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_SRC);
    ASSERT_EQ(g_m.bad_values, 1);
    /* Control bytes, raw and escaped, an escaped quote, a terminal
     * escape sequence. */
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"cr\":\"Command\\n\"")), 1);
    ASSERT_EQ(g_m.cr, 0);
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"cr\":\"Comm\\\"and\"")), 1);
    ASSERT_EQ(g_m.cr, 0);
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"cr\":\"\x1b[2JCommand\"")), 1);
    ASSERT_EQ(g_m.cr, 0);
    ASSERT_EQ(g_m.bad_values, 1);
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"cmd\":\"\x01\x02\x7f\xff\"")), 1);
    ASSERT_EQ(g_m.cmd, 0);
    /* A word that only starts like one of ours, and one far longer
     * than any field: neither matches by its prefix. */
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"cr\":\"CommandCommandCommandCommand"
                         "CommandCommandCommandCommandCommandCommand\"")), 1);
    ASSERT_EQ(g_m.cr, 0);
    ASSERT_EQ(g_m.bad_values, 1);
    ASSERT_EQ(parse(AVLC("\"src\":{\"addr\":\"D00001D00001D00001D00001D00001"
                         "D00001\",\"type\":\"Aircraft\"}")), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_SRC);
    /* A key longer than any of ours is no key of ours, whatever it
     * starts with; its value is still stepped over. */
    ASSERT_EQ(parse(VDL2("\"freq_and_a_very_long_tail_that_fits_no_key_"
                         "buffer_at_all\":136975000")), 1);
    ASSERT_EQ(g_m.has_freq, 0);
    ASSERT_EQ(g_m.other_keys, 1);
    /* A NUL inside the line ends no string early: the line is the
     * length it was given. */
    {
        static const char nul[] = AVLC(SRC_OK ",\"cr\":\"Com\0mand\"");
        ASSERT_EQ(vdl2_line_parse(nul, sizeof(nul) - 1, &g_m, &g_why), 1);
        ASSERT_EQ(g_m.cr, 0);
        ASSERT_EQ(g_m.bad_values, 1);
    }
    /* The address-database members: a registration and an owner are
     * recognised and there is nowhere for them to go. */
    ASSERT_EQ(parse(AVLC("\"src\":{\"addr\":\"D00001\",\"type\":\"Aircraft\","
                         "\"status\":\"Airborne\",\"regnr\":\"XX-TST\","
                         "\"typecode\":\"ZZZZ\",\"opercode\":\"XXX\","
                         "\"manuf\":\"Invented\",\"model\":\"Invented 1\","
                         "\"owner\":\"Nobody In Particular\"},"
                         "\"dst\":{\"addr\":\"D0A001\",\"type\":\"Ground station\","
                         "\"airport_code\":\"ZZZZ\",\"location\":\"Nowhere\","
                         "\"details\":\"Invented\"}")), 1);
    ASSERT_EQ(g_m.other_keys, 0);
    ASSERT_EQ(g_m.bad_values, 0);
    ASSERT_EQ(g_m.src_addr, 0xD00001u);
    ASSERT_EQ(g_m.has_dst, 1);
}

/* The payload is stepped over by depth, iteratively: a tree as deep as
 * the bound is read, one deeper is a malformed line, and one very much
 * deeper costs no stack.
 *
 * Absence assertions, each seen red under a named mutation and
 * restored: the depth bound with jskip()'s `if (depth >= VDL2_MAX_DEPTH)
 * return -1` removed (the 65-deep line became a message); the bracket
 * pairing with its `(kinds & 1u) != ...` test removed (a `[` closed by
 * `}` was accepted, in test_bad_lines_refused_by_reason). */
static void test_nested_values_bounded(void) {
    static char line[VDL2_MAX_LINE + 1];
    static const char head[] = "{\"vdl2\":{\"avlc\":{" SRC_OK ",\"p\":";
    /* Arrays and objects alternating, d containers deep around a 1. */
    static const int depths[] = { 1, 2, VDL2_MAX_DEPTH, VDL2_MAX_DEPTH + 1 };
    for (size_t i = 0; i < sizeof(depths) / sizeof(depths[0]); i++) {
        const int d = depths[i];
        size_t k = sizeof(head) - 1;
        memcpy(line, head, k);
        for (int j = 0; j < d; j++) {
            if (j % 2 == 0) line[k++] = '[';
            else { memcpy(line + k, "{\"a\":", 5); k += 5; }
        }
        line[k++] = '1';
        for (int j = d - 1; j >= 0; j--) line[k++] = (j % 2 == 0) ? ']' : '}';
        memcpy(line + k, "}}}", 4);
        if (d <= VDL2_MAX_DEPTH) {
            ASSERT_EQ(parse(line), 1);
            ASSERT_EQ(g_m.payload, 1);
            ASSERT_EQ(g_m.other_keys, 0);
        } else {
            ASSERT_EQ(parse(line), -1);
            ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
        }
    }
    /* Far past the bound, all one bracket (fits VDL2_MAX_LINE): refused
     * at the bound, with no recursion to run out of stack on. */
    {
        size_t k = sizeof(head) - 1;
        memcpy(line, head, k);
        memset(line + k, '[', 30000); k += 30000;
        memset(line + k, ']', 30000); k += 30000;
        memcpy(line + k, "}}}", 4);
        ASSERT_EQ(parse(line), -1);
        ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
    }
    /* A scalar member of `avlc` that is on no list is an unknown key,
     * not a payload; an array is a payload as an object is. */
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"future\":3,\"also\":\"x\",\"n\":null")), 1);
    ASSERT_EQ(g_m.payload, 0);
    ASSERT_EQ(g_m.other_keys, 3);
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"raw\":[1,2,255]")), 1);
    ASSERT_EQ(g_m.payload, 1);
    ASSERT_EQ(g_m.other_keys, 0);
    /* An unknown member of `vdl2` or of the line, container or not. */
    ASSERT_EQ(parse("{\"x\":[1],\"vdl2\":{\"y\":{\"z\":1},\"w\":2,\"avlc\":{"
                    SRC_OK "}}}"), 1);
    ASSERT_EQ(g_m.other_keys, 3);
    ASSERT_EQ(g_m.payload, 0);
    /* Braces and quotes inside a payload string are text. */
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"p\":{\"t\":\"}}}]\\\"{[\"}")), 1);
    ASSERT_EQ(g_m.payload, 1);
    /* A payload BEFORE the members sloth keeps does not hide them: the
     * parser does not depend on dumpvdl2's order. */
    ASSERT_EQ(parse("{\"vdl2\":{\"avlc\":{\"p\":{\"src\":{\"addr\":\"D0FFFF\","
                    "\"type\":\"Aircraft\"}}," SRC_OK ",\"cr\":\"Response\"},"
                    "\"freq\":136975000}}"), 1);
    ASSERT_EQ(g_m.src_addr, 0xD00001u);     /* not the payload's look-alike */
    ASSERT_EQ(g_m.cr, VDL2_CR_RESPONSE);
    ASSERT_EQ(g_m.freq_hz, 136975000u);
    /* A member given twice: the last one wins, a bad last one included. */
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"src\":{\"addr\":\"D00009\","
                         "\"type\":\"Ground station\"}")), 1);
    ASSERT_EQ(g_m.src_addr, 0xD00009u);
    ASSERT_EQ(g_m.src_type, VDL2_ADDR_GROUND);
    ASSERT_EQ(parse(AVLC(SRC_OK ",\"src\":5")), -1);
    ASSERT_EQ(g_why, VDL2_REJ_NO_SRC);
}

/* Review of #301 slice 1: numbers at the edges of the conversions, and
 * the two public entry points given no line.
 *
 * Absence assertions, each seen red and restored:
 *   - `*out` zeroed on every return: before the fix vdl2_line_parse()
 *     returned for a NULL line without touching *out, and
 *     vdl2_feed_line() then added that struct's bad_values, other_keys
 *     and payload to the counters (the 0xff fill below read back as
 *     65535 bad values); vdl2_feed_line(NULL, n) with n > 0 read line[0].
 *   - no wrap: with the frequency test made on `(uint32_t)(long long)d`
 *     instead of on the double, 136975000 + 2^32 was kept as 136975000.
 *   - the 40-digit bound: with jnum()'s `digits > 40` raised to 400 the
 *     41-digit line became a message. */
static void test_number_edges_and_no_line(void) {
    /* A value that would be in range only after a 32-bit wrap is out of
     * range: the bound is tested on the number read, before any cast. */
    ASSERT_EQ(parse(VDL2("\"freq\":4431942296")), 1);       /* +2^32 */
    ASSERT_EQ(g_m.has_freq, 0);
    ASSERT_EQ(g_m.freq_hz, 0u);
    ASSERT_EQ(g_m.bad_values, 1);
    ASSERT_EQ(parse(VDL2("\"burst_len_octets\":4294967388")), 1);  /* 92 + 2^32 */
    ASSERT_EQ(g_m.has_burst, 0);
    ASSERT_EQ(g_m.bad_values, 1);
    ASSERT_EQ(parse(VDL2("\"octets_corrected_by_fec\":18446744073709551617")), 1);
    ASSERT_EQ(g_m.has_fec, 0);                              /* 1 + 2^64 */
    ASSERT_EQ(g_m.bad_values, 1);
    /* Forty digits are a number (far out of range: a bad value); one
     * more is a syntax error to this parser, and the line is refused
     * (src/vdl2.h, vdl2_line_parse()). */
    ASSERT_EQ(parse(VDL2("\"freq\":1369750001369750001369750001369750001369")), 1);
    ASSERT_EQ(g_m.has_freq, 0);
    ASSERT_EQ(g_m.bad_values, 1);
    ASSERT_EQ(parse(VDL2("\"freq\":13697500013697500013697500013697500013697")), -1);
    ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
    /* A repeated object is read over the first, member by member: the
     * second `vdl2` carries no `avlc`, and the first one's stands. */
    ASSERT_EQ(parse("{\"vdl2\":{\"avlc\":{" SRC_OK "}},"
                    "\"vdl2\":{\"freq\":136975000}}"), 1);
    ASSERT_EQ(g_m.src_addr, 0xD00001u);
    ASSERT_EQ(g_m.freq_hz, 136975000u);

    /* No line: refused, and *out is zeroed all the same. */
    memset(&g_m, 0xff, sizeof(g_m));
    ASSERT_EQ(vdl2_line_parse(NULL, 0, &g_m, &g_why), -1);
    ASSERT_EQ(g_why, VDL2_REJ_MALFORMED);
    ASSERT_EQ(g_m.bad_values, 0);
    ASSERT_EQ(g_m.other_keys, 0);
    ASSERT_EQ(g_m.payload, 0);
    ASSERT_EQ(g_m.src_addr, 0u);
    /* ... so feeding none counts nothing and reads nothing. */
    vdl2_reset();
    vdl2_set_source("file:/x");
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(vdl2_feed_line(NULL, 0, 1000), -1);
    ASSERT_EQ(vdl2_feed_line(NULL, 5, 1000), -1);
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2.lines, 0u);
    ASSERT_EQ(s.vdl2.bad_lines, 0u);
    ASSERT_EQ(s.vdl2.bad_values, 0u);
    ASSERT_EQ(s.vdl2.other_keys, 0u);
    ASSERT_EQ(s.vdl2.payloads, 0u);
    ASSERT_EQ(s.vdl2_count, 0);
    vdl2_reset();
}

static void test_spec_parse(void) {
    char path[64], err[200];
    ASSERT_EQ(vdl2_spec_parse("/var/lib/dumpvdl2/vdl2.jsonl", path, sizeof(path),
                              err, sizeof(err)), 0);
    ASSERT_STR(path, "/var/lib/dumpvdl2/vdl2.jsonl");
    ASSERT_EQ(vdl2_spec_parse("file:///var/lib/dumpvdl2/vdl2.jsonl", path,
                              sizeof(path), err, sizeof(err)), 0);
    ASSERT_STR(path, "/var/lib/dumpvdl2/vdl2.jsonl");
    static const struct { const char *spec, *why; } bad[] = {
        { "", "empty SPEC" },
        { "vdl2.jsonl", "want an absolute path" },
        { "./vdl2.jsonl", "want an absolute path" },
        { "file://host/var/vdl2.jsonl",
          "file:// takes a local absolute path (file:///path), not a host" },
        { "file://", "file:// takes a local absolute path (file:///path), "
                     "not a host" },
        { "udp://127.0.0.1:5555",
          "unsupported scheme: want an absolute path or file:///path to "
          "dumpvdl2's JSON file (--output decoded:json:file:path=...)" },
        { "zmq://tcp://127.0.0.1:5555",
          "unsupported scheme: want an absolute path or file:///path to "
          "dumpvdl2's JSON file (--output decoded:json:file:path=...)" },
        { "/", "want a file, not a directory" },
        { "/var/lib/dumpvdl2/", "want a file, not a directory" },
        { "/a/path/that/is/much/too/long/for/the/sixty-four/byte/buffer/here.jsonl",
          "path too long" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        err[0] = '\0';
        ASSERT_EQ(vdl2_spec_parse(bad[i].spec, path, sizeof(path), err,
                                  sizeof(err)), -1);
        ASSERT_STR(err, bad[i].why);
    }
    ASSERT_EQ(vdl2_spec_parse(NULL, path, sizeof(path), err, sizeof(err)), -1);
    /* The error text is optional. */
    ASSERT_EQ(vdl2_spec_parse("x", path, sizeof(path), NULL, 0), -1);
}

/* ── The table ─────────────────────────────────────────────────── */

static const vdl2_station_t *row(const sloth_state_t *s, uint32_t addr, int type) {
    for (int i = 0; i < s->vdl2_count; i++)
        if (s->vdl2_rows[i].addr == addr && s->vdl2_rows[i].type == type)
            return &s->vdl2_rows[i];
    return NULL;
}

/* One row per (address, type); the host's clock; sticky values; the
 * command belongs to its frame.
 *
 * Absence assertions, each seen red under a named mutation and
 * restored: the two-rows claim with `&& st->type == k->type` removed
 * from st_key_eq() (the ground station merged into the aircraft's
 * row); the cleared command with merge()'s `st->cmd = m->cmd` made
 * conditional on a command being present (the I frame kept the S
 * frame's "RR"). */
static void test_table_keyed_and_sticky(void) {
    vdl2_reset();
    vdl2_set_source("file:/x");
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(feed(L_ACARS, 1000), 1);
    ASSERT_EQ(feed(L_RR, 1001), 1);
    ASSERT_EQ(feed(L_XID, 1002), 1);
    vdl2_health_poll(&s, 1002);
    ASSERT_EQ(s.vdl2_count, 3);
    ASSERT_EQ(s.vdl2.stations, 3);
    ASSERT_EQ(s.vdl2.msgs, 3u);
    ASSERT_EQ(s.vdl2.lines, 3u);
    ASSERT_EQ(s.vdl2.payloads, 2u);
    ASSERT_EQ(s.vdl2.last_msg, 1002);
    const vdl2_station_t *a = row(&s, 0xD00001, VDL2_ADDR_AIRCRAFT);
    ASSERT(a != NULL);
    if (!a) { vdl2_reset(); return; }
    /* The host's clock at the read, not the line's `t` (1798675200). */
    ASSERT_EQ(a->first_seen, 1000);
    ASSERT_EQ(a->last_seen, 1000);
    ASSERT_EQ(a->msgs, 1u);
    ASSERT_EQ(a->payloads, 1u);
    ASSERT_EQ(a->status, VDL2_STATUS_AIRBORNE);
    ASSERT_EQ(a->frame_type, VDL2_FRAME_I);
    ASSERT_EQ(a->cmd, VDL2_CMD_NONE);
    ASSERT_EQ(a->dst_addr, 0xD0A001u);
    ASSERT_EQ(a->freq_hz, 136975000u);

    /* The same 24 bits as a ground station is another station. */
    ASSERT_EQ(feed(AVLC("\"src\":{\"addr\":\"D00001\","
                        "\"type\":\"Ground station\"}"), 1003), 1);
    /* The aircraft again: an S frame with no signal figures, then an I
     * frame with no status. */
    ASSERT_EQ(feed(AVLC("\"src\":{\"addr\":\"D00001\",\"type\":\"Aircraft\","
                        "\"status\":\"On ground\"},\"frame_type\":\"S\","
                        "\"cmd\":\"Receive Ready\""), 1004), 1);
    vdl2_health_poll(&s, 1004);
    ASSERT_EQ(s.vdl2_count, 4);
    ASSERT(row(&s, 0xD00001, VDL2_ADDR_GROUND) != NULL);
    a = row(&s, 0xD00001, VDL2_ADDR_AIRCRAFT);
    ASSERT(a != NULL);
    if (!a) { vdl2_reset(); return; }
    ASSERT_EQ(a->msgs, 2u);
    ASSERT_EQ(a->first_seen, 1000);
    ASSERT_EQ(a->last_seen, 1004);
    ASSERT_EQ(a->status, VDL2_STATUS_ON_GROUND);
    ASSERT_EQ(a->cmd, VDL2_CMD_RR);
    /* Sticky: the line carried no level, frequency or destination. */
    ASSERT_EQ(a->has_sig, 1);
    ASSERT_NEAR(a->sig_dbfs, -18.5, 1e-9);
    ASSERT_EQ(a->freq_hz, 136975000u);
    ASSERT_EQ(a->has_dst, 1);
    ASSERT_EQ(a->dst_addr, 0xD0A001u);
    ASSERT_EQ(a->payloads, 1u);

    ASSERT_EQ(feed(AVLC(SRC_OK ",\"frame_type\":\"I\"") , 1005), 1);
    vdl2_health_poll(&s, 1005);
    a = row(&s, 0xD00001, VDL2_ADDR_AIRCRAFT);
    ASSERT(a != NULL);
    if (!a) { vdl2_reset(); return; }
    ASSERT_EQ(a->frame_type, VDL2_FRAME_I);
    ASSERT_EQ(a->cmd, VDL2_CMD_NONE);          /* not the S frame's RR */
    ASSERT_EQ(a->status, VDL2_STATUS_ON_GROUND);   /* sticky */
    /* A message fed with no type, or an address over 24 bits, is no
     * station (vdl2_feed_msg() is public). */
    vdl2_msg_t m;
    memset(&m, 0, sizeof(m));
    m.src_addr = 0xD00077;
    vdl2_feed_msg(&m, 1006);
    m.src_type = VDL2_ADDR_AIRCRAFT;
    m.src_addr = 0x1000000;
    vdl2_feed_msg(&m, 1006);
    vdl2_feed_msg(NULL, 1006);
    vdl2_health_poll(&s, 1006);
    ASSERT_EQ(s.vdl2_count, 4);
    ASSERT_EQ(s.vdl2.msgs, 6u);
    vdl2_reset();
}

/* The table is bounded: a new station past VDL2_MAX_STATIONS displaces
 * the least recently heard, and the loss is tallied both in the
 * source's own counter and in the process-wide `evict_vdl2`. */
static void test_table_bounded_and_eviction_tallied(void) {
    vdl2_reset();
    sh_evict_reset();
    vdl2_set_source("file:/x");
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    char line[160];
    for (int i = 0; i < VDL2_MAX_STATIONS; i++) {
        snprintf(line, sizeof(line), AVLC("\"src\":{\"addr\":\"%06X\","
                 "\"type\":\"Aircraft\"}"), 0xD00000u + (unsigned)i);
        /* Staggered, so "least recently heard" is the first and no tie. */
        ASSERT_EQ(feed(line, 1000 + i), 1);
    }
    vdl2_health_poll(&s, 5000);
    ASSERT_EQ(s.vdl2_count, VDL2_MAX_STATIONS);
    ASSERT_EQ(s.vdl2.evicted, 0u);
    ASSERT_EQ(sh_evict_count(SH_EVICT_VDL2), 0u);

    for (int i = 0; i < 3; i++) {
        snprintf(line, sizeof(line), AVLC("\"src\":{\"addr\":\"%06X\","
                 "\"type\":\"Aircraft\"}"), 0xD10000u + (unsigned)i);
        ASSERT_EQ(feed(line, 6000 + i), 1);
    }
    vdl2_health_poll(&s, 6003);
    ASSERT_EQ(s.vdl2_count, VDL2_MAX_STATIONS);        /* still bounded */
    ASSERT_EQ(s.vdl2.stations, VDL2_MAX_STATIONS);
    ASSERT_EQ(s.vdl2.evicted, 3u);
    ASSERT_EQ(sh_evict_count(SH_EVICT_VDL2), 3u);
    ASSERT_STR(sh_evict_name(SH_EVICT_VDL2), "vdl2");
    /* The three oldest went; the three newest are there. */
    ASSERT(row(&s, 0xD00000, VDL2_ADDR_AIRCRAFT) == NULL);
    ASSERT(row(&s, 0xD00001, VDL2_ADDR_AIRCRAFT) == NULL);
    ASSERT(row(&s, 0xD00002, VDL2_ADDR_AIRCRAFT) == NULL);
    ASSERT(row(&s, 0xD00003, VDL2_ADDR_AIRCRAFT) != NULL);
    ASSERT(row(&s, 0xD10000, VDL2_ADDR_AIRCRAFT) != NULL);
    ASSERT(row(&s, 0xD10002, VDL2_ADDR_AIRCRAFT) != NULL);
    /* Every message still counted, evicted or not. */
    ASSERT_EQ(s.vdl2.msgs, (uint64_t)VDL2_MAX_STATIONS + 3u);
    vdl2_reset();
    sh_evict_reset();
}

/* Not configured, waiting (never read, or the file missing), live,
 * error; a quiet channel is still live. */
static void test_states(void) {
    vdl2_reset();
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 0);
    ASSERT_EQ(s.vdl2.state, VDL2_NONE);
    ASSERT_EQ(s.vdl2.configured, 0);
    vdl2_set_source("file:/x");
    vdl2_health_poll(&s, 0);
    ASSERT_EQ(s.vdl2.state, VDL2_WAITING);
    ASSERT_STR(s.vdl2.src, "file:/x");
    vdl2_note_missing();
    vdl2_health_poll(&s, 0);
    ASSERT_EQ(s.vdl2.state, VDL2_WAITING);
    ASSERT_EQ(s.vdl2.missing, 1);
    ASSERT_EQ(s.vdl2.read_errors, 0u);
    vdl2_note_read(1798675200, 10, 0, 0);
    vdl2_health_poll(&s, 1798675200);
    ASSERT_EQ(s.vdl2.state, VDL2_LIVE);
    ASSERT_EQ(s.vdl2.missing, 0);
    ASSERT_EQ(s.vdl2.bytes, 10u);
    /* An hour with no frame: the file is fine, so the state is. */
    vdl2_health_poll(&s, 1798678800);
    ASSERT_EQ(s.vdl2.state, VDL2_LIVE);
    vdl2_note_read_error("read: Input/output error");
    vdl2_health_poll(&s, 0);
    ASSERT_EQ(s.vdl2.state, VDL2_ERROR);
    ASSERT_EQ(s.vdl2.read_errors, 1u);
    ASSERT_STR(s.vdl2.err, "read: Input/output error");
    vdl2_note_read(1798675201, 0, 1, 1);
    vdl2_health_poll(&s, 0);
    ASSERT_EQ(s.vdl2.state, VDL2_LIVE);
    ASSERT_STR(s.vdl2.err, "");
    ASSERT_EQ(s.vdl2.rotations, 1u);
    ASSERT_EQ(s.vdl2.truncations, 1u);
    ASSERT_STR(vdl2_state_name(VDL2_NONE), "none");
    ASSERT_STR(vdl2_state_name(VDL2_WAITING), "waiting");
    ASSERT_STR(vdl2_state_name(VDL2_LIVE), "live");
    ASSERT_STR(vdl2_state_name(VDL2_ERROR), "error");
    ASSERT_STR(vdl2_state_name(99), "none");
    vdl2_health_poll(NULL, 0);                 /* no state: no crash */
    vdl2_reset();
    vdl2_health_poll(&s, 0);
    ASSERT_EQ(s.vdl2.state, VDL2_NONE);
    ASSERT_EQ(s.vdl2_count, 0);
}

/* Every refusal reaches its own counter, and a refused line's own
 * tallies still count. */
static void test_reject_counters(void) {
    vdl2_reset();
    vdl2_set_source("file:/x");
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(feed("not json", 1000), -1);
    ASSERT_EQ(feed("{\"vdl2\":{", 1000), -1);
    ASSERT_EQ(feed("{\"hfdl\":{\"freq\":1}}", 1000), -1);
    ASSERT_EQ(feed("{\"vdl2\":{\"freq\":1}}", 1000), -1);
    ASSERT_EQ(feed(AVLC("\"future\":1,\"p\":{\"a\":1}"), 1000), -1);
    vdl2_note_bad_line();
    ASSERT_EQ(feed("", 1000), 0);            /* blank: not a line, not bad */
    ASSERT_EQ(feed("  \r", 1000), 0);
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2.lines, 6u);
    ASSERT_EQ(s.vdl2.bad_lines, 6u);
    ASSERT_EQ(s.vdl2.msgs, 0u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_NOT_OBJECT], 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_MALFORMED], 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_NOT_VDL2], 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_NO_AVLC], 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_NO_SRC], 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_OVERSIZE], 1u);
    /* The sum is the bad-line count: no refusal escapes the breakout. */
    uint64_t sum = 0;
    for (int i = 0; i < VDL2_REJ_COUNT; i++) sum += s.vdl2.rej[i];
    ASSERT_EQ(sum, s.vdl2.bad_lines);
    /* The refused lines' own tallies: `hfdl` (1), the out-of-band
     * `freq` (1 bad value), `future` (1) and the payload (1). */
    ASSERT_EQ(s.vdl2.other_keys, 2u);
    ASSERT_EQ(s.vdl2.bad_values, 1u);
    ASSERT_EQ(s.vdl2.payloads, 1u);
    ASSERT_EQ(s.vdl2_count, 0);
    ASSERT_EQ(s.vdl2.last_msg, 0);
    vdl2_reset();
}

/* ── The change signature ──────────────────────────────────────── *
 *
 * Absence assertions, each seen red under a named mutation and
 * restored: the message count out of the signature with st->msgs mixed
 * into vdl2_station_sig(); the level band with the raw sig_dbfs
 * (times 1000) signed in place of the held band; the per-frame facts out of
 * it with st->cmd mixed in. */
static void test_signature_bands(void) {
    vdl2_station_t st;
    memset(&st, 0, sizeof(st));
    st.addr = 0xD00001;
    st.type = VDL2_ADDR_AIRCRAFT;
    st.first_seen = 1000;
    st.status = VDL2_STATUS_AIRBORNE;
    st.has_sig = 1;  st.sig_dbfs = -18.5; st.sig_band = -7;
    st.has_freq = 1; st.freq_hz = 136975000;
    const uint64_t base = vdl2_station_sig(&st);
    ASSERT_EQ(vdl2_station_sig(&st), base);

    /* What moves with every frame is not in it. */
    vdl2_station_t t = st;
    t.msgs = 500; t.payloads = 40; t.last_seen = 99999;
    ASSERT_EQ(vdl2_station_sig(&t), base);
    t = st;
    t.cr = VDL2_CR_RESPONSE; t.frame_type = VDL2_FRAME_S; t.cmd = VDL2_CMD_RR;
    ASSERT_EQ(vdl2_station_sig(&t), base);
    t = st;
    t.has_dst = 1; t.dst_addr = 0xD0A001; t.dst_type = VDL2_ADDR_GROUND;
    ASSERT_EQ(vdl2_station_sig(&t), base);
    t = st;
    t.has_noise = 1; t.noise_dbfs = -44; t.has_skew = 1; t.skew_ppm = 3;
    t.has_fec = 1; t.fec_octets = 2; t.has_burst = 1; t.burst_octets = 300;
    ASSERT_EQ(vdl2_station_sig(&t), base);

    /* A level that moves inside its band is no change; across it, one. */
    ASSERT_EQ(vdl2_sig_band(-18.5), -7);
    ASSERT_EQ(vdl2_sig_band(-20.9), -7);
    ASSERT_EQ(vdl2_sig_band(-21.0), -7);
    ASSERT_EQ(vdl2_sig_band(-21.1), -8);
    ASSERT_EQ(vdl2_sig_band(0.0), 0);
    ASSERT_EQ(vdl2_sig_band(2.9), 0);
    /* Signed is the band the row HOLDS, not the level's own. */
    t = st; t.sig_dbfs = -21.1;
    ASSERT_EQ(vdl2_station_sig(&t), base);
    t = st; t.sig_band = -8;
    ASSERT_NE(vdl2_station_sig(&t), base);
    /* The frequency is its 25 kHz channel. */
    ASSERT_EQ(vdl2_freq_band(136975000), 5479);
    ASSERT_EQ(vdl2_freq_band(136975999), 5479);
    ASSERT_EQ(vdl2_freq_band(136950000), 5478);
    t = st; t.freq_hz = 136975400;
    ASSERT_EQ(vdl2_station_sig(&t), base);
    t = st; t.freq_hz = 136725000;
    ASSERT_NE(vdl2_station_sig(&t), base);

    /* What a reader would call a change is one. */
    t = st; t.status = VDL2_STATUS_ON_GROUND;
    ASSERT_NE(vdl2_station_sig(&t), base);
    t = st; t.first_seen = 2000;             /* evicted and back */
    ASSERT_NE(vdl2_station_sig(&t), base);
    t = st; t.addr = 0xD00002;
    ASSERT_NE(vdl2_station_sig(&t), base);
    t = st; t.type = VDL2_ADDR_GROUND;
    ASSERT_NE(vdl2_station_sig(&t), base);
    /* Absent is not band 0. */
    t = st; t.sig_band = 0;
    const uint64_t zero = vdl2_station_sig(&t);
    t.has_sig = 0;
    ASSERT_NE(vdl2_station_sig(&t), zero);
    ASSERT_EQ(vdl2_station_sig(NULL), vdl2_station_sig(NULL));
}

/* The held band (#301 slice 2). Band -7 is [-21, -18); held, it is kept
 * over [-22.5, -16.5). A level that hovers on an edge moves nothing; one
 * that leaves the widened band takes the band it is in, and then the
 * same margin holds it there. */
static void test_level_band_is_held(void) {
    ASSERT_EQ(vdl2_sig_hold(0, 99, -18.5), -7);      /* no level before */
    ASSERT_EQ(vdl2_sig_hold(1, -7, -21.1), -7);
    ASSERT_EQ(vdl2_sig_hold(1, -7, -22.5), -7);
    ASSERT_EQ(vdl2_sig_hold(1, -7, -22.6), -8);
    ASSERT_EQ(vdl2_sig_hold(1, -7, -16.6), -7);
    ASSERT_EQ(vdl2_sig_hold(1, -7, -16.5), -6);
    ASSERT_EQ(vdl2_sig_hold(1, -8, -20.9), -8);      /* and not back */
    ASSERT_EQ(vdl2_sig_hold(1, -7, -40.0), -14);     /* the level's own */

    /* Through the table: forty frames either side of -21.0 are one
     * signature, and a level 4 dB off is another. */
    vdl2_reset();
    vdl2_set_source("file:/x");
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(feed(VDL2("\"sig_level\":-20.900000"), 1000), 1);
    vdl2_health_poll(&s, 1000);
    const vdl2_station_t *a = row(&s, 0xD00001, VDL2_ADDR_AIRCRAFT);
    ASSERT(a != NULL);
    if (!a) { vdl2_reset(); return; }
    const uint64_t sig = vdl2_station_sig(a);
    int moved = 0;
    for (int i = 0; i < 40; i++) {
        feed(i & 1 ? VDL2("\"sig_level\":-20.900000")
                   : VDL2("\"sig_level\":-21.100000"), 1001 + i);
        vdl2_health_poll(&s, 1001 + i);
        a = row(&s, 0xD00001, VDL2_ADDR_AIRCRAFT);
        if (!a || vdl2_station_sig(a) != sig) moved++;
    }
    ASSERT_EQ(moved, 0);
    feed(VDL2("\"sig_level\":-24.900000"), 1100);
    vdl2_health_poll(&s, 1100);
    a = row(&s, 0xD00001, VDL2_ADDR_AIRCRAFT);
    ASSERT(a != NULL);
    if (a) ASSERT_NE(vdl2_station_sig(a), sig);
    vdl2_reset();
}

/* ── The reader against a real file ────────────────────────────── */

static char g_dir[TEST_TMP_MAX];
static char g_file[TEST_TMP_MAX + 32];

static void append(const char *path, const char *body) {
    FILE *fp = fopen(path, "a");     /* what dumpvdl2 does ("a+") */
    ASSERT(fp != NULL);
    if (!fp) return;
    fputs(body, fp);
    fclose(fp);
}

static int configure(void) {
    char spec[TEST_TMP_MAX + 48], err[200];
    snprintf(spec, sizeof(spec), "file://%s", g_file);
    vdl2_reset();
    return vdl2_reader_configure(spec, err, sizeof(err));
}

/* The first look at a file dumpvdl2 already wrote skips its history;
 * then new lines, a partial line held for the next poll, blank lines,
 * an overlong line skipped to its newline and counted once however
 * many polls it spans, copytruncate (size below the offset: from 0)
 * and a rename rotation (a new inode: from 0).
 *
 * Absence assertions, each seen red under a named mutation and
 * restored: the seek-to-end with `g_at.off = sb.st_size` replaced by
 * `= 0` (the pre-run line became a station); the truncation branch with
 * its `sb.st_size < g_at.off` test removed (the shrunk file read
 * nothing); the partial-line hold with take()'s `if (!nl) break`
 * feeding the fragment (the half line became a bad line); the
 * counted-once claim with take()'s `g_skip = 1` removed (the line
 * longer than three polls was counted again on each). */
static void test_reader_tails_a_file(void) {
    g_dir[0] = '\0';
    ASSERT(mkdtemp(test_tmp_tpl(g_dir, sizeof(g_dir), "sloth_vdl2_XXXXXX")) != NULL);
    snprintf(g_file, sizeof(g_file), "%s/vdl2.jsonl", g_dir);
    append(g_file, L_ACARS "\n");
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

    /* New lines, a blank one, and a last line cut mid-write. */
    append(g_file, "\n" L_RR "\n{\"vdl2\":{\"avlc\":{\"src\":{\"addr\":\"D0");
    ASSERT(vdl2_reader_poll_once(1001) > 0);
    vdl2_health_poll(&s, 1001);
    ASSERT_EQ(s.vdl2_count, 1);
    ASSERT_EQ(s.vdl2_rows[0].addr, 0xD0A001u);
    ASSERT_EQ(s.vdl2.lines, 1u);            /* the blank line is none */
    ASSERT_EQ(s.vdl2.bad_lines, 0u);        /* the fragment is not yet a line */

    append(g_file, "0005\",\"type\":\"Aircraft\"}}}}\n");
    ASSERT(vdl2_reader_poll_once(1002) > 0);
    vdl2_health_poll(&s, 1002);
    ASSERT_EQ(s.vdl2_count, 2);
    ASSERT_EQ(s.vdl2.msgs, 2u);
    ASSERT_EQ(s.vdl2.bad_lines, 0u);
    ASSERT(row(&s, 0xD00005, VDL2_ADDR_AIRCRAFT) != NULL);
    ASSERT_EQ(vdl2_reader_poll_once(1003), 0);        /* nothing new */

    /* An overlong line, in two appends, then a good one: one bad line. */
    static char big[VDL2_MAX_LINE + 200];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    append(g_file, big);
    ASSERT(vdl2_reader_poll_once(1004) > 0);
    append(g_file, big);
    append(g_file, "\n" L_XID "\n");
    ASSERT(vdl2_reader_poll_once(1005) > 0);
    vdl2_health_poll(&s, 1005);
    ASSERT_EQ(s.vdl2.bad_lines, 1u);
    ASSERT_EQ(s.vdl2.rej[VDL2_REJ_OVERSIZE], 1u);
    ASSERT_EQ(s.vdl2.msgs, 3u);

    /* A line with no end for longer than three whole polls' worth: it
     * is still one bad line, and the line after it is read. */
    {
        FILE *fp = fopen(g_file, "a");
        ASSERT(fp != NULL);
        if (fp) {
            for (int i = 0; i < 13; i++) fputs(big, fp);   /* > 3 x 256 KiB */
            fclose(fp);
        }
        int polls = 0;
        while (vdl2_reader_poll_once(1006) > 0 && polls < 16) polls++;
        ASSERT_GE(polls, 4);
        vdl2_health_poll(&s, 1006);
        ASSERT_EQ(s.vdl2.bad_lines, 2u);
        ASSERT_EQ(s.vdl2.rej[VDL2_REJ_OVERSIZE], 2u);
        append(g_file, "\n" L_MIN("D00006") "\n");
        ASSERT(vdl2_reader_poll_once(1007) > 0);
        vdl2_health_poll(&s, 1007);
        ASSERT_EQ(s.vdl2.bad_lines, 2u);
        ASSERT_EQ(s.vdl2.msgs, 4u);
    }

    /* copytruncate: logrotate empties the file in place. */
    ASSERT_EQ(truncate(g_file, 0), 0);
    append(g_file, L_ACARS "\n");
    ASSERT(vdl2_reader_poll_once(1008) > 0);
    vdl2_health_poll(&s, 1008);
    ASSERT_EQ(s.vdl2.truncations, 1u);
    ASSERT_EQ(s.vdl2.msgs, 5u);

    /* A rename rotation: a new file at the path, read from its start. */
    char old[TEST_TMP_MAX + 48];
    snprintf(old, sizeof(old), "%s.1", g_file);
    ASSERT_EQ(rename(g_file, old), 0);
    append(g_file, L_RR "\n");
    ASSERT(vdl2_reader_poll_once(1009) > 0);
    vdl2_health_poll(&s, 1009);
    ASSERT_EQ(s.vdl2.rotations, 1u);
    ASSERT_EQ(s.vdl2.msgs, 6u);
    unlink(old);

    /* Missing: waiting, nothing counted; the file that appears is new
     * and read from its start. */
    unlink(g_file);
    ASSERT_EQ(vdl2_reader_poll_once(1010), -1);
    vdl2_health_poll(&s, 1010);
    ASSERT_EQ(s.vdl2.state, VDL2_WAITING);
    ASSERT_EQ(s.vdl2.missing, 1);
    ASSERT_EQ(s.vdl2.read_errors, 0u);          /* missing is not an error */
    append(g_file, L_XID "\n");
    ASSERT(vdl2_reader_poll_once(1011) > 0);
    vdl2_health_poll(&s, 1011);
    ASSERT_EQ(s.vdl2.state, VDL2_LIVE);
    ASSERT_EQ(s.vdl2.msgs, 7u);
    ASSERT_EQ(s.vdl2.rotations, 1u);            /* appearing is no rotation */

    /* A directory where the file should be: an error, counted. */
    unlink(g_file);
    ASSERT_EQ(mkdir(g_file, 0700), 0);
    ASSERT_EQ(vdl2_reader_poll_once(1012), -1);
    vdl2_health_poll(&s, 1012);
    ASSERT_EQ(s.vdl2.state, VDL2_ERROR);
    ASSERT_STR(s.vdl2.err, "not a regular file");
    ASSERT_EQ(s.vdl2.read_errors, 1u);
    rmdir(g_file);
    vdl2_reader_stop();
    ASSERT_EQ(vdl2_reader_configured(), 0);
    ASSERT_EQ(vdl2_reader_poll_once(1013), -1);     /* no-op once stopped */
    rmdir(g_dir);
    vdl2_reset();
}

/* A file that is not there at the first poll is read from 0 when it
 * appears, and a backlog over VDL2_POLL_BYTES takes more than one poll:
 * the bound is per poll, not per file. */
static void test_reader_new_file_and_cap(void) {
    g_dir[0] = '\0';
    ASSERT(mkdtemp(test_tmp_tpl(g_dir, sizeof(g_dir), "sloth_vdl2_XXXXXX")) != NULL);
    snprintf(g_file, sizeof(g_file), "%s/vdl2.jsonl", g_dir);
    ASSERT_EQ(configure(), 0);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    ASSERT_EQ(vdl2_reader_poll_once(1000), -1);
    FILE *fp = fopen(g_file, "a");
    ASSERT(fp != NULL);
    if (!fp) return;
    int lines = 0;
    for (long b = 0; b < (long)VDL2_POLL_BYTES + 4096; b += (long)sizeof(L_RR)) {
        fputs(L_RR "\n", fp);
        lines++;
    }
    fclose(fp);
    ASSERT_EQ(vdl2_reader_poll_once(1001), (long)VDL2_POLL_BYTES);
    ASSERT(vdl2_reader_poll_once(1002) > 0);
    ASSERT_EQ(vdl2_reader_poll_once(1003), 0);
    vdl2_health_poll(&s, 1003);
    ASSERT_EQ(s.vdl2.msgs, (uint64_t)lines);
    ASSERT_EQ(s.vdl2.bad_lines, 0u);
    ASSERT_EQ(s.vdl2_count, 1);              /* one station, many frames */
    ASSERT_EQ(s.vdl2_rows[0].msgs, (uint32_t)lines);
    vdl2_reader_stop();
    unlink(g_file);
    rmdir(g_dir);
    vdl2_reset();
}

/* A SPEC the parser refuses configures nothing. */
static void test_reader_refuses_bad_spec(void) {
    char err[200];
    vdl2_reset();
    ASSERT_EQ(vdl2_reader_configure("vdl2.jsonl", err, sizeof(err)), -1);
    ASSERT_STR(err, "want an absolute path");
    ASSERT_EQ(vdl2_reader_configured(), 0);
    ASSERT_EQ(vdl2_reader_poll_once(1000), -1);
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    vdl2_health_poll(&s, 1000);
    ASSERT_EQ(s.vdl2.state, VDL2_NONE);
    ASSERT_EQ(s.vdl2.configured, 0);
    vdl2_reset();
}

/* ── The sensor registry ───────────────────────────────────────── */

static uint64_t g_mono;
static time_t   g_wall;
static uint64_t t_mono(void) { return g_mono; }
static time_t   t_wall(void) { return g_wall; }

static int find_sensor(const sloth_state_t *s) {
    for (int i = 0; i < s->sensor_count; i++)
        if (s->sensors[i].kind == SENSOR_VDL2) return i;
    return -1;
}

static void test_sensor_registry_vdl2(void) {
    g_wall = 1798675200; g_mono = 1000000;
    sloth_clock_test_set(t_mono, t_wall);
    vdl2_reset();
    /* The decoders are sloth-rf's: its table, its services. The harness
     * puts sloth-wifi's back before the next test. */
    rf_profile_select();
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    poll_ctx_t ctx;
    poll_ctx_init(&ctx);
    poll_tick(&g_poll_rf, &s, &ctx);
    ASSERT_EQ(find_sensor(&s), -1);           /* nothing without --vdl2 */

    vdl2_set_source("file:/var/lib/dumpvdl2/vdl2.jsonl");
    vdl2_note_missing();
    poll_ctx_init(&ctx);
    poll_tick(&g_poll_rf, &s, &ctx);
    int k = find_sensor(&s);
    ASSERT(k >= 0);
    if (k < 0) { sloth_clock_test_set(NULL, NULL); return; }
    ASSERT_STR(sensor_kind_name(s.sensors[k].kind), "vdl2");
    ASSERT_STR(s.sensors[k].name, "VDL2 decoder");
    ASSERT_EQ(strncmp(s.sensors[k].iface, "file:/var/lib/dumpvdl2/vdl2.jso",
                      sizeof(s.sensors[k].iface) - 1), 0);
    ASSERT_EQ(s.sensor_count, 1);
    ASSERT_EQ(s.sensors[k].state, SENSOR_STATE_PRESENT);   /* missing is no error */

    vdl2_note_read(g_wall, 0, 0, 0);
    feed(L_ACARS, g_wall);
    poll_ctx_init(&ctx);
    poll_tick(&g_poll_rf, &s, &ctx);
    ASSERT_EQ(s.sensors[k].state, SENSOR_STATE_ACTIVE);
    ASSERT_EQ(s.sensors[k].observed, 1u);
    ASSERT_EQ(s.vdl2_count, 1);

    vdl2_note_read_error("open: Permission denied");
    poll_ctx_init(&ctx);
    poll_tick(&g_poll_rf, &s, &ctx);
    ASSERT_EQ(s.sensors[k].state, SENSOR_STATE_ERROR);
    vdl2_note_read(g_wall, 0, 0, 0);
    poll_ctx_init(&ctx);
    poll_tick(&g_poll_rf, &s, &ctx);
    ASSERT_EQ(s.sensors[k].state, SENSOR_STATE_ACTIVE);
    /* SENSOR_VDL2 is appended, so every earlier kind keeps its number:
     * the kind is persisted (include/sloth.h). */
    ASSERT_EQ(SENSOR_VICTRON, SENSOR_VDL2 - 1);
    ASSERT_EQ(SENSOR_VDL2, SENSOR_KIND_COUNT - 1);
    ASSERT_STR(sensor_kind_name(SENSOR_KIND_COUNT), "?");
    sloth_clock_test_set(NULL, NULL);
    vdl2_reset();
}

/* ── sensor_health ─────────────────────────────────────────────── */

static char g_jl[TEST_TMP_MAX];

static void jl_open(void) {
    int fd = mkstemp(test_tmp_tpl(g_jl, sizeof(g_jl), "sloth_vdl2_jl_XXXXXX"));
    if (fd >= 0) close(fd);
    jsonl_close();
    unlink(g_jl);
    ASSERT(jsonl_open(g_jl));
}

static char *read_all(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;
    static char buf[262144];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static int count_of(const char *b, const char *needle) {
    int n = 0;
    for (const char *p = b; (p = strstr(p, needle)) != NULL; p++) n++;
    return n;
}

/* The vdl2_* block is written only with --vdl2, and none of its
 * counters is in the record's signature: ten frames are one line, and
 * a read error is the second. Nothing of the frames' payload, the
 * receiving site's name or an address is in the record - no code path
 * writes one, so that claim is on the absence of the strings in the
 * output and cannot be isolated by a mutation; the comment says so
 * rather than claiming a proved guard.
 *
 * Absence assertions, each seen red under a named mutation and
 * restored: the block's absence without the flag with jsonl_sh_vdl2()'s
 * `if (s->vdl2.configured)` guard removed; the counters out of the
 * signature with `o->vdl2_missing = (int)s->vdl2.msgs` in
 * jsonl_sh_rf_sig() (a line per frame). */
static void test_sensor_health_vdl2_block(void) {
    g_wall = 1798675200; g_mono = 3000000;
    sloth_clock_test_set(t_mono, t_wall);
    vdl2_reset();
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    jl_open();
    vdl2_health_poll(&s, g_wall);
    jsonl_emit_sensor_health_rf(&s);
    jsonl_close();
    char *b = read_all(g_jl);
    ASSERT(b != NULL);
    if (b) {
        ASSERT(strstr(b, "\"type\":\"sensor_health\"") != NULL);
        ASSERT(strstr(b, "\"vdl2_") == NULL);
        /* The eviction breakout is written on every run, flag or not;
         * it is the last of them (appended). */
        ASSERT(strstr(b, "\"evict_iso_sta\":0,\"evict_vdl2\":0,"
                         "\"storage_failures\":") != NULL);
        ASSERT(strstr(b, "\"jsonl_version\":\"" SLOTH_JSONL_VERSION "\"") != NULL);
    }
    unlink(g_jl);

    vdl2_set_source("file:/x");
    jl_open();
    for (int i = 0; i < 10; i++) {
        g_wall++; g_mono += 1000;
        vdl2_note_read(g_wall, 100, 0, 0);
        feed(L_ACARS, g_wall);
        vdl2_health_poll(&s, g_wall);
        jsonl_emit_sensor_health_rf(&s);
    }
    g_wall++; g_mono += 1000;
    vdl2_note_read_error("read: Input/output error");
    vdl2_health_poll(&s, g_wall);
    jsonl_emit_sensor_health_rf(&s);
    jsonl_close();
    b = read_all(g_jl);
    ASSERT(b != NULL);
    if (b) {
        ASSERT_EQ(count_of(b, "\"type\":\"sensor_health\""), 2);
        ASSERT(strstr(b, "\"vdl2_state\":\"live\",\"vdl2_src\":\"file:/x\","
                         "\"vdl2_missing\":0,\"vdl2_last_read\":1798675201,"
                         "\"vdl2_last_msg\":1798675201,\"vdl2_stations\":1,"
                         "\"vdl2_bytes\":100,\"vdl2_lines\":1,"
                         "\"vdl2_msgs\":1,\"vdl2_bad_lines\":0,"
                         "\"vdl2_rej_oversize\":0,\"vdl2_rej_not_object\":0,"
                         "\"vdl2_rej_malformed\":0,\"vdl2_rej_not_vdl2\":0,"
                         "\"vdl2_rej_no_avlc\":0,\"vdl2_rej_no_src\":0,"
                         "\"vdl2_bad_values\":0,\"vdl2_other_keys\":0,"
                         "\"vdl2_payloads\":1,\"vdl2_evicted\":0,"
                         "\"vdl2_truncations\":0,\"vdl2_rotations\":0,"
                         "\"vdl2_read_errors\":0,\"vdl2_err\":\"\"") != NULL);
        ASSERT(strstr(b, "\"vdl2_state\":\"error\"") != NULL);
        ASSERT(strstr(b, "\"vdl2_err\":\"read: Input/output error\"") != NULL);
        /* The block sits last before the tail test_jsonl.c pins. */
        ASSERT(strstr(b, "\"vdl2_err\":\"\",\"intel_pack\":{\"version\":") != NULL);
        /* Radios, not people: what the frames said is not in the
         * record, and neither is who heard or sent them. */
        ASSERT(strstr(b, "TEST-STN") == NULL);
        ASSERT(strstr(b, "XX-TST") == NULL);
        ASSERT(strstr(b, "XX0000") == NULL);
        ASSERT(strstr(b, "INVENTED") == NULL);
        ASSERT(strstr(b, "D00001") == NULL);
        ASSERT(strstr(b, "dumpvdl2") == NULL);
    }
    unlink(g_jl);
    sloth_clock_test_set(NULL, NULL);
    vdl2_reset();
}

/* vdl2_station is change-only (#301 slice 2): a station heard ten
 * times is one record, a landing is one more, the same 24 bits of
 * another type is its own, and the heartbeat repeats a row that stays.
 * An absent field is omitted. No code path writes a "gone" record or a
 * byte of the frame's text, so those two claims are on the absence of
 * the strings in the output; no mutation of a guard isolates them. */
static void test_station_record_change_only(void) {
    g_wall = 1798675200; g_mono = 5000000;
    sloth_clock_test_set(t_mono, t_wall);
    vdl2_reset();
    vdl2_set_source("file:/x");
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    jl_open();
    for (int i = 0; i < 10; i++) {
        feed(L_ACARS, g_wall);
        vdl2_health_poll(&s, g_wall);
        jsonl_emit_vdl2(&s);
        g_wall++; g_mono += 1000;
    }
    char *b = read_all(g_jl);
    ASSERT(b != NULL);
    if (b) {
        ASSERT_EQ(count_of(b, "\"type\":\"vdl2_station\""), 1);
        ASSERT(strstr(b, "\"src\":\"file:/x\",\"addr\":\"d00001\","
                         "\"addr_type\":\"aircraft\",\"first_seen\":1798675200,"
                         "\"last_seen\":1798675200,\"msgs\":1,\"payloads\":1,"
                         "\"status\":\"airborne\",\"cr\":\"command\","
                         "\"frame_type\":\"I\",\"dst_addr\":\"d0a001\","
                         "\"dst_type\":\"ground_station\",\"freq_hz\":136975000,"
                         "\"sig_dbfs\":-18.5,\"noise_dbfs\":-43.") != NULL);
        ASSERT(strstr(b, "\"skew_ppm\":-1.25,\"fec_octets\":1,"
                         "\"burst_octets\":92}") != NULL);
        ASSERT(strstr(b, "\"cmd\"") == NULL);       /* an I frame has none */
    }

    /* The other end of the link, bare; then the aircraft lands. */
    feed(AVLC("\"src\":{\"addr\":\"D00001\",\"type\":\"Ground station\"}"), g_wall);
    feed(AVLC("\"src\":{\"addr\":\"D00001\",\"type\":\"Aircraft\","
              "\"status\":\"On ground\"}"), g_wall);
    vdl2_health_poll(&s, g_wall);
    jsonl_emit_vdl2(&s);
    jsonl_emit_vdl2(&s);
    b = read_all(g_jl);
    ASSERT(b != NULL);
    if (b) {
        ASSERT_EQ(count_of(b, "\"type\":\"vdl2_station\""), 3);
        ASSERT_EQ(count_of(b, "\"addr_type\":\"ground_station\""), 1);
        ASSERT_EQ(count_of(b, "\"status\":\"on_ground\""), 1);
        /* Absent is omitted, never 0 or "". */
        ASSERT(strstr(b, "\"msgs\":1,\"payloads\":0}") != NULL);
    }
    /* Quiet: only the heartbeat, each row once. */
    g_wall += 299; g_mono += 299000;
    jsonl_emit_vdl2(&s);
    b = read_all(g_jl);
    if (b) ASSERT_EQ(count_of(b, "\"type\":\"vdl2_station\""), 3);
    g_wall += 2; g_mono += 2000;
    jsonl_emit_vdl2(&s);
    b = read_all(g_jl);
    if (b) {
        ASSERT_EQ(count_of(b, "\"type\":\"vdl2_station\""), 5);
        ASSERT(strstr(b, "gone") == NULL);
        ASSERT(strstr(b, "TEST-STN") == NULL);
        ASSERT(strstr(b, "XX-TST") == NULL);
        ASSERT(strstr(b, "XX0000") == NULL);
        ASSERT(strstr(b, "INVENTED") == NULL);
    }
    /* Nothing without --vdl2. */
    s.vdl2.configured = 0;
    g_wall += 400; g_mono += 400000;
    jsonl_emit_vdl2(&s);
    b = read_all(g_jl);
    if (b) ASSERT_EQ(count_of(b, "\"type\":\"vdl2_station\""), 5);
    jsonl_close();
    unlink(g_jl);
    sloth_clock_test_set(NULL, NULL);
    vdl2_reset();
}

void run_vdl2_tests(void) {
    TEST_SUITE("vdl2 — dumpvdl2's JSON file (#301, 2026-12-31)");
    RUN_TEST(test_acars_line);
    RUN_TEST(test_s_and_u_frames);
    RUN_TEST(test_blank_lines_skipped);
    RUN_TEST(test_bad_lines_refused_by_reason);
    RUN_TEST(test_truncated_line_never_a_message);
    RUN_TEST(test_oversize_line_refused);
    RUN_TEST(test_out_of_range_values_absent_not_clamped);
    RUN_TEST(test_hostile_strings);
    RUN_TEST(test_nested_values_bounded);
    RUN_TEST(test_number_edges_and_no_line);
    RUN_TEST(test_spec_parse);
    RUN_TEST(test_table_keyed_and_sticky);
    RUN_TEST(test_table_bounded_and_eviction_tallied);
    RUN_TEST(test_states);
    RUN_TEST(test_reject_counters);
    RUN_TEST(test_signature_bands);
    RUN_TEST(test_level_band_is_held);
    RUN_TEST(test_reader_tails_a_file);
    RUN_TEST(test_reader_new_file_and_cap);
    RUN_TEST(test_reader_refuses_bad_spec);
    RUN_TEST(test_sensor_registry_vdl2);
    RUN_TEST(test_sensor_health_vdl2_block);
    RUN_TEST(test_station_record_change_only);
}
