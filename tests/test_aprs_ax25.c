#include <dirent.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "runner.h"
#include "sloth.h"
#include "aprs.h"
#include "aprs_ax25.h"

/* #254 slice 1: the pure AX.25 / AGW / APRS information-field decoders.
 *
 * Every frame here is built by hand from the documents, none from a
 * receiver and none from a Dire Wolf session (agents/AGENTS.md, "No
 * pcap fixtures"), and no decoder output is fed back into a decoder:
 *
 *   AX.25 2.2 s3.12: an address is six characters, each shifted left
 *     one bit, space padded, then the SSID octet 0bHRRSSSSE (H the
 *     has-been-repeated bit, RR reserved and sent as 11, SSSS the SSID,
 *     E set on the last address only). Destination, source, then 0-8
 *     digipeaters. A UI frame's control is 0x03; APRS101 ch. 3 fixes
 *     the PID at 0xf0.
 *   AGWPE socket interface: a 36-byte header (port at 0, DataKind at 4,
 *     PID at 6, CallFrom at 8, CallTo at 18, DataLen little-endian at
 *     28) and DataLen bytes. Dire Wolf 1.7's server.c sends a received
 *     frame to a client that asked with 'k' as kind 'K', one byte in
 *     front of the AX.25 frame.
 *   APRS101 ch. 12 (positionless weather), ch. 14 (messages), ch. 17
 *     (third-party header).
 *
 * The callsigns (N0CALL, N0TEST-n) are invented.
 *
 * Each refusal below was seen red with its guard in src/aprs_ax25.c
 * removed or inverted, one mutation per reason, and restored. */

/* ── Builders, from the address layout above ───────────────────── */

static void ax_addr(uint8_t *a, const char *call, unsigned ssid, int h, int last) {
    size_t n = strlen(call);
    for (size_t i = 0; i < 6; i++)
        a[i] = (uint8_t)((i < n ? call[i] : ' ') << 1);
    a[6] = (uint8_t)(0x60u | (h ? 0x80u : 0u) | ((ssid & 0x0fu) << 1) | (last ? 1u : 0u));
}

/* dest, source, ndigi digipeaters N0TEST-1.., control, PID, info.
 * Returns the length. buf holds 10 addresses and the rest. */
static size_t ax_frame(uint8_t *buf, int ndigi, uint8_t ctl, uint8_t pid,
                       const char *info) {
    size_t n = 0;
    ax_addr(buf + n, "APRS", 0, 0, 0); n += 7;
    ax_addr(buf + n, "N0CALL", 5, 0, ndigi == 0); n += 7;
    for (int i = 0; i < ndigi; i++, n += 7)
        ax_addr(buf + n, "N0TEST", (unsigned)(i + 1), i == 0, i == ndigi - 1);
    buf[n++] = ctl;
    buf[n++] = pid;
    size_t il = strlen(info);
    memcpy(buf + n, info, il);
    return n + il;
}

static aprs_ax25_ui_t g_u;

/* ── AX.25 ─────────────────────────────────────────────────────── */

/* One frame with every octet written out, so the builder above is not
 * the only witness of the layout. */
static void test_ax25_literal_frame(void) {
    static const uint8_t f[] = {
        /* destination "APRS  " ssid 0: 'A'0x41 'P'0x50 'R'0x52 'S'0x53 ' '0x20, << 1 */
        0x82, 0xa0, 0xa4, 0xa6, 0x40, 0x40, 0x60,
        /* source "N0CALL" ssid 5: 'N'0x4e '0'0x30 'C'0x43 'A'0x41 'L'0x4c */
        0x9c, 0x60, 0x86, 0x82, 0x98, 0x98, 0x6a,
        /* digipeater "WIDE1 " ssid 1, H set, last: 0x80|0x60|(1<<1)|1 */
        0xae, 0x92, 0x88, 0x8a, 0x62, 0x40, 0xe3,
        0x03, 0xf0,
        '>', 'h', 'i',
    };
    ASSERT_EQ(aprs_ax25_ui_decode(f, sizeof(f), &g_u), APRS_AX25_OK);
    ASSERT_STR(g_u.dest, "APRS");
    ASSERT_STR(g_u.source, "N0CALL-5");
    ASSERT_EQ(g_u.ndigi, 1);
    ASSERT_STR(g_u.digi[0].call, "WIDE1-1");
    ASSERT_EQ(g_u.digi[0].repeated, 1);
    ASSERT(g_u.info == f + 23);
    ASSERT_EQ((int)g_u.info_len, 3);
}

static void test_ax25_paths(void) {
    uint8_t f[128];
    /* No digipeater: the end bit is on the source. */
    size_t n = ax_frame(f, 0, 0x03, 0xf0, "!x");
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_OK);
    ASSERT_EQ(g_u.ndigi, 0);
    ASSERT_STR(g_u.source, "N0CALL-5");
    ASSERT_EQ((int)g_u.info_len, 2);
    ASSERT(g_u.info == f + 16);
    /* Eight, the most there can be; only the first has repeated. */
    n = ax_frame(f, 8, 0x03, 0xf0, "!x");
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_OK);
    ASSERT_EQ(g_u.ndigi, 8);
    ASSERT_STR(g_u.digi[0].call, "N0TEST-1");
    ASSERT_EQ(g_u.digi[0].repeated, 1);
    ASSERT_STR(g_u.digi[1].call, "N0TEST-2");
    ASSERT_EQ(g_u.digi[1].repeated, 0);
    ASSERT_STR(g_u.digi[7].call, "N0TEST-8");
    ASSERT_EQ(g_u.digi[7].repeated, 0);
    ASSERT(g_u.info == f + 72);
    /* No information field at all is still a UI frame. */
    n = ax_frame(f, 0, 0x03, 0xf0, "");
    ASSERT_EQ((int)n, APRS_AX25_MIN_FRAME);
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_OK);
    ASSERT_EQ((int)g_u.info_len, 0);
    ASSERT(g_u.info == NULL);
    /* SSID 15 is two digits; a destination may carry one too. */
    ax_addr(f, "APZ001", 15, 0, 0);
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_OK);
    ASSERT_STR(g_u.dest, "APZ001-15");
    ax_addr(f, "APZ001", 10, 0, 0);
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_OK);
    ASSERT_STR(g_u.dest, "APZ001-10");
    ASSERT_EQ(aprs_call_ok(g_u.dest), 1);
}

static void test_ax25_rejects(void) {
    uint8_t f[128];
    size_t n = ax_frame(f, 1, 0x03, 0xf0, "!x");
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_OK);

    /* Short: under the two-address minimum, and a frame whose addresses
     * end where the buffer does, with no room for control and PID. */
    ASSERT_EQ(aprs_ax25_ui_decode(f, 15, &g_u), APRS_AX25_SHORT);
    ASSERT_STR(g_u.source, "");
    ASSERT_EQ(aprs_ax25_ui_decode(f, 21, &g_u), APRS_AX25_SHORT);
    ASSERT_EQ(aprs_ax25_ui_decode(f, 22, &g_u), APRS_AX25_SHORT);
    ASSERT_EQ(aprs_ax25_ui_decode(f, 23, &g_u), APRS_AX25_OK);
    ASSERT_EQ(aprs_ax25_ui_decode(NULL, 64, &g_u), APRS_AX25_SHORT);

    /* No end bit before the frame runs out. */
    f[20] &= 0xfe;
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_NOEND);
    ASSERT_STR(g_u.dest, "");
    f[20] |= 0x01;
    /* The end bit on the destination: there is no source. */
    f[6] |= 0x01;
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_NOEND);
    f[6] &= 0xfe;

    /* Nine digipeaters: the end bit is on an eleventh address. */
    uint8_t g[128];
    size_t gn = 0;
    ax_addr(g + gn, "APRS", 0, 0, 0); gn += 7;
    ax_addr(g + gn, "N0CALL", 0, 0, 0); gn += 7;
    for (int i = 0; i < 9; i++, gn += 7)
        ax_addr(g + gn, "N0TEST", (unsigned)(i + 1), 0, i == 8);
    g[gn++] = 0x03; g[gn++] = 0xf0; g[gn++] = '!';
    ASSERT_EQ(aprs_ax25_ui_decode(g, gn, &g_u), APRS_AX25_DIGIS);
    ASSERT_EQ(g_u.ndigi, 0);

    /* Not UI (an I frame, SABM, UI with the poll bit), and not PID
     * 0xf0 (0xcf is NET/ROM). */
    static const uint8_t ctls[] = { 0x00, 0x2f, 0x13 };
    for (size_t i = 0; i < sizeof(ctls); i++) {
        n = ax_frame(f, 1, ctls[i], 0xf0, "!x");
        ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_NOTUI);
    }
    n = ax_frame(f, 1, 0x03, 0xcf, "!x");
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_NOTUI);
    ASSERT_STR(g_u.source, "");

    /* Not a callsign, in each of the three positions: lower case, a
     * character octet with bit 0 set, a space before a character, all
     * spaces, punctuation. */
    n = ax_frame(f, 1, 0x03, 0xf0, "!x");
    uint8_t keep[7];
    static const size_t at[] = { 0, 7, 14 };
    for (size_t k = 0; k < 3; k++) {
        uint8_t *a = f + at[k];
        memcpy(keep, a, 7);
        a[1] = (uint8_t)('p' << 1);
        ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_CALL);
        memcpy(a, keep, 7);
        a[2] |= 0x01;
        ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_CALL);
        memcpy(a, keep, 7);
        a[0] = (uint8_t)(' ' << 1);
        ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_CALL);
        memcpy(a, keep, 7);
        memset(a, ' ' << 1, 6);
        ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_CALL);
        memcpy(a, keep, 7);
        a[3] = (uint8_t)('/' << 1);
        ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_CALL);
        ASSERT_STR(g_u.dest, "");
        memcpy(a, keep, 7);
    }
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_OK);
    /* A '-' among the six characters is not an SSID: "APRS-1" spelt in
     * the call octets with SSID 0 would pass aprs_call_ok() as text. */
    f[4] = (uint8_t)('-' << 1);
    f[5] = (uint8_t)('1' << 1);
    ASSERT_EQ(aprs_ax25_ui_decode(f, n, &g_u), APRS_AX25_CALL);
}

/* ── AGW ───────────────────────────────────────────────────────── */

static size_t agw_frame(uint8_t *buf, char kind, const uint8_t *data, uint32_t dlen) {
    memset(buf, 0, APRS_AGW_HDR_LEN);
    buf[0] = 2;
    buf[4] = (uint8_t)kind;
    buf[6] = 0xf0;
    memcpy(buf + 8, "N0CALL-5", 8);
    memcpy(buf + 18, "APRS", 4);
    buf[28] = (uint8_t)(dlen & 0xff);
    buf[29] = (uint8_t)((dlen >> 8) & 0xff);
    buf[30] = (uint8_t)((dlen >> 16) & 0xff);
    buf[31] = (uint8_t)((dlen >> 24) & 0xff);
    if (data && dlen) memcpy(buf + APRS_AGW_HDR_LEN, data, dlen);
    return APRS_AGW_HDR_LEN + dlen;
}

static void test_agw_raw_frame(void) {
    uint8_t ax[64], data[65], buf[160];
    size_t an = ax_frame(ax, 1, 0x03, 0xf0, ">hi");
    data[0] = 0;                       /* the byte in front of the frame */
    memcpy(data + 1, ax, an);
    size_t n = agw_frame(buf, 'K', data, (uint32_t)an + 1);
    buf[n] = 0x55; buf[n + 1] = 0x55;  /* the next frame's first bytes */

    aprs_agw_hdr_t h;
    ASSERT_EQ(aprs_agw_frame_parse(buf, n + 2, &h), (long)n);
    ASSERT_EQ(h.port, 2);
    ASSERT_EQ(h.kind, 'K');
    ASSERT_EQ(h.pid, 0xf0);
    ASSERT_STR(h.call_from, "N0CALL-5");
    ASSERT_STR(h.call_to, "APRS");
    ASSERT_EQ((long)h.data_len, (long)an + 1);
    ASSERT(h.data == buf + 36);
    ASSERT(h.ax25 == buf + 37);
    ASSERT_EQ((long)h.ax25_len, (long)an);
    /* The frame it points at is the one that went in. */
    ASSERT_EQ(aprs_ax25_ui_decode(h.ax25, h.ax25_len, &g_u), APRS_AX25_OK);
    ASSERT_STR(g_u.source, "N0CALL-5");
    ASSERT_STR(g_u.digi[0].call, "N0TEST-1");
    ASSERT_EQ((int)g_u.info_len, 3);

    /* Need more: every length short of the whole frame, header included. */
    memset(&h, 0x7f, sizeof(h));
    ASSERT_EQ(aprs_agw_frame_parse(buf, 0, &h), 0);
    ASSERT_EQ(aprs_agw_frame_parse(buf, 35, &h), 0);
    ASSERT_EQ(aprs_agw_frame_parse(buf, 36, &h), 0);
    ASSERT_EQ(aprs_agw_frame_parse(buf, n - 1, &h), 0);
    ASSERT_EQ(h.kind, 0x7f);           /* untouched */
    ASSERT_EQ(aprs_agw_frame_parse(buf, n, &h), (long)n);
}

static void test_agw_lengths(void) {
    static uint8_t buf[APRS_AGW_HDR_LEN + APRS_AGW_DATA_MAX + 8];
    aprs_agw_hdr_t h;
    /* DataLen is little-endian: 0x13 in the first byte is nineteen. */
    memset(buf, 0, sizeof(buf));
    buf[4] = 'K';
    buf[28] = 0x13;
    ASSERT_EQ(aprs_agw_frame_parse(buf, sizeof(buf), &h), 36 + 19);
    ASSERT_EQ((int)h.data_len, 19);
    ASSERT_EQ((int)h.ax25_len, 18);
    /* The same byte at the other end is 0x13000000: refused. */
    buf[28] = 0; buf[31] = 0x13;
    ASSERT_EQ(aprs_agw_frame_parse(buf, sizeof(buf), &h), APRS_AGW_BAD);
    /* The second byte counts 256s. */
    buf[31] = 0; buf[29] = 0x01; buf[28] = 0x02;
    ASSERT_EQ(aprs_agw_frame_parse(buf, sizeof(buf), &h), 36 + 258);

    /* The cap, decided from the header alone: one over is bad with
     * nothing but the header read, the cap itself waits for its data. */
    uint32_t over = APRS_AGW_DATA_MAX + 1;
    buf[28] = (uint8_t)(over & 0xff); buf[29] = (uint8_t)(over >> 8);
    ASSERT_EQ(aprs_agw_frame_parse(buf, 36, &h), APRS_AGW_BAD);
    ASSERT_EQ(aprs_agw_frame_parse(buf, sizeof(buf), &h), APRS_AGW_BAD);
    buf[28] = (uint8_t)(APRS_AGW_DATA_MAX & 0xff);
    buf[29] = (uint8_t)(APRS_AGW_DATA_MAX >> 8);
    ASSERT_EQ(aprs_agw_frame_parse(buf, 36, &h), 0);
    ASSERT_EQ(aprs_agw_frame_parse(buf, sizeof(buf), &h),
              (long)(36 + APRS_AGW_DATA_MAX));
    /* A length with the top bit set is not a negative one let through. */
    buf[28] = buf[29] = buf[30] = buf[31] = 0xff;
    ASSERT_EQ(aprs_agw_frame_parse(buf, sizeof(buf), &h), APRS_AGW_BAD);
}

static void test_agw_other_kinds(void) {
    uint8_t buf[80];
    static const uint8_t data[4] = { 0, 1, 2, 3 };
    aprs_agw_hdr_t h;
    /* 'T' is the monitor's report of a frame the TNC itself sent, and
     * 'U' its text rendering of one heard: framed and skipped, no AX.25
     * offered. Only 'K' gives a frame. */
    static const char kinds[] = { 'T', 'U', 'R', 'G', 'k' };
    for (size_t i = 0; i < sizeof(kinds); i++) {
        size_t n = agw_frame(buf, kinds[i], data, 4);
        ASSERT_EQ(aprs_agw_frame_parse(buf, n, &h), (long)n);
        ASSERT_EQ(h.kind, kinds[i]);
        ASSERT(h.ax25 == NULL);
        ASSERT_EQ((int)h.ax25_len, 0);
        ASSERT(h.data == buf + 36);
    }
    /* A 'K' with nothing after its port byte, or no data at all. */
    size_t n = agw_frame(buf, 'K', data, 1);
    ASSERT_EQ(aprs_agw_frame_parse(buf, n, &h), 37);
    ASSERT(h.ax25 == NULL);
    ASSERT(h.data == buf + 36);
    n = agw_frame(buf, 'K', NULL, 0);
    ASSERT_EQ(aprs_agw_frame_parse(buf, n, &h), 36);
    ASSERT(h.ax25 == NULL);
    ASSERT(h.data == NULL);
    /* The call fields are ten bytes of anything: cut at nine, cleaned. */
    memset(buf + 8, 'A', 10);
    memcpy(buf + 18, "N0\x01\xff" "X", 6);
    ASSERT_EQ(aprs_agw_frame_parse(buf, n, &h), 36);
    ASSERT_STR(h.call_from, "AAAAAAAAA");
    ASSERT_STR(h.call_to, "N0??X");
}

/* 1 when the file at path names an aprs_agw_build_ symbol other than
 * the one allowed. */
static int names_other_builder(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = sz >= 0 ? malloc((size_t)sz + 1) : NULL;
    int bad = 0;
    if (b) {
        size_t got = fread(b, 1, (size_t)sz, f);
        b[got] = '\0';
        static const char pre[] = "aprs_agw_build_", ok[] = "aprs_agw_build_raw_monitor";
        for (const char *p = b; (p = strstr(p, pre)) != NULL; p += sizeof(pre) - 1) {
            const char *e = p + sizeof(pre) - 1;
            if (*e == '*') continue;   /* the comment's "aprs_agw_build_*" */
            char after = p[sizeof(ok) - 1];
            int ident = (after >= 'a' && after <= 'z') || (after >= '0' && after <= '9') ||
                        (after >= 'A' && after <= 'Z') || after == '_';
            if (strncmp(p, ok, sizeof(ok) - 1) != 0 || ident) {
                fprintf(stderr, "    %s names another AGW builder: %.40s\n", path, p);
                bad = 1;
            }
        }
        free(b);
    }
    fclose(f);
    return bad;
}

/* The one frame sloth writes: 'k' and thirty-five zero bytes. And it is
 * the only builder: no file under src/ names another aprs_agw_build_
 * symbol, so there is nothing that could put a transmit kind on the
 * socket.
 * (Seen red with out[4] = 'K', with a stray out[28] = 1, and with a
 * second builder `aprs_agw_build_unproto` declared in the header.) */
static void test_agw_only_builder_is_raw_monitor(void) {
    uint8_t out[APRS_AGW_HDR_LEN + 2];
    memset(out, 0xa5, sizeof(out));
    aprs_agw_build_raw_monitor(out);
    ASSERT_EQ(out[4], 'k');
    for (int i = 0; i < APRS_AGW_HDR_LEN; i++)
        if (i != 4) ASSERT_EQ(out[i], 0);
    ASSERT_EQ(out[28] | out[29] | out[30] | out[31], 0);   /* DataLen 0 */
    ASSERT_EQ(out[APRS_AGW_HDR_LEN], 0xa5);                /* 36 bytes, no more */
    /* Never one of the kinds that key a transmitter. */
    ASSERT(out[4] != 'K' && out[4] != 'M' && out[4] != 'V' && out[4] != 'D');

    static const char *const dirs[] = {
        "src", "src/capture", "src/rf", "src/platform", "src/alerts", "src/views"
    };
    int files = 0, hits = 0, saw_own = 0;
    for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {
        DIR *dir = opendir(dirs[d]);
        if (!dir) continue;
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            size_t l = strlen(de->d_name);
            if (l < 3 || (strcmp(de->d_name + l - 2, ".c") != 0 &&
                          strcmp(de->d_name + l - 2, ".h") != 0))
                continue;
            char path[512];
            snprintf(path, sizeof(path), "%s/%s", dirs[d], de->d_name);
            files++;
            hits += names_other_builder(path);
            if (strcmp(path, "src/aprs_ax25.c") == 0) saw_own = 1;
        }
        closedir(dir);
    }
    ASSERT_EQ(saw_own, 1);     /* the walk reached the file that matters */
    ASSERT_GT(files, 100);
    ASSERT_EQ(hits, 0);
}

/* ── Messages (APRS101 ch. 14) ─────────────────────────────────── */

static aprs_msg_t g_m;

static int msg(const char *s) {
    return aprs_info_message_decode((const uint8_t *)s, strlen(s), &g_m);
}

static void test_message_forms(void) {
    ASSERT_EQ(msg(":N0TEST-7 :hello there{123"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);
    ASSERT_STR(g_m.addressee, "N0TEST-7");
    ASSERT_STR(g_m.text, "hello there");
    ASSERT_STR(g_m.id, "123");
    /* A full nine-character addressee, no id, a trailing CR LF. */
    ASSERT_EQ(msg(":N0TEST-12:no id here\r\n"), 0);
    ASSERT_STR(g_m.addressee, "N0TEST-12");
    ASSERT_STR(g_m.text, "no id here");
    ASSERT_STR(g_m.id, "");
    ASSERT_EQ(msg(":N0TEST   :x{aB3z9\r"), 0);
    ASSERT_STR(g_m.addressee, "N0TEST");
    ASSERT_STR(g_m.text, "x");
    ASSERT_STR(g_m.id, "aB3z9");
    /* An empty text is a message. */
    ASSERT_EQ(msg(":N0TEST   :"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);
    ASSERT_STR(g_m.text, "");

    ASSERT_EQ(msg(":N0TEST-7 :ack123"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_ACK);
    ASSERT_STR(g_m.id, "123");
    ASSERT_STR(g_m.text, "");
    ASSERT_EQ(msg(":N0TEST-7 :rej7\r\n"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_REJ);
    ASSERT_STR(g_m.id, "7");
    ASSERT_STR(g_m.text, "");
    /* Not an ack: no id, an id too long, or not at the start. */
    ASSERT_EQ(msg(":N0TEST-7 :ack"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);
    ASSERT_STR(g_m.text, "ack");
    ASSERT_EQ(msg(":N0TEST-7 :ack123456"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);
    ASSERT_STR(g_m.text, "ack123456");
    ASSERT_STR(g_m.id, "");
    ASSERT_EQ(msg(":N0TEST-7 :rej 12"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);
    ASSERT_EQ(msg(":N0TEST-7 :Ack12"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);

    /* Bulletins and announcements, by the addressee, before ack. */
    ASSERT_EQ(msg(":BLN3     :road closed"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_BULLETIN);
    ASSERT_STR(g_m.addressee, "BLN3");
    ASSERT_STR(g_m.text, "road closed");
    ASSERT_EQ(msg(":BLN4WXGRP:group bulletin"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_BULLETIN);
    ASSERT_STR(g_m.addressee, "BLN4WXGRP");
    ASSERT_EQ(msg(":BLNQ     :net at eight"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_ANNOUNCEMENT);
    ASSERT_EQ(msg(":BLN1     :ack12"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_BULLETIN);
    ASSERT_STR(g_m.text, "ack12");
    ASSERT_STR(g_m.id, "");
    /* "BLN" alone, or lower case, is a station's name. */
    ASSERT_EQ(msg(":BLN      :x"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);
    ASSERT_EQ(msg(":bln3     :x"), 0);
    ASSERT_EQ(g_m.kind, APRS_MSG_MESSAGE);
}

static void test_message_id_and_text_rules(void) {
    /* An id that is not 1-5 alphanumerics to the end is absent, not cut;
     * the text is still what precedes the first '{'. */
    ASSERT_EQ(msg(":N0TEST   :reply{12}AB"), 0);
    ASSERT_STR(g_m.text, "reply");
    ASSERT_STR(g_m.id, "");
    ASSERT_EQ(msg(":N0TEST   :long{123456"), 0);
    ASSERT_STR(g_m.text, "long");
    ASSERT_STR(g_m.id, "");
    ASSERT_EQ(msg(":N0TEST   :empty{"), 0);
    ASSERT_STR(g_m.text, "empty");
    ASSERT_STR(g_m.id, "");
    ASSERT_EQ(msg(":N0TEST   :sp{1 2"), 0);
    ASSERT_STR(g_m.id, "");
    ASSERT_EQ(msg(":N0TEST   :a{b{12"), 0);
    ASSERT_STR(g_m.text, "a");
    ASSERT_STR(g_m.id, "");

    /* Hostile text: control and high bytes become '?', the text is cut
     * at 67 and the id after an over-long text is still read. */
    static const uint8_t ctl[] = ":N0TEST   :a\x01" "b\x1b[2J\xff" "c";
    ASSERT_EQ(aprs_info_message_decode(ctl, sizeof(ctl) - 1, &g_m), 0);
    ASSERT_STR(g_m.text, "a?b?[2J?c");
    char big[160];
    memcpy(big, ":N0TEST   :", 11);
    memset(big + 11, 'x', 100);
    memcpy(big + 111, "{77", 4);
    ASSERT_EQ(msg(big), 0);
    ASSERT_EQ((int)strlen(g_m.text), APRS_MSG_TEXT_MAX);
    ASSERT_STR(g_m.id, "77");
}

/* The cut is at 67 exactly (APRS101 ch. 14): a 67-byte text is whole, a
 * 68-byte one loses its last byte and nothing else. The body counts
 * through the alphabet so a cut one byte early or late shows.
 * (Seen red with the bound in src/aprs_ax25.c moved to 66 and to 68.) */
static void test_message_text_boundary(void) {
    char in[96], want[APRS_MSG_TEXT_MAX + 1];
    memcpy(in, ":N0TEST   :", 11);
    for (int i = 0; i < 68; i++) in[11 + i] = (char)('A' + i % 26);
    memcpy(want, in + 11, APRS_MSG_TEXT_MAX);
    want[APRS_MSG_TEXT_MAX] = '\0';

    ASSERT_EQ(aprs_info_message_decode((const uint8_t *)in, 11 + 67, &g_m), 0);
    ASSERT_EQ((int)strlen(g_m.text), 67);
    ASSERT_STR(g_m.text, want);
    ASSERT_EQ(aprs_info_message_decode((const uint8_t *)in, 11 + 68, &g_m), 0);
    ASSERT_EQ((int)strlen(g_m.text), 67);
    ASSERT_STR(g_m.text, want);
    ASSERT_EQ(aprs_info_message_decode((const uint8_t *)in, 11 + 66, &g_m), 0);
    ASSERT_EQ((int)strlen(g_m.text), 66);
    ASSERT_EQ(strncmp(g_m.text, want, 66), 0);
    /* The id after a 68-byte text is still read. */
    memcpy(in + 11 + 68, "{9z", 3);
    ASSERT_EQ(aprs_info_message_decode((const uint8_t *)in, 11 + 68 + 3, &g_m), 0);
    ASSERT_STR(g_m.text, want);
    ASSERT_STR(g_m.id, "9z");
}

static void test_message_rejects(void) {
    ASSERT_EQ(msg(":N0TEST   :ok"), 0);
    /* Another data type. */
    ASSERT_EQ(msg(">N0TEST   :ok"), -1);
    ASSERT_EQ(g_m.kind, 0);
    /* Shorter than ':' + nine + ':'. */
    ASSERT_EQ(msg(":N0TEST   "), -1);
    /* ... decided by the length given, not by what lies past it. */
    ASSERT_EQ(aprs_info_message_decode((const uint8_t *)":N0TEST   :ok", 10, &g_m), -1);
    ASSERT_EQ(aprs_info_message_decode((const uint8_t *)":N0TEST   :ok", 11, &g_m), 0);
    ASSERT_EQ(msg(":"), -1);
    ASSERT_EQ(msg(""), -1);
    /* No ':' closing the addressee where it must be. */
    ASSERT_EQ(msg(":N0TEST    ok:"), -1);
    ASSERT_EQ(msg(":N0TEST:hello there"), -1);
    /* An addressee byte outside printable ASCII; an all-space one. */
    ASSERT_EQ(msg(":N0\x07" "EST   :ok"), -1);
    ASSERT_EQ(msg(":N0TEST\x80  :ok"), -1);
    ASSERT_EQ(msg(":         :ok"), -1);
    ASSERT_STR(g_m.addressee, "");
    ASSERT_EQ(aprs_info_message_decode(NULL, 20, &g_m), -1);
}

/* ── Positionless weather (APRS101 ch. 12) ─────────────────────── */

static aprs_wx_t g_w;

static int wx(const char *s) {
    return aprs_info_weather_decode((const uint8_t *)s, strlen(s), &g_w);
}

static void test_weather_full_report(void) {
    /* The shape of APRS101's own example, every field present. */
    ASSERT_EQ(wx("_10090556c220s004g005t077r001p002P003h50b09900wRSW"), 0);
    ASSERT_EQ(g_w.month, 10);
    ASSERT_EQ(g_w.day, 9);
    ASSERT_EQ(g_w.hour, 5);
    ASSERT_EQ(g_w.minute, 56);
    ASSERT_EQ(g_w.wind_dir_deg, 220);
    ASSERT_EQ(g_w.wind_mph, 4);
    ASSERT_EQ(g_w.gust_mph, 5);
    ASSERT_EQ(g_w.temp_f, 77);
    ASSERT_EQ(g_w.rain_1h_cin, 1);
    ASSERT_EQ(g_w.rain_24h_cin, 2);
    ASSERT_EQ(g_w.rain_midnight_cin, 3);
    ASSERT_EQ(g_w.humidity_pct, 50);
    ASSERT_EQ(g_w.pressure_dmbar, 9900);
    ASSERT_EQ(g_w.has, APRS_WX_WIND_DIR | APRS_WX_WIND | APRS_WX_GUST | APRS_WX_TEMP |
                       APRS_WX_RAIN_1H | APRS_WX_RAIN_24H | APRS_WX_RAIN_MID |
                       APRS_WX_HUMIDITY | APRS_WX_PRESSURE);
    /* The four fixed fields alone are a report. */
    ASSERT_EQ(wx("_12312359c000s000g000t000"), 0);
    ASSERT_EQ(g_w.has, APRS_WX_WIND_DIR | APRS_WX_WIND | APRS_WX_GUST | APRS_WX_TEMP);
    ASSERT_EQ(g_w.month, 12);
    ASSERT_EQ(g_w.day, 31);
    ASSERT_EQ(g_w.hour, 23);
    ASSERT_EQ(g_w.minute, 59);
}

static void test_weather_absent_and_special(void) {
    /* Dots or spaces: not reported. */
    ASSERT_EQ(wx("_01010000c...s...g...t...r...h..b....."), 0);
    ASSERT_EQ(g_w.has, 0u);
    ASSERT_EQ(wx("_01010000c   s   g   t   h50"), 0);
    ASSERT_EQ(g_w.has, APRS_WX_HUMIDITY);
    ASSERT_EQ(g_w.humidity_pct, 50);
    /* A negative temperature; none elsewhere. */
    ASSERT_EQ(wx("_01010000c090s010g020t-07"), 0);
    ASSERT_EQ(g_w.temp_f, -7);
    ASSERT_EQ(wx("_01010000c090s-10g020t-07"), -1);
    ASSERT_EQ(wx("_01010000c090s010g020t--7"), -1);
    /* h00 is 100 %. */
    ASSERT_EQ(wx("_01010000c090s010g020t040h00"), 0);
    ASSERT_EQ(g_w.humidity_pct, 100);
    /* Luminosity: L under 1000, l from 1000. */
    ASSERT_EQ(wx("_01010000c090s010g020t040L123"), 0);
    ASSERT_EQ(g_w.luminosity_wm2, 123);
    ASSERT_EQ(wx("_01010000c090s010g020t040l234"), 0);
    ASSERT_EQ(g_w.luminosity_wm2, 1234);
    ASSERT_EQ(g_w.has & APRS_WX_LUMINOSITY, APRS_WX_LUMINOSITY);
    /* A direction over 360 is absent, never clamped; 360 is kept. */
    ASSERT_EQ(wx("_01010000c361s010g020t040"), 0);
    ASSERT_EQ(g_w.has & APRS_WX_WIND_DIR, 0u);
    ASSERT_EQ(g_w.wind_dir_deg, 0);
    ASSERT_EQ(g_w.wind_mph, 10);
    ASSERT_EQ(wx("_01010000c360s010g020t040"), 0);
    ASSERT_EQ(g_w.wind_dir_deg, 360);
    /* The optional fields in another order. */
    ASSERT_EQ(wx("_01010000c090s010g020t040b10132h45r012"), 0);
    ASSERT_EQ(g_w.pressure_dmbar, 10132);
    ASSERT_EQ(g_w.humidity_pct, 45);
    ASSERT_EQ(g_w.rain_1h_cin, 12);
    /* What is not a field ends the report: the 'r' after the software
     * type is not rain, and a second 's' after the four is not wind. */
    ASSERT_EQ(wx("_01010000c090s010g020t040h45xDvsr999"), 0);
    ASSERT_EQ(g_w.has & APRS_WX_RAIN_1H, 0u);
    ASSERT_EQ(g_w.humidity_pct, 45);
    ASSERT_EQ(wx("_01010000c090s010g020t040s555h45"), 0);
    ASSERT_EQ(g_w.wind_mph, 10);
    ASSERT_EQ(g_w.has & APRS_WX_HUMIDITY, 0u);
    /* A malformed or cut-short optional field ends it too, and is not
     * read as far as it went. */
    ASSERT_EQ(wx("_01010000c090s010g020t040r0x1h45"), 0);
    ASSERT_EQ(g_w.has & (APRS_WX_RAIN_1H | APRS_WX_HUMIDITY), 0u);
    ASSERT_EQ(wx("_01010000c090s010g020t040b1013"), 0);
    ASSERT_EQ(g_w.has & APRS_WX_PRESSURE, 0u);
    ASSERT_EQ(wx("_01010000c090s010g020t040h4"), 0);
    ASSERT_EQ(g_w.has & APRS_WX_HUMIDITY, 0u);
    /* Cut short by the length given, whatever lies past it. */
    ASSERT_EQ(aprs_info_weather_decode((const uint8_t *)"_01010000c090s010g020t040b10132", 30, &g_w), 0);
    ASSERT_EQ(g_w.has & APRS_WX_PRESSURE, 0u);
    ASSERT_EQ(aprs_info_weather_decode((const uint8_t *)"_01010000c090s010g020t040b10132", 31, &g_w), 0);
    ASSERT_EQ(g_w.pressure_dmbar, 10132);
}

static void test_weather_rejects(void) {
    ASSERT_EQ(wx("_01010000c090s010g020t040"), 0);
    /* Not the positionless type ('!' is a position; weather after one
     * is not decoded in this slice). */
    ASSERT_EQ(wx("!01010000c090s010g020t040"), -1);
    ASSERT_EQ(g_w.month, 0);
    /* One byte short of the four fixed fields, by the length given. */
    ASSERT_EQ(wx("_01010000c090s010g020t04"), -1);
    ASSERT_EQ(aprs_info_weather_decode((const uint8_t *)"_01010000c090s010g020t040", 24, &g_w), -1);
    ASSERT_EQ(wx("_"), -1);
    /* The timestamp: each part out of range, and not digits. */
    ASSERT_EQ(wx("_13010000c090s010g020t040"), -1);
    ASSERT_EQ(wx("_00010000c090s010g020t040"), -1);
    ASSERT_EQ(wx("_01320000c090s010g020t040"), -1);
    ASSERT_EQ(wx("_01000000c090s010g020t040"), -1);
    ASSERT_EQ(wx("_01012400c090s010g020t040"), -1);
    ASSERT_EQ(wx("_01010060c090s010g020t040"), -1);
    ASSERT_EQ(wx("_0101000xc090s010g020t040"), -1);
    ASSERT_EQ(wx("_ 1010000c090s010g020t040"), -1);
    /* ':' is the byte after '9': "0:" must not read as ten. */
    ASSERT_EQ(wx("_0:010000c090s010g020t040"), -1);
    ASSERT_EQ(wx("_010:0000c090s010g020t040"), -1);
    /* A fixed field missing, out of order or malformed. */
    ASSERT_EQ(wx("_01010000c090s010t040g020"), -1);
    ASSERT_EQ(wx("_01010000C090s010g020t040"), -1);
    ASSERT_EQ(wx("_01010000c0x0s010g020t040"), -1);
    ASSERT_EQ(wx("_01010000c090s010g020t04."), -1);
    ASSERT_EQ(wx("_01010000c090s010g020t  -"), -1);
    ASSERT_EQ(g_w.has, 0u);
    ASSERT_EQ(aprs_info_weather_decode(NULL, 40, &g_w), -1);
}

/* ── Third-party header (APRS101 ch. 17) ───────────────────────── */

static aprs_third_party_t g_t;

static int tp(const char *s) {
    return aprs_info_third_party((const uint8_t *)s, strlen(s), &g_t);
}

static void test_third_party_header(void) {
    const char *s = "}N0CALL-9>APRS,TCPIP,N0TEST-10*:>status";
    ASSERT_EQ(tp(s), 0);
    ASSERT_STR(g_t.source, "N0CALL-9");
    ASSERT_STR(g_t.dest, "APRS");
    ASSERT_EQ(g_t.npath, 2);
    ASSERT_STR(g_t.path[0].call, "TCPIP");
    ASSERT_EQ(g_t.path[0].repeated, 0);
    ASSERT_STR(g_t.path[1].call, "N0TEST-10");
    ASSERT_EQ(g_t.path[1].repeated, 1);
    ASSERT(g_t.inner == (const uint8_t *)s + 32);
    ASSERT_EQ((int)g_t.inner_len, 7);
    ASSERT_EQ(g_t.inner[0], '>');
    /* No path; an empty carried packet; a ':' inside the carried
     * packet (a message) does not move the header's end. */
    ASSERT_EQ(tp("}N0CALL>APZ001:"), 0);
    ASSERT_EQ(g_t.npath, 0);
    ASSERT_STR(g_t.dest, "APZ001");
    ASSERT(g_t.inner == NULL);
    ASSERT_EQ((int)g_t.inner_len, 0);
    s = "}N0CALL>APRS,TCPIP*::N0TEST-7 :hi{1";
    ASSERT_EQ(tp(s), 0);
    ASSERT_EQ(g_t.npath, 1);
    ASSERT_EQ(g_t.path[0].repeated, 1);
    ASSERT_EQ((int)g_t.inner_len, 15);
    ASSERT_EQ(aprs_info_message_decode(g_t.inner, g_t.inner_len, &g_m), 0);
    ASSERT_STR(g_m.addressee, "N0TEST-7");
    /* An APRS-IS q construct that leaked onto RF is a path element. */
    ASSERT_EQ(tp("}N0CALL>APRS,qAR,N0TEST-1:x"), 0);
    ASSERT_STR(g_t.path[0].call, "qAR");
    /* Eight elements is the most. */
    ASSERT_EQ(tp("}N0CALL>APRS,A,B,C,D,E,F,G,H:x"), 0);
    ASSERT_EQ(g_t.npath, 8);
    ASSERT_STR(g_t.path[7].call, "H");
}

static void test_third_party_rejects(void) {
    ASSERT_EQ(tp("}N0CALL>APRS,TCPIP*:x"), 0);
    ASSERT_EQ(tp(">N0CALL>APRS,TCPIP*:x"), -1);
    ASSERT_STR(g_t.source, "");
    ASSERT_EQ(tp("}"), -1);
    ASSERT_EQ(tp("}N0CALL>APRS,TCPIP*"), -1);          /* no ':' */
    ASSERT_EQ(tp("}N0CALL,APRS,TCPIP*:x"), -1);        /* no '>' */
    /* '>' only after ':'. Refused twice over (the search for '>' stops
     * at ':', and a source holding ':' is not a callsign), so this case
     * cannot be isolated by a mutation of either alone. */
    ASSERT_EQ(tp("}N0CALL:APRS>TCPIP*:x"), -1);
    ASSERT_EQ(tp("}n0call>APRS:x"), -1);               /* source not a call */
    ASSERT_EQ(tp("}>APRS:x"), -1);
    ASSERT_EQ(tp("}N0CALL-123>APRS:x"), -1);
    ASSERT_EQ(tp("}N0CALL>aprs:x"), -1);               /* destination not one */
    ASSERT_EQ(tp("}N0CALL>:x"), -1);
    ASSERT_EQ(tp("}N0CALL>APRS,,TCPIP:x"), -1);        /* empty element */
    ASSERT_EQ(tp("}N0CALL>APRS,:x"), -1);
    ASSERT_EQ(tp("}N0CALL>APRS,*:x"), -1);
    ASSERT_EQ(tp("}N0CALL>APRS,ABCDEFGHIJ:x"), -1);    /* ten bytes */
    ASSERT_EQ(tp("}N0CALL>APRS,TCP IP:x"), -1);        /* a byte outside the set */
    ASSERT_EQ(tp("}N0CALL>APRS,TC\x1bIP:x"), -1);
    ASSERT_EQ(tp("}N0CALL>APRS,A,B,C,D,E,F,G,H,I:x"), -1);  /* nine */
    ASSERT_EQ(g_t.npath, 0);
    ASSERT_EQ(aprs_info_third_party(NULL, 20, &g_t), -1);
}

/* Every public symbol of this file is one sloth-wifi's `nm` gate
 * refuses (check_wifi_no_rf): it is named aprs_*, which is the pattern
 * the Makefile's WIFI_FORBID_DEF_PATTERNS carries. An ax25_* or agw_*
 * name would have matched nothing on that list and linked into the
 * Wi-Fi daemon unremarked.
 * (Seen red with a name here spelt agw_frame_parse, and with the
 * pattern taken off the Makefile's list.) */
static void test_symbols_are_on_the_wifi_forbid_list(void) {
    static const char *const syms[] = {
        "aprs_ax25_ui_decode", "aprs_agw_frame_parse", "aprs_agw_build_raw_monitor",
        "aprs_info_message_decode", "aprs_info_weather_decode", "aprs_info_third_party",
    };
    static const char pat[] = "aprs_[a-z0-9_]+";
    char want[64], re[64];
    snprintf(want, sizeof(want), " %s ", pat);
    snprintf(re, sizeof(re), "^(%s)$", pat);
    int listed = 0, declared = 0;
    FILE *f = fopen("Makefile", "rb");
    ASSERT(f != NULL);
    if (f) {
        char line[1024];
        while (fgets(line, sizeof(line), f))
            if (strncmp(line, "WIFI_FORBID_DEF_PATTERNS", 24) == 0 && strstr(line, want))
                listed = 1;
        fclose(f);
    }
    ASSERT_EQ(listed, 1);
    regex_t rx;
    ASSERT_EQ(regcomp(&rx, re, REG_EXTENDED | REG_NOSUB), 0);
    f = fopen("src/aprs_ax25.h", "rb");
    ASSERT(f != NULL);
    static char hdr[32768];
    size_t got = f ? fread(hdr, 1, sizeof(hdr) - 1, f) : 0;
    hdr[got] = '\0';
    if (f) fclose(f);
    for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
        ASSERT_EQ(regexec(&rx, syms[i], 0, NULL, 0), 0);
        char decl[64];
        snprintf(decl, sizeof(decl), " %s(", syms[i]);
        if (strstr(hdr, decl)) declared++;
    }
    regfree(&rx);
    ASSERT_EQ(declared, 6);
    /* And the header declares no function this list leaves out. */
    int protos = 0;
    for (const char *p = hdr; (p = strstr(p, "\n")) != NULL; p++)
        if ((strncmp(p + 1, "int ", 4) == 0 || strncmp(p + 1, "long ", 5) == 0 ||
             strncmp(p + 1, "void ", 5) == 0) && strchr(p + 1, '('))
            protos++;
    ASSERT_EQ(protos, 6);
}

void run_aprs_ax25_tests(void) {
    TEST_SUITE("aprs_ax25 — AX.25 UI, AGW framing, APRS info fields (#254 slice 1)");
    RUN_TEST(test_ax25_literal_frame);
    RUN_TEST(test_ax25_paths);
    RUN_TEST(test_ax25_rejects);
    RUN_TEST(test_agw_raw_frame);
    RUN_TEST(test_agw_lengths);
    RUN_TEST(test_agw_other_kinds);
    RUN_TEST(test_agw_only_builder_is_raw_monitor);
    RUN_TEST(test_message_forms);
    RUN_TEST(test_message_id_and_text_rules);
    RUN_TEST(test_message_text_boundary);
    RUN_TEST(test_message_rejects);
    RUN_TEST(test_weather_full_report);
    RUN_TEST(test_weather_absent_and_special);
    RUN_TEST(test_weather_rejects);
    RUN_TEST(test_third_party_header);
    RUN_TEST(test_third_party_rejects);
    RUN_TEST(test_symbols_are_on_the_wifi_forbid_list);
}
