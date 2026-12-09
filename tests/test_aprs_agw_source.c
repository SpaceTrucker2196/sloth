#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/poll.h>  /* not <poll.h>: -Isrc puts src/poll.h first */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "runner.h"
#include "sloth.h"
#include "aprs.h"
#include "aprs_ax25.h"
#include "capture/aprs_agw_source.h"

/* #254 slice 3: src/capture/aprs_agw_source.c wires the AGW reader
 * (src/capture/aprs_agw_reader.c, test_aprs_agw_reader.c) to the
 * existing station/packet table (src/aprs.h), the way
 * src/capture/aprs_reader.c wires the file tailer. That file's tests
 * already prove the reader's own connect, backoff and framing; this
 * file proves only the wiring on top of it: a raw frame that reaches
 * the reader becomes a station row through aprs_feed_packet(), with
 * the fields this slice can read from an AX.25 UI frame alone (the
 * source, one heard hop, the information field's first byte) and
 * nothing else set.
 *
 * Driven through aprs_agw_source_step_once(), the tests' seam - no
 * thread, as src/capture/aprs_reader.h's aprs_reader_poll_once() is
 * for the file tailer. The reader's own fd is private to
 * src/capture/aprs_agw_source.c, so unlike test_aprs_agw_reader.c's
 * pump() this file cannot poll() it directly; it retries the step
 * with short real sleeps instead, bounded well past anything loopback
 * takes. */

#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0
#endif

/* ── The fake Dire Wolf ────────────────────────────────────────── */

static int srv_listen(int *port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        listen(fd, 4) != 0 || getsockname(fd, (struct sockaddr *)&a, &al) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    *port = ntohs(a.sin_port);
    return fd;
}

static int srv_accept(int lfd) {
    struct pollfd p = { .fd = lfd, .events = POLLIN, .revents = 0 };
    if (poll(&p, 1, 5000) != 1) return -1;
    return accept(lfd, NULL, NULL);
}

static size_t srv_take(int cfd, uint8_t *b, size_t cap, int *eof) {
    struct pollfd p = { .fd = cfd, .events = POLLIN, .revents = 0 };
    size_t n = 0;
    *eof = 0;
    (void)poll(&p, 1, 5000);
    while (n < cap) {
        ssize_t got = recv(cfd, b + n, cap - n, MSG_DONTWAIT);
        if (got == 0 || (got < 0 && errno == ECONNRESET)) *eof = 1;
        if (got <= 0) break;
        n += (size_t)got;
    }
    return n;
}

static void srv_send(int cfd, const uint8_t *b, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(cfd, b + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) break;
        off += (size_t)w;
    }
    ASSERT_EQ((long)off, (long)n);
}

/* ── Frames, as test_aprs_agw_reader.c builds them ───────────────── */

static void ax_addr(uint8_t *a, const char *call, unsigned ssid, int h, int last) {
    size_t n = strlen(call);
    for (size_t i = 0; i < 6; i++)
        a[i] = (uint8_t)((i < n ? call[i] : ' ') << 1);
    a[6] = (uint8_t)(0x60u | (h ? 0x80u : 0u) | ((ssid & 0x0fu) << 1) | (last ? 1u : 0u));
}

/* N0TEST-9 > APRS, via WIDE1-1 (repeated: the hop sloth heard it
 * from), UI, PID 0xf0, then info. buf holds 23 + strlen. */
static size_t ax_frame(uint8_t *buf, const char *info) {
    size_t il = strlen(info);
    ax_addr(buf,      "APRS",   0, 0, 0);
    ax_addr(buf + 7,  "N0TEST", 9, 0, 0);
    ax_addr(buf + 14, "WIDE1",  1, 1, 1);
    buf[21] = 0x03;
    buf[22] = 0xf0;
    memcpy(buf + 23, info, il);
    return 23 + il;
}

static size_t agw_frame(uint8_t *buf, char kind, const uint8_t *data, uint32_t dlen) {
    memset(buf, 0, APRS_AGW_HDR_LEN);
    buf[0] = 3;   /* the AGW radio port: sloth's aprs_packet_t.chan */
    buf[4] = (uint8_t)kind;
    buf[6] = 0xf0;
    memcpy(buf + 8, "N0TEST-9", 8);
    memcpy(buf + 18, "APRS", 4);
    buf[28] = (uint8_t)(dlen & 0xff);
    buf[29] = (uint8_t)((dlen >> 8) & 0xff);
    buf[30] = (uint8_t)((dlen >> 16) & 0xff);
    buf[31] = (uint8_t)((dlen >> 24) & 0xff);
    if (data && dlen) memcpy(buf + APRS_AGW_HDR_LEN, data, dlen);
    return APRS_AGW_HDR_LEN + dlen;
}

static size_t k_frame(uint8_t *buf, const char *info) {
    uint8_t data[1 + 23 + 64];
    data[0] = 0;
    size_t an = ax_frame(data + 1, info);
    return agw_frame(buf, 'K', data, (uint32_t)an + 1);
}

/* ── Driving the source with no thread ────────────────────────────── */

static uint64_t g_now;

/* One step, retried with short real sleeps until it reaches `want` or
 * the budget (200 ms, far past anything loopback takes) runs out. */
static aprs_agw_rd_state_t pump(aprs_agw_rd_state_t want) {
    aprs_agw_rd_state_t st = APRS_AGW_RD_OFF;
    for (int i = 0; i < 200; i++) {
        st = aprs_agw_source_step_once(g_now++);
        if (st == want) return st;
        struct timespec ts = { 0, 1000000L };  /* 1 ms */
        nanosleep(&ts, NULL);
    }
    return st;
}

static void teardown(void) {
    aprs_agw_source_stop();
    aprs_reset();
}

/* Ruling 4 (#254, via src/capture/aprs_agw_reader.h): loopback only.
 * Refused at configure with nothing opened. */
static void test_configure_refuses_a_non_loopback_host(void) {
    char err[160] = "";
    ASSERT_EQ(aprs_agw_source_configure("192.0.2.1", 8000, err, sizeof(err)), -1);
    ASSERT(strstr(err, "loopback") != NULL);
    ASSERT_EQ(aprs_agw_source_configured(), 0);
    teardown();
}

/* A raw AX.25 UI frame off the socket becomes a station row with the
 * source, the one heard hop (the repeated digipeater nearest the
 * receiver), the information field's first byte, and nothing else:
 * no position, symbol, comment, system or status - this slice does
 * not decode them (src/aprs_ax25.h says why). Seen red with the
 * on_frame() callback in src/capture/aprs_agw_source.c reverted to
 * drop the frame instead of calling aprs_feed_packet(): the station
 * never appears and this test's ASSERT_EQ(s.aprs_count, 1) catches it. */
static void test_frame_reaches_the_station_table(void) {
    aprs_reset();
    g_now = 0;
    int port = 0;
    int lfd = srv_listen(&port);
    ASSERT(lfd >= 0);
    if (lfd < 0) return;

    char err[160] = "";
    ASSERT_EQ(aprs_agw_source_configure("127.0.0.1", port, err, sizeof(err)), 0);
    ASSERT_EQ(aprs_agw_source_configured(), 1);

    ASSERT_EQ(pump(APRS_AGW_RD_CONNECTED), APRS_AGW_RD_CONNECTED);
    int cfd = srv_accept(lfd);
    ASSERT(cfd >= 0);
    uint8_t reg[64];
    int eof = 0;
    ASSERT_EQ((long)srv_take(cfd, reg, sizeof(reg), &eof), APRS_AGW_HDR_LEN);
    ASSERT_EQ(reg[4], 'k');

    uint8_t f[160];
    srv_send(cfd, f, k_frame(f, ">one"));
    /* Drained on the next successful step; still CONNECTED throughout. */
    TEST_STATE(s);
    memset(&s, 0, sizeof(s));
    for (int i = 0; i < 100; i++) {
        aprs_agw_source_step_once(g_now++);
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
        memset(&s, 0, sizeof(s));
        aprs_health_poll(&s, 1793930035, g_now);
        if (s.aprs_count > 0) break;
    }
    ASSERT_EQ(s.aprs_count, 1);
    const aprs_station_t *a = &s.aprs_rows[0];
    ASSERT_STR(a->call, "N0TEST-9");
    ASSERT_STR(a->via, "WIDE1-1");
    ASSERT_EQ(a->last_direct, 0);
    ASSERT_EQ(a->heard_direct, 0);   /* via a digipeater: never direct */
    ASSERT_EQ(a->level, -1);
    ASSERT_EQ(a->dti, '>');
    ASSERT_EQ(a->has_pos, 0);
    ASSERT_STR(a->symbol, "");
    ASSERT_STR(a->comment, "");
    ASSERT_STR(a->system, "");
    ASSERT_EQ(s.aprs_pkt_count, 1);
    ASSERT_STR(s.aprs_pkts[0].name, "N0TEST-9");
    ASSERT_EQ(s.aprs_pkts[0].chan, 3);

    close(cfd);
    close(lfd);
    teardown();
}

/* A frame off the socket with no repeated digipeater (heard direct)
 * sets via = source, as the file reader's own "heard direct" case
 * does (test_aprs.c). */
static void test_direct_frame_sets_via_to_source(void) {
    aprs_reset();
    g_now = 1000;
    int port = 0;
    int lfd = srv_listen(&port);
    ASSERT(lfd >= 0);
    if (lfd < 0) return;

    char err[160] = "";
    ASSERT_EQ(aprs_agw_source_configure("127.0.0.1", port, err, sizeof(err)), 0);
    ASSERT_EQ(pump(APRS_AGW_RD_CONNECTED), APRS_AGW_RD_CONNECTED);
    int cfd = srv_accept(lfd);
    ASSERT(cfd >= 0);
    uint8_t reg[64];
    int eof = 0;
    (void)srv_take(cfd, reg, sizeof(reg), &eof);

    /* No digipeater at all: buf holds dest, source, control, PID, info. */
    uint8_t direct[160], ax[32];
    ax_addr(ax,     "APRS",   0, 0, 0);
    ax_addr(ax + 7, "N0TEST", 9, 0, 1);
    ax[14] = 0x03;
    ax[15] = 0xf0;
    memcpy(ax + 16, "_data", 5);
    uint8_t data[1 + 32];
    data[0] = 0;
    memcpy(data + 1, ax, 21);
    srv_send(cfd, direct, agw_frame(direct, 'K', data, 22));

    TEST_STATE(s);
    for (int i = 0; i < 100; i++) {
        aprs_agw_source_step_once(g_now++);
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
        memset(&s, 0, sizeof(s));
        aprs_health_poll(&s, 1793930035, g_now);
        if (s.aprs_count > 0) break;
    }
    ASSERT_EQ(s.aprs_count, 1);
    ASSERT_STR(s.aprs_rows[0].call, "N0TEST-9");
    ASSERT_STR(s.aprs_rows[0].via, "N0TEST-9");
    ASSERT_EQ(s.aprs_rows[0].last_direct, 1);
    ASSERT_EQ(s.aprs_rows[0].dti, '_');

    close(cfd);
    close(lfd);
    teardown();
}

/* ── #254 slice 4: tocall, path, igate, weather, message ─────────── */

/* A two-digipeater UI frame: dest, source, digi[0] (repeated: already
 * used), digi[1] (not yet: no H bit), control, PID, info. */
static size_t ax_frame_2digi(uint8_t *buf, const char *info) {
    size_t il = strlen(info);
    ax_addr(buf,      "APRS",   0, 0, 0);
    ax_addr(buf + 7,  "N0TEST", 9, 0, 0);
    ax_addr(buf + 14, "WIDE1",  1, 1, 0);   /* repeated, not last */
    ax_addr(buf + 21, "WIDE2",  2, 0, 1);   /* not yet repeated, last */
    buf[28] = 0x03;
    buf[29] = 0xf0;
    memcpy(buf + 30, info, il);
    return 30 + il;
}

static size_t k_frame_raw(uint8_t *buf, const uint8_t *ax, size_t axlen) {
    uint8_t data[1 + 40 + 128];
    data[0] = 0;
    memcpy(data + 1, ax, axlen);
    return agw_frame(buf, 'K', data, (uint32_t)axlen + 1);
}

/* Drive one frame through the source and wait for a station row,
 * mirroring test_frame_reaches_the_station_table()'s pump loop. */
static void send_and_wait(int cfd, const uint8_t *frame, size_t flen,
                          sloth_state_t *s) {
    srv_send(cfd, frame, flen);
    memset(s, 0, sizeof(*s));
    for (int i = 0; i < 100; i++) {
        aprs_agw_source_step_once(g_now++);
        struct timespec ts = { 0, 1000000L };
        nanosleep(&ts, NULL);
        memset(s, 0, sizeof(*s));
        aprs_health_poll(s, 1793930035, g_now);
        if (s->aprs_count > 0) break;
    }
}

static int connect_fixture(int *lfd_out, int *cfd_out) {
    aprs_reset();
    g_now = 2000;
    int port = 0;
    int lfd = srv_listen(&port);
    ASSERT(lfd >= 0);
    if (lfd < 0) return -1;
    char err[160] = "";
    ASSERT_EQ(aprs_agw_source_configure("127.0.0.1", port, err, sizeof(err)), 0);
    ASSERT_EQ(pump(APRS_AGW_RD_CONNECTED), APRS_AGW_RD_CONNECTED);
    int cfd = srv_accept(lfd);
    ASSERT(cfd >= 0);
    uint8_t reg[64];
    int eof = 0;
    (void)srv_take(cfd, reg, sizeof(reg), &eof);
    *lfd_out = lfd;
    *cfd_out = cfd;
    return 0;
}

/* The tocall (AX.25 destination) and the full digipeater path, newest
 * last, "*" on a digi that has already repeated it. Seen red with
 * on_frame()'s build_path() reverted to drop the loop (path stayed
 * ""), and with p.tocall left unset (tocall stayed ""). */
static void test_tocall_and_path_are_stored(void) {
    int lfd, cfd;
    if (connect_fixture(&lfd, &cfd) != 0) return;

    uint8_t ax[64], frame[160];
    size_t axlen = ax_frame_2digi(ax, ">test");
    TEST_STATE(s);
    send_and_wait(cfd, frame, k_frame_raw(frame, ax, axlen), &s);

    ASSERT_EQ(s.aprs_count, 1);
    ASSERT_EQ(s.aprs_pkt_count, 1);
    ASSERT_STR(s.aprs_pkts[0].tocall, "APRS");
    ASSERT_STR(s.aprs_pkts[0].path, "WIDE1-1*,WIDE2-2");

    close(cfd);
    close(lfd);
    teardown();
}

/* A third-party header (APRS101 ch.17): the sender is gating RF, set
 * on both the packet and (sticky) the station. Seen red with
 * on_frame()'s aprs_info_third_party() call removed (is_igate stayed
 * 0 on both). */
static void test_third_party_header_sets_igate(void) {
    int lfd, cfd;
    if (connect_fixture(&lfd, &cfd) != 0) return;

    uint8_t ax[64], frame[160];
    size_t axlen = ax_frame(ax, "}W1AW>APRS:>gated");
    TEST_STATE(s);
    send_and_wait(cfd, frame, k_frame_raw(frame, ax, axlen), &s);

    ASSERT_EQ(s.aprs_count, 1);
    ASSERT_EQ(s.aprs_pkts[0].is_igate, 1);
    ASSERT_EQ(s.aprs_rows[0].is_igate, 1);
    ASSERT_EQ(s.aprs_rows[0].messages, 0);

    close(cfd);
    close(lfd);
    teardown();
}

/* A positionless weather report (APRS101 ch.12): the four fixed fields
 * plus one optional (humidity), stored on the packet only - never
 * mirrored onto the station row. Seen red with on_frame()'s
 * aprs_info_weather_decode() call removed (wx_has stayed 0). */
static void test_weather_report_fields_are_stored(void) {
    int lfd, cfd;
    if (connect_fixture(&lfd, &cfd) != 0) return;

    uint8_t ax[64], frame[160];
    /* '_' MDHM(06151230) c180 s005 g010 t072 h65 */
    size_t axlen = ax_frame(ax, "_06151230c180s005g010t072h65");
    TEST_STATE(s);
    send_and_wait(cfd, frame, k_frame_raw(frame, ax, axlen), &s);

    ASSERT_EQ(s.aprs_count, 1);
    const aprs_packet_t *p = &s.aprs_pkts[0];
    ASSERT(p->wx_has & APRS_WX_WIND_DIR);
    ASSERT(p->wx_has & APRS_WX_WIND);
    ASSERT(p->wx_has & APRS_WX_GUST);
    ASSERT(p->wx_has & APRS_WX_TEMP);
    ASSERT(p->wx_has & APRS_WX_HUMIDITY);
    ASSERT_EQ(p->wx_wind_dir_deg, 180);
    ASSERT_EQ(p->wx_wind_mph, 5);
    ASSERT_EQ(p->wx_gust_mph, 10);
    ASSERT_EQ(p->wx_temp_f, 72);
    ASSERT_EQ(p->wx_humidity_pct, 65);
    ASSERT_EQ(p->is_igate, 0);
    ASSERT_EQ(p->msg_kind, 0);

    close(cfd);
    close(lfd);
    teardown();
}

/* A message (APRS101 ch.14): kind and addressee stored, counted on the
 * station; the text is never kept anywhere (owner ruling 2026-11-30).
 * Seen red with on_frame()'s aprs_info_message_decode() call removed
 * (msg_kind stayed 0, messages stayed 0). */
static void test_message_sets_kind_and_addressee_never_text(void) {
    int lfd, cfd;
    if (connect_fixture(&lfd, &cfd) != 0) return;

    uint8_t ax[64], frame[160];
    size_t axlen = ax_frame(ax, ":TESTCALL :hello there{01");
    TEST_STATE(s);
    send_and_wait(cfd, frame, k_frame_raw(frame, ax, axlen), &s);

    ASSERT_EQ(s.aprs_count, 1);
    ASSERT_EQ(s.aprs_pkts[0].msg_kind, APRS_MSG_MESSAGE);
    ASSERT_STR(s.aprs_pkts[0].msg_addressee, "TESTCALL");
    ASSERT_EQ(s.aprs_rows[0].messages, 1);
    /* No field on either struct holds the message text or id - the
     * struct layout itself is the guarantee; this only pins the count
     * and the addressee. */

    close(cfd);
    close(lfd);
    teardown();
}

void run_aprs_agw_source_tests(void) {
    TEST_SUITE("--aprs-agw: the source wired to the station table (#254 slice 3/4)");
    RUN_TEST(test_configure_refuses_a_non_loopback_host);
    RUN_TEST(test_frame_reaches_the_station_table);
    RUN_TEST(test_direct_frame_sets_via_to_source);
    RUN_TEST(test_tocall_and_path_are_stored);
    RUN_TEST(test_third_party_header_sets_igate);
    RUN_TEST(test_weather_report_fields_are_stored);
    RUN_TEST(test_message_sets_kind_and_addressee_never_text);
}
