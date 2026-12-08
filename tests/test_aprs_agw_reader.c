#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/poll.h>  /* not <poll.h>: -Isrc puts src/poll.h first */
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "runner.h"
#include "aprs_ax25.h"
#include "capture/aprs_agw_reader.h"

#ifndef SOCK_CLOEXEC  /* Darwin: no socket(2) type flags */
#define SOCK_CLOEXEC 0
#endif

/* #254 slice 2: the receive-only AGW reader, src/capture/aprs_agw_reader.c.
 *
 * The server here is a listener this file opens on 127.0.0.1 with a
 * port the kernel picks. Nothing connects to a Dire Wolf, and no frame
 * comes from one: every frame is built by hand from the AGWPE socket
 * interface (a 36-byte header: port at 0, DataKind at 4, PID at 6,
 * CallFrom at 8, CallTo at 18, DataLen little-endian at 28) and AX.25
 * 2.2 s3.12 (seven-octet addresses, characters shifted left one bit),
 * as tests/test_aprs_ax25.c builds them. The callsigns are invented.
 *
 * The reader takes its clock as an argument, so the back-off is tested
 * with made-up times and nothing here sleeps. The poll() calls wait for
 * something the kernel has already done on loopback; their timeouts are
 * ceilings, not budgets.
 *
 * Seen red, one mutation each in a scratch copy of
 * src/capture/aprs_agw_reader.c built with this file alone: the
 * loopback test in init switched off; the one in rd_dial switched off;
 * a second registration written after the first; the registration's
 * kind byte changed after it is built; rd_drain discarding a partial
 * frame at the parser's 0 instead of holding it; the bad-stream branch
 * swallowing the stream instead of dropping the link; a server close
 * ignored; the back-off not doubled, not capped, and not reset by a
 * frame; the next attempt not held to next_try_ms; close() on a zeroed
 * struct closing descriptor 0.
 * Seen red again after the review of this file, which found two that
 * the first form of these tests let through: rd_drain taking the
 * parser's refusal as "read more" (`used <= 0` ends the loop), and the
 * move of a partial tail to the front of the buffer taken out.
 * Not isolated: the connect timeout (APRS_AGW_RD_CONNECT_MS) needs a
 * peer that neither answers nor refuses, which loopback does not give;
 * the full-buffer branch in rd_drain cannot be reached; and the
 * reader's own `kind == 'K'` test is a second refusal of what the
 * parser already leaves with no AX.25 pointer, so removing it alone
 * changes nothing. */

/* ── The fake server ───────────────────────────────────────────── */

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

/* 1 when a connection is waiting on the listener right now. */
static int srv_pending(int lfd) {
    struct pollfd p = { .fd = lfd, .events = POLLIN, .revents = 0 };
    return poll(&p, 1, 0) == 1;
}

/* Everything the client has written so far: waits for the first byte
 * (or the close), then takes what is queued. Returns the count, with
 * *eof set when the client's end is closed. */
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

/* ── Frames, from the layouts above ────────────────────────────── */

static void ax_addr(uint8_t *a, const char *call, unsigned ssid, int last) {
    size_t n = strlen(call);
    for (size_t i = 0; i < 6; i++)
        a[i] = (uint8_t)((i < n ? call[i] : ' ') << 1);
    a[6] = (uint8_t)(0x60u | ((ssid & 0x0fu) << 1) | (last ? 1u : 0u));
}

/* APRS < N0CALL-5, UI, PID 0xf0, then info. buf holds 16 + strlen. */
static size_t ax_frame(uint8_t *buf, const char *info) {
    size_t il = strlen(info);
    ax_addr(buf, "APRS", 0, 0);
    ax_addr(buf + 7, "N0CALL", 5, 1);
    buf[14] = 0x03;
    buf[15] = 0xf0;
    memcpy(buf + 16, info, il);
    return 16 + il;
}

/* A header claiming dlen bytes, and the bytes when data is given. */
static size_t agw_frame(uint8_t *buf, char kind, const uint8_t *data, uint32_t dlen) {
    memset(buf, 0, APRS_AGW_HDR_LEN);
    buf[0] = 1;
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

/* A whole 'K' frame carrying a UI frame with `info`: the port byte Dire
 * Wolf puts in front, then the AX.25 bytes. buf holds 53 + strlen. */
static size_t k_frame(uint8_t *buf, const char *info) {
    uint8_t data[1 + 16 + 64];
    data[0] = 0;
    size_t an = ax_frame(data + 1, info);
    return agw_frame(buf, 'K', data, (uint32_t)an + 1);
}

/* ── What the callback saw ─────────────────────────────────────── */

static struct {
    int     calls;
    uint8_t port;
    size_t  len;
    uint8_t ax25[128];
    char    infos[8][16];       /* each frame's information field */
} g_got;

static void on_frame(void *ctx, uint8_t port, const uint8_t *ax25, size_t len) {
    ASSERT(ctx == (void *)&g_got);
    if (g_got.calls < 8 && len >= 16 && len - 16 < sizeof(g_got.infos[0])) {
        memcpy(g_got.infos[g_got.calls], ax25 + 16, len - 16);
        g_got.infos[g_got.calls][len - 16] = '\0';
    }
    g_got.calls++;
    g_got.port = port;
    g_got.len = len;
    memcpy(g_got.ax25, ax25, len < sizeof(g_got.ax25) ? len : sizeof(g_got.ax25));
}

/* ── Driving the reader ────────────────────────────────────────── */

static aprs_agw_reader_t g_r;    /* 4 KB of buffer: off the stack */

/* Wait for the reader's socket to have `ev` to do, then one step. */
static aprs_agw_rd_state_t pump(uint64_t now, short ev) {
    if (g_r.state == APRS_AGW_RD_CONNECTING || g_r.state == APRS_AGW_RD_CONNECTED) {
        struct pollfd p = { .fd = g_r.fd, .events = ev, .revents = 0 };
        (void)poll(&p, 1, 5000);
    }
    return aprs_agw_reader_step(&g_r, now);
}

/* A reader set up for `port`, dialled at `now`, and the server's end of
 * the connection with the registration read off it. -1 on any miss. */
static int link_up(int lfd, uint64_t now) {
    uint8_t reg[64];
    int eof;
    aprs_agw_reader_step(&g_r, now);
    if (pump(now, POLLOUT) != APRS_AGW_RD_CONNECTED) return -1;
    int cfd = srv_accept(lfd);
    if (cfd < 0) return -1;
    if (srv_take(cfd, reg, sizeof(reg), &eof) != APRS_AGW_HDR_LEN || eof) {
        close(cfd);
        return -1;
    }
    return cfd;
}

static int start(int *lfd, int *port) {
    char err[128] = "";
    memset(&g_got, 0, sizeof(g_got));
    *lfd = srv_listen(port);
    if (*lfd < 0) return -1;
    return aprs_agw_reader_init(&g_r, "127.0.0.1", *port, on_frame, &g_got,
                                err, sizeof(err));
}

/* ── Tests ─────────────────────────────────────────────────────── */

/* Ruling 4: loopback only. Refused at init with nothing opened, and a
 * refused reader never dials however often it is stepped. */
static void test_reader_refuses_a_non_loopback_host(void) {
    static const char *const bad[] = {
        "192.0.2.1", "10.0.0.1", "0.0.0.0", "128.0.0.1", "localhost", "",
        "::", "::ffff:127.0.0.1", "2001:db8::1", "127.0.0.1 ", "127.1.x",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char err[128] = "";
        ASSERT_EQ(aprs_agw_reader_init(&g_r, bad[i], 8000, on_frame, NULL, err, sizeof(err)), -1);
        ASSERT_EQ(g_r.state, APRS_AGW_RD_REFUSED);
        ASSERT(strstr(err, "loopback") != NULL);
        ASSERT_EQ(aprs_agw_reader_step(&g_r, 0), APRS_AGW_RD_REFUSED);
        ASSERT_EQ(aprs_agw_reader_step(&g_r, 1000000), APRS_AGW_RD_REFUSED);
        ASSERT_EQ((long)g_r.c.attempts, 0);
        ASSERT_EQ(g_r.fd, -1);
    }
    static const char *const ok[] = { "127.0.0.1", "127.9.9.9", "::1" };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        ASSERT_EQ(aprs_agw_reader_init(&g_r, ok[i], 8000, on_frame, NULL, NULL, 0), 0);
        ASSERT_EQ(g_r.state, APRS_AGW_RD_DISCONNECTED);
        ASSERT_STR(g_r.host, ok[i]);
    }
    static const int ports[] = { 0, -1, 65536 };
    for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
        ASSERT_EQ(aprs_agw_reader_init(&g_r, "127.0.0.1", ports[i], on_frame, NULL, NULL, 0), -1);
        ASSERT_EQ(g_r.state, APRS_AGW_RD_REFUSED);
    }
    ASSERT_EQ(aprs_agw_reader_init(&g_r, NULL, 8000, on_frame, NULL, NULL, 0), -1);
    ASSERT_EQ(aprs_agw_reader_init(NULL, "127.0.0.1", 8000, on_frame, NULL, NULL, 0), -1);
}

/* The address is checked again where it is dialled. 0.0.0.0 is the
 * forged one because it is not loopback by the rule and still reaches
 * this host's listener if the check is gone, so the mutation shows as
 * a connection here and puts nothing on a wire. */
static void test_reader_rechecks_the_address_at_dial(void) {
    int lfd, port = 0;
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    ((struct sockaddr_in *)&g_r.addr)->sin_addr.s_addr = htonl(INADDR_ANY);
    ASSERT_EQ(aprs_agw_reader_step(&g_r, 0), APRS_AGW_RD_REFUSED);
    ASSERT_EQ(aprs_agw_reader_step(&g_r, 5000), APRS_AGW_RD_REFUSED);
    ASSERT_EQ((long)g_r.c.attempts, 0);
    ASSERT_EQ(g_r.fd, -1);
    ASSERT_EQ(srv_pending(lfd), 0);
    aprs_agw_reader_close(&g_r);
    close(lfd);
}

/* Everything the server ever receives is the one 'k' frame: 'k' at
 * offset 4 and thirty-five zero bytes, written out here and not taken
 * from the builder. Nothing follows it while frames arrive, and the
 * next thing on the socket after it is the close. */
static void test_reader_writes_the_registration_and_nothing_else(void) {
    int lfd, port = 0, eof = 0;
    uint8_t want[APRS_AGW_HDR_LEN], seen[128], f[160];
    memset(want, 0, sizeof(want));
    want[4] = 'k';
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    aprs_agw_reader_step(&g_r, 0);
    ASSERT_EQ(pump(0, POLLOUT), APRS_AGW_RD_CONNECTED);
    int cfd = srv_accept(lfd);
    ASSERT(cfd >= 0);
    ASSERT_EQ((long)srv_take(cfd, seen, sizeof(seen), &eof), APRS_AGW_HDR_LEN);
    ASSERT_EQ(memcmp(seen, want, sizeof(want)), 0);
    ASSERT_EQ(eof, 0);

    for (int i = 0; i < 3; i++) {
        srv_send(cfd, f, k_frame(f, ">one"));
        pump(10 + (uint64_t)i, POLLIN);
    }
    ASSERT_EQ(g_got.calls, 3);
    for (uint64_t t = 20; t < 120; t++) aprs_agw_reader_step(&g_r, t * 1000);
    ASSERT_EQ(g_r.state, APRS_AGW_RD_CONNECTED);
    ASSERT_EQ((long)g_r.c.bytes_out, APRS_AGW_HDR_LEN);
    ASSERT_EQ((long)g_r.c.connects, 1);

    /* TCP delivers in order: a close with nothing before it is proof
     * that nothing was written after the registration. */
    aprs_agw_reader_close(&g_r);
    ASSERT_EQ(g_r.state, APRS_AGW_RD_OFF);
    ASSERT_EQ((long)srv_take(cfd, seen, sizeof(seen), &eof), 0);
    ASSERT_EQ(eof, 1);
    close(cfd);
    close(lfd);
}

/* A 'K' frame's AX.25 bytes reach the callback as sent; other kinds and
 * a 'K' with only its port byte are framed, counted and not handed on. */
static void test_reader_hands_on_raw_frames_only(void) {
    int lfd, port = 0;
    uint8_t f[160], ax[64], ver[8] = { 1, 0, 0, 0, 7, 0, 0, 0 }, pb[1] = { 0 };
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    int cfd = link_up(lfd, 0);
    ASSERT(cfd >= 0);
    if (cfd >= 0) {
        size_t an = ax_frame(ax, ">hello");
        srv_send(cfd, f, agw_frame(f, 'R', ver, sizeof(ver)));
        srv_send(cfd, f, agw_frame(f, 'K', pb, 1));
        srv_send(cfd, f, agw_frame(f, 'U', ax, (uint32_t)an));
        srv_send(cfd, f, k_frame(f, ">hello"));
        /* Four writes are not promised to be one read: loopback hands
         * them over together on Linux and one at a time on macOS. */
        for (int i = 0; i < 50 && g_r.c.frames < 4; i++) pump(1, POLLIN);
        ASSERT_EQ(g_got.calls, 1);
        ASSERT_EQ(g_got.port, 1);
        ASSERT_EQ((long)g_got.len, (long)an);
        ASSERT_EQ(memcmp(g_got.ax25, ax, an), 0);
        ASSERT_EQ((long)g_r.c.frames, 4);
        ASSERT_EQ((long)g_r.c.raw_frames, 1);
        ASSERT_EQ((long)g_r.n, 0);
        close(cfd);
    }
    aprs_agw_reader_close(&g_r);
    close(lfd);
}

/* The stream arrives in any pieces: a header cut in two, data cut in
 * two, two frames and the start of a third in one write. A partial
 * frame is held, and nothing is delivered from a header alone. The
 * third frame is cut past its header and its AX.25 addresses, inside
 * the text: every frame here starts with the same bytes, so a tail cut
 * any earlier would match what frame 1 left at the front of the buffer
 * and would not show whether the tail was moved there. */
static void test_reader_reassembles_split_frames(void) {
    int lfd, port = 0;
    uint8_t s[3 * 160];
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    int cfd = link_up(lfd, 0);
    ASSERT(cfd >= 0);
    if (cfd >= 0) {
        size_t a = k_frame(s, ">first");
        size_t b = k_frame(s + a, ">second");
        size_t c = k_frame(s + a + b, ">third");
        srv_send(cfd, s, 20);                         /* part of a header */
        pump(1, POLLIN);
        ASSERT_EQ(g_got.calls, 0);
        ASSERT_EQ((long)g_r.n, 20);
        srv_send(cfd, s + 20, 30);                    /* header, some data */
        pump(2, POLLIN);
        aprs_agw_reader_step(&g_r, 3);
        ASSERT_EQ(g_got.calls, 0);
        ASSERT_EQ((long)g_r.n, 50);
        ASSERT_EQ(g_r.state, APRS_AGW_RD_CONNECTED);
        srv_send(cfd, s + 50, a - 50 + b + 56);       /* 1 ends, 2, 3 begins */
        pump(4, POLLIN);
        ASSERT_EQ(g_got.calls, 2);
        ASSERT_STR(g_got.infos[0], ">first");
        ASSERT_STR(g_got.infos[1], ">second");
        ASSERT_EQ((long)g_r.n, 56);
        srv_send(cfd, s + a + b + 56, c - 56);
        pump(5, POLLIN);
        ASSERT_EQ(g_got.calls, 3);
        ASSERT_STR(g_got.infos[2], ">third");
        ASSERT_EQ((long)g_r.c.bytes_in, (long)(a + b + c));
        close(cfd);
    }
    aprs_agw_reader_close(&g_r);
    close(lfd);
}

/* A header claiming more than APRS_AGW_DATA_MAX drops the connection
 * from the header alone: the frame before it is delivered, nothing
 * after, and the server sees the close. Only the 36 header bytes are
 * sent, so the buffer is nowhere near full and the drop can only be
 * the parser's refusal. */
static void test_reader_drops_an_oversize_datalen(void) {
    int lfd, port = 0, eof = 0;
    uint8_t f[160], seen[8];
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    int cfd = link_up(lfd, 0);
    ASSERT(cfd >= 0);
    if (cfd >= 0) {
        srv_send(cfd, f, k_frame(f, ">before"));
        (void)agw_frame(f, 'K', NULL, APRS_AGW_DATA_MAX + 1);
        srv_send(cfd, f, APRS_AGW_HDR_LEN);           /* the header, no data */
        srv_send(cfd, f, k_frame(f, ">after"));
        /* As above: the bad header may be a read or two behind. */
        aprs_agw_rd_state_t rs = pump(700, POLLIN);
        for (int i = 0; i < 50 && rs == APRS_AGW_RD_CONNECTED; i++)
            rs = pump(700, POLLIN);
        ASSERT_EQ(rs, APRS_AGW_RD_DISCONNECTED);
        ASSERT_EQ(g_got.calls, 1);
        ASSERT_STR(g_got.infos[0], ">before");
        ASSERT_EQ((long)g_r.c.bad_streams, 1);
        ASSERT_EQ(g_r.last_errno, EPROTO);
        ASSERT_EQ(g_r.fd, -1);
        ASSERT_EQ((long)g_r.n, 0);
        ASSERT_EQ((long)g_r.next_try_ms, 700 + APRS_AGW_RD_BACKOFF_MIN_MS);
        ASSERT_EQ((long)srv_take(cfd, seen, sizeof(seen), &eof), 0);
        ASSERT_EQ(eof, 1);
        close(cfd);
    }
    aprs_agw_reader_close(&g_r);
    close(lfd);
}

/* The cap itself is a frame, not an error: 4096 bytes of data. */
static void test_reader_takes_the_largest_frame(void) {
    static uint8_t big[APRS_AGW_HDR_LEN + APRS_AGW_DATA_MAX];
    static uint8_t data[APRS_AGW_DATA_MAX];
    int lfd, port = 0;
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    int cfd = link_up(lfd, 0);
    ASSERT(cfd >= 0);
    if (cfd >= 0) {
        memset(data, 0x41, sizeof(data));
        data[0] = 0;
        srv_send(cfd, big, agw_frame(big, 'K', data, APRS_AGW_DATA_MAX));
        for (int i = 0; i < 20 && g_got.calls == 0; i++) pump(1, POLLIN);
        ASSERT_EQ(g_got.calls, 1);
        ASSERT_EQ((long)g_got.len, (long)APRS_AGW_DATA_MAX - 1);
        ASSERT_EQ(g_r.state, APRS_AGW_RD_CONNECTED);
        ASSERT_EQ((long)g_r.n, 0);
        close(cfd);
    }
    aprs_agw_reader_close(&g_r);
    close(lfd);
}

/* A server that closes: DISCONNECTED, no dial before next_try_ms, a
 * fresh registration (36 bytes again, no more) on the reconnect. The
 * wait doubles while no frame arrives and is back at the minimum once
 * one has. */
static void test_reader_reconnects_after_a_close(void) {
    int lfd, port = 0;
    uint8_t f[160], seen[64];
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    int cfd = link_up(lfd, 1000);
    ASSERT(cfd >= 0);
    if (cfd >= 0) close(cfd);
    ASSERT_EQ(pump(1500, POLLIN), APRS_AGW_RD_DISCONNECTED);
    ASSERT_EQ((long)g_r.c.disconnects, 1);
    ASSERT_EQ(g_r.last_errno, 0);
    ASSERT_EQ((long)g_r.next_try_ms, 1500 + 2000);
    ASSERT_EQ(aprs_agw_reader_step(&g_r, 3499), APRS_AGW_RD_DISCONNECTED);
    ASSERT_EQ((long)g_r.c.attempts, 1);
    ASSERT_EQ(srv_pending(lfd), 0);

    /* Second link, closed with no frame sent: the wait is now 4 s. */
    cfd = link_up(lfd, 3500);
    ASSERT(cfd >= 0);
    ASSERT_EQ((long)g_r.c.attempts, 2);
    ASSERT_EQ((long)g_r.c.bytes_out, 2 * APRS_AGW_HDR_LEN);
    if (cfd >= 0) close(cfd);
    ASSERT_EQ(pump(4000, POLLIN), APRS_AGW_RD_DISCONNECTED);
    ASSERT_EQ((long)g_r.next_try_ms, 4000 + 4000);

    /* Third link carries a frame: the next wait is the minimum again. */
    cfd = link_up(lfd, 8000);
    ASSERT(cfd >= 0);
    if (cfd >= 0) {
        srv_send(cfd, f, k_frame(f, ">ok"));
        pump(8001, POLLIN);
        ASSERT_EQ(g_got.calls, 1);
        ASSERT_EQ((long)recv(cfd, seen, sizeof(seen), MSG_DONTWAIT), -1);
        close(cfd);
    }
    ASSERT_EQ(pump(9000, POLLIN), APRS_AGW_RD_DISCONNECTED);
    ASSERT_EQ((long)g_r.next_try_ms, 9000 + 2000);
    ASSERT_EQ((long)g_r.c.connects, 3);
    ASSERT_EQ((long)g_r.c.disconnects, 3);
    aprs_agw_reader_close(&g_r);
    close(lfd);
}

/* Nothing listening: each attempt fails, the wait doubles from 2 s and
 * stops at 60 s, and no attempt is made before its time. */
static void test_reader_backs_off_a_refused_connect(void) {
    int lfd, port = 0;
    ASSERT_EQ(start(&lfd, &port), 0);
    if (lfd < 0) return;
    close(lfd);                        /* the port now refuses */
    uint64_t t = 50;
    unsigned want = APRS_AGW_RD_BACKOFF_MIN_MS;
    for (unsigned long i = 1; i <= 9; i++) {
        aprs_agw_reader_step(&g_r, t);
        ASSERT_EQ(pump(t, POLLOUT), APRS_AGW_RD_DISCONNECTED);
        ASSERT_EQ((long)g_r.c.attempts, (long)i);
        ASSERT_EQ((long)g_r.c.connect_fails, (long)i);
        ASSERT_EQ(g_r.last_errno, ECONNREFUSED);
        ASSERT_EQ((long)(g_r.next_try_ms - t), (long)want);
        ASSERT(g_r.next_try_ms - t <= APRS_AGW_RD_BACKOFF_MAX_MS);
        ASSERT_EQ(aprs_agw_reader_step(&g_r, g_r.next_try_ms - 1), APRS_AGW_RD_DISCONNECTED);
        ASSERT_EQ((long)g_r.c.attempts, (long)i);
        t = g_r.next_try_ms;
        want = want * 2 > APRS_AGW_RD_BACKOFF_MAX_MS ? APRS_AGW_RD_BACKOFF_MAX_MS : want * 2;
    }
    ASSERT_EQ((long)want, (long)APRS_AGW_RD_BACKOFF_MAX_MS);   /* the cap was reached */
    ASSERT_EQ((long)g_r.c.connects, 0);
    ASSERT_EQ((long)g_r.c.bytes_out, 0);
    ASSERT_EQ(g_got.calls, 0);
    aprs_agw_reader_close(&g_r);
}

/* NULL and never-set-up readers are inert, a zeroed struct's fd 0 is
 * not a socket to close, a short stream is waited on and not spun on,
 * and a reader with no callback still frames and counts. */
static void test_reader_null_zeroed_and_short(void) {
    static aprs_agw_reader_t z;
    int lfd, port = 0;
    uint8_t f[160];
    ASSERT_EQ(aprs_agw_reader_step(NULL, 0), APRS_AGW_RD_OFF);
    aprs_agw_reader_close(NULL);
    memset(&z, 0, sizeof(z));
    int in0 = fcntl(0, F_GETFD);
    ASSERT_EQ(aprs_agw_reader_step(&z, 99), APRS_AGW_RD_OFF);
    aprs_agw_reader_close(&z);
    ASSERT_EQ(fcntl(0, F_GETFD), in0);
    ASSERT_EQ((long)z.c.attempts, 0);

    lfd = srv_listen(&port);
    ASSERT(lfd >= 0);
    if (lfd < 0) return;
    ASSERT_EQ(aprs_agw_reader_init(&g_r, "127.0.0.1", port, NULL, NULL, NULL, 0), 0);
    int cfd = link_up(lfd, 0);
    ASSERT(cfd >= 0);
    if (cfd >= 0) {
        size_t n = k_frame(f, ">quiet");
        srv_send(cfd, f, 35);                         /* one short of a header */
        pump(1, POLLIN);
        for (uint64_t t = 2; t < 50; t++)
            ASSERT_EQ(aprs_agw_reader_step(&g_r, t), APRS_AGW_RD_CONNECTED);
        ASSERT_EQ((long)g_r.c.frames, 0);
        ASSERT_EQ((long)g_r.n, 35);
        srv_send(cfd, f + 35, n - 35);
        pump(50, POLLIN);
        ASSERT_EQ((long)g_r.c.frames, 1);
        ASSERT_EQ((long)g_r.c.raw_frames, 1);
        close(cfd);
    }
    aprs_agw_reader_close(&g_r);
    close(lfd);
}

/* ── What the source is held to ────────────────────────────────── */

static char *slurp_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = sz >= 0 ? malloc((size_t)sz + 1) : NULL;
    if (b) b[fread(b, 1, (size_t)sz, f)] = '\0';
    fclose(f);
    return b;
}

static int count_of(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += strlen(needle)) n++;
    return n;
}

/* The reader has one call that writes to a descriptor, and its buffer
 * is the registration. A second writer of any kind fails this, comments
 * included, which is why the file's comments name none.
 * (Seen red with a second send call added, and with a write call.) */
static void test_reader_source_has_one_write(void) {
    char *src = slurp_file("src/capture/aprs_agw_reader.c");
    ASSERT(src != NULL);
    if (!src) return;
    static const char *const none[] = {
        "write(", "writev(", "sendto(", "sendmsg(", "sendfile(", "dprintf(",
        "fprintf(", "fwrite(", "fputs(", "splice(",
    };
    ASSERT_EQ(count_of(src, "send("), 1);
    for (size_t i = 0; i < sizeof(none) / sizeof(none[0]); i++)
        ASSERT_EQ(count_of(src, none[i]), 0);
    ASSERT_EQ(count_of(src, "aprs_agw_build_raw_monitor(reg);"), 1);
    ASSERT(strstr(src, "send(r->fd, reg + r->reg_sent,") != NULL);
    free(src);
}

/* 1 when the file at path names the reader's API. */
static int names_reader(const char *path) {
    char *b = slurp_file(path);
    int hit = b && strstr(b, "aprs_agw_reader_") != NULL;
    free(b);
    return hit;
}

/* Slice 2 was wired to nothing: no file under src/ but the reader's
 * own two named its API. Slice 3 (#254) gave it exactly one caller,
 * src/capture/aprs_agw_source.*, the worker that steps it and feeds
 * its frames into the station table - and no other file may still
 * name it, which is the contract this test now pins.
 * (Seen red with the API named in src/capture/aprs_reader.c, and with
 * src/rf/main.c calling aprs_agw_reader_step() directly instead of
 * through aprs_agw_source.c.) */
static void test_reader_is_wired_to_its_one_source(void) {
    static const char *const dirs[] = {
        "src", "src/capture", "src/rf", "src/platform", "src/alerts", "src/views"
    };
    int files = 0, own = 0, source = 0, others = 0;
    for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {
        DIR *dir = opendir(dirs[d]);
        struct dirent *de;
        while (dir && (de = readdir(dir)) != NULL) {
            char path[512];
            size_t l = strlen(de->d_name);
            if (l < 3 || de->d_name[l - 2] != '.') continue;
            snprintf(path, sizeof(path), "%s/%s", dirs[d], de->d_name);
            files++;
            if (strncmp(path, "src/capture/aprs_agw_reader.", 28) == 0)
                own += names_reader(path);
            else if (strncmp(path, "src/capture/aprs_agw_source.", 28) == 0)
                source += names_reader(path);
            else
                others += names_reader(path);
        }
        if (dir) closedir(dir);
    }
    ASSERT_GT(files, 100);
    ASSERT_EQ(own, 2);
    ASSERT_EQ(source, 2);   /* aprs_agw_source.c and .h, both */
    ASSERT_EQ(others, 0);
}

/* Every function the header declares is named aprs_*, the family the
 * Makefile's WIFI_FORBID_DEF_PATTERNS keeps out of sloth-wifi, and the
 * file is in the RF group.
 * (Seen red with a fourth function declared as agw_reader_extra, and
 * with the file moved from RF_SRCS to CORE_BASE_SRCS.) */
static void test_reader_symbols_are_rf_side(void) {
    static const char *const syms[] = {
        "aprs_agw_reader_init", "aprs_agw_reader_step", "aprs_agw_reader_close",
    };
    char *hdr = slurp_file("src/capture/aprs_agw_reader.h");
    char *mk = slurp_file("Makefile");
    ASSERT(hdr != NULL && mk != NULL);
    if (hdr && mk) {
        regex_t rx;
        int declared = 0, protos = 0;
        ASSERT_EQ(regcomp(&rx, "^(aprs_[a-z0-9_]+)$", REG_EXTENDED | REG_NOSUB), 0);
        for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
            char decl[64];
            snprintf(decl, sizeof(decl), " %s(", syms[i]);
            ASSERT_EQ(regexec(&rx, syms[i], 0, NULL, 0), 0);
            if (strstr(hdr, decl)) declared++;
        }
        regfree(&rx);
        for (const char *p = hdr; (p = strstr(p, "\n")) != NULL; p++)
            if ((strncmp(p + 1, "int ", 4) == 0 || strncmp(p + 1, "void ", 5) == 0 ||
                 strncmp(p + 1, "aprs_agw_rd_state_t ", 20) == 0) && strchr(p + 1, '('))
                protos++;
        ASSERT_EQ(declared, 3);
        ASSERT_EQ(protos, 3);
        ASSERT(strstr(mk, " aprs_[a-z0-9_]+ ") != NULL);
        ASSERT(strstr(mk, "RF_SRCS += src/capture/aprs_agw_reader.c\n") != NULL);
    }
    free(hdr);
    free(mk);
}

void run_aprs_agw_reader_tests(void) {
    TEST_SUITE("APRS AGW reader (#254 slice 2)");
    RUN_TEST(test_reader_refuses_a_non_loopback_host);
    RUN_TEST(test_reader_rechecks_the_address_at_dial);
    RUN_TEST(test_reader_writes_the_registration_and_nothing_else);
    RUN_TEST(test_reader_hands_on_raw_frames_only);
    RUN_TEST(test_reader_reassembles_split_frames);
    RUN_TEST(test_reader_drops_an_oversize_datalen);
    RUN_TEST(test_reader_takes_the_largest_frame);
    RUN_TEST(test_reader_reconnects_after_a_close);
    RUN_TEST(test_reader_backs_off_a_refused_connect);
    RUN_TEST(test_reader_null_zeroed_and_short);
    RUN_TEST(test_reader_source_has_one_write);
    RUN_TEST(test_reader_is_wired_to_its_one_source);
    RUN_TEST(test_reader_symbols_are_rf_side);
}
