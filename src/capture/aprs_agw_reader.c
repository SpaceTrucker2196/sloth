#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/poll.h>  /* not <poll.h>: -Isrc puts src/poll.h first */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "aprs_ax25.h"
#include "capture/aprs_agw_reader.h"

/* Contract in aprs_agw_reader.h. Nothing in src/ calls this file. */

static int set_err(char *err, size_t errsz, const char *msg) {
    if (err && errsz) snprintf(err, errsz, "%s", msg);
    return -1;
}

/* 1 for an address in 127.0.0.0/8 or ::1, 0 for anything else, another
 * family included. */
static int rd_is_loopback(const struct sockaddr_storage *ss) {
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
        return (ntohl(a->sin_addr.s_addr) >> 24) == 127;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
        return IN6_IS_ADDR_LOOPBACK(&a->sin6_addr) ? 1 : 0;
    }
    return 0;
}

/* HOST as a numeric IPv4 or IPv6 address, into r->addr and r->host
 * (canonical text). 0, or -1 when it is not one: a name is never
 * looked up. */
static int rd_parse_host(aprs_agw_reader_t *r, const char *host, int port) {
    struct sockaddr_in  *a4 = (struct sockaddr_in *)&r->addr;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&r->addr;
    if (inet_pton(AF_INET, host, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons((uint16_t)port);
        r->addr_len = sizeof(*a4);
        return inet_ntop(AF_INET, &a4->sin_addr, r->host, sizeof(r->host)) ? 0 : -1;
    }
    memset(&r->addr, 0, sizeof(r->addr));
    if (inet_pton(AF_INET6, host, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((uint16_t)port);
        r->addr_len = sizeof(*a6);
        return inet_ntop(AF_INET6, &a6->sin6_addr, r->host, sizeof(r->host)) ? 0 : -1;
    }
    return -1;
}

int aprs_agw_reader_init(aprs_agw_reader_t *r, const char *host, int port,
                         aprs_agw_rd_frame_fn fn, void *ctx,
                         char *err, size_t errsz) {
    if (!r) return set_err(err, errsz, "no reader");
    memset(r, 0, sizeof(*r));
    r->fd = -1;
    r->state = APRS_AGW_RD_REFUSED;
    if (!host || port < 1 || port > 65535 || rd_parse_host(r, host, port) != 0)
        return set_err(err, errsz, "agw wants a numeric loopback HOST "
                       "(127.0.0.1, ::1) and PORT 1..65535");
    if (!rd_is_loopback(&r->addr)) {
        if (err && errsz)
            snprintf(err, errsz, "agw reads a decoder on this host: %s is "
                     "not loopback (127.0.0.0/8, ::1)", r->host);
        return -1;
    }
    r->port = port;
    r->fn = fn;
    r->ctx = ctx;
    r->backoff_ms = APRS_AGW_RD_BACKOFF_MIN_MS;
    r->state = APRS_AGW_RD_DISCONNECTED;
    return 0;
}

static int rd_has_fd(const aprs_agw_reader_t *r) {
    return (r->state == APRS_AGW_RD_CONNECTING ||
            r->state == APRS_AGW_RD_CONNECTED) && r->fd >= 0;
}

/* The link is down, or never came up: close, wait backoff_ms, and
 * make the next wait twice as long up to the cap. */
static void rd_down(aprs_agw_reader_t *r, int why, uint64_t mono_ms) {
    if (rd_has_fd(r)) close(r->fd);
    r->fd = -1;
    r->n = 0;
    r->reg_sent = 0;
    r->last_errno = why;
    r->state = APRS_AGW_RD_DISCONNECTED;
    r->next_try_ms = mono_ms + r->backoff_ms;
    r->backoff_ms = r->backoff_ms >= APRS_AGW_RD_BACKOFF_MAX_MS / 2
                        ? APRS_AGW_RD_BACKOFF_MAX_MS : r->backoff_ms * 2;
}

static void rd_dial(aprs_agw_reader_t *r, uint64_t mono_ms) {
    /* The address init checked, checked again where it is used: a
     * struct that was overwritten must not become a dial off the host. */
    if (!rd_is_loopback(&r->addr)) {
        r->state = APRS_AGW_RD_REFUSED;
        return;
    }
    r->c.attempts++;
    int fd = socket(r->addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        r->c.connect_fails++;
        rd_down(r, errno, mono_ms);
        return;
    }
    if (connect(fd, (const struct sockaddr *)&r->addr, r->addr_len) != 0 &&
        errno != EINPROGRESS) {
        int e = errno;
        close(fd);
        r->c.connect_fails++;
        rd_down(r, e, mono_ms);
        return;
    }
    r->fd = fd;
    r->dial_ms = mono_ms;
    r->state = APRS_AGW_RD_CONNECTING;
}

/* The only bytes this file ever puts on the socket: the 36-byte 'k'
 * registration, once a connection. A short write keeps its place in
 * reg_sent and is finished by a later step. */
static void rd_register(aprs_agw_reader_t *r, uint64_t mono_ms) {
    uint8_t reg[APRS_AGW_HDR_LEN];
    aprs_agw_build_raw_monitor(reg);
    while (r->reg_sent < sizeof(reg)) {
        ssize_t w = send(r->fd, reg + r->reg_sent, sizeof(reg) - r->reg_sent,
                         MSG_NOSIGNAL);
        if (w > 0) {
            r->reg_sent += (size_t)w;
            r->c.bytes_out += (unsigned long)w;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        } else if (!(w < 0 && errno == EINTR)) {
            r->c.connect_fails++;
            rd_down(r, w < 0 ? errno : EIO, mono_ms);
            return;
        }
    }
    r->c.connects++;
    r->state = APRS_AGW_RD_CONNECTED;
}

static void rd_finish_connect(aprs_agw_reader_t *r, uint64_t mono_ms) {
    struct pollfd p = { .fd = r->fd, .events = POLLOUT, .revents = 0 };
    int pr = poll(&p, 1, 0);
    if (pr < 0 && errno == EINTR) return;
    if (pr == 0) {
        if (mono_ms - r->dial_ms < APRS_AGW_RD_CONNECT_MS) return;
        r->c.connect_fails++;
        rd_down(r, ETIMEDOUT, mono_ms);
        return;
    }
    int soerr = 0;
    socklen_t el = sizeof(soerr);
    if (pr < 0 || getsockopt(r->fd, SOL_SOCKET, SO_ERROR, &soerr, &el) != 0 || soerr) {
        r->c.connect_fails++;
        rd_down(r, soerr ? soerr : errno, mono_ms);
        return;
    }
    rd_register(r, mono_ms);
}

/* Every whole frame in buf, in order; the tail of a partial one moves
 * to the front and waits. aprs_agw_frame_parse() returning 0 is "read
 * more" and ends the loop: it is never called again on the same bytes. */
static void rd_drain(aprs_agw_reader_t *r, uint64_t mono_ms) {
    size_t off = 0;
    while (off < r->n) {
        aprs_agw_hdr_t h;
        long used = aprs_agw_frame_parse(r->buf + off, r->n - off, &h);
        if (used == 0) break;
        if (used < 0) {
            r->c.bad_streams++;
            rd_down(r, EPROTO, mono_ms);
            return;
        }
        r->c.frames++;
        r->backoff_ms = APRS_AGW_RD_BACKOFF_MIN_MS;
        if (h.kind == 'K' && h.ax25 && h.ax25_len > 0) {
            r->c.raw_frames++;
            if (r->fn) r->fn(r->ctx, h.port, h.ax25, h.ax25_len);
        }
        off += (size_t)used;
    }
    if (off) memmove(r->buf, r->buf + off, r->n - off);
    r->n -= off;
    /* buf holds the largest frame the parser accepts, so a full buffer
     * always parsed above. Not reachable, and so not under test: if it
     * ever is, the stream is not one this can follow. */
    if (r->n == sizeof(r->buf)) {
        r->c.bad_streams++;
        rd_down(r, EPROTO, mono_ms);
    }
}

static void rd_read(aprs_agw_reader_t *r, uint64_t mono_ms) {
    for (int i = 0; i < APRS_AGW_RD_STEP_READS && r->state == APRS_AGW_RD_CONNECTED; i++) {
        ssize_t got = recv(r->fd, r->buf + r->n, sizeof(r->buf) - r->n, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (got <= 0) {
            r->c.disconnects++;
            rd_down(r, got < 0 ? errno : 0, mono_ms);
            return;
        }
        r->n += (size_t)got;
        r->c.bytes_in += (unsigned long long)got;
        rd_drain(r, mono_ms);
    }
}

aprs_agw_rd_state_t aprs_agw_reader_step(aprs_agw_reader_t *r, uint64_t mono_ms) {
    if (!r) return APRS_AGW_RD_OFF;
    if (r->state == APRS_AGW_RD_DISCONNECTED && mono_ms >= r->next_try_ms)
        rd_dial(r, mono_ms);
    if (r->state == APRS_AGW_RD_CONNECTING) rd_finish_connect(r, mono_ms);
    if (r->state == APRS_AGW_RD_CONNECTED) rd_read(r, mono_ms);
    return r->state;
}

void aprs_agw_reader_close(aprs_agw_reader_t *r) {
    if (!r) return;
    if (rd_has_fd(r)) close(r->fd);
    r->fd = -1;
    r->n = 0;
    r->reg_sent = 0;
    r->state = APRS_AGW_RD_OFF;
}
