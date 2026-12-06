/* Unit tests for the read-only JSONL data socket. UNIX-domain only —
 * keeps tests hermetic (no port collisions in CI). The TCP path uses
 * the same accept / write loop, so a UNIX-domain roundtrip exercises
 * the broadcast / non-blocking-write / disconnect code with equal
 * weight. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include "runner.h"
#include "data_socket.h"
#include "sloth.h"
#include "jsonl.h"
#include "alerts.h"
#include "formatter.h"
#include "tool_fingerprint.h"
#include "tune.h"
#include "tmp_dir.h"

static void ds_seed_pnl(sloth_state_t *s);

static const char *sock_path(void) {
    static char path[TEST_TMP_MAX];
    snprintf(path, sizeof(path), "%s/sloth-test-ds-%d.sock", test_tmpdir(), (int)getpid());
    return path;
}

static int connect_client(const char *path) {
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    if (c < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(c, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(c);
        return -1;
    }
    return c;
}

static void test_unconfigured_emit_is_noop(void) {
    /* Must not crash, must not block, must return immediately. */
    data_socket_emit("{\"type\":\"test\"}");
    ASSERT_EQ(data_socket_has_clients(), 0);
}

static void test_init_bad_spec(void) {
    ASSERT(data_socket_init(NULL)         != 0);
    ASSERT(data_socket_init("")           != 0);
    ASSERT(data_socket_init("garbage")    != 0);
    ASSERT(data_socket_init("tcp:nohost") != 0);
    ASSERT(data_socket_init("tcp:127.0.0.1:0")     != 0);
    ASSERT(data_socket_init("tcp:127.0.0.1:99999") != 0);
}

static void test_unix_roundtrip_single_client(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8];
    snprintf(spec, sizeof(spec), "unix:%s", path);

    ASSERT_EQ(data_socket_init(spec), 0);

    int c = connect_client(path);
    ASSERT(c >= 0);

    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    data_socket_emit("{\"type\":\"dns\",\"qname\":\"example.com\"}");

    char buf[128];
    ssize_t n = read(c, buf, sizeof(buf) - 1);
    ASSERT(n > 0);
    buf[n] = '\0';
    /* The emitter must append a trailing '\n' so consumers can frame. */
    ASSERT_STR(buf, "{\"type\":\"dns\",\"qname\":\"example.com\"}\n");

    close(c);
    data_socket_cleanup();
    /* Cleanup must unlink the socket path. */
    ASSERT(access(path, F_OK) != 0);
}

static void test_unix_broadcast_to_multiple_clients(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8];
    snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int a = connect_client(path);
    int b = connect_client(path);
    ASSERT(a >= 0 && b >= 0);

    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);   /* "any clients?" — yes */

    data_socket_emit("hello");

    char buf_a[16] = {0}, buf_b[16] = {0};
    ASSERT_EQ(read(a, buf_a, sizeof(buf_a) - 1), 6);   /* "hello\n" */
    ASSERT_EQ(read(b, buf_b, sizeof(buf_b) - 1), 6);
    ASSERT_STR(buf_a, "hello\n");
    ASSERT_STR(buf_b, "hello\n");

    close(a); close(b);
    data_socket_cleanup();
}

static void test_disconnected_client_is_harvested(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8];
    snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    /* Client disconnects abruptly. The next emit must reap the fd
     * (EPIPE on send) so subsequent has_clients() reports 0. */
    close(c);
    /* Two emits: first triggers EPIPE and reap; second confirms
     * nobody is left. */
    data_socket_emit("first");
    data_socket_emit("second");
    ASSERT_EQ(data_socket_has_clients(), 0);

    data_socket_cleanup();
}

/* Empty payload must be a no-op (line 175 `if (len == 0) return;`).
 * Mutating the `0` constant or the comparison would either short-
 * circuit a real send, or send a bare newline that downstream
 * consumers would treat as a corrupt frame. We verify by emitting
 * "" then a real line and checking only the real line arrives. */
static void test_emit_empty_payload_is_skipped(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8];
    snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();

    data_socket_emit("");      /* must NOT send anything */
    data_socket_emit("hello"); /* must send "hello\n" */

    char buf[16] = {0};
    ssize_t n = read(c, buf, sizeof(buf) - 1);
    ASSERT(n > 0);
    buf[n] = '\0';
    /* If the empty emit had leaked a "\n", buf would start with "\n";
     * the explicit string compare catches that. */
    ASSERT_STR(buf, "hello\n");

    close(c);
    data_socket_cleanup();
}

/* ── Fault-injection (via data_socket_test_set_*_fn hooks) ─────── */

/* Toggleable fakes used by the fault-injection tests below.
 * Each test sets `g_fake_*_mode` to choose its behaviour, then
 * installs the fake via the hook. `errno` is set so the production
 * code path's EAGAIN / EPIPE classification fires correctly. */
static int g_fake_send_mode  = 0;    /* 0=passthrough, 1=EAGAIN, 2=partial, 3=zero */
static int g_fake_send_calls = 0;
static int g_fake_partial_n  = 3;

static ssize_t fake_send(int fd, const void *buf, size_t len, int flags) {
    g_fake_send_calls++;
    switch (g_fake_send_mode) {
    case 1:                          /* EAGAIN — slow client */
        errno = EAGAIN;
        return -1;
    case 2:                          /* partial write (truncated) */
        return g_fake_partial_n < (ssize_t)len ? g_fake_partial_n : (ssize_t)len;
    case 3:                          /* zero — pretend connection went away */
        errno = ECONNRESET;
        return 0;
    default:
        return send(fd, buf, len, flags);
    }
}

/* Drain everything sloth will write to `c`, ticking between reads so
 * queued bytes get flushed as the socket buffer empties. Stops after a
 * few rounds with no new bytes. Returns bytes read; buf is NUL-ended. */
static size_t drain_client(int c, char *buf, size_t cap) {
    int fl = fcntl(c, F_GETFL, 0);
    fcntl(c, F_SETFL, fl | O_NONBLOCK);
    size_t got = 0;
    int idle = 0;
    while (idle < 3 && got + 1 < cap) {
        ssize_t n = read(c, buf + got, cap - 1 - got);
        if (n > 0) { got += (size_t)n; idle = 0; continue; }
        if (n == 0) break;                       /* EOF — sloth closed us */
        data_socket_tick();
        idle++;
    }
    buf[got] = '\0';
    fcntl(c, F_SETFL, fl);
    return got;
}

static int count_prefix_lines(const char *buf, const char *prefix) {
    int n = 0;
    size_t pl = strlen(prefix);
    for (const char *p = buf; *p; ) {
        if (strncmp(p, prefix, pl) == 0) n++;
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return n;
}

/* ── #93: framing under backpressure ──────────────────────────
 *
 * A pass-through fake that really writes to the client socket but lets
 * the test cap how much gets through: a byte budget (then `io_block`
 * errno), a per-call chunk size, and an errno value planted on every
 * *successful* return so a writer that reads errno after a positive
 * short write sees a stale value. */
static long io_budget     = -1;        /* bytes still allowed; -1 = no cap */
static size_t io_chunk    = 0;         /* max bytes per call; 0 = no cap */
static int  io_block      = EAGAIN;    /* errno once the budget is spent */
static int  io_stale      = 0;         /* errno planted on success */
static int  io_calls      = 0;
static int  io_eintr      = 0;         /* next N calls fail with EINTR */

static void io_reset(void) {
    io_budget = -1; io_chunk = 0; io_block = EAGAIN; io_stale = 0; io_calls = 0;
    io_eintr = 0;
}

static ssize_t io_send(int fd, const void *buf, size_t len, int flags) {
    io_calls++;
    if (io_eintr > 0) { io_eintr--; errno = EINTR; return -1; }
    size_t n = len;
    if (io_chunk && n > io_chunk) n = io_chunk;
    if (io_budget >= 0) {
        if (io_budget == 0) { errno = io_block; return -1; }
        if ((long)n > io_budget) n = (size_t)io_budget;
    }
    ssize_t r = send(fd, buf, n, flags);
    if (r > 0) {
        if (io_budget >= 0) io_budget -= r;
        errno = io_stale;
    }
    return r;
}

static time_t io_now = 1000;
static time_t io_clock(void) { return io_now; }

static int ds_open_one(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    if (data_socket_init(spec) != 0) return -1;
    int c = connect_client(path);
    data_socket_tick();
    return c;
}

static void ds_close_one(int c) {
    data_socket_test_set_send_fn(NULL);
    data_socket_test_set_clock_fn(NULL);
    io_reset();
    if (c >= 0) close(c);
    data_socket_cleanup();
}

/* The issue's exact sequence: record A's payload is accepted, its
 * delimiter hits EAGAIN, record B arrives. The old writer sent "\n" as
 * its own send() and forgot it, so the consumer saw `AB\n`. */
static void test_delimiter_eagain_then_next_record(void) {
    io_reset();
    int c = ds_open_one();
    ASSERT(c >= 0);
    data_socket_test_set_send_fn(io_send);

    io_budget = (long)strlen("{\"a\":1}");     /* payload fits, '\n' blocks */
    data_socket_emit("{\"a\":1}");
    ASSERT_EQ(data_socket_has_clients(), 1);

    io_budget = -1;                            /* client drains again */
    data_socket_emit("{\"b\":2}");

    char buf[64];
    drain_client(c, buf, sizeof(buf));
    ASSERT_STR(buf, "{\"a\":1}\n{\"b\":2}\n");
    ds_close_one(c);
}

/* A positive short write leaves errno untouched. A writer that tests
 * errno without checking for a negative return sees whatever was there
 * — here a planted EAGAIN — and abandons a half-written record. */
static void test_short_write_with_stale_errno(void) {
    io_reset();
    int c = ds_open_one();
    ASSERT(c >= 0);
    data_socket_test_set_send_fn(io_send);

    io_chunk = 3;
    io_stale = EAGAIN;
    data_socket_emit("long-payload");
    ASSERT_EQ(data_socket_has_clients(), 1);
    data_socket_emit("next");

    char buf[64];
    drain_client(c, buf, sizeof(buf));
    ASSERT_STR(buf, "long-payload\nnext\n");
    ds_close_one(c);
}

/* EINTR is a signal landing mid-call, not a verdict on the peer:
 * retry at once, keep the client, deliver the record intact. */
static void test_eintr_is_retried(void) {
    io_reset();
    int c = ds_open_one();
    ASSERT(c >= 0);
    data_socket_test_set_send_fn(io_send);

    io_eintr = 2;
    data_socket_emit("{\"sig\":1}");
    ASSERT_EQ(data_socket_has_clients(), 1);
    ASSERT_EQ(io_calls, 3);

    char buf[32];
    drain_client(c, buf, sizeof(buf));
    ASSERT_STR(buf, "{\"sig\":1}\n");
    ds_close_one(c);
}

/* A record that has started and then hits a terminal error cannot be
 * completed: the client is closed, and nothing else is written after
 * the prefix — the consumer sees an unterminated tail, then EOF. */
static void test_terminal_error_mid_record_disconnects(void) {
    io_reset();
    int c = ds_open_one();
    ASSERT(c >= 0);
    data_socket_test_set_send_fn(io_send);

    io_budget = 4;
    io_block  = EPIPE;
    data_socket_emit("abcdefgh");
    ASSERT_EQ(data_socket_has_clients(), 0);
    data_socket_emit("never");

    char buf[64];
    drain_client(c, buf, sizeof(buf));
    ASSERT_STR(buf, "abcd");
    ds_close_one(c);
}

/* A client that drops mid-record leaves nothing behind: the next client
 * starts on a record boundary, and (#47) gets the baseline again. */
static void test_reconnect_gets_clean_baseline(void) {
    io_reset();
    int a = ds_open_one();
    ASSERT(a >= 0);
    sloth_state_t s; ds_seed_pnl(&s);
    jsonl_emit_pnl_clients(&s);                /* A sees it; cache primed */
    char buf[4096];
    drain_client(a, buf, sizeof(buf));
    ASSERT_EQ(count_prefix_lines(buf, "{\"type\":\"pnl_client\""), 1);

    data_socket_test_set_send_fn(io_send);
    io_budget = 5;
    data_socket_emit("{\"half\":\"record\"}");  /* A stuck mid-record */
    close(a);                                  /* ...and gives up */
    io_budget = -1;
    data_socket_emit("{\"reap\":1}");          /* EPIPE reaps A */
    ASSERT_EQ(data_socket_has_clients(), 0);

    int b = connect_client(sock_path());
    ASSERT(b >= 0);
    data_socket_tick();                        /* accept → cache reset */
    jsonl_emit_pnl_clients(&s);                /* unchanged, but new sink */
    drain_client(b, buf, sizeof(buf));
    ASSERT(strncmp(buf, "{\"type\":\"pnl_client\"", 20) == 0);
    ASSERT_EQ(count_prefix_lines(buf, "{\"type\":\"pnl_client\""), 1);
    ASSERT(strstr(buf, "half") == NULL);
    ASSERT(strstr(buf, "socket_gap") == NULL);
    ASSERT(buf[strlen(buf) - 1] == '\n');
    ds_close_one(b);
}

/* Queue full: only whole, not-yet-started records are dropped, the
 * drop is counted, and the next delivered record is preceded by a
 * socket_gap marker whose `seq` reconciles received + dropped. */
#define OVF_REC   1000u                         /* payload bytes */
#define OVF_N     600
static char *overflow_then_drain(int c, unsigned long long *dropped) {
    static char rec[OVF_REC + 1];
    unsigned long long before = data_socket_dropped_total();
    data_socket_test_set_send_fn(io_send);
    io_budget = 0;                             /* peer never drains */
    for (int i = 0; i < OVF_N; i++) {
        int k = snprintf(rec, sizeof(rec), "{\"n\":%d,\"pad\":\"", i);
        memset(rec + k, 'x', OVF_REC - (size_t)k - 2);
        memcpy(rec + OVF_REC - 2, "\"}", 3);
        data_socket_emit(rec);
    }
    *dropped = data_socket_dropped_total() - before;
    ASSERT_EQ(data_socket_has_clients(), 1);

    io_budget = -1;                            /* peer drains again */
    data_socket_emit("{\"tail\":1}");
    size_t cap = 2u * DATA_SOCKET_QUEUE_MAX;
    char *buf = malloc(cap);
    if (buf) drain_client(c, buf, cap);
    return buf;
}

static void test_queue_overflow_counts_drops(void) {
    io_reset();
    int c = ds_open_one();
    ASSERT(c >= 0);
    unsigned long long dropped = 0;
    char *buf = overflow_then_drain(c, &dropped);
    ASSERT(buf != NULL);
    if (!buf) { ds_close_one(c); return; }

    int fit = (int)(DATA_SOCKET_QUEUE_MAX / (OVF_REC + 1));
    ASSERT_EQ((long long)dropped, (long long)(OVF_N - fit));
    ASSERT_EQ(count_prefix_lines(buf, "{\"n\":"), fit);
    ASSERT_EQ(count_prefix_lines(buf, "{\"type\":\"socket_gap\""), 1);

    /* Every line is a whole record: no line holds two, none is cut. */
    int bad = 0;
    for (char *p = buf; *p; ) {
        char *nl = strchr(p, '\n');
        if (!nl) { bad++; break; }
        if (*p != '{' || nl[-1] != '}') bad++;
        if (strstr(p, "}{") && strstr(p, "}{") < nl) bad++;
        p = nl + 1;
    }
    ASSERT_EQ(bad, 0);

    char want[128];
    snprintf(want, sizeof(want), "\"seq\":%d,\"dropped\":%d,\"dropped_total\":%d}",
             OVF_N, OVF_N - fit, OVF_N - fit);
    char *gap = strstr(buf, "{\"type\":\"socket_gap\"");
    ASSERT(gap != NULL);
    ASSERT(gap && strstr(gap, want) != NULL);
    /* Marker comes after the last delivered record, before the tail. */
    ASSERT(gap && strstr(gap, "{\"tail\":1}\n") != NULL);
    ASSERT(gap && strstr(gap, "{\"n\":") == NULL);
    free(buf);
    ds_close_one(c);
}

/* The marker is a record like any other: in --out-format cef it is
 * CEF too, so a CEF consumer never sees a stray JSON line. */
static void test_gap_marker_follows_out_format(void) {
    io_reset();
    int c = ds_open_one();
    ASSERT(c >= 0);
    formatter_set(OUT_FMT_CEF);
    unsigned long long dropped = 0;
    char *buf = overflow_then_drain(c, &dropped);
    formatter_set(OUT_FMT_JSONL);
    ASSERT(buf != NULL);
    if (!buf) { ds_close_one(c); return; }
    ASSERT(dropped > 0);
    ASSERT_EQ(count_prefix_lines(buf, "CEF:0|sloth-net|sloth|1|socket_gap|"), 1);
    ASSERT(strstr(buf, "{\"type\":\"socket_gap\"") == NULL);
    free(buf);
    ds_close_one(c);
}

/* A peer that stops reading is not guaranteed to ever EPIPE. Once it
 * has accepted nothing for DATA_SOCKET_STALL_SECS it is closed. */
static void test_stalled_client_is_disconnected(void) {
    io_reset();
    /* The clock goes in BEFORE the accept, not after (#135): accept
     * stamps `progress` from whichever clock is installed, and with the
     * idle rule a client stamped from the real monotonic clock on a
     * host only seconds old would read as 1000 - uptime >= 900 idle on
     * the first injected tick. The lesson of #109, applied here. */
    data_socket_test_set_clock_fn(io_clock);
    io_now = 1000;
    int c = ds_open_one();
    ASSERT(c >= 0);
    data_socket_test_set_send_fn(io_send);

    data_socket_tick();
    io_now = 1000 + 10 * DATA_SOCKET_STALL_SECS;   /* idle, nothing queued */
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    io_budget = 0;
    data_socket_emit("{\"stuck\":1}");           /* queued at t0 */
    time_t t0 = io_now;
    io_now = t0 + DATA_SOCKET_STALL_SECS - 1;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);
    io_now = t0 + DATA_SOCKET_STALL_SECS;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
    ds_close_one(c);
}

/* A slow client that is still making progress keeps its connection:
 * the stall clock restarts on every byte the kernel accepts. */
static void test_slow_client_progress_resets_stall(void) {
    io_reset();
    data_socket_test_set_clock_fn(io_clock);   /* before accept — see above */
    io_now = 5000;
    int c = ds_open_one();
    ASSERT(c >= 0);
    data_socket_test_set_send_fn(io_send);

    io_budget = 0;
    data_socket_emit("{\"slow\":1}");
    io_now = 5000 + DATA_SOCKET_STALL_SECS - 5;
    io_budget = 2;                                /* two bytes get through */
    data_socket_tick();
    io_now = 5000 + DATA_SOCKET_STALL_SECS + 5;   /* 30+ since queued ... */
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);      /* ... but not since progress */
    io_now = 5000 + 2 * DATA_SOCKET_STALL_SECS - 5;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
    ds_close_one(c);
}

/* An EAGAIN on an untouched record keeps the client and queues the
 * record whole. Only one send() for payload + delimiter together. */
static void test_send_eagain_keeps_client(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);
    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    g_fake_send_mode  = 1;            /* EAGAIN */
    g_fake_send_calls = 0;
    data_socket_test_set_send_fn(fake_send);

    data_socket_emit("queued");       /* fake send fails with EAGAIN */

    /* Slow-client branch: client kept, no close, no compact. */
    ASSERT_EQ(data_socket_has_clients(), 1);
    /* One send() for payload and delimiter together: a second call for
     * the '\n' is exactly the split #93 removed. */
    ASSERT_EQ(g_fake_send_calls, 1);

    /* Restore: the queued record goes out first, whole, then the new
     * one — nothing lost, nothing glued together. */
    data_socket_test_set_send_fn(NULL);
    data_socket_emit("ok");
    char buf[32];
    drain_client(c, buf, sizeof(buf));
    ASSERT_STR(buf, "queued\nok\n");

    close(c);
    data_socket_cleanup();
}

/* A positive short send() is progress, not failure: the writer loops
 * from the new offset until the record is out. 13 bytes ("long-payload"
 * + '\n') at 3 per call is exactly 5 calls; fewer means a tail was
 * abandoned, more means bytes were re-sent. */
static void test_send_partial_is_resumed(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);
    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    g_fake_send_mode  = 2;          /* return 3 bytes for any size */
    g_fake_partial_n  = 3;
    g_fake_send_calls = 0;
    data_socket_test_set_send_fn(fake_send);

    data_socket_emit("long-payload");
    ASSERT_EQ(data_socket_has_clients(), 1);
    ASSERT_EQ(g_fake_send_calls, 5);

    /* send() returning 0 for a non-empty buffer is not progress and
     * would spin forever: terminal, client closed. */
    g_fake_send_mode = 3;
    data_socket_emit("gone");
    ASSERT_EQ(data_socket_has_clients(), 0);

    data_socket_test_set_send_fn(NULL);
    g_fake_send_mode = 0;
    close(c);
    data_socket_cleanup();
}

/* Kills the `accept` overflow-guard mutations on line 158
 * (`while (g_client_n < MAX_CLIENTS)`): with the guard intact,
 * a fake accept that always returns a fresh fd should be drained
 * exactly MAX_CLIENTS times — not less, not more. */
static int  g_fake_accept_calls   = 0;
static int  g_fake_accept_max     = 0;   /* return at most this many fds */

static int fake_accept(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    (void)addr; (void)addrlen;
    g_fake_accept_calls++;
    if (g_fake_accept_calls > g_fake_accept_max) {
        errno = EAGAIN;
        return -1;
    }
    /* Return an arbitrary "valid" fd by duplicating stderr — the test
     * never actually reads/writes through these, only the bookkeeping
     * matters. We close them in cleanup. */
    return dup(fd);
}

static void test_tick_caps_at_max_clients(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    /* Premise update (#135): the dup'd listener fds this fake hands
     * back have no peer, so they all land in the shared "unknown"
     * bucket, and the default per-peer cap of 4 would stop the drain
     * at 4 with 96 refusals — which is the per-peer policy working,
     * not the global guard. This test pins the GLOBAL guard, so the
     * per-peer cap is opened to its maximum (16 = MAX_CLIENTS, no
     * per-peer limit) and the claim below stands unchanged. The
     * unknown-bucket cap has its own test in the #135 suite. */
    tune_reset();
    ASSERT_EQ(tune_set("socket.max_per_peer=16", NULL, 0), 0);
    g_fake_accept_calls = 0;
    g_fake_accept_max   = 100;        /* fake will "accept" forever */
    data_socket_test_set_accept_fn(fake_accept);

    data_socket_tick();

    /* The while-loop stops drainage at MAX_CLIENTS (= 16). The fake
     * was called exactly 16 times (each returning a fresh fd), then
     * the guard exits the loop. Not 15, not 17. */
    ASSERT_EQ(g_fake_accept_calls, 16);
    ASSERT_EQ(data_socket_has_clients(), 1);
    ASSERT_EQ(data_socket_client_count(), 16);

    data_socket_test_set_accept_fn(NULL);
    data_socket_cleanup();
    tune_reset();
}

/* When a client in the MIDDLE of the array disconnects, the emit
 * loop must compact via swap-with-last (drop_client():
 * `g_clients[i] = g_clients[--g_client_n]`) so the surviving
 * client at the end keeps receiving. Without compaction, either
 * (a) the disconnected fd stays in the array and breaks all
 * subsequent sends, or (b) the array shifts and we double-skip
 * the swapped-in fd. Either way a subsequent emit fails to reach
 * the still-connected client. */
static void test_middle_client_disconnect_compacts(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8];
    snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int a = connect_client(path);
    int b = connect_client(path);
    int c = connect_client(path);
    ASSERT(a >= 0 && b >= 0 && c >= 0);
    data_socket_tick();

    /* B disconnects; A and C remain. */
    close(b);

    /* First emit triggers EPIPE on B's slot and compacts. */
    data_socket_emit("post-drop");

    /* Drain A and C — both must have received "post-drop\n".
     * (The order of accept is arbitrary; we just need both alive
     * fds to see the bytes.) */
    char buf_a[32] = {0}, buf_c[32] = {0};
    ssize_t na = read(a, buf_a, sizeof(buf_a) - 1);
    ssize_t nc = read(c, buf_c, sizeof(buf_c) - 1);
    ASSERT(na > 0);
    ASSERT(nc > 0);
    buf_a[na] = '\0'; buf_c[nc] = '\0';
    ASSERT(strcmp(buf_a, "post-drop\n") == 0);
    ASSERT(strcmp(buf_c, "post-drop\n") == 0);

    /* A second emit confirms both fds are still healthy after the
     * compaction step (i.e. neither was accidentally closed). */
    data_socket_emit("alive");
    char buf2_a[16] = {0}, buf2_c[16] = {0};
    ASSERT(read(a, buf2_a, sizeof(buf2_a) - 1) == 6);
    ASSERT(read(c, buf2_c, sizeof(buf2_c) - 1) == 6);
    ASSERT_STR(buf2_a, "alive\n");
    ASSERT_STR(buf2_c, "alive\n");

    close(a); close(c);
    data_socket_cleanup();
}

/* ── accept → change-cache baseline (issue #47) ──────────────
 *
 * A client that connects mid-run is a fresh sink: it never saw the rows
 * the change-only cache (#42) is suppressing. These use the file sink to
 * count what a snapshot pass actually emits — the socket client is a
 * dup'd fd nothing reads, only its acceptance matters. */

static char ds_jsonl_path[TEST_TMP_MAX];

static void ds_open_jsonl(void) {
    int fd = mkstemp(test_tmp_tpl(ds_jsonl_path, sizeof(ds_jsonl_path), "sloth_ds_jsonl_XXXXXX"));
    if (fd >= 0) close(fd);
    jsonl_close();
    unlink(ds_jsonl_path);   /* jsonl_open recreates it 0600 (#87) */
    ASSERT(jsonl_open(ds_jsonl_path));
}

static int ds_jsonl_lines(void) {
    FILE *fp = fopen(ds_jsonl_path, "r");
    if (!fp) return -1;
    int n = 0, c, last = '\n';
    while ((c = fgetc(fp)) != EOF) { if (c == '\n') n++; last = c; }
    if (last != '\n') n++;      /* unterminated trailing line still counts */
    fclose(fp);
    return n;
}

static void ds_seed_pnl(sloth_state_t *s) {
    memset(s, 0, sizeof(*s));
    s->pnl_clients[0].mac[0]      = 0x02;
    s->pnl_clients[0].mac[5]      = 0x47;
    snprintf(s->pnl_clients[0].ssids[0],
             sizeof(s->pnl_clients[0].ssids[0]), "HomeNet");
    s->pnl_clients[0].ssid_count  = 1;
    s->pnl_clients[0].probe_count = 3;
    s->pnl_clients[0].last_seen   = 1700000000;
    s->pnl_count = 1;
}

/* The regression: without the reset the third pass stays suppressed and
 * the just-connected client never learns this device exists. */
static void test_accept_reemits_baseline(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    sloth_state_t s; ds_seed_pnl(&s);
    ds_open_jsonl();
    jsonl_emit_pnl_clients(&s);      /* new → 1 line */
    jsonl_emit_pnl_clients(&s);      /* unchanged → suppressed */
    ASSERT_EQ(ds_jsonl_lines(), 1);

    g_fake_accept_calls = 0;
    g_fake_accept_max   = 1;         /* exactly one client connects */
    data_socket_test_set_accept_fn(fake_accept);
    data_socket_tick();
    data_socket_test_set_accept_fn(NULL);

    jsonl_emit_pnl_clients(&s);      /* still unchanged — but new sink */
    ASSERT_EQ(ds_jsonl_lines(), 2);

    jsonl_close();
    unlink(ds_jsonl_path);
    data_socket_cleanup();
}

/* The control that keeps the fix honest: a tick that accepts nobody must
 * leave the cache alone. Resetting unconditionally would also pass the
 * test above while re-emitting the entire baseline every poll cycle —
 * exactly the volume #42 removed. */
static void test_tick_without_accept_keeps_cache(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    sloth_state_t s; ds_seed_pnl(&s);
    ds_open_jsonl();
    jsonl_emit_pnl_clients(&s);      /* new → 1 line */

    g_fake_accept_calls = 0;
    g_fake_accept_max   = 0;         /* fake immediately returns EAGAIN */
    data_socket_test_set_accept_fn(fake_accept);
    data_socket_tick();
    data_socket_tick();
    data_socket_test_set_accept_fn(NULL);

    jsonl_emit_pnl_clients(&s);      /* unchanged, no new sink → silent */
    ASSERT_EQ(ds_jsonl_lines(), 1);

    jsonl_close();
    unlink(ds_jsonl_path);
    data_socket_cleanup();
}

/* Every accept is a fresh sink, including the second and later ones —
 * a tailer that reconnects after a crash must get its baseline even
 * though other clients are already attached. */
static void test_second_client_also_reemits(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    sloth_state_t s; ds_seed_pnl(&s);
    ds_open_jsonl();

    g_fake_accept_calls = 0;
    g_fake_accept_max   = 1;
    data_socket_test_set_accept_fn(fake_accept);
    data_socket_tick();                  /* client A */
    jsonl_emit_pnl_clients(&s);          /* new → 1 line */
    jsonl_emit_pnl_clients(&s);          /* unchanged → suppressed */
    ASSERT_EQ(ds_jsonl_lines(), 1);

    g_fake_accept_calls = 0;
    g_fake_accept_max   = 1;
    data_socket_tick();                  /* client B joins */
    data_socket_test_set_accept_fn(NULL);

    jsonl_emit_pnl_clients(&s);
    ASSERT_EQ(ds_jsonl_lines(), 2);

    jsonl_close();
    unlink(ds_jsonl_path);
    data_socket_cleanup();
}

/* ── Alert escalation reaches the socket (#98) ────────────────
 *
 * The regression the issue names first: before #98 a WARN→CRIT
 * transition updated the engine in place and emitted nothing, so a
 * consumer paging on CRIT never saw it. This drives the real engine
 * through the real socket and reads the bytes off the wire. */
static void test_alert_escalation_reaches_a_socket_consumer(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    alerts_clear();
    sloth_state_t s; memset(&s, 0, sizeof(s));

    /* A fuzzing AP at score 3 is WARN; at 5 it is CRIT, under the same
     * `mgmtfuzz:<bssid>` key. */
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    memset(b, 0, sizeof(*b));
    snprintf(b->ssid, sizeof(b->ssid), "NetGear");
    static const uint8_t bssid[6] = {0x02,0x93,0x98,0x00,0x00,0x01};
    memcpy(b->bssid, bssid, 6);
    snprintf(b->enc, sizeof(b->enc), "WPA2");
    b->last_seen = time(NULL);
    b->frame_count = 100;   /* #269: clear of mgmt.fuzz_min_frames */
    b->fuzz_ie_overruns = 3;
    alerts_update(&s);

    b->fuzz_ie_overruns = 5;
    alerts_update(&s);

    char buf[8192];
    ssize_t n = read(c, buf, sizeof(buf) - 1);
    ASSERT(n > 0);
    if (n > 0) buf[n] = '\0'; else buf[0] = '\0';
    ASSERT(strstr(buf, "\"type\":\"alert.create\"")   != NULL);
    ASSERT(strstr(buf, "\"type\":\"alert.escalate\"") != NULL);
    ASSERT(strstr(buf, "\"prev_sev\":1")              != NULL);
    ASSERT(strstr(buf, "\"sev\":2")                   != NULL);
    /* Every line is whole (#93) — the last byte read is a delimiter. */
    ASSERT_EQ(buf[n - 1], '\n');

    close(c);
    alerts_clear();
    data_socket_cleanup();
}

/* ── Signature provenance reaches the socket (#90) ─────────────
 *
 * The issue's own regression: "confirm validated=false reaches a socket
 * consumer for every fingerprint match marked unverified in source".
 * Walks the *shipped* table rather than a synthetic row, so a row added
 * later is covered without editing this test, and drives the real
 * KARMA_AP rule through the real engine and the real socket — the
 * bytes asserted on are the ones a consumer reads off the wire. */
static void test_unverified_signature_reaches_a_socket_consumer(void) {
    int rows_checked = 0;
    for (int i = 0; i < tool_signature_count(); i++) {
        const sloth_tool_sig_t *sig = tool_signature_at(i);
        if (!sig || !sig->unverified) continue;

        const char *path = sock_path();
        char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
        ASSERT_EQ(data_socket_init(spec), 0);
        int c = connect_client(path);
        ASSERT(c >= 0);
        if (c < 0) { data_socket_cleanup(); continue; }
        data_socket_tick();
        char drop[4096];
        drain_client(c, drop, sizeof(drop));   /* connect baseline */

        alerts_clear();
        static sloth_state_t s;
        memset(&s, 0, sizeof(s));
        /* A KARMA candidate whose beacon satisfies exactly this row. */
        beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
        memset(b, 0, sizeof(*b));
        static const uint8_t bssid[6] = {0x02,0x90,0x00,0x00,0x00,0x01};
        memcpy(b->bssid, bssid, 6);
        snprintf(b->enc, sizeof(b->enc), "OPEN");
        static const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
        for (int h = 0; h < 3; h++)
            snprintf(b->ssid_history[h], 33, "%s", ssids[h]);
        b->ssid_history_n     = 3;
        snprintf(b->ssid, sizeof(b->ssid), "%s", ssids[2]);
        b->fp.vendor_ies_hash = sig->vendor_ie_hash;
        b->beacon_ms          = sig->beacon_interval_ms;
        b->fp.flags           = sig->require_flags;
        b->last_seen          = time(NULL);
        if (sig->requires_pmkid) {
            eapol_event_t *e = &s.eapol_events[s.eapol_count++];
            memset(e, 0, sizeof(*e));
            memcpy(e->bssid, bssid, 6);
            e->has_pmkid = 1;
        }
        alerts_update(&s);

        static char buf[65536];
        size_t n = drain_client(c, buf, sizeof(buf));
        ASSERT(n > 0);

        /* Every line naming this row carries validated:false, and both
         * record families (legacy `alert`, lifecycle `alert.create`)
         * name it. */
        char want_id[64];
        snprintf(want_id, sizeof(want_id), "\"signature_id\":\"%s\"", sig->id);
        int lines = 0, has_legacy = 0, has_create = 0;
        for (char *line = buf; line && *line; ) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strstr(line, want_id)) {
                lines++;
                ASSERT(strstr(line, "\"validated\":false") != NULL);
                ASSERT(strstr(line, "\"validated\":true") == NULL);
                ASSERT(strstr(line, "\"signature_evidence\":\"UNVERIFIED") != NULL);
                ASSERT(strstr(line, "\"signature_version\":\"") != NULL);
                if (strstr(line, "\"type\":\"alert\""))        has_legacy = 1;
                if (strstr(line, "\"type\":\"alert.create\"")) has_create = 1;
            }
            line = nl ? nl + 1 : NULL;
        }
        ASSERT(lines >= 2);
        ASSERT_EQ(has_legacy, 1);
        ASSERT_EQ(has_create, 1);
        rows_checked++;

        close(c);
        alerts_clear();
        data_socket_cleanup();
    }
    /* Both shipped rows are UNVERIFIED today; a loop that silently
     * skipped every row would pass vacuously. */
    int expect = 0;
    for (int i = 0; i < tool_signature_count(); i++) {
        const sloth_tool_sig_t *sig = tool_signature_at(i);
        if (sig && sig->unverified) expect++;
    }
    ASSERT(expect > 0);
    ASSERT_EQ(rows_checked, expect);
}

/* ── Listener lifecycle hardening (#86) ────────────────────────
 *
 * init_unix() used to unlink(path) unconditionally before bind — any
 * file at that path, symlink included, was gone the moment sloth
 * started. These pin the replacement policy: remove only a socket we
 * provably own with nobody listening; refuse and leave everything else
 * untouched. */

static void unlink_quiet(const char *path) { unlink(path); }

/* A regular file at the socket path is never a stale socket — refuse,
 * and the file must survive byte-for-byte. */
static void test_refuses_to_replace_regular_file(void) {
    const char *path = sock_path();
    unlink_quiet(path);
    FILE *fp = fopen(path, "w");
    ASSERT(fp != NULL);
    fputs("not a socket", fp);
    fclose(fp);

    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT(data_socket_init(spec) != 0);

    fp = fopen(path, "r");
    ASSERT(fp != NULL);
    char buf[32] = {0};
    ASSERT(fgets(buf, sizeof(buf), fp) != NULL);
    fclose(fp);
    ASSERT_STR(buf, "not a socket");

    unlink_quiet(path);
}

/* A symlink at the socket path must not be followed — refusing it on
 * type (S_ISSOCK fails on a dangling or redirecting link, per lstat)
 * means the target is never touched, planted-symlink or not. */
static void test_refuses_to_replace_symlink(void) {
    const char *path = sock_path();
    char target[80];
    snprintf(target, sizeof(target), "%s.target", path);
    unlink_quiet(path);
    unlink_quiet(target);

    FILE *fp = fopen(target, "w");
    ASSERT(fp != NULL);
    fputs("do not delete me", fp);
    fclose(fp);
    ASSERT_EQ(symlink(target, path), 0);

    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT(data_socket_init(spec) != 0);

    /* The symlink itself must still be there (lstat, not stat/access —
     * an access() would follow it and pass even if the link vanished). */
    struct stat st;
    ASSERT_EQ(lstat(path, &st), 0);
    ASSERT(S_ISLNK(st.st_mode));
    fp = fopen(target, "r");
    ASSERT(fp != NULL);
    char buf[32] = {0};
    ASSERT(fgets(buf, sizeof(buf), fp) != NULL);
    fclose(fp);
    ASSERT_STR(buf, "do not delete me");

    unlink_quiet(path);
    unlink_quiet(target);
}

/* A socket with a live listener at the path — simulating another sloth
 * instance already running — must be left alone: refuse, and the
 * original listener must still be reachable afterwards. */
static void test_refuses_to_replace_live_socket(void) {
    const char *path = sock_path();
    unlink_quiet(path);

    int live = socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT(live >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    ASSERT_EQ(bind(live, (struct sockaddr *)&addr, sizeof(addr)), 0);
    ASSERT_EQ(listen(live, 4), 0);

    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT(data_socket_init(spec) != 0);

    /* The pre-existing listener must still accept — proof nothing about
     * it (fd, path) was disturbed. */
    int c = connect_client(path);
    ASSERT(c >= 0);
    if (c >= 0) close(c);

    close(live);
    unlink_quiet(path);
}

/* A socket file with nobody listening (the owning process died without
 * cleanup) is exactly the case #86 asks us to still replace — refusing
 * every removal would turn a crash into a permanent outage. */
static void test_replaces_stale_socket(void) {
    const char *path = sock_path();
    unlink_quiet(path);

    int dead = socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT(dead >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    ASSERT_EQ(bind(dead, (struct sockaddr *)&addr, sizeof(addr)), 0);
    ASSERT_EQ(listen(dead, 4), 0);
    close(dead);            /* orphaned file, nothing behind it */

    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    if (c >= 0) close(c);
    data_socket_cleanup();
}

/* strtol() alone accepts a numeric prefix and silently ignores whatever
 * follows it ("8080garbage" -> 8080). The port must be the whole
 * string or the spec is rejected. */
static void test_tcp_port_rejects_trailing_garbage(void) {
    ASSERT(data_socket_init("tcp:127.0.0.1:8080x")   != 0);
    ASSERT(data_socket_init("tcp:127.0.0.1: 8080")   != 0 ||
           data_socket_init("tcp:127.0.0.1:8080 ")   != 0);
    ASSERT(data_socket_init("tcp:127.0.0.1:")        != 0);   /* empty port */
}

static int fail_nonblock(int fd) { (void)fd; errno = EBADF; return -1; }

/* set_nonblock() failing on the listener fd itself must abort init
 * outright — a blocking listener fd risks stalling accept() under
 * g_mu — and must not leave a socket file behind for the next start
 * to trip over. */
static void test_nonblock_failure_on_listener_aborts_init(void) {
    const char *path = sock_path();
    unlink_quiet(path);
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);

    data_socket_test_set_nonblock_fn(fail_nonblock);
    ASSERT(data_socket_init(spec) != 0);
    data_socket_test_set_nonblock_fn(NULL);

    ASSERT(access(path, F_OK) != 0);   /* no orphaned socket file */

    /* A normal init afterwards must succeed — nothing left broken. */
    ASSERT_EQ(data_socket_init(spec), 0);
    data_socket_cleanup();
}

/* set_nonblock() failing on a freshly accepted client fd must drop that
 * client rather than hand a blocking fd to send()/accept() under the
 * shared mutex. */
static void test_nonblock_failure_on_accept_drops_client(void) {
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);   /* listener set up normally */

    int c = connect_client(path);
    ASSERT(c >= 0);

    data_socket_test_set_nonblock_fn(fail_nonblock);
    data_socket_tick();
    data_socket_test_set_nonblock_fn(NULL);

    ASSERT_EQ(data_socket_has_clients(), 0);

    if (c >= 0) close(c);
    data_socket_cleanup();
}

/* ── Close-on-exec (#86) ──────────────────────────────────────
 *
 * Every fd the module owns must carry FD_CLOEXEC, or a child sloth
 * exec()s inherits the listener and live clients and can read the
 * unauthenticated stream. The nonblock seam is the observation point:
 * data_socket.c hands it the listener during init and each accepted fd
 * during tick, so the recorder sees exactly the fds the module keeps,
 * with no test-only accessor. It still performs the real O_NONBLOCK
 * set so the module behaves as in production. */
static int cloexec_seen_n;
static int cloexec_seen_ok;

static int record_cloexec_nonblock(int fd) {
    int fdfl = fcntl(fd, F_GETFD);
    cloexec_seen_n++;
    if (fdfl >= 0 && (fdfl & FD_CLOEXEC)) cloexec_seen_ok++;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void test_unix_listener_is_cloexec(void) {
    const char *path = sock_path();
    unlink_quiet(path);
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);

    cloexec_seen_n = cloexec_seen_ok = 0;
    data_socket_test_set_nonblock_fn(record_cloexec_nonblock);
    ASSERT_EQ(data_socket_init(spec), 0);
    data_socket_test_set_nonblock_fn(NULL);

    ASSERT_EQ(cloexec_seen_n, 1);      /* the listener, and only it */
    ASSERT_EQ(cloexec_seen_ok, 1);
    data_socket_cleanup();
}

static void test_tcp_listener_is_cloexec(void) {
    char spec[64];
    snprintf(spec, sizeof(spec), "tcp:127.0.0.1:%d",
             20000 + ((int)getpid() % 10000));

    cloexec_seen_n = cloexec_seen_ok = 0;
    data_socket_test_set_nonblock_fn(record_cloexec_nonblock);
    ASSERT_EQ(data_socket_init(spec), 0);
    data_socket_test_set_nonblock_fn(NULL);

    ASSERT_EQ(cloexec_seen_n, 1);
    ASSERT_EQ(cloexec_seen_ok, 1);
    data_socket_cleanup();
}

/* Through the default accept path (no accept seam installed): each
 * accepted client is close-on-exec and still kept. */
static void test_accepted_clients_are_cloexec(void) {
    const char *path = sock_path();
    unlink_quiet(path);
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int c1 = connect_client(path);
    int c2 = connect_client(path);
    ASSERT(c1 >= 0);
    ASSERT(c2 >= 0);

    cloexec_seen_n = cloexec_seen_ok = 0;
    data_socket_test_set_nonblock_fn(record_cloexec_nonblock);
    data_socket_tick();
    data_socket_test_set_nonblock_fn(NULL);

    ASSERT_EQ(cloexec_seen_n, 2);
    ASSERT_EQ(cloexec_seen_ok, 2);
    ASSERT_EQ(data_socket_has_clients(), 1);

    if (c1 >= 0) close(c1);
    if (c2 >= 0) close(c2);
    data_socket_cleanup();
}

/* The stale-socket probe in unix_path_removable() is the one fd this
 * module creates that no other seam ever sees: it is opened,
 * connect()ed and closed inside a single call, so record_cloexec_nonblock
 * above cannot observe it. It was a bare socket(AF_UNIX, SOCK_STREAM, 0)
 * while the module comment already claimed every fd it owns is
 * close-on-exec. The socket seam performs the real creation and then
 * reads F_GETFD back off the fd the kernel returned, so what is asserted
 * is the flag on the fd, not that an argument was passed.
 *
 * O_NONBLOCK is recorded alongside because the probe must NOT have it:
 * unix_path_removable() reads "stale" off connect() returning
 * ECONNREFUSED and "live" off it returning 0, and a non-blocking
 * connect() can answer EINPROGRESS or EAGAIN instead — which the
 * function treats as unverifiable and refuses on, turning a restart over
 * a dead socket file into a startup failure. */
static int socket_seen_n;
static int socket_seen_cloexec;
static int socket_seen_nonblock;
static int socket_seen_last = -1;     /* the newest fd the seam returned */

/* Where the flags are set. Linux sets them in the socket(2) call, which
 * is what the seam below can see. Elsewhere there are no such type
 * flags and data_socket.c sets them with fcntl(2) once the seam has
 * returned, so the seam sees a bare descriptor and the flags are read
 * off the descriptor afterwards instead. */
#ifdef __linux__
#define SEAM_SEES_FLAGS 1
#else
#define SEAM_SEES_FLAGS 0
#endif

static int record_cloexec_socket(int domain, int type, int protocol) {
    int fd = socket(domain, type, protocol);
    if (fd < 0) return fd;
    socket_seen_n++;
    socket_seen_last = fd;
    int fdfl = fcntl(fd, F_GETFD);
    if (fdfl >= 0 && (fdfl & FD_CLOEXEC)) socket_seen_cloexec++;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) socket_seen_nonblock++;
    return fd;
}

/* A live listener already at the path isolates the probe: init refuses
 * before it ever creates a listener, so exactly one fd is created. */
static void test_stale_socket_probe_is_cloexec(void) {
    const char *path = sock_path();
    unlink_quiet(path);

    int live = socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT(live >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    ASSERT_EQ(bind(live, (struct sockaddr *)&addr, sizeof(addr)), 0);
    ASSERT_EQ(listen(live, 4), 0);

    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    socket_seen_n = socket_seen_cloexec = socket_seen_nonblock = 0;
    data_socket_test_set_socket_fn(record_cloexec_socket);
    ASSERT(data_socket_init(spec) != 0);      /* somebody is home */
    data_socket_test_set_socket_fn(NULL);

    ASSERT_EQ(socket_seen_n, 1);              /* the probe, and only it */
    /* The probe is closed inside init, so off Linux there is nothing
     * left to read its flags from. */
    ASSERT_EQ(socket_seen_cloexec, SEAM_SEES_FLAGS ? 1 : 0);
    ASSERT_EQ(socket_seen_nonblock, 0);

    close(live);
    unlink_quiet(path);
}

/* The stale path creates both fds in one init — probe, then the listener
 * that replaces the orphaned file. Both must be close-on-exec; only the
 * listener takes O_NONBLOCK. */
static void test_probe_and_listener_differ_only_in_nonblock(void) {
    const char *path = sock_path();
    unlink_quiet(path);

    int dead = socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT(dead >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    ASSERT_EQ(bind(dead, (struct sockaddr *)&addr, sizeof(addr)), 0);
    ASSERT_EQ(listen(dead, 4), 0);
    close(dead);              /* orphaned file, nothing behind it */

    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    socket_seen_n = socket_seen_cloexec = socket_seen_nonblock = 0;
    data_socket_test_set_socket_fn(record_cloexec_socket);
    ASSERT_EQ(data_socket_init(spec), 0);
    data_socket_test_set_socket_fn(NULL);

    ASSERT_EQ(socket_seen_n, 2);
    if (SEAM_SEES_FLAGS) {
        ASSERT_EQ(socket_seen_cloexec, 2);
        ASSERT_EQ(socket_seen_nonblock, 1);
    } else {
        /* The listener is the second fd and is still open. */
        int fdfl = fcntl(socket_seen_last, F_GETFD);
        int fl = fcntl(socket_seen_last, F_GETFL, 0);
        ASSERT(fdfl >= 0 && (fdfl & FD_CLOEXEC));
        ASSERT(fl >= 0 && (fl & O_NONBLOCK));
    }

    data_socket_cleanup();
}

/* ── Remote-bind guard (#86) ──────────────────────────────────
 *
 * The classifier is the whole policy, so it is tested directly and
 * exhaustively: no socket is created, so these cases cost nothing and
 * can cover addresses a test is not allowed to bind. Binding a routable
 * listener is forbidden here (MISSION §2 / the repo's test rules), so
 * the init-level tests only ever assert the *refusal* path for routable
 * specs — that path returns before socket() is ever called. */

/* The loopback net is 127.0.0.0/8, not the single address 127.0.0.1.
 * An operator already bound to 127.0.0.2 is just as unreachable from
 * off-host and must not start needing a new flag. */
static void test_spec_is_remote_accepts_whole_loopback_net(void) {
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.0.0.1:8765"),       0);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.0.0.2:8765"),       0);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.1.2.3:1"),          0);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.255.255.254:65535"), 0);
    /* A filesystem socket never reaches the wire at all. */
    ASSERT_EQ(data_socket_spec_is_remote("unix:/var/run/sloth.sock"), 0);
    ASSERT_EQ(data_socket_spec_is_remote("unix:/tmp/x"),              0);
}

/* Everything outside 127/8 is reachable by somebody else. 0.0.0.0 is
 * the worst case, not an exception: it binds every interface. */
static void test_spec_is_remote_flags_routable_and_wildcard(void) {
    ASSERT_EQ(data_socket_spec_is_remote("tcp:0.0.0.0:8765"),         1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:192.168.1.10:8765"),    1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:10.0.0.1:1"),           1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:100.64.0.5:8765"),      1);  /* Tailscale CGNAT */
    ASSERT_EQ(data_socket_spec_is_remote("tcp:8.8.8.8:53"),           1);
    /* Boundaries of the loopback /8 — one below and one above. */
    ASSERT_EQ(data_socket_spec_is_remote("tcp:126.255.255.255:1"),    1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:128.0.0.1:1"),          1);
}

/* A spec the binder would reject must not be classified as "safe" —
 * the guard has to fail closed, not silently pass malformed input. */
static void test_spec_is_remote_rejects_malformed(void) {
    ASSERT_EQ(data_socket_spec_is_remote(NULL),                   -1);
    ASSERT_EQ(data_socket_spec_is_remote(""),                     -1);
    ASSERT_EQ(data_socket_spec_is_remote("garbage"),              -1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:"),                 -1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:nohost"),           -1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:999.1.1.1:80"),     -1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.0.0.1:0"),      -1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.0.0.1:99999"),  -1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.0.0.1:8080x"),  -1);
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.0.0.1:"),       -1);
}

/* data_socket_spec_tcp_port() is what mDNS discovery advertises, so the
 * number it returns has to be the one the binder actually bound. Until
 * now its only coverage was indirect, through discovery_routable_tcp_port()
 * in tests/test_discovery.c — which, because it gates on
 * data_socket_spec_is_remote() == 1, can never reach a loopback spec.
 * The default deployment (tcp:127.0.0.1:8765) was therefore the one path
 * with no assertion at all. */
static void test_spec_tcp_port_reads_the_port(void) {
    /* The shipped default, and the case discovery's gate can't reach. */
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:8765"),    8765);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.2:1514"),    1514);
    /* A routable literal parses the same way; whether it is *allowed*
     * is data_socket_spec_is_remote()'s question, not this one. */
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:192.168.1.10:9999"), 9999);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:0.0.0.0:8765"),      8765);
    /* Both ends of the valid range. */
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:1"),           1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:65535"),   65535);
}

/* Anything the spec parser calls malformed must come back -1, never a
 * number a caller could act on. A wrong port advertised over mDNS points
 * a client at whatever else is listening there. */
static void test_spec_tcp_port_rejects_malformed(void) {
    ASSERT_EQ(data_socket_spec_tcp_port(NULL),                      -1);
    ASSERT_EQ(data_socket_spec_tcp_port(""),                        -1);
    ASSERT_EQ(data_socket_spec_tcp_port("garbage"),                 -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:"),                    -1);

    /* A filesystem socket has no port. */
    ASSERT_EQ(data_socket_spec_tcp_port("unix:/run/sloth.sock"),    -1);
    ASSERT_EQ(data_socket_spec_tcp_port("unix:"),                   -1);

    /* No port at all, or an empty one. */
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1"),           -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:"),          -1);

    /* strtol() alone would read these as 8765 and hand back a port the
     * binder refused to bind. */
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:8765x"),     -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:8765 "),     -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:87.65"),     -1);

    /* Out of range at both ends, plus one that overflows long. */
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:0"),         -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:65536"),     -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:-1"),        -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1:99999999999999999999"), -1);

    /* The binder accepts only inet_pton literals, so a name the host
     * could resolve is still not a spec sloth can bind. */
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:sensor.lan:8765"),     -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:localhost:8765"),      -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:999.1.1.1:8765"),      -1);
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:::1:8765"),            -1);
}

/* Known hole in the full-string port rule, pinned rather than asserted
 * as correct. strtol() skips leading whitespace *before* it sets endptr,
 * so a leading space inside the port is consumed and `*endptr == '\0'`
 * still holds: " 8765" reads as 8765 where "8765 " is rejected. The
 * endptr check f2bf0b5 added therefore closes the trailing half of the
 * rule only.
 *
 * Pinned at current behaviour deliberately. Tightening it changes which
 * CLI inputs sloth refuses to start on, which is a behaviour change and
 * not part of the test/refactor slice this test arrived in (#86). If a
 * later change rejects a leading space, this assertion is the one that
 * should flip to -1 — it is not a specification of what the parser
 * ought to do. */
static void test_spec_tcp_port_accepts_a_leading_space_today(void) {
    ASSERT_EQ(data_socket_spec_tcp_port("tcp:127.0.0.1: 8765"), 8765);
    /* Same hole, same cause, seen through the other exported view. */
    ASSERT_EQ(data_socket_spec_is_remote("tcp:127.0.0.1: 8765"),   0);
}

/* The two exported views of one spec are consulted by the same caller
 * (src/discovery.c reads both), so they must never disagree about
 * whether the spec is well-formed: a spec is_remote() can classify is a
 * spec tcp_port() can read a port out of, and vice versa. Pins the
 * contract that lets the two share one parse. */
static void test_spec_tcp_port_agrees_with_is_remote(void) {
    static const char *const specs[] = {
        "tcp:127.0.0.1:8765", "tcp:127.0.0.2:1514", "tcp:0.0.0.0:8765",
        "tcp:192.168.1.10:9999", "tcp:8.8.8.8:53", "tcp:127.0.0.1:1",
        "tcp:127.0.0.1:65535", "tcp:127.0.0.1:0", "tcp:127.0.0.1:65536",
        "tcp:127.0.0.1:8765x", "tcp:127.0.0.1:", "tcp:127.0.0.1",
        "tcp:sensor.lan:8765", "tcp:999.1.1.1:8765", "tcp:", "garbage",
    };
    for (size_t i = 0; i < sizeof(specs) / sizeof(specs[0]); i++) {
        int port   = data_socket_spec_tcp_port(specs[i]);
        int remote = data_socket_spec_is_remote(specs[i]);
        ASSERT_EQ(port >= 0, remote >= 0);
    }
}

/* The foot-gun this slice exists to guard: a routable bind with no
 * opt-in must refuse, and must refuse *without* opening the listener.
 * TEST-NET-1 (RFC 5737) and the wildcard are used because the refusal
 * happens before socket(), so nothing here can bind even if it broke. */
static void test_routable_bind_refused_without_optin(void) {
    ASSERT(data_socket_init("tcp:192.0.2.1:8765")           != 0);
    ASSERT(data_socket_init_ex("tcp:192.0.2.1:8765", 0)     != 0);
    ASSERT(data_socket_init("tcp:0.0.0.0:8765")             != 0);
    ASSERT(data_socket_init_ex("tcp:0.0.0.0:8765", 0)       != 0);
    /* Refused means no listener: emit and tick stay no-ops. */
    ASSERT_EQ(data_socket_has_clients(), 0);
    data_socket_emit("{\"type\":\"test\"}");
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
}

/* The other half of the guard: the opt-in must actually *permit* the
 * bind, not merely exist. Proving that without opening a routable
 * listener turns on picking an address the kernel will always refuse:
 * 192.0.2.1 is TEST-NET-1 (RFC 5737), reserved for documentation and
 * never assigned to an interface, so bind() returns EADDRNOTAVAIL.
 *
 * That errno is the evidence. Refused-by-policy returns before socket()
 * is ever called, so seeing the kernel's own "cannot assign requested
 * address" proves the spec got past the guard and all the way to bind.
 * If a host ever did have this address configured the init would
 * succeed, the first assertion would fail loudly, and the cleanup below
 * closes the listener immediately — the pathological case is noisy,
 * never a silent exposure. */
static void test_optin_lets_the_bind_reach_the_kernel(void) {
    errno = 0;
    int rc = data_socket_init_ex("tcp:192.0.2.1:28765", 1);
    int err = errno;

    ASSERT(rc != 0);                     /* the kernel refused the address */
    ASSERT_EQ(err, EADDRNOTAVAIL);       /* ...at bind, i.e. past the guard */
    ASSERT_EQ(data_socket_has_clients(), 0);

    data_socket_cleanup();
}

/* The no-regression assertion that matters most: the shipped default
 * spec is a loopback TCP bind, and it must keep working untouched with
 * no new flag. Loopback only — never a routable listener. The port is
 * pid-derived so parallel CI jobs don't collide. */
static void test_loopback_tcp_bind_needs_no_optin(void) {
    char spec[64];
    snprintf(spec, sizeof(spec), "tcp:127.0.0.1:%d",
             20000 + ((int)getpid() % 10000));

    ASSERT_EQ(data_socket_init(spec), 0);          /* no flag, still binds */
    data_socket_cleanup();

    ASSERT_EQ(data_socket_init_ex(spec, 1), 0);    /* opt-in changes nothing */
    data_socket_cleanup();
}

/* Same guarantee for the recommended deployment: a UNIX socket is
 * unaffected by the guard in either direction. */
static void test_unix_bind_unaffected_by_guard(void) {
    const char *path = sock_path();
    unlink_quiet(path);
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);

    ASSERT_EQ(data_socket_init(spec), 0);
    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);
    if (c >= 0) close(c);
    data_socket_cleanup();

    ASSERT_EQ(data_socket_init_ex(spec, 1), 0);
    data_socket_cleanup();
}

/* The docs tell operators that a UNIX socket is kernel-enforced peer
 * authentication. That is only true if the socket file is actually
 * private: bind() creates it at the process umask, which on a default
 * 0022 host is 0755 — world-connectable. Mode must be forced, not
 * inherited. */
static void test_unix_socket_is_created_private(void) {
    const char *path = sock_path();
    unlink_quiet(path);
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);

    mode_t old = umask(0);            /* worst case: a permissive umask */
    int rc = data_socket_init(spec);
    umask(old);
    ASSERT_EQ(rc, 0);

    struct stat st;
    ASSERT_EQ(stat(path, &st), 0);
    ASSERT_EQ((int)(st.st_mode & 07777), 0600);

    data_socket_cleanup();
}

/* ── Data-socket hygiene (#135) ──────────────────────────────────
 *
 * Per-peer slot cap, idle timeout independent of queued bytes, and the
 * two sensor_health fields. The cap tests pin the knob at 2 rather than
 * the default 4 because the UNIX listener's backlog is 4: five
 * un-accepted connections in one tick would be asking the kernel for
 * more backlog than sloth requests, and a test that depends on Linux
 * over-admitting is a test that passes for the wrong reason. */

static int fd_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* 0 = the server closed this one (read gives EOF), 1 = still open and
 * merely quiet (EAGAIN). Anything else is a test-harness fault. */
static int fd_status(int fd) {
    char b[8];
    if (fd_set_nonblock(fd) != 0) return -1;
    ssize_t n = read(fd, b, sizeof(b));
    if (n == 0) return 0;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 1;
    return -1;
}

/* Every connection in this test comes from the test's own uid, so
 * SO_PEERCRED puts them all in one bucket. cap+1 connect; cap are
 * served; the extra is closed at accept and reads EOF within the same
 * tick. Named mutation: `peer_slots(&peer) >= cap` → `>` lets a third
 * in — client_count reads 3, refused reads +0, no fd sees EOF. */
static void test_per_peer_cap_refuses_the_extra_connection(void) {
    tune_reset();
    ASSERT_EQ(tune_set("socket.max_per_peer=2", NULL, 0), 0);
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    unsigned long long refused_before = data_socket_peer_refused_total();
    int c[3];
    for (int i = 0; i < 3; i++) { c[i] = connect_client(path); ASSERT(c[i] >= 0); }

    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 2);
    ASSERT_EQ(data_socket_peer_refused_total(), refused_before + 1);

    /* Exactly one of the three was closed by the server, and the two
     * that were not are still open — counted rather than indexed, so
     * the test does not lean on accept() order. */
    int eof = 0, open_ = 0;
    for (int i = 0; i < 3; i++) {
        int st = fd_status(c[i]);
        ASSERT(st >= 0);
        if (st == 0) eof++; else open_++;
    }
    ASSERT_EQ(eof, 1);
    ASSERT_EQ(open_, 2);

    /* The survivors are served: a record reaches both of them. */
    data_socket_emit("{\"served\":1}");
    int got = 0;
    for (int i = 0; i < 3; i++) {
        char b[32];
        ssize_t n = read(c[i], b, sizeof(b) - 1);
        if (n > 0) { b[n] = '\0'; if (strcmp(b, "{\"served\":1}\n") == 0) got++; }
    }
    ASSERT_EQ(got, 2);

    for (int i = 0; i < 3; i++) close(c[i]);
    data_socket_cleanup();
    tune_reset();
}

/* The default is 4: the fifth same-uid connection is the one refused.
 * Connected across two ticks to stay inside the listen backlog. */
static void test_per_peer_cap_default_is_four(void) {
    tune_reset();
    ASSERT_EQ((long long)tune_val(TUNE_SOCKET_MAX_PER_PEER), 4);
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    unsigned long long refused_before = data_socket_peer_refused_total();
    int c[5];
    for (int i = 0; i < 3; i++) { c[i] = connect_client(path); ASSERT(c[i] >= 0); }
    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 3);
    for (int i = 3; i < 5; i++) { c[i] = connect_client(path); ASSERT(c[i] >= 0); }
    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 4);
    ASSERT_EQ(data_socket_peer_refused_total(), refused_before + 1);

    for (int i = 0; i < 5; i++) close(c[i]);
    data_socket_cleanup();
}

/* A released slot is a slot again: when one of the capped peer's
 * clients goes away, the same peer's next connection is served. The
 * cap is on concurrent holdings, not a lifetime quota. */
static void test_per_peer_cap_frees_with_the_slot(void) {
    tune_reset();
    ASSERT_EQ(tune_set("socket.max_per_peer=1", NULL, 0), 0);
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    int a = connect_client(path); ASSERT(a >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 1);

    int b = connect_client(path); ASSERT(b >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 1);
    ASSERT_EQ(fd_status(b), 0);                 /* refused */
    close(b);

    close(a);                                   /* slot goes free ... */
    data_socket_emit("x");                      /* ... once the EPIPE reaps it */
    data_socket_emit("x");
    ASSERT_EQ(data_socket_client_count(), 0);

    int d = connect_client(path); ASSERT(d >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 1);  /* ... and is served again */
    ASSERT_EQ(fd_status(d), 1);
    close(d);
    data_socket_cleanup();
    tune_reset();
}

/* Pipe ends through the accept seam: not sockets, so getpeername fails
 * and every one of them is "unknown". They must share ONE capped
 * bucket — the fail-closed direction — rather than each counting as
 * its own peer or, worse, being exempt. Named mutation: gate the cap on
 * `peer.kind != DS_PEER_UNKNOWN` (unknown = unlimited) → the drain runs
 * on, client_count reads 10, refused reads +0. */
static int g_pipe_read_ends[64];
static int g_pipe_read_n = 0;

static int fake_accept_pipe(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    (void)fd; (void)addr; (void)addrlen;
    g_fake_accept_calls++;
    if (g_fake_accept_calls > g_fake_accept_max || g_pipe_read_n >= 64) {
        errno = EAGAIN;
        return -1;
    }
    int p[2];
    if (pipe(p) != 0) { errno = EMFILE; return -1; }
    g_pipe_read_ends[g_pipe_read_n++] = p[0];
    return p[1];                 /* the server gets the write end */
}

static void close_pipe_read_ends(void) {
    for (int i = 0; i < g_pipe_read_n; i++) close(g_pipe_read_ends[i]);
    g_pipe_read_n = 0;
}

static void test_unknown_peers_share_one_capped_bucket(void) {
    tune_reset();
    ASSERT_EQ(tune_set("socket.max_per_peer=2", NULL, 0), 0);
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    unsigned long long refused_before = data_socket_peer_refused_total();
    g_fake_accept_calls = 0;
    g_fake_accept_max   = 10;
    data_socket_test_set_accept_fn(fake_accept_pipe);
    data_socket_tick();
    data_socket_test_set_accept_fn(NULL);

    /* The drain keeps going past a refusal (the next connection may be
     * another peer's), so all 10 are looked at: 2 served, 8 refused. */
    ASSERT_EQ(g_fake_accept_calls, 11);          /* 10 fds, then EAGAIN */
    ASSERT_EQ(data_socket_client_count(), 2);
    ASSERT_EQ(data_socket_peer_refused_total(), refused_before + 8);

    /* The refused write ends were closed by the server, so their read
     * ends see EOF; the two served ones do not. */
    int eof = 0;
    for (int i = 0; i < g_pipe_read_n; i++) {
        char b[4];
        fd_set_nonblock(g_pipe_read_ends[i]);
        if (read(g_pipe_read_ends[i], b, sizeof(b)) == 0) eof++;
    }
    ASSERT_EQ(eof, 8);

    data_socket_cleanup();
    close_pipe_read_ends();
    tune_reset();
}

/* The buckets are keyed by identity, not by count: a uid peer at its
 * cap does not consume the unknown bucket's slots, and vice versa. Two
 * real same-uid clients plus two unknowns under a cap of 2 → four
 * clients, nobody refused. (A second real uid is not available to a
 * unit test; the unknown bucket is the other distinguishable peer.) */
static void test_peer_buckets_are_independent(void) {
    tune_reset();
    ASSERT_EQ(tune_set("socket.max_per_peer=2", NULL, 0), 0);
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);

    unsigned long long refused_before = data_socket_peer_refused_total();
    int a = connect_client(path), b = connect_client(path);
    ASSERT(a >= 0 && b >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 2);

    g_fake_accept_calls = 0;
    g_fake_accept_max   = 2;
    data_socket_test_set_accept_fn(fake_accept_pipe);
    data_socket_tick();
    data_socket_test_set_accept_fn(NULL);
    ASSERT_EQ(data_socket_client_count(), 4);
    ASSERT_EQ(data_socket_peer_refused_total(), refused_before);

    close(a); close(b);
    data_socket_cleanup();
    close_pipe_read_ends();
    tune_reset();
}

/* The idle rule: a client with NOTHING queued is closed once
 * socket.idle_secs have passed since its last progress. Before #135 the
 * only timer ran under `c->off < c->len`, so this client lived forever.
 * Named mutation: re-add `c->off < c->len &&` to the idle condition →
 * has_clients stays 1 at t0+900. Boundary pinned on both sides. */
static void test_idle_client_is_closed_with_nothing_queued(void) {
    tune_reset();
    ASSERT_EQ((long long)tune_val(TUNE_SOCKET_IDLE_SECS), 900);
    io_reset();
    data_socket_test_set_clock_fn(io_clock);
    io_now = 1000;                       /* accept stamps progress = 1000 */
    int c = ds_open_one();
    ASSERT(c >= 0);
    ASSERT_EQ(data_socket_has_clients(), 1);

    io_now = 1000 + 899;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);
    io_now = 1000 + 900;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
    ASSERT_EQ(fd_status(c), 0);          /* the peer sees EOF */
    ds_close_one(c);
}

/* Progress resets the idle clock: a record delivered at t0+500 keeps
 * the client past t0+900 and it goes at t0+500+900 instead. This is
 * what makes 900 = 3 heartbeats safe — a live consumer is offered a
 * record every 300 s and so never reaches the deadline. */
static void test_idle_clock_restarts_on_delivery(void) {
    tune_reset();
    io_reset();
    data_socket_test_set_clock_fn(io_clock);
    io_now = 1000;
    int c = ds_open_one();
    ASSERT(c >= 0);

    io_now = 1500;
    data_socket_emit("{\"beat\":1}");     /* sent → progress = 1500 */
    io_now = 1000 + 900;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);
    io_now = 1500 + 899;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);
    io_now = 1500 + 900;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
    ds_close_one(c);
}

/* socket.idle_secs=0 switches the rule off: a client idle for a day is
 * kept. The queued-bytes stall rule is untouched by the knob. */
static void test_idle_zero_disables_the_rule(void) {
    tune_reset();
    ASSERT_EQ(tune_set("socket.idle_secs=0", NULL, 0), 0);
    io_reset();
    data_socket_test_set_clock_fn(io_clock);
    io_now = 1000;
    int c = ds_open_one();
    ASSERT(c >= 0);

    io_now = 1000 + 86400;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);

    /* The 30 s stall rule still applies to a client holding bytes. */
    data_socket_test_set_send_fn(io_send);
    io_budget = 0;
    data_socket_emit("{\"stuck\":1}");
    io_now += DATA_SOCKET_STALL_SECS;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
    ds_close_one(c);
    tune_reset();
}

/* stderr into a file for the length of a few calls, so a test can read
 * the line an operator would grep for (test_alert_pcap.c's pattern). */
static FILE *ds_err_file;
static int   ds_err_saved = -1;
static void ds_err_begin(void) {
    fflush(stderr);
    ds_err_file  = tmpfile();
    ds_err_saved = dup(STDERR_FILENO);
    ASSERT(ds_err_file != NULL && ds_err_saved >= 0);
    if (ds_err_file) dup2(fileno(ds_err_file), STDERR_FILENO);
}
static void ds_err_end(char *out, size_t n) {
    out[0] = '\0';
    fflush(stderr);
    if (ds_err_saved >= 0) {
        dup2(ds_err_saved, STDERR_FILENO);
        close(ds_err_saved);
        ds_err_saved = -1;
    }
    if (!ds_err_file) return;
    rewind(ds_err_file);
    size_t got = fread(out, 1, n - 1, ds_err_file);
    out[got] = '\0';
    fclose(ds_err_file);
    ds_err_file = NULL;
}

/* sloth#240: a client the sensor closes by a rule gets one line saying
 * which rule, for how long nothing moved, how long it was connected,
 * what it was sent and what was still queued; a client fed all the time
 * gets none. The idle line: a record a second for 900 s (11 bytes
 * each), then nothing for 900 s. The stall line: a record the kernel never takes, 30 s.
 * Seen red with each close_note() call taken out (no line), and with
 * `c->sent += (unsigned long long)n;` taken out ("0 bytes sent"). */
static void test_rule_closes_say_why(void) {
    char err[2048];
    tune_reset();
    io_reset();
    data_socket_test_set_clock_fn(io_clock);
    data_socket_test_set_send_fn(io_send);
    io_now = 1000;
    int c = ds_open_one();
    ASSERT(c >= 0);
    ds_err_begin();
    /* A client fed every second for 900 s, and reading it all, is
     * never closed and never named. */
    char sink[4096];
    for (int s = 1; s <= 900; s++) {
        io_now = 1000 + s;
        data_socket_emit("{\"beat\":1}");
        data_socket_tick();
        while (recv(c, sink, sizeof(sink), MSG_DONTWAIT) > 0) {}
    }
    ASSERT_EQ(data_socket_has_clients(), 1);
    io_now = 1900 + 899;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 1);
    io_now = 1900 + 900;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
    ds_err_end(err, sizeof(err));
    ASSERT(strstr(err, "data-socket: closed a client of ") == err);
    ASSERT(strstr(err, ": idle (socket.idle_secs), no progress for 900 s (limit 900 s); "
                       "connected 1800 s, 9900 bytes sent, 0 records dropped, "
                       "0 bytes still queued; ") != NULL);
    ASSERT(strstr(err, " closed this way since start\n") != NULL);
    ASSERT(strchr(err, '\n') == err + strlen(err) - 1);       /* one line */
    ds_close_one(c);

    io_reset();
    data_socket_test_set_clock_fn(io_clock);
    data_socket_test_set_send_fn(io_send);
    io_now = 5000;
    c = ds_open_one();
    ASSERT(c >= 0);
    ds_err_begin();
    io_budget = 0;
    data_socket_emit("{\"stuck\":1}");
    io_now = 5000 + DATA_SOCKET_STALL_SECS;
    data_socket_tick();
    ASSERT_EQ(data_socket_has_clients(), 0);
    ds_err_end(err, sizeof(err));
    ASSERT(strstr(err, ": stalled (the kernel took none of its queue), no progress for 30 s "
                       "(limit 30 s); connected 30 s, 0 bytes sent, 0 records dropped, "
                       "12 bytes still queued; ") != NULL);
    ds_close_one(c);
    data_socket_test_set_send_fn(NULL);
    data_socket_test_set_clock_fn(NULL);
    tune_reset();
}

/* The two new sensor_health fields are present, additive, and read the
 * live values: one client connected, and the refusal total this process
 * has accumulated so far. */
static void test_sensor_health_carries_socket_fields(void) {
    tune_reset();
    const char *path = sock_path();
    char spec[TEST_TMP_MAX + 8]; snprintf(spec, sizeof(spec), "unix:%s", path);
    ASSERT_EQ(data_socket_init(spec), 0);
    int c = connect_client(path);
    ASSERT(c >= 0);
    data_socket_tick();
    ASSERT_EQ(data_socket_client_count(), 1);

    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    snprintf(s.pkt_iface, sizeof(s.pkt_iface), "any");
    ds_open_jsonl();
    jsonl_emit_sensor_health(&s);
    jsonl_close();

    FILE *fp = fopen(ds_jsonl_path, "r");
    ASSERT(fp != NULL);
    char body[8192];
    size_t n = fp ? fread(body, 1, sizeof(body) - 1, fp) : 0;
    if (fp) fclose(fp);
    body[n] = '\0';

    char want[64];
    snprintf(want, sizeof(want), "\"socket_peer_refused\":%llu",
             data_socket_peer_refused_total());
    ASSERT(strstr(body, want) != NULL);
    ASSERT(strstr(body, "\"socket_clients\":1") != NULL);
    /* Appended after the last pre-#135 field, in this order. */
    const char *t = strstr(body, "\"tuned\":");
    const char *r = strstr(body, "\"socket_peer_refused\":");
    const char *k = strstr(body, "\"socket_clients\":");
    ASSERT(t && r && k && t < r && r < k);

    unlink(ds_jsonl_path);
    close(c);
    data_socket_cleanup();
    /* With no listener the occupancy is 0, not stale. */
    ASSERT_EQ(data_socket_client_count(), 0);
}

/* ── Bare-flag default (#136) ─────────────────────────────────────── */

/* The resolver's whole contract: the unix: spec when the directory
 * passed, nothing otherwise. The `0` branch is the one that matters —
 * the pre-#136 default was the loopback TCP literal, and a fallback to
 * it here is what the owner ruling forbids. */
static void test_default_spec_is_unix_and_never_falls_back(void) {
    const char *ok = data_socket_default_spec(1);
    ASSERT(ok != NULL);
    if (!ok) return;
    ASSERT_STR(ok, "unix:/run/sloth/sloth.sock");
    ASSERT_STR(ok, DATA_SOCKET_DEFAULT_SPEC);
    ASSERT_EQ(strncmp(ok, "unix:", 5), 0);
    /* The policy classifiers agree it never reaches the wire. */
    ASSERT_EQ(data_socket_spec_is_remote(ok), 0);
    ASSERT_EQ(data_socket_spec_tcp_port(ok), -1);
    /* The spec is the directory plus a name, so the directory checked
     * is the one the socket lands in. */
    ASSERT_EQ(strncmp(ok + 5, DATA_SOCKET_DEFAULT_DIR "/",
                      strlen(DATA_SOCKET_DEFAULT_DIR) + 1), 0);

    ASSERT(data_socket_default_spec(0) == NULL);
}

/* Directory check, exercised against a mkdtemp() directory standing in
 * for /run/sloth. A directory owned by a third uid cannot be built
 * without root, so that refusal is covered by sfile_system_dir's own
 * tests (test_secure_file.c), not claimed here. */
static void test_default_dir_check(void) {
    char dir[TEST_TMP_MAX];
    test_tmp_path(dir, sizeof(dir), "sloth_ds_rundir_XXXXXX");
    ASSERT(mkdtemp(dir) != NULL);
    char err[256];

    /* mkdtemp gives 0700, owned by us: the provisioned case. */
    strcpy(err, "sentinel");
    ASSERT_EQ(data_socket_default_dir_ok(dir, err, sizeof(err)), 1);
    ASSERT_STR(err, "");

    /* RuntimeDirectoryMode=0750, what the shipped unit asks for. */
    ASSERT_EQ(chmod(dir, 0750), 0);
    ASSERT_EQ(data_socket_default_dir_ok(dir, err, sizeof(err)), 1);

    /* Writable by others: anyone could plant the socket name. */
    ASSERT_EQ(chmod(dir, 0777), 0);
    ASSERT_EQ(data_socket_default_dir_ok(dir, err, sizeof(err)), 0);
    ASSERT(strstr(err, "writable") != NULL);
    ASSERT_EQ(chmod(dir, 0770), 0);
    ASSERT_EQ(data_socket_default_dir_ok(dir, err, sizeof(err)), 0);
    ASSERT_EQ(chmod(dir, 0700), 0);

    /* Absent: the reason names the path and the errno. */
    char missing[sizeof(dir) + 16];
    snprintf(missing, sizeof(missing), "%s/absent", dir);
    ASSERT_EQ(data_socket_default_dir_ok(missing, err, sizeof(err)), 0);
    ASSERT(strstr(err, missing) != NULL);
    ASSERT(strstr(err, strerror(ENOENT)) != NULL);

    /* A symlink to a good directory is still refused. */
    char link[sizeof(dir) + 16];
    snprintf(link, sizeof(link), "%s.lnk", dir);
    ASSERT_EQ(symlink(dir, link), 0);
    ASSERT_EQ(data_socket_default_dir_ok(link, err, sizeof(err)), 0);
    ASSERT(strstr(err, "symbolic link") != NULL);
    unlink(link);

    /* A regular file where the directory should be. */
    char file[sizeof(dir) + 16];
    snprintf(file, sizeof(file), "%s/f", dir);
    int fd = open(file, O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT(fd >= 0);
    if (fd >= 0) close(fd);
    ASSERT_EQ(data_socket_default_dir_ok(file, err, sizeof(err)), 0);
    unlink(file);

    rmdir(dir);
}

/* The refusal is the operator's only guidance, so every part of the
 * remedy is pinned: the default, the reason, both provisioning routes,
 * the uid the install line must name, and the explicit TCP opt-in. */
static void test_default_refusal_names_the_remedy(void) {
    char out[768];
    data_socket_default_refusal("/run/sloth: sentinel-reason", (uid_t)4242,
                                out, sizeof(out));
    const char *head = "sloth: --data-socket default "
                       "unix:/run/sloth/sloth.sock: "
                       "/run/sloth: sentinel-reason.\n";
    ASSERT_EQ(strncmp(out, head, strlen(head)), 0);
    ASSERT(strstr(out, "RuntimeDirectory=sloth") != NULL);
    ASSERT(strstr(out, "install -d -m 0750 -o 4242 /run/sloth") != NULL);
    ASSERT(strstr(out, "--data-socket tcp:127.0.0.1:8765") != NULL);
    ASSERT_EQ(out[strlen(out) - 1], '\n');

    /* No reason supplied still produces a sentence, not "(null)". */
    data_socket_default_refusal(NULL, (uid_t)0, out, sizeof(out));
    ASSERT(strstr(out, "(null)") == NULL);
    ASSERT(strstr(out, "/run/sloth unusable") != NULL);
    ASSERT(strstr(out, "-o 0 /run/sloth") != NULL);

    /* A short buffer truncates; it never overruns. */
    char tiny[8];
    memset(tiny, 'X', sizeof(tiny));
    data_socket_default_refusal("r", (uid_t)1, tiny, sizeof(tiny));
    ASSERT_EQ(tiny[sizeof(tiny) - 1], '\0');
    ASSERT_STR(tiny, "sloth: ");
}

void run_data_socket_tests(void) {
    TEST_SUITE("data socket (read-only JSONL stream)");
    RUN_TEST(test_unconfigured_emit_is_noop);
    RUN_TEST(test_init_bad_spec);
    RUN_TEST(test_unix_roundtrip_single_client);
    RUN_TEST(test_unix_broadcast_to_multiple_clients);
    RUN_TEST(test_disconnected_client_is_harvested);
    RUN_TEST(test_emit_empty_payload_is_skipped);
    RUN_TEST(test_middle_client_disconnect_compacts);

    TEST_SUITE("data socket (fault injection)");
    RUN_TEST(test_send_eagain_keeps_client);
    RUN_TEST(test_send_partial_is_resumed);
    RUN_TEST(test_tick_caps_at_max_clients);

    TEST_SUITE("data socket (record framing under backpressure, #93)");
    RUN_TEST(test_delimiter_eagain_then_next_record);
    RUN_TEST(test_short_write_with_stale_errno);
    RUN_TEST(test_eintr_is_retried);
    RUN_TEST(test_terminal_error_mid_record_disconnects);
    RUN_TEST(test_reconnect_gets_clean_baseline);
    RUN_TEST(test_queue_overflow_counts_drops);
    RUN_TEST(test_gap_marker_follows_out_format);
    RUN_TEST(test_stalled_client_is_disconnected);
    RUN_TEST(test_slow_client_progress_resets_stall);

    TEST_SUITE("data socket (accept → baseline re-emit, #47)");
    RUN_TEST(test_accept_reemits_baseline);
    RUN_TEST(test_tick_without_accept_keeps_cache);
    RUN_TEST(test_second_client_also_reemits);

    TEST_SUITE("data socket (alert lifecycle, #98)");
    RUN_TEST(test_alert_escalation_reaches_a_socket_consumer);

    TEST_SUITE("data socket (signature provenance, #90)");
    RUN_TEST(test_unverified_signature_reaches_a_socket_consumer);

    TEST_SUITE("data socket (listener lifecycle hardening, #86)");
    RUN_TEST(test_refuses_to_replace_regular_file);
    RUN_TEST(test_refuses_to_replace_symlink);
    RUN_TEST(test_refuses_to_replace_live_socket);
    RUN_TEST(test_replaces_stale_socket);
    RUN_TEST(test_tcp_port_rejects_trailing_garbage);
    RUN_TEST(test_nonblock_failure_on_listener_aborts_init);
    RUN_TEST(test_nonblock_failure_on_accept_drops_client);
    RUN_TEST(test_unix_listener_is_cloexec);
    RUN_TEST(test_tcp_listener_is_cloexec);
    RUN_TEST(test_accepted_clients_are_cloexec);
    RUN_TEST(test_stale_socket_probe_is_cloexec);
    RUN_TEST(test_probe_and_listener_differ_only_in_nonblock);

    TEST_SUITE("data socket (remote-bind guard, #86)");
    RUN_TEST(test_spec_is_remote_accepts_whole_loopback_net);
    RUN_TEST(test_spec_is_remote_flags_routable_and_wildcard);
    RUN_TEST(test_spec_is_remote_rejects_malformed);
    RUN_TEST(test_spec_tcp_port_reads_the_port);
    RUN_TEST(test_spec_tcp_port_rejects_malformed);
    RUN_TEST(test_spec_tcp_port_accepts_a_leading_space_today);
    RUN_TEST(test_spec_tcp_port_agrees_with_is_remote);
    RUN_TEST(test_routable_bind_refused_without_optin);
    RUN_TEST(test_optin_lets_the_bind_reach_the_kernel);
    RUN_TEST(test_loopback_tcp_bind_needs_no_optin);
    RUN_TEST(test_unix_bind_unaffected_by_guard);
    RUN_TEST(test_unix_socket_is_created_private);

    TEST_SUITE("data socket (per-peer cap, idle timeout, #135)");
    RUN_TEST(test_per_peer_cap_refuses_the_extra_connection);
    RUN_TEST(test_per_peer_cap_default_is_four);
    RUN_TEST(test_per_peer_cap_frees_with_the_slot);
    RUN_TEST(test_unknown_peers_share_one_capped_bucket);
    RUN_TEST(test_peer_buckets_are_independent);
    RUN_TEST(test_idle_client_is_closed_with_nothing_queued);
    RUN_TEST(test_idle_clock_restarts_on_delivery);
    RUN_TEST(test_idle_zero_disables_the_rule);
    RUN_TEST(test_rule_closes_say_why);
    RUN_TEST(test_sensor_health_carries_socket_fields);

    TEST_SUITE("data socket (bare-flag default, #136)");
    RUN_TEST(test_default_spec_is_unix_and_never_falls_back);
    RUN_TEST(test_default_dir_check);
    RUN_TEST(test_default_refusal_names_the_remedy);
}
