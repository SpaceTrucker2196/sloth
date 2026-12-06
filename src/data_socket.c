/* Read-only JSONL data socket. See data_socket.h for the contract.
 *
 * Locking: a single mutex protects the listening fd, the client array,
 * and the bookkeeping path. Callers (the main poll loop's tick, the
 * jsonl.c emit_line path) are short and never block inside the
 * critical section — all socket I/O is non-blocking.
 *
 * Framing (#93): a record reaches the wire only as one contiguous
 * `payload\n` span in the client's queue, and the queue is written from
 * a saved offset. The old writer sent the delimiter as a second send()
 * and forgot it on EAGAIN, so the next record was glued onto the last. */

/* accept4() is a GNU/Linux extension: glibc declares it only under
 * _GNU_SOURCE, which -std=c99 -D_DEFAULT_SOURCE does not imply. It is
 * requested for this file alone and only on Linux, where accept4 has
 * existed since 2.6.28; every other target takes the portable
 * accept() + fcntl(FD_CLOEXEC) path below. Must precede every include. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "data_socket.h"
#include "sloth_clock.h"
#include "jsonl.h"
#include "formatter.h"
#include "tune.h"
#include "secure_file.h"

#define MAX_CLIENTS  16

/* Who is on the other end, for the per-peer slot cap (#135). The kinds
 * are deliberately coarse: the question is "is this the same party that
 * already holds N slots", not "who is it". A peer the kernel cannot
 * identify — a non-socket fd from the test seam, an address family this
 * module never binds, a failed getsockopt — is DS_PEER_UNKNOWN, and all
 * such peers share ONE bucket. That is the fail-closed direction: an
 * exemption for the unidentifiable would be the one every flood took. */
typedef enum { DS_PEER_UNKNOWN = 0, DS_PEER_UID, DS_PEER_IPV4 } ds_peer_kind_t;
typedef struct {
    ds_peer_kind_t kind;
    uint32_t       id;                /* uid, or host-order IPv4 */
} ds_peer_t;

/* Per-client queue of complete records. buf[off..len) is unsent; the
 * record at `off` may be partly on the wire, everything after it is
 * untouched and so is the only thing that may be dropped. */
typedef struct {
    int                fd;
    char              *buf;
    size_t             cap, len, off;
    unsigned long long seq;           /* records offered (sent + dropped) */
    unsigned long long gap;           /* dropped since the last marker */
    unsigned long long dropped;       /* dropped over the connection */
    time_t             progress;      /* last time bytes moved, or queued */
    time_t             opened;        /* module clock at accept */
    unsigned long long sent;          /* bytes the kernel took */
    ds_peer_t          peer;          /* slot-cap identity, fixed at accept */
} ds_client_t;

static int             g_listen_fd = -1;
static ds_client_t     g_clients[MAX_CLIENTS];
static int             g_client_n  = 0;
static unsigned long long g_dropped_total = 0;
static unsigned long long g_peer_refused_total = 0;
static unsigned long long g_closed_idle_total  = 0;
static unsigned long long g_closed_stall_total = 0;
static time_t          g_refuse_warn_at = 0;  /* module clock of the last line */
static int             g_refuse_warned  = 0;  /* 0 until the first one */
static char            g_unix_path[256];     /* for cleanup unlink */
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static time_t mono_now(void) {
    return (time_t)(sloth_mono_ms() / 1000u);
}

/* Every fd this module owns is close-on-exec (#86). sloth holds the
 * data socket for its whole life; without FD_CLOEXEC any child it
 * exec()s — a helper, a hook, a shell a library spawns — inherits the
 * listener and every live client, and can accept() or read the
 * unauthenticated JSONL stream after sloth itself has moved on. That
 * includes the short-lived stale-socket probe in unix_path_removable():
 * it is open across a connect(), which is ample for a concurrent
 * fork+exec elsewhere in the process to inherit it.
 *
 * Linux sets the flag atomically at creation (SOCK_CLOEXEC on socket(),
 * accept4()), which closes the window between creation and a later
 * fcntl() in which a concurrent fork+exec would still leak the fd.
 * SOCK_NONBLOCK rides along for the same reason; the checked
 * set_nonblock() calls stay as the fallback and are idempotent here. */
#if defined(__linux__) && defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
#define DS_ATOMIC_SOCK_FLAGS 1
#define DS_SOCK_FLAGS          (SOCK_CLOEXEC | SOCK_NONBLOCK)
#define DS_SOCK_FLAGS_BLOCKING SOCK_CLOEXEC
#else
#define DS_SOCK_FLAGS          0
#define DS_SOCK_FLAGS_BLOCKING 0
#endif

#ifndef DS_ATOMIC_SOCK_FLAGS
static int set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}
#endif

/* Declared ahead of the other syscall seams below because ds_socket()
 * is defined here: the probe fd it returns is the only fd this module
 * creates that no other seam ever sees, so a test observing FD_CLOEXEC
 * has no other vantage point on it. */
static data_socket_socket_fn g_socket_fn = socket;

/* `type_flags` is the atomic-creation set for this fd. Listeners pass
 * DS_SOCK_FLAGS; the stale-socket probe passes DS_SOCK_FLAGS_BLOCKING,
 * because it distinguishes "another instance is listening" from "stale"
 * by whether connect() succeeds or returns ECONNREFUSED — on a
 * non-blocking fd that call can return EINPROGRESS or EAGAIN instead,
 * which unix_path_removable() reads as "cannot verify" and refuses on.
 * FD_CLOEXEC is set either way; only O_NONBLOCK differs. */
static int ds_socket(int domain, int type_flags) {
    int fd = g_socket_fn(domain, SOCK_STREAM | type_flags, 0);
#ifndef DS_ATOMIC_SOCK_FLAGS
    if (fd >= 0 && set_cloexec(fd) != 0) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
#endif
    return fd;
}

/* Default accept for data_socket_tick(); the test seam replaces it
 * whole, so the signature stays accept()'s. */
static int accept_cloexec(int fd, struct sockaddr *addr, socklen_t *len) {
#ifdef DS_ATOMIC_SOCK_FLAGS
    return accept4(fd, addr, len, DS_SOCK_FLAGS);
#else
    int c = accept(fd, addr, len);
    if (c >= 0 && set_cloexec(c) != 0) {
        int err = errno;
        close(c);
        errno = err;
        return -1;
    }
    return c;
#endif
}

/* Syscall indirection. Default to the real libc functions; tests can
 * swap in fakes via data_socket_test_set_*_fn. One predictable branch
 * per call in production. */
static data_socket_send_fn   g_send_fn   = send;
static data_socket_accept_fn g_accept_fn = accept_cloexec;
static data_socket_clock_fn  g_clock_fn  = mono_now;

void data_socket_test_set_send_fn(data_socket_send_fn fn) {
    pthread_mutex_lock(&g_mu);
    g_send_fn = fn ? fn : send;
    pthread_mutex_unlock(&g_mu);
}

void data_socket_test_set_accept_fn(data_socket_accept_fn fn) {
    pthread_mutex_lock(&g_mu);
    g_accept_fn = fn ? fn : accept_cloexec;
    pthread_mutex_unlock(&g_mu);
}

void data_socket_test_set_clock_fn(data_socket_clock_fn fn) {
    pthread_mutex_lock(&g_mu);
    g_clock_fn = fn ? fn : mono_now;
    pthread_mutex_unlock(&g_mu);
}

void data_socket_test_set_socket_fn(data_socket_socket_fn fn) {
    pthread_mutex_lock(&g_mu);
    g_socket_fn = fn ? fn : socket;
    pthread_mutex_unlock(&g_mu);
}

unsigned long long data_socket_dropped_total(void) {
    pthread_mutex_lock(&g_mu);
    unsigned long long n = g_dropped_total;
    pthread_mutex_unlock(&g_mu);
    return n;
}

unsigned long long data_socket_peer_refused_total(void) {
    pthread_mutex_lock(&g_mu);
    unsigned long long n = g_peer_refused_total;
    pthread_mutex_unlock(&g_mu);
    return n;
}

int data_socket_client_count(void) {
    if (g_listen_fd < 0) return 0;
    pthread_mutex_lock(&g_mu);
    int n = g_client_n;
    pthread_mutex_unlock(&g_mu);
    return n;
}

/* Fill *p for the just-accepted fd. Never fails: anything short of a
 * positive identification is DS_PEER_UNKNOWN (see the typedef). */
static void peer_identify(int fd, ds_peer_t *p) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    p->kind = DS_PEER_UNKNOWN;
    p->id   = 0;
    memset(&ss, 0, sizeof(ss));
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) return;
    if (ss.ss_family == AF_UNIX) {
        /* The kernel's own answer to "which account connected", the same
         * check the 0600 mode relies on. The path in sockaddr_un is
         * useless here: a connecting client is normally unnamed. */
#ifdef SO_PEERCRED
        struct ucred cr;
        socklen_t cl = sizeof(cr);
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) == 0) {
            p->kind = DS_PEER_UID;
            p->id   = (uint32_t)cr.uid;
        }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
      defined(__NetBSD__) || defined(__DragonFly__)
        /* No SO_PEERCRED here; getpeereid(3) is the same question. */
        uid_t uid;
        gid_t gid;
        if (getpeereid(fd, &uid, &gid) == 0) {
            p->kind = DS_PEER_UID;
            p->id   = (uint32_t)uid;
        }
#endif
        return;
    }
    if (ss.ss_family == AF_INET && sl >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in in;
        memcpy(&in, &ss, sizeof(in));
        p->kind = DS_PEER_IPV4;
        p->id   = ntohl(in.sin_addr.s_addr);
    }
}

/* Slots this peer holds now. Caller holds g_mu. */
static int peer_slots(const ds_peer_t *p) {
    int n = 0;
    for (int i = 0; i < g_client_n; i++)
        if (g_clients[i].peer.kind == p->kind && g_clients[i].peer.id == p->id)
            n++;
    return n;
}

static void peer_describe(const ds_peer_t *p, char *out, size_t n) {
    switch (p->kind) {
    case DS_PEER_UID:
        snprintf(out, n, "uid %u", (unsigned)p->id);
        break;
    case DS_PEER_IPV4:
        snprintf(out, n, "%u.%u.%u.%u",
                 (unsigned)(p->id >> 24) & 255u, (unsigned)(p->id >> 16) & 255u,
                 (unsigned)(p->id >> 8) & 255u,  (unsigned)p->id & 255u);
        break;
    case DS_PEER_UNKNOWN:
    default:
        snprintf(out, n, "an unidentifiable peer");
        break;
    }
}

/* One line per DATA_SOCKET_REFUSE_WARN_SECS on the module clock, so a
 * reconnect loop reaches the journal as a rate, not a flood. The count
 * on the line is the lifetime total, which is what makes the rate
 * readable from two lines. Caller holds g_mu. */
static void refuse_warn(const ds_peer_t *p, long cap, time_t now) {
    if (g_refuse_warned && now - g_refuse_warn_at < DATA_SOCKET_REFUSE_WARN_SECS)
        return;
    g_refuse_warned  = 1;
    g_refuse_warn_at = now;
    char who[48];
    peer_describe(p, who, sizeof(who));
    fprintf(stderr,
            "data-socket: refused a connection from %s: it already holds %ld "
            "client slots (socket.max_per_peer); %llu refused since start\n",
            who, cap, g_peer_refused_total);
}

/* A client the sensor closes on its own decision (the idle or the stall
 * rule) gets one line naming why, its peer, how long it was connected,
 * what it was sent and what was still queued (sloth#240: a busy client
 * was reported closed after ~900 s and nothing on the sensor's side
 * said whether a rule did it). A client that hangs up, or a send error,
 * is the peer's doing and says nothing. A rule can close a given client
 * once, so the lines are as many as the closes. */
static void close_note(const ds_client_t *c, const char *why, long limit,
                       time_t now, unsigned long long total) {
    char who[48];
    peer_describe(&c->peer, who, sizeof(who));
    fprintf(stderr,
            "data-socket: closed a client of %s: %s, no progress for %lld s "
            "(limit %ld s); connected %lld s, %llu bytes sent, %llu records "
            "dropped, %zu bytes still queued; %llu closed this way since start\n",
            who, why, (long long)(now - c->progress), limit,
            (long long)(now - c->opened), c->sent, c->dropped,
            c->len - c->off, total);
}

static int set_nonblock_real(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* Indirected so tests can force a failure (EBADF, EMFILE-class errors)
 * that a real, freshly-opened fd won't produce on its own. */
static data_socket_nonblock_fn g_nonblock_fn = set_nonblock_real;

static int set_nonblock(int fd) {
    return g_nonblock_fn(fd);
}

void data_socket_test_set_nonblock_fn(data_socket_nonblock_fn fn) {
    pthread_mutex_lock(&g_mu);
    g_nonblock_fn = fn ? fn : set_nonblock_real;
    pthread_mutex_unlock(&g_mu);
}

/* Internal: replace the current listener (if any) with a new fd.
 * Caller holds g_mu. */
static void install_listener(int fd, const char *unix_path) {
    if (g_listen_fd >= 0) close(g_listen_fd);
    g_listen_fd = fd;
    if (unix_path && unix_path[0])
        snprintf(g_unix_path, sizeof(g_unix_path), "%s", unix_path);
    else
        g_unix_path[0] = '\0';
}

/* Is `path` safe to unlink and replace with our own listener? Uses
 * lstat (never follows a symlink — a planted symlink at the socket
 * path must not cause us to unlink whatever it points at) plus a
 * connect() probe (a mode/mtime check can't tell "stale" from "another
 * instance is live right now"). Returns 1 if the path may be removed
 * (absent, or a socket we own with nobody listening), 0 if it must be
 * left alone — with the reason on stderr either way. */
static int unix_path_removable(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return 1;         /* ENOENT or unreadable — nothing to protect */

    if (!S_ISSOCK(st.st_mode)) {
        fprintf(stderr,
                "data-socket: refusing to replace %s: not a socket\n", path);
        return 0;
    }
    if (st.st_uid != geteuid()) {
        fprintf(stderr,
                "data-socket: refusing to replace %s: owned by uid %d\n",
                path, (int)st.st_uid);
        return 0;
    }

    int probe = ds_socket(AF_UNIX, DS_SOCK_FLAGS_BLOCKING);
    if (probe < 0) {
        fprintf(stderr,
                "data-socket: cannot verify %s is stale (socket: %s); refusing\n",
                path, strerror(errno));
        return 0;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    int rc  = connect(probe, (struct sockaddr *)&addr, sizeof(addr));
    int err = errno;
    close(probe);
    if (rc == 0) {
        fprintf(stderr,
                "data-socket: refusing to replace %s: another instance is listening\n",
                path);
        return 0;
    }
    if (err == ECONNREFUSED) return 1;           /* our socket, nobody home */
    fprintf(stderr,
            "data-socket: cannot verify %s is stale (connect: %s); refusing\n",
            path, strerror(err));
    return 0;
}

/* Split "HOST:PORT" into its parts. Port is taken after the LAST colon
 * and must be the entire remaining string — strtol alone accepts a
 * numeric prefix and drops the rest ("8080x" -> 8080). Returns 0 on
 * success, -1 with a diagnostic on stderr when `noisy`.
 *
 * Shared by the binder and the exposure classifier on purpose: two
 * parsers would be two chances to disagree about what an operator
 * typed, and the one that matters is the one the guard consults. */
static int parse_host_port(const char *host_port, char *host, size_t hsz,
                           long *port, int noisy) {
    const char *colon = host_port ? strrchr(host_port, ':') : NULL;
    if (!colon || colon == host_port) {
        if (noisy) fprintf(stderr, "data-socket: tcp spec needs HOST:PORT\n");
        return -1;
    }
    size_t hlen = (size_t)(colon - host_port);
    if (hlen >= hsz) {
        if (noisy) fprintf(stderr, "data-socket: tcp host too long\n");
        return -1;
    }
    memcpy(host, host_port, hlen);
    host[hlen] = '\0';

    const char *port_str = colon + 1;
    char *endptr = NULL;
    errno = 0;
    long p = strtol(port_str, &endptr, 10);
    if (port_str[0] == '\0' || *endptr != '\0' || errno == ERANGE ||
        p < 1 || p > 65535) {
        if (noisy) fprintf(stderr, "data-socket: bad port %s\n", port_str);
        return -1;
    }
    *port = p;
    return 0;
}

/* Loopback is the whole 127.0.0.0/8, not just 127.0.0.1 — 127.0.0.2 is
 * equally unreachable from off-host, and an operator already using one
 * must not suddenly need a flag. 0.0.0.0 lands here as remote, which is
 * the point: the wildcard binds every interface the host has. */
static int addr_is_remote(const struct in_addr *a) {
    return (ntohl(a->s_addr) >> 24) != 127u;
}

/* Decompose a "tcp:HOST:PORT" spec into the address and port the binder
 * would use. Returns 0 and fills both out-params on success; -1 when the
 * spec is not a tcp spec, fails parse_host_port's full-string rule, or
 * names a host that is not an IPv4 literal (the binder accepts nothing
 * else, so neither may anything that reports on the binder).
 *
 * One helper rather than a copy in each caller: the exposure classifier
 * and the port reader answer different questions about the *same* parse,
 * and src/discovery.c consults both on one spec. Two copies of the
 * sequence are two chances for them to disagree about what the operator
 * typed — the same reasoning that made parse_host_port shared. */
static int parse_tcp_spec(const char *spec, struct in_addr *addr,
                          long *port) {
    if (!spec || strncmp(spec, "tcp:", 4) != 0) return -1;

    char host[64];
    if (parse_host_port(spec + 4, host, sizeof(host), port, 0) != 0) return -1;
    if (inet_pton(AF_INET, host, addr) != 1) return -1;
    return 0;
}

int data_socket_spec_is_remote(const char *spec) {
    if (!spec || !spec[0]) return -1;
    /* A filesystem socket has no address to be reachable at. */
    if (strncmp(spec, "unix:", 5) == 0) return spec[5] ? 0 : -1;

    struct in_addr a;
    long port = 0;
    if (parse_tcp_spec(spec, &a, &port) != 0) return -1;
    return addr_is_remote(&a);
}

int data_socket_spec_tcp_port(const char *spec) {
    struct in_addr a;
    long port = 0;
    if (parse_tcp_spec(spec, &a, &port) != 0) return -1;
    return (int)port;
}

/* Bind a UNIX-domain stream socket at `path`. Replaces a stale entry
 * at the same path (a fresh start wins over a dead one); refuses to
 * touch anything that isn't provably a dead socket of ours. */
static int init_unix(const char *path) {
    if (!path || !path[0]) {
        fprintf(stderr, "data-socket: empty unix path\n");
        return -1;
    }
    /* sockaddr_un.sun_path is fixed-size; respect it. */
    if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "data-socket: unix path too long\n");
        return -1;
    }
    if (!unix_path_removable(path)) return -1;

    int fd = ds_socket(AF_UNIX, DS_SOCK_FLAGS);
    if (fd < 0) { perror("data-socket: socket"); return -1; }

    unlink(path);   /* checked above: absent, or a dead socket we own */

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    /* bind() creates the socket file at the process umask — 0755 on a
     * default 0022 host, i.e. world-connectable. The UNIX transport's
     * whole security claim is that the kernel checks the peer's
     * credentials, so the mode has to be forced rather than inherited.
     *
     * umask rather than a chmod() after bind: chmod leaves a window in
     * which the socket is already listening at the inherited mode, and
     * fchmod() on an AF_UNIX fd does not affect the filesystem entry.
     * umask is process-global, but this runs at startup before any
     * worker thread exists, and it is restored immediately. */
    mode_t old_umask = umask(0177);                  /* 0777 & ~0177 = 0600 */
    int bind_rc  = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    int bind_err = errno;
    umask(old_umask);
    if (bind_rc < 0) {
        errno = bind_err;
        perror("data-socket: bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 4) < 0) {
        perror("data-socket: listen");
        close(fd);
        unlink(path);
        return -1;
    }
    if (set_nonblock(fd) != 0) {
        perror("data-socket: set_nonblock");
        close(fd);
        unlink(path);
        return -1;
    }

    pthread_mutex_lock(&g_mu);
    install_listener(fd, path);
    pthread_mutex_unlock(&g_mu);
    return 0;
}

/* Bind a TCP listener at HOST:PORT. HOST must be a literal IPv4 address
 * (no DNS resolution — keeps the contract trivial and avoids surprise
 * lookups at startup).
 *
 * The address is parsed and vetted *before* socket() is called, so a
 * bind the operator did not opt into never reaches the kernel at all. */
static int init_tcp(const char *host_port, int allow_remote) {
    char host[64];
    long port = 0;
    if (parse_host_port(host_port, host, sizeof(host), &port, 1) != 0)
        return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "data-socket: bad host %s\n", host);
        return -1;
    }

    /* #86: the stream is unauthenticated and unencrypted. Loopback
     * keeps that a local matter; a routable bind hands every
     * observation to whoever can reach the port. Refuse by default,
     * and name the flag rather than making the operator guess. */
    if (addr_is_remote(&addr.sin_addr)) {
        if (!allow_remote) {
            fprintf(stderr,
                "data-socket: refusing to bind %s:%ld — not a loopback address.\n"
                "  The JSONL stream is unauthenticated and unencrypted: anyone who\n"
                "  can reach that port reads every observation sloth makes.\n"
                "  Keep it local (--data-socket unix:/run/sloth.sock, or the default\n"
                "  tcp:127.0.0.1:8765) and forward it yourself:\n"
                "      ssh -L %ld:127.0.0.1:%ld user@this-host\n"
                "  To expose it anyway, add --data-socket-allow-remote.\n",
                host, port, port, port);
            return -1;
        }
        fprintf(stderr,
            "sloth: WARNING: data-socket is bound to %s:%ld, which is not a\n"
            "  loopback address. The stream is UNAUTHENTICATED and UNENCRYPTED —\n"
            "  every host that can reach %s:%ld can read every observation,\n"
            "  including SSIDs, MAC addresses, hostnames and captured credentials.\n"
            "  Authorised by --data-socket-allow-remote.\n",
            host, port, host, port);
    }

    int fd = ds_socket(AF_INET, DS_SOCK_FLAGS);
    if (fd < 0) { perror("data-socket: socket"); return -1; }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = errno;
        perror("data-socket: bind");
        close(fd);
        /* Leave the kernel's reason visible to the caller: "refused by
         * policy" and "the kernel would not give us this address" are
         * different failures and only errno tells them apart. */
        errno = err;
        return -1;
    }
    if (listen(fd, 4) < 0) {
        perror("data-socket: listen");
        close(fd);
        return -1;
    }
    if (set_nonblock(fd) != 0) {
        perror("data-socket: set_nonblock");
        close(fd);
        return -1;
    }

    pthread_mutex_lock(&g_mu);
    install_listener(fd, NULL);
    pthread_mutex_unlock(&g_mu);
    return 0;
}

const char *data_socket_default_spec(int run_dir_ok) {
    return run_dir_ok ? DATA_SOCKET_DEFAULT_SPEC : NULL;
}

int data_socket_default_dir_ok(const char *dir, char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    int fd = sfile_system_dir(dir, err, errsz);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

void data_socket_default_refusal_at(const char *spec, const char *dir,
                                    const char *runtime_dir,
                                    const char *tcp_example,
                                    const char *why, uid_t euid,
                                    char *out, size_t outsz) {
    if (!out || !outsz) return;
    char unusable[160];
    snprintf(unusable, sizeof(unusable), "%s unusable", dir);
    snprintf(out, outsz,
             "sloth: --data-socket default %s: %s.\n"
             "  Create it (RuntimeDirectory=%s, or: install -d -m 0750 "
             "-o %lu %s)\n"
             "  or name a transport explicitly: "
             "--data-socket %s\n",
             spec,
             (why && why[0]) ? why : unusable,
             runtime_dir, (unsigned long)euid, dir, tcp_example);
}

void data_socket_default_refusal(const char *why, uid_t euid,
                                 char *out, size_t outsz) {
    data_socket_default_refusal_at(DATA_SOCKET_DEFAULT_SPEC,
                                   DATA_SOCKET_DEFAULT_DIR, "sloth",
                                   DATA_SOCKET_TCP_EXAMPLE,
                                   why, euid, out, outsz);
}

int data_socket_init_ex(const char *spec, int allow_remote) {
    if (!spec || !spec[0]) return -1;
    /* allow_remote is meaningless for a filesystem socket — it has no
     * address to be reachable at — so it is not threaded into init_unix. */
    if (strncmp(spec, "unix:", 5) == 0) return init_unix(spec + 5);
    if (strncmp(spec, "tcp:",  4) == 0) return init_tcp (spec + 4, allow_remote);
    fprintf(stderr,
            "data-socket: spec must be 'unix:/path' or 'tcp:HOST:PORT'\n");
    return -1;
}

int data_socket_init(const char *spec) {
    return data_socket_init_ex(spec, 0);
}

/* Close client i and compact (swap-with-last). Caller holds g_mu.
 * Whatever is still queued is lost with the connection — including the
 * tail of a started record, which the consumer sees as an unterminated
 * fragment before EOF and must discard. */
static void drop_client(int i) {
    close(g_clients[i].fd);
    free(g_clients[i].buf);
    g_clients[i] = g_clients[--g_client_n];
}

/* Write as much of client i's queue as the kernel takes. Returns 0 to
 * keep the client, -1 if it was closed. Caller holds g_mu. */
static int flush_client(int i, time_t now) {
    ds_client_t *c = &g_clients[i];
    while (c->off < c->len) {
        /* MSG_NOSIGNAL: a closed peer is EPIPE here, not SIGPIPE. */
        ssize_t n = g_send_fn(c->fd, c->buf + c->off, c->len - c->off,
                              MSG_NOSIGNAL);
        if (n > 0) {                 /* short writes just loop; errno is
                                      * meaningless on a positive return */
            c->off += (size_t)n;
            c->sent += (unsigned long long)n;
            c->progress = now;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0;                /* wait for writability */
        drop_client(i);              /* 0 or a real error: terminal */
        return -1;
    }
    c->off = c->len = 0;
    return 0;
}

/* Append `s` + '\n' to client c's queue if the whole thing fits under
 * DATA_SOCKET_QUEUE_MAX. Returns 0, or -1 with the queue unchanged. */
static int enqueue(ds_client_t *c, const char *s, size_t n, time_t now) {
    size_t need = n + 1;
    if ((c->len - c->off) + need > DATA_SOCKET_QUEUE_MAX) return -1;
    if (c->len + need > c->cap && c->off > 0) {
        memmove(c->buf, c->buf + c->off, c->len - c->off);
        c->len -= c->off;
        c->off  = 0;
    }
    if (c->len + need > c->cap) {
        size_t cap = c->cap ? c->cap : 16384;
        while (cap < c->len + need) cap *= 2;
        if (cap > DATA_SOCKET_QUEUE_MAX) cap = DATA_SOCKET_QUEUE_MAX;
        char *nb = realloc(c->buf, cap);
        if (!nb) return -1;
        c->buf = nb;
        c->cap = cap;
    }
    if (c->off == c->len) c->progress = now;   /* stall clock starts now */
    memcpy(c->buf + c->len, s, n);
    c->buf[c->len + n] = '\n';
    c->len += need;
    return 0;
}

/* Queue one record for client c, preceded by a socket_gap marker if
 * records were dropped since the last one. Marker and record go in
 * together or not at all, so the marker always sits directly before
 * the first record after the gap. Caller holds g_mu. */
static void offer(ds_client_t *c, const char *line, size_t len, time_t now) {
    if (c->gap) {
        char js[160], out[512];
        const char *m = js;
        snprintf(js, sizeof(js),
                 "{\"type\":\"socket_gap\",\"ts\":%lld,\"seq\":%llu,"
                 "\"dropped\":%llu,\"dropped_total\":%llu}",
                 (long long)sloth_wall(), c->seq, c->gap, c->dropped);
        if (formatter_get() != OUT_FMT_JSONL &&
            formatter_transform(js, out, (int)sizeof(out)) >= 0)
            m = out;
        size_t mlen = strlen(m);
        if ((c->len - c->off) + mlen + 1 + len + 1 <= DATA_SOCKET_QUEUE_MAX &&
            enqueue(c, m, mlen, now) == 0) {
            if (enqueue(c, line, len, now) == 0) {
                c->gap = 0;
                c->seq++;
                return;
            }
            c->len -= mlen + 1;                /* unwind the marker */
        }
    } else if (enqueue(c, line, len, now) == 0) {
        c->seq++;
        return;
    }
    c->seq++;
    c->gap++;
    c->dropped++;
    g_dropped_total++;
}

void data_socket_tick(void) {
    if (g_listen_fd < 0) return;
    int accepted = 0;
    pthread_mutex_lock(&g_mu);
    time_t now = g_clock_fn();
    const long cap = tune_val(TUNE_SOCKET_MAX_PER_PEER);
    while (g_client_n < MAX_CLIENTS) {
        int c = g_accept_fn(g_listen_fd, NULL, NULL);
        if (c < 0) break;       /* EAGAIN or real error — stop draining */
        /* Per-peer cap (#135): decided before any other work on the fd,
         * and the refused fd is closed here and now — a connection that
         * is not going to be served must not sit in the backlog's place
         * either. `continue`, not `break`: the next queued connection
         * may be a different peer's, and it is owed its slot. */
        ds_peer_t peer;
        peer_identify(c, &peer);
        if (peer_slots(&peer) >= cap) {
            close(c);
            g_peer_refused_total++;
            refuse_warn(&peer, cap, now);
            continue;
        }
        if (set_nonblock(c) != 0) {
            /* A blocking client fd is a hazard under g_mu: accept()/send()
             * could stall the whole listener. Drop it rather than keep it. */
            close(c);
            continue;
        }
        /* Keepalive helps the kernel reap iOS clients that vanish when
         * the device sleeps. No-op on UNIX-domain (setsockopt accepts
         * but ignores it for AF_UNIX). */
        int one = 1;
        setsockopt(c, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        memset(&g_clients[g_client_n], 0, sizeof(g_clients[0]));
        g_clients[g_client_n].fd       = c;
        g_clients[g_client_n].progress = now;
        g_clients[g_client_n].opened   = now;
        g_clients[g_client_n].peer     = peer;
        g_client_n++;
        accepted++;
    }

    /* Queued bytes also drain here, so a quiet stream still finishes
     * the records it started. A client holding bytes the kernel has
     * refused for DATA_SOCKET_STALL_SECS is closed: a peer that stops
     * reading can hold a TCP window at zero indefinitely without ever
     * producing EPIPE, and its queue would sit full forever.
     *
     * The idle rule (#135) is the same comparison WITHOUT the queue
     * condition. The stall rule alone let a client the stream never
     * wrote to — or one whose queue drained and then went quiet — keep
     * its slot for the life of the process, which with the per-peer cap
     * is a slot some other consumer cannot have. `idle` is read per tick
     * so a tune_set() in a test takes effect without a reconnect; in
     * production it is fixed at startup. 0 disables the rule. */
    const long idle = tune_val(TUNE_SOCKET_IDLE_SECS);
    int i = 0;
    while (i < g_client_n) {
        if (flush_client(i, now) < 0) continue;
        ds_client_t *c = &g_clients[i];
        if (c->off < c->len && now - c->progress >= DATA_SOCKET_STALL_SECS) {
            g_closed_stall_total++;
            close_note(c, "stalled (the kernel took none of its queue)",
                       DATA_SOCKET_STALL_SECS, now, g_closed_stall_total);
            drop_client(i);
            continue;
        }
        if (idle > 0 && now - c->progress >= idle) {
            g_closed_idle_total++;
            close_note(c, "idle (socket.idle_secs)", idle, now, g_closed_idle_total);
            drop_client(i);
            continue;
        }
        i++;
    }
    pthread_mutex_unlock(&g_mu);

    /* A newly accepted client is a fresh sink, exactly like a reopened
     * file — so it needs the same full baseline jsonl_open() grants.
     * Without this the client sees only entities that happen to change
     * after it connects; steady-state rows stay invisible until their
     * next heartbeat (#47).
     *
     * Only on an actual accept: resetting every tick would re-emit the
     * whole baseline continuously and undo #42. The reset is outside
     * g_mu — jsonl has its own lock and emit_line() releases it before
     * calling data_socket_emit(), so neither direction nests. */
    if (accepted) jsonl_dedup_reset();
}

void data_socket_emit(const char *line) {
    if (g_listen_fd < 0 || !line) return;
    size_t len = strlen(line);
    if (len == 0) return;

    pthread_mutex_lock(&g_mu);
    time_t now = g_clock_fn();
    int i = 0;
    while (i < g_client_n) {
        /* Flush first: space freed now is space the new record can use
         * instead of being dropped. */
        if (flush_client(i, now) < 0) continue;
        offer(&g_clients[i], line, len, now);
        if (flush_client(i, now) < 0) continue;
        i++;
    }
    pthread_mutex_unlock(&g_mu);
}

int data_socket_has_clients(void) {
    if (g_listen_fd < 0) return 0;
    pthread_mutex_lock(&g_mu);
    int ok = (g_client_n > 0);
    pthread_mutex_unlock(&g_mu);
    return ok;
}

void data_socket_cleanup(void) {
    pthread_mutex_lock(&g_mu);
    while (g_client_n > 0) drop_client(g_client_n - 1);
    if (g_listen_fd >= 0) {
        close(g_listen_fd);
        g_listen_fd = -1;
    }
    if (g_unix_path[0]) {
        unlink(g_unix_path);
        g_unix_path[0] = '\0';
    }
    pthread_mutex_unlock(&g_mu);
}
