#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <unistd.h>

#include "runner.h"

/* src/sock_compat.h: sloth_stream_socket()'s fcntl(2) branch, the one a
 * host without SOCK_NONBLOCK and SOCK_CLOEXEC takes (macOS). It is
 * forced here so a Linux run covers it too, and fcntl is replaced by a
 * stand-in that can be told to fail one command. */

static int g_fail_cmd = -1;      /* the fcntl command to refuse, or -1 */
static int g_seen_fd  = -1;      /* the descriptor the helper worked on */

static int fake_fcntl(int fd, int cmd, ...) {
    va_list ap;
    va_start(ap, cmd);
    int arg = va_arg(ap, int);
    va_end(ap);
    g_seen_fd = fd;
    if (cmd == g_fail_cmd) { errno = EPERM; return -1; }
    return fcntl(fd, cmd, arg);
}

#define SLOTH_SOCK_COMPAT_FORCE_FCNTL 1
#define SLOTH_SOCK_COMPAT_FCNTL fake_fcntl
#include "sock_compat.h"

static void test_fallback_sets_both_flags(void) {
    g_fail_cmd = -1;
    int fd = sloth_stream_socket(AF_INET);
    ASSERT(fd >= 0);
    if (fd < 0) return;
    int fdfl = fcntl(fd, F_GETFD);
    int fl = fcntl(fd, F_GETFL, 0);
    ASSERT(fdfl >= 0 && (fdfl & FD_CLOEXEC));
    ASSERT(fl >= 0 && (fl & O_NONBLOCK));
    int type = 0;
    socklen_t tl = sizeof(type);
    ASSERT_EQ(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl), 0);
    ASSERT_EQ(type, SOCK_STREAM);
    close(fd);
}

/* Each of the three calls refused in turn: -1, the refusal's errno and
 * not close(2)'s, and the descriptor closed rather than handed back
 * half-configured or leaked. Seen red with the close() removed from
 * the helper: the descriptor is still open. */
static void test_fallback_failure_closes_and_keeps_errno(void) {
    static const int cmds[] = { F_GETFL, F_SETFL, F_SETFD };
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        g_fail_cmd = cmds[i];
        g_seen_fd = -1;
        errno = 0;
        ASSERT_EQ(sloth_stream_socket(AF_INET), -1);
        ASSERT_EQ(errno, EPERM);
        ASSERT(g_seen_fd >= 0);
        errno = 0;
        ASSERT_EQ(fcntl(g_seen_fd, F_GETFD), -1);
        ASSERT_EQ(errno, EBADF);
    }
    g_fail_cmd = -1;
}

static void test_a_refused_socket_is_minus_one(void) {
    g_fail_cmd = -1;
    g_seen_fd = -1;
    ASSERT_EQ(sloth_stream_socket(-1), -1);
    ASSERT(errno != 0);
    ASSERT_EQ(g_seen_fd, -1);          /* nothing to configure */
}

void run_sock_compat_tests(void) {
    TEST_SUITE("sock_compat: the fcntl fallback for a stream socket");
    RUN_TEST(test_fallback_sets_both_flags);
    RUN_TEST(test_fallback_failure_closes_and_keeps_errno);
    RUN_TEST(test_a_refused_socket_is_minus_one);
}
