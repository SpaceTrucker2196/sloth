#ifndef SLOTH_SOCK_COMPAT_H
#define SLOTH_SOCK_COMPAT_H

/* A non-blocking, close-on-exec stream socket. Linux and the BSDs take
 * both as socket(2) type flags; Darwin has neither flag, so there the
 * two are set with fcntl(2) straight after the call. */

#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

static inline int sloth_stream_socket(int fam) {
#if defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    return socket(fam, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#else
    int fd = socket(fam, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
#endif
}

#endif
