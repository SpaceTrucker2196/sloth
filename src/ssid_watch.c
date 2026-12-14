#include "ssid_watch.h"

#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static ssidpat_list_t g_watch;

const ssidpat_list_t *ssid_watch_list(void) { return &g_watch; }

void ssid_watch_set(const ssidpat_list_t *l) {
    if (l) g_watch = *l;
    else memset(&g_watch, 0, sizeof(g_watch));
}

const char *ssid_watch_strerror(ssidwatch_err_t e, ssidpat_err_t pe) {
    switch (e) {
    case SSIDWATCH_OK:     return "ok";
    case SSIDWATCH_EOPEN:  return "cannot open it as a regular file";
    case SSIDWATCH_EOWNER: return "its owner is neither root nor this user";
    case SSIDWATCH_EMODE:  return "its group or other permission bits are set (chmod 600)";
    case SSIDWATCH_ELONG:  return "the line is too long";
    case SSIDWATCH_EPATTERN:
        switch (pe) {
        case SSIDPAT_ELEN:   return "the pattern or the label is too long";
        case SSIDPAT_ETEXT:  return "not UTF-8, or a control character";
        case SSIDPAT_EFIXED: return "fewer than two fixed characters";
        case SSIDPAT_ENEVER: return "longer than any SSID";
        case SSIDPAT_EDUP:   return "the pattern is in the list already";
        case SSIDPAT_EFULL:  return "too many patterns";
        default:             return "the pattern is refused";
        }
    }
    return "refused";
}

/* One line, without its newline, into the list. */
static ssidpat_err_t add_line(ssidpat_list_t *l, char *s) {
    char *tab = strchr(s, '\t');
    if (tab) *tab++ = '\0';
    return ssidpat_add(l, s, tab);
}

ssidwatch_err_t ssid_watch_load(const char *path, int *line,
                                ssidpat_err_t *err) {
    ssidpat_list_t l;
    struct stat st;
    char buf[SSIDWATCH_LINE_MAX + 1];
    size_t have = 0;
    int lineno = 0, fd, eof = 0;
    ssidwatch_err_t rc = SSIDWATCH_OK;
    ssidpat_err_t pe = SSIDPAT_OK;

    memset(&l, 0, sizeof(l));
    memset(&g_watch, 0, sizeof(g_watch));
    /* Nothing reads it before read() fills it (have is 0); cppcheck
     * 2.13 does not follow that and calls the first memchr() a read of
     * an uninitialised buffer. */
    memset(buf, 0, sizeof(buf));
    if (line) *line = 0;
    if (err) *err = SSIDPAT_OK;
    if (!path) return SSIDWATCH_EOPEN;

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return SSIDWATCH_EOPEN;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) rc = SSIDWATCH_EOPEN;
    else if (st.st_uid != 0 && st.st_uid != geteuid()) rc = SSIDWATCH_EOWNER;
    else if (st.st_mode & (S_IRWXG | S_IRWXO)) rc = SSIDWATCH_EMODE;

    while (rc == SSIDWATCH_OK && !(eof && have == 0)) {
        char *nl = memchr(buf, '\n', have);
        size_t used;
        if (!nl && !eof && have < SSIDWATCH_LINE_MAX) {
            ssize_t r = read(fd, buf + have, SSIDWATCH_LINE_MAX - have);
            if (r < 0) { rc = SSIDWATCH_EOPEN; break; }
            if (r == 0) eof = 1;
            have += (size_t)r;
            continue;
        }
        lineno++;
        if (!nl && !eof) { rc = SSIDWATCH_ELONG; break; }
        used = nl ? (size_t)(nl - buf) : have;
        /* A NUL inside a line would end the pattern early, unseen. */
        if (memchr(buf, '\0', used)) {
            rc = SSIDWATCH_EPATTERN; pe = SSIDPAT_ETEXT; break;
        }
        buf[used] = '\0';
        if (used > 0 && buf[used - 1] == '\r') buf[used - 1] = '\0';
        if (buf[0] && buf[0] != '#') {
            pe = add_line(&l, buf);
            if (pe != SSIDPAT_OK) { rc = SSIDWATCH_EPATTERN; break; }
        }
        if (nl) used++;
        memmove(buf, buf + used, have - used);
        have -= used;
    }
    close(fd);

    if (rc != SSIDWATCH_OK) {
        if (line) *line = (rc == SSIDWATCH_ELONG || rc == SSIDWATCH_EPATTERN) ? lineno : 0;
        if (err) *err = pe;
        return rc;
    }
    g_watch = l;
    return SSIDWATCH_OK;
}
