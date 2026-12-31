#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "vdl2.h"
#include "sensor_health.h"
#include "stab.h"

/* Contract in src/vdl2.h. Pure except the table at the bottom, one
 * mutex-guarded struct the reader feeds and the main thread polls. */

/* ── JSON cursor ──────────────────────────────────────────────────
 * The same locale-free walk src/rtl433.c, src/adsb.c and src/gps.c use
 * (strtod honours LC_NUMERIC, and the TUI calls setlocale), kept
 * separate for the reason each of those files' own copy gives: neither
 * parser's limits are the other's. dumpvdl2's line is one object with
 * real nesting ("vdl2" -> "avlc" -> "src"/"dst"), unlike rtl_433's
 * flat one, so this cursor is walked by hand at each level rather than
 * shared. */

typedef struct { const char *p, *e; } jcur_t;

static void jws(jcur_t *c) {
    while (c->p < c->e && (*c->p == ' ' || *c->p == '\t' ||
                           *c->p == '\r' || *c->p == '\n'))
        c->p++;
}

/* A string into out (truncated; an escape kept as its second byte - the
 * same contract rtl433.c's copy documents). *full is 0 when it did not
 * fit. */
static int jstr(jcur_t *c, char *out, size_t outsz, int *full) {
    size_t k = 0;
    int fit = 1;
    if (c->p >= c->e || *c->p != '"') return -1;
    c->p++;
    while (c->p < c->e && *c->p != '"') {
        char ch = *c->p++;
        if (ch == '\\') {
            if (c->p >= c->e) return -1;
            ch = *c->p++;
        }
        if (out && k + 1 < outsz) out[k++] = ch;
        else fit = 0;
    }
    if (c->p >= c->e) return -1;
    c->p++;
    if (out && outsz) out[k] = '\0';
    if (full) *full = fit;
    return 0;
}

/* RFC 8259 number, locale-free. */
static int jnum(jcur_t *c, double *out) {
    const char *s = c->p;
    int neg = 0, digits = 0;
    double v = 0.0, scale = 1.0;
    if (c->p < c->e && *c->p == '-') { neg = 1; c->p++; }
    while (c->p < c->e && *c->p >= '0' && *c->p <= '9') {
        v = v * 10.0 + (*c->p++ - '0');
        digits++;
    }
    if (c->p < c->e && *c->p == '.') {
        c->p++;
        while (c->p < c->e && *c->p >= '0' && *c->p <= '9') {
            scale /= 10.0;
            v += (*c->p++ - '0') * scale;
            digits++;
        }
    }
    if (!digits || digits > 40) { c->p = s; return -1; }
    if (c->p < c->e && (*c->p == 'e' || *c->p == 'E')) {
        int eneg = 0, ex = 0, ed = 0;
        c->p++;
        if (c->p < c->e && (*c->p == '+' || *c->p == '-')) eneg = *c->p++ == '-';
        while (c->p < c->e && *c->p >= '0' && *c->p <= '9') {
            if (ex < 1000) ex = ex * 10 + (*c->p - '0');
            c->p++;
            ed++;
        }
        if (!ed) return -1;
        if (ex > 400) ex = 400;
        while (ex-- > 0) v = eneg ? v / 10.0 : v * 10.0;
    }
    *out = neg ? -v : v;
    return 0;
}

/* Skip one value; containers by depth, strings honoured. Used both for
 * an unrecognised key's value and for everything chained below "avlc"
 * (ACARS, CPDLC, X.25, XID) - #301 slice 1 does not parse any of it. */
static int jskip(jcur_t *c) {
    jws(c);
    if (c->p >= c->e) return -1;
    char ch = *c->p;
    if (ch == '"') return jstr(c, NULL, 0, NULL);
    if (ch == '{' || ch == '[') {
        int depth = 0;
        while (c->p < c->e) {
            ch = *c->p;
            if (ch == '"') { if (jstr(c, NULL, 0, NULL) != 0) return -1; continue; }
            if (ch == '{' || ch == '[') { if (++depth > 16) return -1; }
            else if (ch == '}' || ch == ']') {
                if (--depth == 0) { c->p++; return 0; }
            }
            c->p++;
        }
        return -1;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) { double d; return jnum(c, &d); }
    static const char *const lits[] = { "true", "false", "null" };
    for (size_t i = 0; i < 3; i++) {
        size_t l = strlen(lits[i]);
        if ((size_t)(c->e - c->p) >= l && memcmp(c->p, lits[i], l) == 0) {
            c->p += l;
            return 0;
        }
    }
    return -1;
}

/* ── Field validation ──────────────────────────────────────────── */

static int finite_in(double d, double lo, double hi) {
    return isfinite(d) && d >= lo && d <= hi;
}

/* Printable ASCII only, and nothing a JSON writer would have had to
 * escape - the CWE-150 lesson of #77, as rtl433.c's copy cites. 1 when
 * `s` is wholly printable and at most `max` bytes. */
static int clean_str(const char *s, size_t max) {
    size_t n = 0;
    for (; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (n >= max) return 0;
        if (c < 0x20 || c > 0x7e || c == '"' || c == '\\') return 0;
    }
    return n > 0;
}

static void put(char *dst, size_t dstsz, const char *v) {
    size_t l = strlen(v);
    if (l >= dstsz) l = dstsz - 1;
    memcpy(dst, v, l);
    dst[l] = '\0';
}

/* The 6 uppercase hex digits dumpvdl2's avlc_addr_format_as_json()
 * writes for "addr". Tolerant of nothing else: a lower-case or
 * short/long address is not this decoder's documented format. */
static int addr_ok(const char *s) {
    size_t n = strlen(s);
    if (n != VDL2_ADDR_LEN) return 0;
    for (size_t i = 0; i < n; i++) {
        char ch = s[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F'))) return 0;
    }
    return 1;
}

/* Keys recognised and deliberately not stored (src/vdl2.h): present on
 * (almost) every line, so counting them as unknown would bury the
 * signal other_keys exists to carry. */
static int skipped_vdl2_key(const char *k) {
    return !strcmp(k, "app") || !strcmp(k, "station") ||
           !strcmp(k, "t") || !strcmp(k, "hdr_bits_fixed");
}

static int skipped_avlc_key(const char *k) {
    return !strcmp(k, "pf") || !strcmp(k, "rseq") ||
           !strcmp(k, "sseq") || !strcmp(k, "poll");
}

#define VDL2_KEY_MAX 24   /* a longer key is on no list anyway */
#define VDL2_VAL_MAX 40   /* a longer string value fits no field here */

static int reject(int *why, int code) {
    if (why) *why = code;
    return -1;
}

/* ── avlc.src / avlc.dst ───────────────────────────────────────── *
 * Cursor on entry: positioned at the object's opening '{'. `allow_status`
 * is true for "src" only - dumpvdl2 writes "status" there alone; met on
 * "dst" it is treated as any other unexpected key. */
static int parse_addr_obj(jcur_t *c, vdl2_addr_t *out, int allow_status,
                          uint8_t *has_status, char *status, size_t statussz,
                          uint16_t *other_keys, uint16_t *bad_values) {
    c->p++;                      /* '{' */
    jws(c);
    if (c->p < c->e && *c->p == '}') { c->p++; return 0; }
    for (;;) {
        char key[VDL2_KEY_MAX];
        int full;
        jws(c);
        if (jstr(c, key, sizeof(key), &full) != 0) return -1;
        if (!full) key[0] = '\0';
        jws(c);
        if (c->p >= c->e || *c->p != ':') return -1;
        c->p++;
        jws(c);
        if (c->p >= c->e) return -1;
        int known = 1;
        if (*c->p == '"') {
            char v[VDL2_VAL_MAX];
            if (jstr(c, v, sizeof(v), &full) != 0) return -1;
            if (!full) v[0] = '\0';
            if (!strcmp(key, "addr")) {
                if (addr_ok(v)) put(out->addr, sizeof(out->addr), v);
                else (*bad_values)++;
            } else if (!strcmp(key, "type")) {
                if (clean_str(v, VDL2_TYPE_MAX)) put(out->type, sizeof(out->type), v);
                else (*bad_values)++;
            } else if (!strcmp(key, "status") && allow_status) {
                if (clean_str(v, VDL2_STATUS_MAX)) {
                    put(status, statussz, v);
                    *has_status = 1;
                } else (*bad_values)++;
            } else {
                known = 0;
            }
        } else {
            if (jskip(c) != 0) return -1;
            known = 0;
        }
        if (!known && *other_keys < 0xffffu) (*other_keys)++;
        jws(c);
        if (c->p >= c->e) return -1;
        if (*c->p == ',') { c->p++; continue; }
        if (*c->p == '}') { c->p++; break; }
        return -1;
    }
    return 0;
}

/* ── vdl2.avlc ─────────────────────────────────────────────────── *
 * Cursor on entry: positioned at the object's opening '{'. Anything
 * nested below this object that is not one of the fields below - a
 * chained ACARS/CPDLC/X.25/XID node for an I frame - falls to the
 * generic unknown-value branch and is stepped over by jskip(), never
 * parsed (src/vdl2.h). */
static int parse_avlc_obj(jcur_t *c, vdl2_msg_t *out, int *have_src_addr,
                          int *have_dst_addr) {
    c->p++;                      /* '{' */
    jws(c);
    if (c->p < c->e && *c->p == '}') { c->p++; return 0; }
    for (;;) {
        char key[VDL2_KEY_MAX];
        int full;
        jws(c);
        if (jstr(c, key, sizeof(key), &full) != 0) return -1;
        if (!full) key[0] = '\0';
        jws(c);
        if (c->p >= c->e || *c->p != ':') return -1;
        c->p++;
        jws(c);
        if (c->p >= c->e) return -1;
        if (!strcmp(key, "src")) {
            if (c->p >= c->e || *c->p != '{') return -1;
            if (parse_addr_obj(c, &out->src, 1, &out->has_status, out->status,
                               sizeof(out->status), &out->other_keys,
                               &out->bad_values) != 0) return -1;
            if (out->src.addr[0]) *have_src_addr = 1;
        } else if (!strcmp(key, "dst")) {
            if (c->p >= c->e || *c->p != '{') return -1;
            uint8_t dummy_has = 0; char dummy_status[VDL2_STATUS_MAX + 1];
            if (parse_addr_obj(c, &out->dst, 0, &dummy_has, dummy_status,
                               sizeof(dummy_status), &out->other_keys,
                               &out->bad_values) != 0) return -1;
            if (out->dst.addr[0]) *have_dst_addr = 1;
        } else if (*c->p == '"') {
            char v[VDL2_VAL_MAX];
            if (jstr(c, v, sizeof(v), &full) != 0) return -1;
            if (!full) v[0] = '\0';
            if (!strcmp(key, "cr")) {
                if (clean_str(v, VDL2_CR_MAX)) {
                    put(out->cr, sizeof(out->cr), v);
                    out->has_cr = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "frame_type")) {
                if (strlen(v) == 1 && (v[0] == 'S' || v[0] == 'U' || v[0] == 'I')) {
                    out->frame_type = v[0];
                    out->has_frame_type = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "cmd")) {
                if (clean_str(v, VDL2_CMD_MAX)) {
                    put(out->cmd, sizeof(out->cmd), v);
                    out->has_cmd = 1;
                } else out->bad_values++;
            } else if (!skipped_avlc_key(key)) {
                if (out->other_keys < 0xffffu) out->other_keys++;
            }
        } else {
            /* null, a boolean, a number (pf/rseq/sseq/poll) or a nested
             * chained protocol node: stepped over by depth. */
            if (jskip(c) != 0) return -1;
            if (!skipped_avlc_key(key) && out->other_keys < 0xffffu)
                out->other_keys++;
        }
        jws(c);
        if (c->p >= c->e) return -1;
        if (*c->p == ',') { c->p++; continue; }
        if (*c->p == '}') { c->p++; break; }
        return -1;
    }
    return 0;
}

/* ── the "vdl2" object ─────────────────────────────────────────── *
 * Cursor on entry: positioned at the object's opening '{'. */
static int parse_vdl2_obj(jcur_t *c, vdl2_msg_t *out, int *have_src_addr,
                          int *have_dst_addr) {
    c->p++;                      /* '{' */
    jws(c);
    if (c->p < c->e && *c->p == '}') { c->p++; return 0; }
    for (;;) {
        char key[VDL2_KEY_MAX];
        int full;
        jws(c);
        if (jstr(c, key, sizeof(key), &full) != 0) return -1;
        if (!full) key[0] = '\0';
        jws(c);
        if (c->p >= c->e || *c->p != ':') return -1;
        c->p++;
        jws(c);
        if (c->p >= c->e) return -1;
        int known = 1;
        if (!strcmp(key, "avlc")) {
            if (c->p >= c->e || *c->p != '{') return -1;
            if (parse_avlc_obj(c, out, have_src_addr, have_dst_addr) != 0)
                return -1;
        } else if (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')) {
            double d;
            if (jnum(c, &d) != 0) return -1;
            if (!strcmp(key, "freq")) {
                /* Hz. A wide sanity bound over the VHF airband, not the
                 * VDL2 channel plan specifically (136.650-136.975 MHz). */
                if (finite_in(d, 1.0e8, 2.0e8)) {
                    out->freq_hz = (int64_t)d;
                    out->has_freq = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "burst_len_octets")) {
                if (finite_in(d, 0, 65535) && d == floor(d)) {
                    out->burst_len_octets = (int64_t)d;
                    out->has_burst_len = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "octets_corrected_by_fec")) {
                if (finite_in(d, 0, 65535) && d == floor(d)) {
                    out->fec_octets = (int64_t)d;
                    out->has_fec = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "idx")) {
                if (finite_in(d, 0, 2147483647.0) && d == floor(d)) {
                    out->idx = (int64_t)d;
                    out->has_idx = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "sig_level")) {
                if (finite_in(d, -150, 20)) {
                    out->sig_level_dbfs = d;
                    out->has_sig = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "noise_level")) {
                if (finite_in(d, -150, 20)) {
                    out->noise_level_dbfs = d;
                    out->has_noise = 1;
                } else out->bad_values++;
            } else if (!strcmp(key, "freq_skew")) {
                if (finite_in(d, -10000, 10000)) {
                    out->freq_skew_ppm = d;
                    out->has_skew = 1;
                } else out->bad_values++;
            } else if (!skipped_vdl2_key(key)) {
                known = 0;
            }
        } else {
            /* "app" (object), "station" (string) or "t" (object), or an
             * unrecognised value of any shape: stepped over by depth. */
            if (jskip(c) != 0) return -1;
            if (!skipped_vdl2_key(key)) known = 0;
        }
        if (!known && out->other_keys < 0xffffu) out->other_keys++;
        jws(c);
        if (c->p >= c->e) return -1;
        if (*c->p == ',') { c->p++; continue; }
        if (*c->p == '}') { c->p++; break; }
        return -1;
    }
    return 0;
}

/* ── One line ──────────────────────────────────────────────────── */

int vdl2_line_parse(const char *line, size_t n, vdl2_msg_t *out, int *why) {
    if (!line || !out) return reject(why, VDL2_REJ_MALFORMED);
    memset(out, 0, sizeof(*out));
    if (n && line[n - 1] == '\r') n--;
    size_t b = 0;
    while (b < n && (line[b] == ' ' || line[b] == '\t' || line[b] == '\r')) b++;
    if (b == n) return 0;                            /* blank */
    if (n > VDL2_MAX_LINE) return reject(why, VDL2_REJ_OVERSIZE);

    jcur_t c = { line, line + n };
    jws(&c);
    if (c.p >= c.e || *c.p != '{') return reject(why, VDL2_REJ_NOT_OBJECT);
    c.p++;
    jws(&c);
    int have_vdl2 = 0, have_src_addr = 0, have_dst_addr = 0;
    if (c.p < c.e && *c.p == '}') { c.p++; goto done; }
    for (;;) {
        char key[VDL2_KEY_MAX];
        int full;
        jws(&c);
        if (jstr(&c, key, sizeof(key), &full) != 0)
            return reject(why, VDL2_REJ_MALFORMED);
        if (!full) key[0] = '\0';
        jws(&c);
        if (c.p >= c.e || *c.p != ':') return reject(why, VDL2_REJ_MALFORMED);
        c.p++;
        jws(&c);
        if (c.p >= c.e) return reject(why, VDL2_REJ_MALFORMED);
        if (!strcmp(key, "vdl2")) {
            if (c.p >= c.e || *c.p != '{') return reject(why, VDL2_REJ_MALFORMED);
            if (parse_vdl2_obj(&c, out, &have_src_addr, &have_dst_addr) != 0)
                return reject(why, VDL2_REJ_MALFORMED);
            have_vdl2 = 1;
        } else {
            if (jskip(&c) != 0) return reject(why, VDL2_REJ_MALFORMED);
            if (out->other_keys < 0xffffu) out->other_keys++;
        }
        jws(&c);
        if (c.p >= c.e) return reject(why, VDL2_REJ_MALFORMED);
        if (*c.p == ',') { c.p++; continue; }
        if (*c.p == '}') { c.p++; break; }
        return reject(why, VDL2_REJ_MALFORMED);
    }
done:
    jws(&c);
    /* Trailing bytes after the object: not one object per line. */
    if (c.p != c.e) return reject(why, VDL2_REJ_NOT_OBJECT);
    if (!have_vdl2) return reject(why, VDL2_REJ_NO_VDL2_KEY);
    if (!have_src_addr || !have_dst_addr) return reject(why, VDL2_REJ_NO_ADDR);
    return 1;
}

const char *vdl2_reject_name(int why) {
    switch (why) {
    case VDL2_REJ_OVERSIZE:    return "oversize";
    case VDL2_REJ_NOT_OBJECT:  return "not_object";
    case VDL2_REJ_MALFORMED:   return "malformed";
    case VDL2_REJ_NO_VDL2_KEY: return "no_vdl2_key";
    case VDL2_REJ_NO_ADDR:     return "no_addr";
    default:                   return "";
    }
}

int vdl2_spec_parse(const char *spec, char *path, size_t pathsz,
                    char *err, size_t errsz) {
    if (!spec || !spec[0]) {
        if (err) snprintf(err, errsz, "want an absolute path or file:///path");
        return -1;
    }
    const char *p = spec;
    if (!strncmp(p, "file://", 7)) {
        p += 7;
        if (p[0] != '/') {
            if (err) snprintf(err, errsz,
                              "file://HOST/ is refused - give file:///path");
            return -1;
        }
    } else if (strstr(spec, "://")) {
        if (err) snprintf(err, errsz, "unsupported scheme in %s", spec);
        return -1;
    } else if (p[0] != '/') {
        if (err) snprintf(err, errsz, "relative path %s refused - give an "
                          "absolute path", spec);
        return -1;
    }
    size_t n = strlen(p);
    if (n >= pathsz) {
        if (err) snprintf(err, errsz, "path too long");
        return -1;
    }
    memcpy(path, p, n + 1);
    return 0;
}

/* ── The table ─────────────────────────────────────────────────── */

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct { const char *addr; } vdl2_key_t;

static int sta_key_eq(const void *row, const void *key) {
    const vdl2_station_t *s = (const vdl2_station_t *)row;
    const vdl2_key_t     *k = (const vdl2_key_t *)key;
    return strcmp(s->addr, k->addr) == 0;
}

/* STAB_OLDEST: an AVLC address is whatever is on the air, so a spray of
 * invented ones churns the table and is tallied, and can never make
 * sloth allocate or go deaf to a new station for the rest of the run
 * (the same reason src/rtl433.c's device table uses it). */
STAB_DECL(g_stas, vdl2_station_t, VDL2_MAX_STATIONS, last_seen,
          STAB_OLDEST, SH_EVICT_VDL2, NULL, sta_key_eq);

static struct {
    int      configured;
    char     label[48];
    char     err[96];
    int      missing;
    int      ever_read;
    time_t   last_read, last_msg;
    uint64_t bytes, lines, msgs, bad, bad_values, other_keys, evicted;
    uint64_t rej[VDL2_REJ_COUNT];
    uint64_t truncations, rotations, read_errors;
} g;

/* The poll's copy, which the sloth_state_t pointer names. Main thread
 * only. */
static vdl2_station_t g_snap[VDL2_MAX_STATIONS];

void vdl2_set_source(const char *label) {
    pthread_mutex_lock(&g_mu);
    g.configured = 1;
    snprintf(g.label, sizeof(g.label), "%s", label ? label : "");
    pthread_mutex_unlock(&g_mu);
}

/* Caller holds g_mu. Sticky: type/status are replaced only by a line
 * that carries one. `as_src` says which side of the frame this address
 * was. */
static void merge_one(vdl2_station_t *s, const vdl2_addr_t *a, time_t wall,
                      int as_src, uint8_t has_status, const char *status,
                      const vdl2_msg_t *m) {
    s->msgs++;
    s->last_seen = wall;
    if (as_src) s->as_src++; else s->as_dst++;
    s->other_keys += m->other_keys;
    if (a->type[0]) put(s->type, sizeof(s->type), a->type);
    if (as_src && has_status) {
        put(s->status, sizeof(s->status), status);
        s->has_status = 1;
    }
    if (m->has_freq)   { s->freq_hz = m->freq_hz;             s->has_freq = 1; }
    if (m->has_sig)    { s->sig_level_dbfs = m->sig_level_dbfs; s->has_sig = 1; }
    if (m->has_noise)  { s->noise_level_dbfs = m->noise_level_dbfs; s->has_noise = 1; }
}

static void feed_addr(const vdl2_addr_t *a, time_t wall, int as_src,
                      uint8_t has_status, const char *status,
                      const vdl2_msg_t *m) {
    if (!a->addr[0]) return;
    vdl2_key_t k = { a->addr };
    int created;
    int was = stab_count(&g_stas);
    vdl2_station_t *s = stab_get(&g_stas, &k, wall, &created);
    if (!s) return;
    if (created) {
        /* The table was already full, so this row displaced one:
         * stab_get() has tallied it under SH_EVICT_VDL2 and the count
         * did not grow. Mirrored here for sensor_health, which reports
         * per source, not per process. */
        if (was == VDL2_MAX_STATIONS) g.evicted++;
        put(s->addr, sizeof(s->addr), a->addr);
        s->first_seen = wall;
    }
    merge_one(s, a, wall, as_src, has_status, status, m);
}

void vdl2_feed_msg(const vdl2_msg_t *m, time_t wall) {
    if (!m || !m->src.addr[0] || !m->dst.addr[0]) return;
    pthread_mutex_lock(&g_mu);
    g.msgs++;
    g.bad_values += m->bad_values;
    g.other_keys += m->other_keys;
    if (wall > g.last_msg) g.last_msg = wall;
    feed_addr(&m->src, wall, 1, m->has_status, m->status, m);
    feed_addr(&m->dst, wall, 0, 0, NULL, m);
    pthread_mutex_unlock(&g_mu);
}

int vdl2_feed_line(const char *line, size_t n, time_t wall) {
    vdl2_msg_t m;
    int why = VDL2_REJ_MALFORMED;
    int r = vdl2_line_parse(line, n, &m, &why);
    size_t b = 0;
    while (b < n && (line[b] == ' ' || line[b] == '\t' || line[b] == '\r')) b++;
    pthread_mutex_lock(&g_mu);
    if (b < n) g.lines++;
    if (r < 0) {
        g.bad++;
        if (why >= 0 && why < VDL2_REJ_COUNT) g.rej[why]++;
        /* A refused line's own tallies still count: the operator wants
         * to know the decoder is writing fields sloth does not keep
         * whether or not that line could be keyed. */
        g.bad_values += m.bad_values;
        g.other_keys += m.other_keys;
    }
    pthread_mutex_unlock(&g_mu);
    if (r == 1) vdl2_feed_msg(&m, wall);
    return r;
}

void vdl2_note_read(time_t wall, uint64_t bytes, int rotated, int truncated) {
    pthread_mutex_lock(&g_mu);
    g.ever_read = 1;
    g.missing = 0;
    g.err[0] = '\0';
    g.last_read = wall;
    g.bytes += bytes;
    if (rotated) g.rotations++;
    if (truncated) g.truncations++;
    pthread_mutex_unlock(&g_mu);
}

void vdl2_note_missing(void) {
    pthread_mutex_lock(&g_mu);
    g.missing = 1;
    g.err[0] = '\0';
    pthread_mutex_unlock(&g_mu);
}

void vdl2_note_read_error(const char *err) {
    pthread_mutex_lock(&g_mu);
    g.read_errors++;
    g.missing = 0;
    snprintf(g.err, sizeof(g.err), "%s", err ? err : "error");
    pthread_mutex_unlock(&g_mu);
}

void vdl2_note_bad_line(void) {
    pthread_mutex_lock(&g_mu);
    g.lines++;
    g.bad++;
    g.rej[VDL2_REJ_OVERSIZE]++;
    pthread_mutex_unlock(&g_mu);
}

void vdl2_health_poll(sloth_state_t *s, time_t wall) {
    if (!s) return;
    (void)wall;
    vdl2_health_t *h = &s->vdl2;
    memset(h, 0, sizeof(*h));
    int n;
    pthread_mutex_lock(&g_mu);
    h->configured = g.configured;
    h->missing = g.missing;
    snprintf(h->src, sizeof(h->src), "%s", g.label);
    snprintf(h->err, sizeof(h->err), "%s", g.err);
    h->last_read = g.last_read;
    h->last_msg = g.last_msg;
    h->bytes = g.bytes;
    h->lines = g.lines;
    h->msgs = g.msgs;
    h->bad_lines = g.bad;
    for (int i = 0; i < VDL2_REJ_COUNT; i++) h->rej[i] = g.rej[i];
    h->bad_values = g.bad_values;
    h->other_keys = g.other_keys;
    h->evicted = g.evicted;
    h->truncations = g.truncations;
    h->rotations = g.rotations;
    h->read_errors = g.read_errors;
    if (!g.configured)                 h->state = VDL2_NONE;
    else if (g.err[0])                 h->state = VDL2_ERROR;
    else if (!g.ever_read || g.missing) h->state = VDL2_WAITING;
    else                                h->state = VDL2_LIVE;
    n = stab_snapshot(&g_stas, g_snap, VDL2_MAX_STATIONS);
    pthread_mutex_unlock(&g_mu);
    h->stations = n;
    s->vdl2_rows = g_snap;
    s->vdl2_count = n;
}

void vdl2_reset(void) {
    pthread_mutex_lock(&g_mu);
    memset(&g, 0, sizeof(g));
    stab_clear(&g_stas);
    pthread_mutex_unlock(&g_mu);
}

const char *vdl2_state_name(int state) {
    switch (state) {
    case VDL2_WAITING: return "waiting";
    case VDL2_LIVE:    return "live";
    case VDL2_ERROR:   return "error";
    default:           return "none";
    }
}
