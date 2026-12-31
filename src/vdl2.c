#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "vdl2.h"
#include "sensor_health.h"
#include "stab.h"

/* Contract in vdl2.h. Pure except the table at the bottom, one
 * mutex-guarded struct the reader feeds and the main thread polls. */

/* ── JSON cursor ──────────────────────────────────────────────────
 * The locale-free walk src/rtl433.c uses, kept separate for the reason
 * its comment gives: neither parser's limits are the other's. This one
 * reads a line sixty-four times as long, three objects deep before
 * anything is skipped, and its skip checks that brackets pair. */

typedef struct { const char *p, *e; } jcur_t;

static void jws(jcur_t *c) {
    while (c->p < c->e && (*c->p == ' ' || *c->p == '\t' ||
                           *c->p == '\r' || *c->p == '\n'))
        c->p++;
}

/* A string into out (truncated; an escape kept as its second byte).
 * la_json_escapechars() writes \uNNNN for a control byte, which this
 * leaves as the text "uNNNN": every string kept here is then matched
 * against a fixed list or read as hex digits, and that text is on no
 * list. *full is 0 when the string did not fit. */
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

/* `nan`, `-nan`, `inf`, `-inf`: what "%f" prints for a value that is
 * not finite (libacars json.c, la_json_append_double()). Not JSON, and
 * the writer can produce it, so it is stepped over where a number may
 * stand instead of costing the whole line. 0 consumed, -1 not one. */
static int jnonfinite(jcur_t *c) {
    const char *p = c->p;
    if (p < c->e && *p == '-') p++;
    if (c->e - p >= 3 && (memcmp(p, "nan", 3) == 0 || memcmp(p, "inf", 3) == 0)) {
        c->p = p + 3;
        return 0;
    }
    return -1;
}

/* A number where one of this parser's values stands: 1 with *d, 0 a
 * non-finite word (consumed; a bad value), -1 neither. */
static int jvalue_num(jcur_t *c, double *d) {
    if (jnonfinite(c) == 0) return 0;
    if (c->p < c->e && (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')))
        return jnum(c, d) == 0 ? 1 : -1;
    return -1;
}

/* Skip one value. Containers iteratively, never by recursion: the
 * payload is a tree as deep as whoever built the frame cared to make
 * it. `kinds` is the stack of open brackets, one bit each, so a `{`
 * closed by `]` is a fault, and VDL2_MAX_DEPTH is its width. Strings
 * are honoured (a brace inside one is text). Nothing inside is read,
 * named or copied. */
static int jskip(jcur_t *c) {
    jws(c);
    if (c->p >= c->e) return -1;
    char ch = *c->p;
    if (ch == '"') return jstr(c, NULL, 0, NULL);
    if (ch == '{' || ch == '[') {
        uint64_t kinds = 0;
        int depth = 0;
        while (c->p < c->e) {
            ch = *c->p;
            if (ch == '"') { if (jstr(c, NULL, 0, NULL) != 0) return -1; continue; }
            if (ch == '{' || ch == '[') {
                if (depth >= VDL2_MAX_DEPTH) return -1;
                kinds = (kinds << 1) | (uint64_t)(ch == '{');
                depth++;
            } else if (ch == '}' || ch == ']') {
                if ((kinds & 1u) != (uint64_t)(ch == '}')) return -1;
                kinds >>= 1;
                if (--depth == 0) { c->p++; return 0; }
            }
            c->p++;
        }
        return -1;
    }
    if (jnonfinite(c) == 0) return 0;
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

/* ── Object walking ────────────────────────────────────────────── */

#define VDL2_KEY_MAX 32   /* "octets_corrected_by_fec" is 23 */
#define VDL2_VAL_MAX 24   /* "Receive not Ready" is 17 */

/* At a `{`: 0 members follow, 1 it was empty (closed), -1 not an object. */
static int obj_open(jcur_t *c) {
    if (c->p >= c->e || *c->p != '{') return -1;
    c->p++;
    jws(c);
    if (c->p < c->e && *c->p == '}') { c->p++; return 1; }
    return 0;
}

/* A member's key and its colon; the cursor is left on the value. A key
 * that does not fit is "" - on no list. */
static int obj_key(jcur_t *c, char *key, size_t keysz) {
    int full;
    jws(c);
    if (jstr(c, key, keysz, &full) != 0) return -1;
    if (!full) key[0] = '\0';
    jws(c);
    if (c->p >= c->e || *c->p != ':') return -1;
    c->p++;
    jws(c);
    return c->p < c->e ? 0 : -1;
}

/* After a value: 0 another member, 1 the object closed, -1 a fault. */
static int obj_next(jcur_t *c) {
    jws(c);
    if (c->p >= c->e) return -1;
    if (*c->p == ',') { c->p++; return 0; }
    if (*c->p == '}') { c->p++; return 1; }
    return -1;
}

static int is_container(const jcur_t *c) {
    return c->p < c->e && (*c->p == '{' || *c->p == '[');
}

static void inc16(uint16_t *v) { if (*v < 0xffffu) (*v)++; }

/* ── The fixed lists (dumpvdl2 src/avlc.c; vdl2.h cites each) ──── */

/* avlc_addr_format_as_json(): sprintf "%06X". Exactly six digits,
 * upper case; anything else was not written by that line. */
static int hex24(const char *s, uint32_t *out) {
    uint32_t v = 0;
    int i = 0;
    for (; s[i]; i++) {
        char ch = s[i];
        if (i >= 6) return 0;
        if (ch >= '0' && ch <= '9')      v = v * 16u + (uint32_t)(ch - '0');
        else if (ch >= 'A' && ch <= 'F') v = v * 16u + (uint32_t)(ch - 'A' + 10);
        else return 0;
    }
    if (i != 6) return 0;
    *out = v;
    return 1;
}

static int word(const char *v, const char *const *list, int n) {
    for (int i = 0; i < n; i++)
        if (strcmp(v, list[i]) == 0) return i + 1;
    return 0;
}

static int addr_type_of(const char *v) {      /* addrtype_descr[] */
    static const char *const l[] = {
        "Aircraft", "Ground station", "All stations", "reserved" };
    return word(v, l, 4);                     /* vdl2_addr_type_t order */
}

static int status_of(const char *v) {         /* status_ag_descr[] */
    static const char *const l[] = { "Airborne", "On ground" };
    return word(v, l, 2);
}

static int cr_of(const char *v) {             /* status_cr_descr[] */
    static const char *const l[] = { "Command", "Response" };
    return word(v, l, 2);
}

static int frame_of(const char *v) {          /* la_json_append_char() */
    static const char *const l[] = { "I", "S", "U" };
    return word(v, l, 3);
}

static int lower_hex(char ch) {
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
}

static int cmd_of(const char *v) {            /* S_cmd[], U_cmd[] */
    static const char *const l[] = {
        "Receive Ready", "Receive not Ready", "Reject", "Selective Reject",
        "UI", "DM", "DISC", "UA", "FRMR", "XID", "TEST" };
    int k = word(v, l, 11);                   /* vdl2_cmd_t order */
    if (k) return k;
    /* U_cmd[]'s unnamed slots: "(0x" two lower-case hex digits ")". */
    if (strlen(v) == 6 && memcmp(v, "(0x", 3) == 0 && lower_hex(v[3]) &&
        lower_hex(v[4]) && v[5] == ')')
        return VDL2_CMD_U_OTHER;
    return 0;
}

/* addrinfo_format_as_json()'s members: a registration, an operator, an
 * owner, an airport. Recognised so they are not counted as unknown, and
 * for no other reason: there is no field they could go to. */
static int addrinfo_key(const char *k) {
    static const char *const l[] = {
        "regnr", "typecode", "opercode", "manuf", "model", "owner",
        "airport_code", "location", "details" };
    return word(k, l, 9) != 0;
}

static int whole_in(double d, double lo, double hi) {
    return isfinite(d) && d == floor(d) && d >= lo && d <= hi;
}

static int finite_in(double d, double lo, double hi) {
    return isfinite(d) && d >= lo && d <= hi;
}

/* ── One line: four fixed levels ───────────────────────────────── */

typedef struct {
    vdl2_msg_t *m;
    int have_vdl2, have_avlc, have_src;
} pctx_t;

/* `src` or `dst`. The cursor is on its `{`. */
static int parse_addr(jcur_t *c, pctx_t *x, int is_src) {
    vdl2_msg_t *m = x->m;
    uint32_t addr = 0;
    int have_addr = 0, type = 0, status = 0;
    int r = obj_open(c);
    if (r < 0) return -1;
    while (r == 0) {
        char key[VDL2_KEY_MAX];
        if (obj_key(c, key, sizeof(key)) != 0) return -1;
        const int k_addr = !strcmp(key, "addr"), k_type = !strcmp(key, "type");
        const int k_status = is_src && !strcmp(key, "status");
        if (*c->p == '"') {
            char v[VDL2_VAL_MAX];
            int full;
            if (jstr(c, v, sizeof(v), &full) != 0) return -1;
            if (!full) v[0] = '\0';
            if (k_addr) {
                have_addr = hex24(v, &addr);
                if (!have_addr) inc16(&m->bad_values);
            } else if (k_type) {
                type = addr_type_of(v);
                if (!type) inc16(&m->bad_values);
            } else if (k_status) {
                status = status_of(v);
                if (!status) inc16(&m->bad_values);
            } else if (!addrinfo_key(key)) {
                inc16(&m->other_keys);
            }
        } else {
            if (jskip(c) != 0) return -1;
            if (k_addr)        { have_addr = 0; inc16(&m->bad_values); }
            else if (k_type)   { type = 0;      inc16(&m->bad_values); }
            else if (k_status) { status = 0;    inc16(&m->bad_values); }
            else if (!addrinfo_key(key)) inc16(&m->other_keys);
        }
        r = obj_next(c);
        if (r < 0) return -1;
    }
    if (is_src) {
        /* The key is both halves: an address with no type names no
         * station. */
        x->have_src = have_addr && type;
        m->src_addr = x->have_src ? addr : 0;
        m->src_type = x->have_src ? (uint8_t)type : 0;
        m->src_status = (uint8_t)status;
    } else {
        m->has_dst = have_addr && type;
        m->dst_addr = m->has_dst ? addr : 0;
        m->dst_type = m->has_dst ? (uint8_t)type : 0;
    }
    return 0;
}

/* Members of `avlc` that are read and deliberately not kept. */
static int avlc_skipped_key(const char *k) {
    return !strcmp(k, "pf") || !strcmp(k, "poll") || !strcmp(k, "rseq") ||
           !strcmp(k, "sseq");
}

static int parse_avlc(jcur_t *c, pctx_t *x) {
    vdl2_msg_t *m = x->m;
    int r = obj_open(c);
    if (r < 0) return -1;
    while (r == 0) {
        char key[VDL2_KEY_MAX];
        if (obj_key(c, key, sizeof(key)) != 0) return -1;
        const int k_src = !strcmp(key, "src"), k_dst = !strcmp(key, "dst");
        const int k_cr = !strcmp(key, "cr"), k_ft = !strcmp(key, "frame_type");
        const int k_cmd = !strcmp(key, "cmd");
        if ((k_src || k_dst) && *c->p == '{') {
            if (parse_addr(c, x, k_src) != 0) return -1;
        } else if ((k_cr || k_ft || k_cmd) && *c->p == '"') {
            char v[VDL2_VAL_MAX];
            int full;
            if (jstr(c, v, sizeof(v), &full) != 0) return -1;
            if (!full) v[0] = '\0';
            int w = k_cr ? cr_of(v) : k_ft ? frame_of(v) : cmd_of(v);
            if (!w) inc16(&m->bad_values);
            if (k_cr)      m->cr = (uint8_t)w;
            else if (k_ft) m->frame_type = (uint8_t)w;
            else           m->cmd = (uint8_t)w;
        } else if (k_src || k_dst || k_cr || k_ft || k_cmd) {
            /* One of ours in a shape it is never written in. */
            if (jskip(c) != 0) return -1;
            inc16(&m->bad_values);
            if (k_src) x->have_src = 0;
            if (k_dst) m->has_dst = 0;
            if (k_cr)  m->cr = 0;
            if (k_ft)  m->frame_type = 0;
            if (k_cmd) m->cmd = 0;
        } else {
            /* Any other object or array here is the payload node:
             * stepped over, its key not looked at, the line counted. */
            const int tree = is_container(c);
            if (jskip(c) != 0) return -1;
            if (tree) m->payload = 1;
            else if (!avlc_skipped_key(key)) inc16(&m->other_keys);
        }
        r = obj_next(c);
        if (r < 0) return -1;
    }
    return 0;
}

/* Members of `vdl2` that are read and deliberately not kept: the
 * program, the receiving site's name, the decoder's clock and two
 * counters of its own (vdl2.h, "WHAT IS NOT STORED"). */
static int vdl2_skipped_key(const char *k) {
    return !strcmp(k, "app") || !strcmp(k, "station") || !strcmp(k, "t") ||
           !strcmp(k, "hdr_bits_fixed") || !strcmp(k, "idx");
}

static int parse_vdl2(jcur_t *c, pctx_t *x) {
    vdl2_msg_t *m = x->m;
    int r = obj_open(c);
    if (r < 0) return -1;
    while (r == 0) {
        char key[VDL2_KEY_MAX];
        if (obj_key(c, key, sizeof(key)) != 0) return -1;
        const int k_freq = !strcmp(key, "freq");
        const int k_burst = !strcmp(key, "burst_len_octets");
        const int k_fec = !strcmp(key, "octets_corrected_by_fec");
        const int k_sig = !strcmp(key, "sig_level");
        const int k_noise = !strcmp(key, "noise_level");
        const int k_skew = !strcmp(key, "freq_skew");
        if (!strcmp(key, "avlc") && *c->p == '{') {
            x->have_avlc = 1;
            if (parse_avlc(c, x) != 0) return -1;
        } else if (k_freq || k_burst || k_fec || k_sig || k_noise || k_skew) {
            double d = 0.0;
            int n = jvalue_num(c, &d);
            if (n < 0) {
                /* Ours, but not a number: stepped over, left absent. */
                if (jskip(c) != 0) return -1;
                n = 0;
            }
            int ok = 0;
            if (k_freq) {
                ok = n && whole_in(d, VDL2_FREQ_MIN_HZ, VDL2_FREQ_MAX_HZ);
                m->has_freq = (uint8_t)ok;
                m->freq_hz = ok ? (uint32_t)d : 0;
            } else if (k_burst) {
                ok = n && whole_in(d, 0, VDL2_BURST_MAX);
                m->has_burst = (uint8_t)ok;
                m->burst_octets = ok ? (uint32_t)d : 0;
            } else if (k_fec) {
                ok = n && whole_in(d, 0, VDL2_FEC_MAX);
                m->has_fec = (uint8_t)ok;
                m->fec_octets = ok ? (uint32_t)d : 0;
            } else if (k_sig) {
                ok = n && finite_in(d, -200, 200);
                m->has_sig = (uint8_t)ok;
                m->sig_dbfs = ok ? d : 0.0;
            } else if (k_noise) {
                ok = n && finite_in(d, -200, 200);
                m->has_noise = (uint8_t)ok;
                m->noise_dbfs = ok ? d : 0.0;
            } else {
                ok = n && finite_in(d, -1000, 1000);
                m->has_skew = (uint8_t)ok;
                m->skew_ppm = ok ? d : 0.0;
            }
            if (!ok) inc16(&m->bad_values);
        } else {
            if (jskip(c) != 0) return -1;
            if (!strcmp(key, "avlc")) inc16(&m->bad_values);
            else if (!vdl2_skipped_key(key)) inc16(&m->other_keys);
        }
        r = obj_next(c);
        if (r < 0) return -1;
    }
    return 0;
}

static int reject(int *why, int code) {
    if (why) *why = code;
    return -1;
}

int vdl2_line_parse(const char *line, size_t n, vdl2_msg_t *out, int *why) {
    /* *out is zeroed on every return: vdl2_feed_line() counts a refused
     * line's own tallies out of it. */
    if (out) memset(out, 0, sizeof(*out));
    if (!line || !out) return reject(why, VDL2_REJ_MALFORMED);
    if (n && line[n - 1] == '\r') n--;
    size_t b = 0;
    while (b < n && (line[b] == ' ' || line[b] == '\t' || line[b] == '\r')) b++;
    if (b == n) return 0;                            /* blank */
    if (n > VDL2_MAX_LINE) return reject(why, VDL2_REJ_OVERSIZE);

    jcur_t c = { line, line + n };
    pctx_t x = { out, 0, 0, 0 };
    jws(&c);
    int r = obj_open(&c);
    if (r < 0) return reject(why, VDL2_REJ_NOT_OBJECT);
    while (r == 0) {
        char key[VDL2_KEY_MAX];
        if (obj_key(&c, key, sizeof(key)) != 0)
            return reject(why, VDL2_REJ_MALFORMED);
        if (!strcmp(key, "vdl2") && *c.p == '{') {
            x.have_vdl2 = 1;
            if (parse_vdl2(&c, &x) != 0) return reject(why, VDL2_REJ_MALFORMED);
        } else {
            if (jskip(&c) != 0) return reject(why, VDL2_REJ_MALFORMED);
            if (strcmp(key, "vdl2") != 0) inc16(&out->other_keys);
        }
        r = obj_next(&c);
        if (r < 0) return reject(why, VDL2_REJ_MALFORMED);
    }
    jws(&c);
    /* Trailing bytes after the object: not one object per line. */
    if (c.p != c.e) return reject(why, VDL2_REJ_NOT_OBJECT);
    if (!x.have_vdl2) return reject(why, VDL2_REJ_NOT_VDL2);
    if (!x.have_avlc) return reject(why, VDL2_REJ_NO_AVLC);
    if (!x.have_src)  return reject(why, VDL2_REJ_NO_SRC);
    return 1;
}

const char *vdl2_reject_name(int why) {
    switch (why) {
    case VDL2_REJ_OVERSIZE:   return "oversize";
    case VDL2_REJ_NOT_OBJECT: return "not_object";
    case VDL2_REJ_MALFORMED:  return "malformed";
    case VDL2_REJ_NOT_VDL2:   return "not_vdl2";
    case VDL2_REJ_NO_AVLC:    return "no_avlc";
    case VDL2_REJ_NO_SRC:     return "no_src";
    default:                  return "";
    }
}

const char *vdl2_addr_type_name(int type) {
    switch (type) {
    case VDL2_ADDR_AIRCRAFT: return "aircraft";
    case VDL2_ADDR_GROUND:   return "ground_station";
    case VDL2_ADDR_ALL:      return "all_stations";
    case VDL2_ADDR_RESERVED: return "reserved";
    default:                 return "";
    }
}

const char *vdl2_status_name(int status) {
    switch (status) {
    case VDL2_STATUS_AIRBORNE:  return "airborne";
    case VDL2_STATUS_ON_GROUND: return "on_ground";
    default:                    return "";
    }
}

const char *vdl2_cr_name(int cr) {
    switch (cr) {
    case VDL2_CR_COMMAND:  return "command";
    case VDL2_CR_RESPONSE: return "response";
    default:               return "";
    }
}

const char *vdl2_frame_name(int frame_type) {
    switch (frame_type) {
    case VDL2_FRAME_I: return "I";
    case VDL2_FRAME_S: return "S";
    case VDL2_FRAME_U: return "U";
    default:           return "";
    }
}

const char *vdl2_cmd_name(int cmd) {
    static const char *const n[] = {
        "", "RR", "RNR", "REJ", "SREJ", "UI", "DM", "DISC", "UA", "FRMR",
        "XID", "TEST", "other" };
    return (cmd > 0 && cmd <= VDL2_CMD_U_OTHER) ? n[cmd] : "";
}

/* ── The --vdl2 SPEC ───────────────────────────────────────────── */

int vdl2_spec_parse(const char *spec, char *path, size_t pathsz,
                    char *err, size_t errsz) {
    const char *p = spec;
    if (!spec || !*spec) {
        if (err && errsz) snprintf(err, errsz, "empty SPEC");
        return -1;
    }
    if (strncmp(spec, "file://", 7) == 0) {
        p = spec + 7;
        if (*p != '/') {
            if (err && errsz)
                snprintf(err, errsz, "file:// takes a local absolute path "
                         "(file:///path), not a host");
            return -1;
        }
    } else if (strstr(spec, "://")) {
        if (err && errsz)
            snprintf(err, errsz, "unsupported scheme: want an absolute path "
                     "or file:///path to dumpvdl2's JSON file "
                     "(--output decoded:json:file:path=...)");
        return -1;
    } else if (*spec != '/') {
        if (err && errsz) snprintf(err, errsz, "want an absolute path");
        return -1;
    }
    size_t l = strlen(p);
    if (l < 2 || p[l - 1] == '/') {
        if (err && errsz) snprintf(err, errsz, "want a file, not a directory");
        return -1;
    }
    if (!path || l >= pathsz) {
        if (err && errsz) snprintf(err, errsz, "path too long");
        return -1;
    }
    memcpy(path, p, l + 1);
    return 0;
}

/* ── The bands and the signature ───────────────────────────────── */

int vdl2_sig_band(double sig_dbfs) {
    return (int)floor(sig_dbfs / (double)VDL2_SIG_STEP_DB);
}

int vdl2_sig_hold(int had, int held, double sig_dbfs) {
    int band = vdl2_sig_band(sig_dbfs);
    if (!had || band == held) return band;
    double lo = (double)held * (double)VDL2_SIG_STEP_DB;
    double hi = lo + (double)VDL2_SIG_STEP_DB;
    if (sig_dbfs < lo - VDL2_SIG_HYST_DB || sig_dbfs >= hi + VDL2_SIG_HYST_DB)
        return band;
    return held;
}

int vdl2_freq_band(uint32_t freq_hz) {
    return (int)(freq_hz / VDL2_CHANNEL_HZ);
}

static uint64_t mix64(uint64_t h, long long v) {
    h ^= (uint64_t)v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h * 0x100000001b3ULL;
}

/* A value and its presence, the value as its band; the absent case gets
 * a sentinel, so "no level" and "band 0" are not one signature. */
static uint64_t mix_band(uint64_t h, int has, long long band) {
    h = mix64(h, has);
    return mix64(h, has ? band : -1000000);
}

uint64_t vdl2_station_sig(const vdl2_station_t *st) {
    uint64_t h = 0xcbf29ce484222325ULL;
    if (!st) return h;
    h = mix64(h, st->addr);
    h = mix64(h, st->type);
    h = mix64(h, (long long)st->first_seen);
    h = mix64(h, st->status);
    h = mix_band(h, st->has_sig, st->sig_band);   /* held: vdl2_sig_hold() */
    h = mix_band(h, st->has_freq, vdl2_freq_band(st->freq_hz));
    return h;
}

/* ── The table ─────────────────────────────────────────────────── */

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct { uint32_t addr; uint8_t type; } vdl2_key_t;

static int st_key_eq(const void *row, const void *key) {
    const vdl2_station_t *st = (const vdl2_station_t *)row;
    const vdl2_key_t     *k  = (const vdl2_key_t *)key;
    return st->addr == k->addr && st->type == k->type;
}

/* STAB_OLDEST: an address is whatever is on the air, so a spray of
 * invented ones churns the table and is tallied, and can never make
 * sloth allocate or go deaf to a new station for the rest of the run. */
STAB_DECL(g_sts, vdl2_station_t, VDL2_MAX_STATIONS, last_seen,
          STAB_OLDEST, SH_EVICT_VDL2, NULL, st_key_eq);

static struct {
    int      configured;
    char     label[48];
    char     err[96];
    int      missing;
    int      ever_read;
    time_t   last_read, last_msg;
    uint64_t bytes, lines, msgs, bad, bad_values, other_keys, payloads, evicted;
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

/* Caller holds g_mu. Sticky: a value is replaced only by a line that
 * carries one. */
static void merge(vdl2_station_t *st, const vdl2_msg_t *m, time_t wall) {
    st->msgs++;
    st->last_seen = wall;
    if (m->payload) st->payloads++;
    if (m->src_status) st->status = m->src_status;
    if (m->cr)         st->cr = m->cr;
    if (m->frame_type) {
        /* The command belongs to its frame: an I frame has none, and
         * must not inherit the S frame's before it. */
        st->frame_type = m->frame_type;
        st->cmd = m->cmd;
    }
    if (m->has_dst) {
        st->has_dst = 1; st->dst_addr = m->dst_addr; st->dst_type = m->dst_type;
    }
    if (m->has_freq)  { st->freq_hz = m->freq_hz;       st->has_freq = 1; }
    if (m->has_sig) {
        st->sig_band = (int16_t)vdl2_sig_hold(st->has_sig, st->sig_band, m->sig_dbfs);
        st->sig_dbfs = m->sig_dbfs;
        st->has_sig = 1;
    }
    if (m->has_noise) { st->noise_dbfs = m->noise_dbfs; st->has_noise = 1; }
    if (m->has_skew)  { st->skew_ppm = m->skew_ppm;     st->has_skew = 1; }
    if (m->has_fec)   { st->fec_octets = m->fec_octets; st->has_fec = 1; }
    if (m->has_burst) { st->burst_octets = m->burst_octets; st->has_burst = 1; }
}

void vdl2_feed_msg(const vdl2_msg_t *m, time_t wall) {
    if (!m || !m->src_type || m->src_addr > 0xffffffu) return;
    vdl2_key_t k = { m->src_addr, m->src_type };
    pthread_mutex_lock(&g_mu);
    g.msgs++;
    g.bad_values += m->bad_values;
    g.other_keys += m->other_keys;
    if (m->payload) g.payloads++;
    if (wall > g.last_msg) g.last_msg = wall;
    int created;
    int was = stab_count(&g_sts);
    vdl2_station_t *st = stab_get(&g_sts, &k, wall, &created);
    if (st) {
        if (created) {
            /* The table was already full, so this row displaced one:
             * stab_get() has tallied it under SH_EVICT_VDL2 and the
             * count did not grow. Mirrored here for sensor_health,
             * which reports per source, not per process. */
            if (was == VDL2_MAX_STATIONS) g.evicted++;
            st->addr = m->src_addr;
            st->type = m->src_type;
            st->first_seen = wall;
        }
        merge(st, m, wall);
    }
    pthread_mutex_unlock(&g_mu);
}

int vdl2_feed_line(const char *line, size_t n, time_t wall) {
    vdl2_msg_t m;
    int why = VDL2_REJ_MALFORMED;
    if (!line) return -1;            /* no line: nothing read or counted */
    int r = vdl2_line_parse(line, n, &m, &why);
    size_t b = 0;
    while (b < n && (line[b] == ' ' || line[b] == '\t' || line[b] == '\r')) b++;
    pthread_mutex_lock(&g_mu);
    if (b < n) g.lines++;
    if (r < 0) {
        g.bad++;
        if (why >= 0 && why < VDL2_REJ_COUNT) g.rej[why]++;
        /* A refused line's own tallies still count: the operator wants
         * to know what the decoder writes that sloth does not keep
         * whether or not that line could be keyed. */
        g.bad_values += m.bad_values;
        g.other_keys += m.other_keys;
        if (m.payload) g.payloads++;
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
    h->payloads = g.payloads;
    h->evicted = g.evicted;
    h->truncations = g.truncations;
    h->rotations = g.rotations;
    h->read_errors = g.read_errors;
    if (!g.configured)                  h->state = VDL2_NONE;
    else if (g.err[0])                  h->state = VDL2_ERROR;
    else if (!g.ever_read || g.missing) h->state = VDL2_WAITING;
    else                                h->state = VDL2_LIVE;
    n = stab_snapshot(&g_sts, g_snap, VDL2_MAX_STATIONS);
    pthread_mutex_unlock(&g_mu);
    h->stations = n;
    s->vdl2_rows = g_snap;
    s->vdl2_count = n;
}

void vdl2_reset(void) {
    pthread_mutex_lock(&g_mu);
    memset(&g, 0, sizeof(g));
    stab_clear(&g_sts);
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
