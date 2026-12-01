#include <string.h>
#include "ssid_pattern.h"
#include "netstr.h"

/* Contract in ssid_pattern.h. No stdio here on purpose: nothing this
 * module holds may reach an output. */

/* Octets of text, capped at one past max so a hostile string is never
 * walked to its end. */
static size_t bounded_len(const char *s, size_t max) {
    size_t n = 0;
    while (n <= max && s[n]) n++;
    return n;
}

static int text_ok(const char *s, size_t n) {
    for (size_t i = 0; i < n; ) {
        uint32_t cp = 0;
        int k = netstr_utf8_decode((const uint8_t *)s + i, n - i, &cp);
        /* netstr leaves '\n' to its callers; an SSID pattern has none */
        if (k <= 0 || cp == '\n' || netstr_is_display_control(cp)) return 0;
        i += (size_t)k;
    }
    return 1;
}

/* Octets of the character at s[0..n), n >= 1. */
static size_t char_len(const uint8_t *s, size_t n) {
    uint32_t cp;
    int k = netstr_utf8_decode(s, n, &cp);
    return k > 0 ? (size_t)k : 1;
}

static ssidpat_err_t shape_ok(const ssidpat_t *p) {
    size_t fixed = 0, need = 0;     /* characters; least octets of SSID */
    for (size_t i = 0; i < p->len; ) {
        size_t k = char_len(p->text + i, p->len - i);
        if (p->text[i] == '?') need++;
        else if (p->text[i] != '*') { fixed++; need += k; }
        i += k;
    }
    if (fixed < SSIDPAT_MIN_FIXED) return SSIDPAT_EFIXED;
    return need > SSIDPAT_SSID_MAX ? SSIDPAT_ENEVER : SSIDPAT_OK;
}

ssidpat_err_t ssidpat_parse(ssidpat_t *out, const char *text,
                            const char *label) {
    if (out) memset(out, 0, sizeof(*out));
    if (!out || !text) return SSIDPAT_EARG;
    if (!label) label = "";
    size_t n  = bounded_len(text, SSIDPAT_TEXT_MAX);
    size_t ln = bounded_len(label, SSIDPAT_LABEL_MAX);
    if (n > SSIDPAT_TEXT_MAX || ln > SSIDPAT_LABEL_MAX) return SSIDPAT_ELEN;
    if (!text_ok(text, n) || !text_ok(label, ln)) return SSIDPAT_ETEXT;

    ssidpat_t p;
    memset(&p, 0, sizeof(p));
    memcpy(p.text, text, n);
    memcpy(p.label, label, ln);
    p.len  = (uint8_t)n;
    p.wild = memchr(p.text, '*', n) || memchr(p.text, '?', n);
    ssidpat_err_t e = shape_ok(&p);
    if (e == SSIDPAT_OK) *out = p;
    return e;
}

ssidpat_err_t ssidpat_add(ssidpat_list_t *l, const char *text,
                          const char *label) {
    ssidpat_t p;
    if (!l) return SSIDPAT_EARG;
    ssidpat_err_t e = ssidpat_parse(&p, text, label);
    if (e != SSIDPAT_OK) return e;
    for (int i = 0; i < l->n; i++)
        if (l->row[i].len == p.len &&
            memcmp(l->row[i].text, p.text, p.len) == 0) return SSIDPAT_EDUP;
    if (l->n < 0 || l->n >= SSIDPAT_MAX) return SSIDPAT_EFULL;
    l->row[l->n++] = p;
    return SSIDPAT_OK;
}

/* Glob with one retry point, the last '*' seen: an earlier star never
 * needs revisiting, so the cost is the product of the lengths and not
 * exponential in the stars. A literal octet only ever matches at a
 * character boundary, because pattern text is valid UTF-8 and the SSID
 * is stepped one character at a time. */
static int glob(const ssidpat_t *p, const uint8_t *s, size_t n, unsigned *st) {
    size_t i = 0, j = 0, star = 0, mark = 0;
    int have = 0;
    while (i < n) {
        size_t k = char_len(s + i, n - i);
        ++*st;
        if (j < p->len && p->text[j] == '*') {
            have = 1; star = ++j; mark = i;
        } else if (j < p->len && p->text[j] == '?') {
            j++; i += k;
        } else if (j < p->len && k <= p->len - j &&
                   memcmp(p->text + j, s + i, k) == 0) {
            j += k; i += k;
        } else if (have) {
            mark += char_len(s + mark, n - mark);
            i = mark; j = star;
        } else {
            return 0;
        }
    }
    while (j < p->len && p->text[j] == '*') { j++; ++*st; }
    return j == p->len;
}

int ssidpat_match(const ssidpat_t *p, const uint8_t *ssid, size_t len,
                  unsigned *steps) {
    unsigned st = 0;
    int hit = 0;
    if (steps) *steps = 0;
    if (!p || !ssid || !p->len || p->len > SSIDPAT_TEXT_MAX) return 0;
    if (!len || len > SSIDPAT_SSID_MAX) return 0;
    if (p->wild)
        hit = glob(p, ssid, len, &st);
    else
        hit = len >= p->len && memcmp(p->text, ssid, p->len) == 0;
    if (steps) *steps = st;
    return hit;
}

int ssidpat_find(const ssidpat_list_t *l, const uint8_t *ssid, size_t len) {
    if (!l) return -1;
    for (int i = 0; i < l->n && i < SSIDPAT_MAX; i++)
        if (ssidpat_match(&l->row[i], ssid, len, NULL)) return i;
    return -1;
}
