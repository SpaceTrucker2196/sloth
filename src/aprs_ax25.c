#include "aprs_ax25.h"
#include "aprs.h"

#include <string.h>

/* #254 slice 1: the pure decoders. See aprs_ax25.h for the sources and
 * for why nothing calls these yet. */

static int call_chr(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int alnum_chr(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9');
}

static size_t trim_eol(const uint8_t *p, size_t n) {
    while (n > 0 && (p[n - 1] == '\r' || p[n - 1] == '\n')) n--;
    return n;
}

/* ── AX.25 UI frame ────────────────────────────────────────────── */

/* One seven-octet address into "CALL" or "CALL-n". The character test
 * is not left to aprs_call_ok(): a '-' among the six would otherwise
 * read as a call with an SSID. An all-space call is "", which it
 * refuses. */
static int addr_take(const uint8_t *a, char dst[APRS_CALL_MAX + 1]) {
    size_t n = 0;
    int pad = 0;
    for (int i = 0; i < 6; i++) {
        if (a[i] & 0x01) return -1;
        char c = (char)(a[i] >> 1);
        if (c == ' ') { pad = 1; continue; }
        if (pad || !call_chr(c)) return -1;
        dst[n++] = c;
    }
    unsigned ssid = (a[6] >> 1) & 0x0fu;
    if (ssid) {
        dst[n++] = '-';
        if (ssid >= 10) dst[n++] = '1';
        dst[n++] = (char)('0' + ssid % 10);
    }
    dst[n] = '\0';
    return aprs_call_ok(dst) ? 0 : -1;
}

int aprs_ax25_ui_decode(const uint8_t *frame, size_t len, aprs_ax25_ui_t *out) {
    if (!out) return APRS_AX25_SHORT;
    memset(out, 0, sizeof(*out));
    if (!frame || len < APRS_AX25_MIN_FRAME) return APRS_AX25_SHORT;

    size_t naddr = 0;
    for (size_t k = 0; ; k++) {
        if (k == 2 + APRS_AX25_MAX_DIGIS) return APRS_AX25_DIGIS;
        if ((k + 1) * 7 > len) return APRS_AX25_NOEND;
        if (frame[k * 7 + 6] & 0x01) { naddr = k + 1; break; }
    }
    if (naddr < 2) return APRS_AX25_NOEND;
    size_t hdr = naddr * 7;
    if (len < hdr + 2) return APRS_AX25_SHORT;
    if (frame[hdr] != 0x03 || frame[hdr + 1] != 0xf0) return APRS_AX25_NOTUI;

    aprs_ax25_ui_t u;
    memset(&u, 0, sizeof(u));
    if (addr_take(frame, u.dest) != 0 || addr_take(frame + 7, u.source) != 0)
        return APRS_AX25_CALL;
    u.ndigi = (int)(naddr - 2);
    for (int i = 0; i < u.ndigi; i++) {
        const uint8_t *a = frame + (size_t)(2 + i) * 7;
        if (addr_take(a, u.digi[i].call) != 0) return APRS_AX25_CALL;
        u.digi[i].repeated = (a[6] & 0x80) ? 1 : 0;
    }
    u.info_len = len - hdr - 2;
    u.info = u.info_len ? frame + hdr + 2 : NULL;
    *out = u;
    return APRS_AX25_OK;
}

/* ── AGW framing ───────────────────────────────────────────────── */

static void agw_call(const uint8_t *p, char dst[APRS_AGW_CALL_MAX + 1]) {
    size_t i = 0;
    for (; i < APRS_AGW_CALL_MAX && p[i] != 0; i++)
        dst[i] = (p[i] >= 0x20 && p[i] <= 0x7e) ? (char)p[i] : '?';
    dst[i] = '\0';
}

long aprs_agw_frame_parse(const uint8_t *buf, size_t len, aprs_agw_hdr_t *hdr) {
    if (!buf || !hdr || len < APRS_AGW_HDR_LEN) return 0;
    uint32_t dlen = (uint32_t)buf[28] | ((uint32_t)buf[29] << 8) |
                    ((uint32_t)buf[30] << 16) | ((uint32_t)buf[31] << 24);
    if (dlen > APRS_AGW_DATA_MAX) return APRS_AGW_BAD;
    if (len - APRS_AGW_HDR_LEN < dlen) return 0;

    memset(hdr, 0, sizeof(*hdr));
    hdr->port = buf[0];
    hdr->kind = (char)buf[4];
    hdr->pid  = buf[6];
    agw_call(buf + 8, hdr->call_from);
    agw_call(buf + 18, hdr->call_to);
    hdr->data_len = dlen;
    hdr->data = dlen ? buf + APRS_AGW_HDR_LEN : NULL;
    if (hdr->kind == 'K' && dlen > 1) {
        hdr->ax25 = buf + APRS_AGW_HDR_LEN + 1;
        hdr->ax25_len = dlen - 1;
    }
    return (long)(APRS_AGW_HDR_LEN + dlen);
}

void aprs_agw_build_raw_monitor(uint8_t out[APRS_AGW_HDR_LEN]) {
    memset(out, 0, APRS_AGW_HDR_LEN);
    out[4] = 'k';
}

/* ── Messages ──────────────────────────────────────────────────── */

/* 1-5 of [A-Za-z0-9], the whole of p[0..n). */
static int id_take(const uint8_t *p, size_t n, char dst[APRS_MSG_ID_MAX + 1]) {
    if (n < 1 || n > APRS_MSG_ID_MAX) return -1;
    for (size_t i = 0; i < n; i++)
        if (!alnum_chr(p[i])) return -1;
    memcpy(dst, p, n);
    dst[n] = '\0';
    return 0;
}

int aprs_info_message_decode(const uint8_t *info, size_t len, aprs_msg_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!info) return -1;
    len = trim_eol(info, len);
    if (len < 2 + APRS_MSG_ADDR_LEN || info[0] != ':' ||
        info[1 + APRS_MSG_ADDR_LEN] != ':')
        return -1;

    aprs_msg_t m;
    memset(&m, 0, sizeof(m));
    size_t an = APRS_MSG_ADDR_LEN;
    for (size_t i = 0; i < an; i++)
        if (info[1 + i] < 0x20 || info[1 + i] > 0x7e) return -1;
    while (an > 0 && info[an] == ' ') an--;
    if (an == 0) return -1;
    memcpy(m.addressee, info + 1, an);

    const uint8_t *t = info + 2 + APRS_MSG_ADDR_LEN;
    size_t tn = len - (2 + APRS_MSG_ADDR_LEN);

    int bulletin = an >= 4 && memcmp(m.addressee, "BLN", 3) == 0;
    char b = bulletin ? m.addressee[3] : '\0';
    if (bulletin && b >= '0' && b <= '9')      m.kind = APRS_MSG_BULLETIN;
    else if (bulletin && b >= 'A' && b <= 'Z') m.kind = APRS_MSG_ANNOUNCEMENT;
    else if (tn > 3 && memcmp(t, "ack", 3) == 0 &&
             id_take(t + 3, tn - 3, m.id) == 0) m.kind = APRS_MSG_ACK;
    else if (tn > 3 && memcmp(t, "rej", 3) == 0 &&
             id_take(t + 3, tn - 3, m.id) == 0) m.kind = APRS_MSG_REJ;
    else                                        m.kind = APRS_MSG_MESSAGE;

    if (m.kind != APRS_MSG_ACK && m.kind != APRS_MSG_REJ) {
        const uint8_t *brace = memchr(t, '{', tn);
        size_t body = brace ? (size_t)(brace - t) : tn;
        if (brace)
            (void)id_take(brace + 1, tn - body - 1, m.id);
        if (body > APRS_MSG_TEXT_MAX) body = APRS_MSG_TEXT_MAX;
        for (size_t i = 0; i < body; i++)
            m.text[i] = (t[i] >= 0x20 && t[i] <= 0x7e) ? (char)t[i] : '?';
    }
    *out = m;
    return 0;
}

/* ── Positionless weather ──────────────────────────────────────── */

/* A fixed-width number. 1 with *v, 0 when the field is all dots or all
 * spaces (not reported), -1 when it is anything else. A leading '-' is
 * taken only where the caller allows one (temperature). */
static int wx_num(const uint8_t *p, size_t w, int neg_ok, int *v) {
    size_t dots = 0, spaces = 0;
    for (size_t i = 0; i < w; i++) {
        if (p[i] == '.') dots++;
        else if (p[i] == ' ') spaces++;
    }
    if (dots == w || spaces == w) return 0;
    size_t i = 0;
    int neg = 0, n = 0;
    if (neg_ok && p[0] == '-') { neg = 1; i = 1; }
    for (; i < w; i++) {
        if (p[i] < '0' || p[i] > '9') return -1;
        n = n * 10 + (p[i] - '0');
    }
    *v = neg ? -n : n;
    return 1;
}

static int two_digits(const uint8_t *p) {
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') return -1;
    return (p[0] - '0') * 10 + (p[1] - '0');
}

int aprs_info_weather_decode(const uint8_t *info, size_t len, aprs_wx_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!info) return -1;
    /* '_' MDHM cDDD sSSS gGGG tTTT */
    if (len < 1 + 8 + 4 * 4 || info[0] != '_') return -1;

    aprs_wx_t w;
    memset(&w, 0, sizeof(w));
    w.month  = two_digits(info + 1);
    w.day    = two_digits(info + 3);
    w.hour   = two_digits(info + 5);
    w.minute = two_digits(info + 7);
    if (w.month < 1 || w.month > 12 || w.day < 1 || w.day > 31 ||
        w.hour < 0 || w.hour > 23 || w.minute < 0 || w.minute > 59)
        return -1;

    static const char fixed[4] = { 'c', 's', 'g', 't' };
    const uint8_t *p = info + 9;
    for (int i = 0; i < 4; i++, p += 4) {
        int v = 0;
        if (p[0] != (uint8_t)fixed[i]) return -1;
        int r = wx_num(p + 1, 3, fixed[i] == 't', &v);
        if (r < 0) return -1;
        if (r == 0) continue;
        switch (fixed[i]) {
        case 'c': if (v <= 360) { w.wind_dir_deg = v; w.has |= APRS_WX_WIND_DIR; } break;
        case 's': w.wind_mph = v; w.has |= APRS_WX_WIND; break;
        case 'g': w.gust_mph = v; w.has |= APRS_WX_GUST; break;
        default:  w.temp_f = v;   w.has |= APRS_WX_TEMP; break;
        }
    }

    const uint8_t *e = info + len;
    while (p < e) {
        size_t width;
        switch (*p) {
        case 'r': case 'p': case 'P': case 'L': case 'l': width = 3; break;
        case 'h': width = 2; break;
        case 'b': width = 5; break;
        default:  width = 0; break;
        }
        if (width == 0 || (size_t)(e - p) < 1 + width) break;
        int v = 0;
        int r = wx_num(p + 1, width, 0, &v);
        if (r < 0) break;
        if (r > 0) {
            switch (*p) {
            case 'r': w.rain_1h_cin = v;       w.has |= APRS_WX_RAIN_1H; break;
            case 'p': w.rain_24h_cin = v;      w.has |= APRS_WX_RAIN_24H; break;
            case 'P': w.rain_midnight_cin = v; w.has |= APRS_WX_RAIN_MID; break;
            case 'h': w.humidity_pct = v ? v : 100; w.has |= APRS_WX_HUMIDITY; break;
            case 'b': w.pressure_dmbar = v;    w.has |= APRS_WX_PRESSURE; break;
            case 'L': w.luminosity_wm2 = v;    w.has |= APRS_WX_LUMINOSITY; break;
            default:  w.luminosity_wm2 = 1000 + v; w.has |= APRS_WX_LUMINOSITY; break;
            }
        }
        p += 1 + width;
    }
    *out = w;
    return 0;
}

/* ── Third-party header ────────────────────────────────────────── */

/* p[0..n) into dst when it is 1..max bytes; -1 otherwise. */
static int tok_take(const uint8_t *p, size_t n, char *dst, size_t max) {
    if (n < 1 || n > max) return -1;
    memcpy(dst, p, n);
    dst[n] = '\0';
    return 0;
}

int aprs_info_third_party(const uint8_t *info, size_t len, aprs_third_party_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!info || len < 2 || info[0] != '}') return -1;

    const uint8_t *p = info + 1, *e = info + len;
    const uint8_t *colon = memchr(p, ':', (size_t)(e - p));
    if (!colon) return -1;
    const uint8_t *gt = memchr(p, '>', (size_t)(colon - p));
    if (!gt) return -1;

    aprs_third_party_t t;
    memset(&t, 0, sizeof(t));
    if (tok_take(p, (size_t)(gt - p), t.source, APRS_CALL_MAX) != 0 ||
        !aprs_call_ok(t.source))
        return -1;

    p = gt + 1;
    for (int field = 0; ; field++) {
        const uint8_t *c = memchr(p, ',', (size_t)(colon - p));
        const uint8_t *fe = c ? c : colon;
        size_t n = (size_t)(fe - p);
        if (field == 0) {
            if (tok_take(p, n, t.dest, APRS_CALL_MAX) != 0 || !aprs_call_ok(t.dest))
                return -1;
        } else {
            if (t.npath == APRS_TP_MAX_PATH) return -1;
            aprs_tp_elem_t *el = &t.path[t.npath];
            if (n > 1 && p[n - 1] == '*') { el->repeated = 1; n--; }
            if (tok_take(p, n, el->call, APRS_TP_ELEM_MAX) != 0) return -1;
            for (size_t i = 0; i < n; i++)
                if (!alnum_chr(p[i]) && p[i] != '-') return -1;
            t.npath++;
        }
        if (!c) break;
        p = c + 1;
    }
    t.inner_len = (size_t)(e - colon - 1);
    t.inner = t.inner_len ? colon + 1 : NULL;
    *out = t;
    return 0;
}
