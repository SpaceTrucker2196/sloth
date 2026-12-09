#ifndef SLOTH_APRS_AX25_H
#define SLOTH_APRS_AX25_H

#include <stddef.h>
#include <stdint.h>
#include "sloth.h"

/* ── APRS off the air, as bytes: #254 slice 1 (2026-11-28) ────────
 *
 * Dire Wolf's packet log (src/aprs.h) carries what Dire Wolf chose to
 * decode. It has no destination (the "tocall"), no digipeater path
 * past one hop, and nothing of a weather report or a message. Those
 * are in the AX.25 frame itself, which Dire Wolf hands to a client of
 * its AGW socket.
 *
 * This file is the pure half of that input and nothing else: decoders
 * over bytes the caller already holds. No socket, no reader, no table,
 * no record, no flag. Nothing in either daemon calls it yet; the
 * reader, the --aprs scheme, the stored fields and what is stored of a
 * message at all wait on the owner's answers (#254). In
 * particular aprs_info_message_decode() returns a message's text to
 * its caller and this slice has no caller that keeps it.
 *
 * Sources:
 *   AX.25 Link Access Protocol v2.2 (TAPR, 1998), section 3.12
 *     (address field encoding) and 4.3.3.6 (UI frames).
 *   APRS Protocol Reference 1.0.1 (APRS101.pdf): ch. 3 (APRS in the
 *     AX.25 frame), ch. 12 (weather), ch. 14 (messages, bulletins,
 *     announcements), ch. 17 (third-party header).
 *   AGW Packet Engine TCP/IP socket interface (SV2AGW, 2000) and
 *     Dire Wolf 1.7's server.c, which implements it.
 *
 * AGW and not KISS: an agent's choice, flagged for the owner in the
 * commit that added this file, not a ruling. AGW gives a client a
 * distinct registration for received raw frames (one 'k' frame) and
 * keeps transmit in other frame kinds this file has no builder for.
 * KISS is one undifferentiated pipe to the TNC: any data frame written
 * to it is a transmit request, so receive-only would be a habit and
 * not a property of the code.
 *
 * Every byte is hostile: the frame is whatever someone with a
 * transmitter sent, and the AGW stream is whatever is listening on the
 * port. Nothing here reads past the length it was given, and every
 * string it returns is NUL-terminated printable ASCII. */

/* ── AX.25 UI frame ────────────────────────────────────────────── */

#define APRS_AX25_MAX_DIGIS  8    /* AX.25 2.2 s3.12.5 */
#define APRS_AX25_MIN_FRAME  16   /* two addresses, control, PID */

enum {
    APRS_AX25_OK      =  0,
    APRS_AX25_SHORT   = -1,  /* under APRS_AX25_MIN_FRAME, or ends before the PID */
    APRS_AX25_NOEND   = -2,  /* the end-of-address bit is on no address the
                              * frame holds, or on the destination */
    APRS_AX25_DIGIS   = -3,  /* more than APRS_AX25_MAX_DIGIS digipeaters */
    APRS_AX25_NOTUI   = -4,  /* control is not 0x03 or PID is not 0xf0 */
    APRS_AX25_CALL    = -5   /* an address that is not a callsign */
};

typedef struct {
    char    call[APRS_CALL_MAX + 1];
    uint8_t repeated;            /* the H bit: this station has repeated it */
} aprs_ax25_digi_t;

typedef struct {
    char    dest[APRS_CALL_MAX + 1];    /* the tocall (or a Mic-E position) */
    char    source[APRS_CALL_MAX + 1];
    int     ndigi;
    aprs_ax25_digi_t digi[APRS_AX25_MAX_DIGIS];
    const uint8_t *info;         /* into the caller's frame, not a copy */
    size_t  info_len;            /* 0 is a frame with no information field */
} aprs_ax25_ui_t;

/* One AX.25 frame as a KISS or AGW client receives it: no flags, no
 * bit stuffing, no FCS. APRS_AX25_OK with *out filled, else one of the
 * reasons above and *out zeroed. An address is seven octets: six
 * characters each shifted left one bit, space padded on the right, then
 * the SSID octet (bit 0 the end-of-address bit, bits 1-4 the SSID,
 * bit 7 the H bit in a digipeater address). A character octet with
 * bit 0 set, a character outside [A-Z0-9], a space before a character
 * or an all-space call is APRS_AX25_CALL. The calls are written as
 * APRS writes them, "CALL" or "CALL-n" with n 1-15, and satisfy
 * aprs_call_ok(). */
int aprs_ax25_ui_decode(const uint8_t *frame, size_t len, aprs_ax25_ui_t *out);

/* ── AGW (AGWPE) framing ───────────────────────────────────────── */

#define APRS_AGW_HDR_LEN   36
/* A hard cap on DataLen. The largest frame Dire Wolf builds is ten
 * addresses, control, PID and 2048 bytes of information, plus the one
 * byte it puts in front; anything claiming more is not that stream. */
#define APRS_AGW_DATA_MAX  4096u
#define APRS_AGW_CALL_MAX  9      /* the header's 10-byte call fields */

#define APRS_AGW_BAD  (-1)

typedef struct {
    uint8_t  port;
    char     kind;               /* DataKind, as sent */
    uint8_t  pid;
    char     call_from[APRS_AGW_CALL_MAX + 1];  /* printable, cut at NUL */
    char     call_to[APRS_AGW_CALL_MAX + 1];
    const uint8_t *data;         /* DataLen bytes after the header; NULL if 0 */
    uint32_t data_len;
    const uint8_t *ax25;         /* kind 'K' only: the frame after the */
    size_t   ax25_len;           /*   leading port byte; else NULL / 0 */
} aprs_agw_hdr_t;

/* One frame from the front of an AGW byte stream. Returns the bytes it
 * occupies (APRS_AGW_HDR_LEN + DataLen, always > 0) with *hdr filled; 0
 * when buf holds less than a whole frame (read more, *hdr untouched);
 * APRS_AGW_BAD when DataLen is over APRS_AGW_DATA_MAX, which is decided
 * from the header alone so a hostile length is refused before anything
 * waits for it. A bad stream cannot be resynchronised: the caller drops
 * the connection.
 *
 * DataLen is four bytes little-endian at offset 28 whatever the host.
 * A 'K' frame (raw AX.25, what the 'k' registration asks for) carries
 * one port byte and then the frame; ax25 points past that byte. A 'K'
 * frame says a frame passed through the TNC, not that it was heard:
 * the AGW monitor kinds also report what the TNC itself sent, so a
 * caller on a host whose Dire Wolf can transmit must not read every
 * frame as RF evidence. Every other kind is framed and skipped with
 * ax25 NULL. */
long aprs_agw_frame_parse(const uint8_t *buf, size_t len, aprs_agw_hdr_t *hdr);

/* The one frame sloth ever writes to an AGW port: DataKind 'k', "send
 * me received frames in raw AX.25", every other byte zero, no data.
 * There is no other aprs_agw_build_* and tests/test_aprs_ax25.c counts
 * them. In particular nothing here can build 'K', 'M', 'V' or 'D', the
 * kinds that ask the TNC to transmit. */
void aprs_agw_build_raw_monitor(uint8_t out[APRS_AGW_HDR_LEN]);

/* ── APRS information field ────────────────────────────────────── */

/* APRS_MSG_ADDR_LEN (APRS101 ch. 14: fixed, space padded) lives in
 * sloth.h, already included above: aprs_packet_t's msg_addressee
 * (#254 slice 4) and this file's aprs_msg_t share the one constant. */
#define APRS_MSG_TEXT_MAX  67
#define APRS_MSG_ID_MAX    5

typedef enum {
    APRS_MSG_MESSAGE = 1,
    APRS_MSG_ACK,
    APRS_MSG_REJ,
    APRS_MSG_BULLETIN,           /* addressee BLN0-BLN9 (+ group name) */
    APRS_MSG_ANNOUNCEMENT        /* addressee BLNA-BLNZ */
} aprs_msg_kind_t;

typedef struct {
    aprs_msg_kind_t kind;
    char addressee[APRS_MSG_ADDR_LEN + 1];  /* trailing spaces removed */
    char text[APRS_MSG_TEXT_MAX + 1];       /* "" for an ack or a rej */
    char id[APRS_MSG_ID_MAX + 1];           /* "" when there is none */
} aprs_msg_t;

/* ":ADDRESSEE:text{id". 0 with *out filled, -1 when info is not a
 * message: no ':' data type, shorter than the fixed part, no second
 * ':' at offset 10, an addressee byte outside printable ASCII or an
 * all-space addressee. Trailing CR / LF are ignored. The text is what
 * precedes the first '{', printable ASCII kept and every other byte
 * '?', cut at APRS_MSG_TEXT_MAX. The id is 1-5 of [A-Za-z0-9] running
 * to the end; anything else after '{' (APRS 1.1's reply-ack "{MM}AA"
 * included) leaves the id absent, never cut to fit. A text that is
 * "ack" or "rej" and then 1-5 of [A-Za-z0-9] to the end is an ACK / REJ
 * carrying that id, with no text. A bulletin or an announcement is
 * decided by the addressee first, so neither is ever an ACK. */
int aprs_info_message_decode(const uint8_t *info, size_t len, aprs_msg_t *out);

#define APRS_WX_WIND_DIR   0x0001u
#define APRS_WX_WIND       0x0002u
#define APRS_WX_GUST       0x0004u
#define APRS_WX_TEMP       0x0008u
#define APRS_WX_RAIN_1H    0x0010u
#define APRS_WX_RAIN_24H   0x0020u
#define APRS_WX_RAIN_MID   0x0040u
#define APRS_WX_HUMIDITY   0x0080u
#define APRS_WX_PRESSURE   0x0100u
#define APRS_WX_LUMINOSITY 0x0200u

/* Values in the units the station sent, converted nowhere: a caller
 * that wants SI converts once, knowing which it has. A field is read
 * only when its bit is set in `has`. */
typedef struct {
    unsigned has;
    int month, day, hour, minute;  /* the report's own MDHM, as sent */
    int wind_dir_deg;              /* 0-360 */
    int wind_mph;                  /* sustained, one-minute */
    int gust_mph;                  /* five-minute peak */
    int temp_f;                    /* may be negative */
    int rain_1h_cin;               /* hundredths of an inch */
    int rain_24h_cin;
    int rain_midnight_cin;
    int humidity_pct;              /* 1-100; "00" on the air is 100 */
    int pressure_dmbar;            /* tenths of a millibar */
    int luminosity_wm2;            /* 'L' 0-999, 'l' 1000-1999 */
} aprs_wx_t;

/* The positionless weather report only (APRS101 ch. 12): '_', eight
 * digits MDHM, then cDDD sSSS gGGG tTTT in that order, then any of
 * rRRR pPPP PPPP hHH bBBBBB LLLL lLLL. 0 with *out filled, -1 when
 * info is not one: no '_', a timestamp that is not eight digits with
 * month 1-12, day 1-31, hour 0-23 and minute 0-59, or one of the four
 * fixed fields missing or malformed. A field of dots or spaces is
 * absent, and so is a wind direction over 360: never clamped. The first
 * byte after the four that is not a known field (or is one malformed)
 * ends the report: what follows is the software and unit type, which
 * this does not return. Weather that follows a position is not decoded
 * here; it needs the position formats, which this slice does not have. */
int aprs_info_weather_decode(const uint8_t *info, size_t len, aprs_wx_t *out);

#define APRS_TP_MAX_PATH  8
#define APRS_TP_ELEM_MAX  9

typedef struct {
    char call[APRS_TP_ELEM_MAX + 1];  /* a call, an alias or "TCPIP" */
    uint8_t repeated;                 /* written with a trailing '*' */
} aprs_tp_elem_t;

typedef struct {
    char source[APRS_CALL_MAX + 1];
    char dest[APRS_CALL_MAX + 1];
    int  npath;
    aprs_tp_elem_t path[APRS_TP_MAX_PATH];
    const uint8_t *inner;        /* the carried packet's information field */
    size_t inner_len;
} aprs_third_party_t;

/* The third-party header (APRS101 ch. 17): '}' then the carried packet
 * in monitor form, "SOURCE>DEST,PATH,...:info". A station sending one
 * is gating traffic from another network onto RF, which is the only
 * igate evidence there is over the air (q constructs exist on APRS-IS
 * alone); the outer frame's source is that station, and this returns
 * who it carried and by what path. 0 with *out filled, -1 when info is
 * not one: no '}', no '>' or no ':', a source or destination that is
 * not a callsign, an empty or over-long path element or one with a
 * byte outside [A-Za-z0-9-], or more than APRS_TP_MAX_PATH elements. */
int aprs_info_third_party(const uint8_t *info, size_t len, aprs_third_party_t *out);

#endif
