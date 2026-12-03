#ifndef CAPTURE_APRS_AGW_READER_H
#define CAPTURE_APRS_AGW_READER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "aprs_ax25.h"

/* ── The receive-only AGW reader: #254 slice 2 (2026-12-02) ───────
 *
 * The I/O half of src/aprs_ax25.h: a TCP client of Dire Wolf's AGW
 * port that asks for received raw frames and hands each one's AX.25
 * bytes to a callback. It is a module and nothing else. No flag
 * configures it, no daemon loop steps it, no thread runs it, nothing in
 * src/ calls it (tests/test_aprs_agw_reader.c walks src/ and fails if
 * something does); the --aprs agw:// source that will is slice 3 and
 * the stored fields are slice 4. --aprs still reads Dire Wolf's log
 * and only the log.
 *
 * What it puts on the socket, in whole: one 36-byte frame per
 * connection, the 'k' registration aprs_agw_build_raw_monitor() builds
 * ("send me received frames in raw AX.25"). The file has one call that
 * writes to a descriptor and that buffer is its only argument; there
 * is no code here that could ask the TNC to transmit. It is written
 * once per connection and never repeated: a second 'k' is at best
 * redundant and, on an engine that treats the registration as a
 * toggle, would switch the stream off.
 *
 * Loopback only (owner ruling 2026-11-30, #254 question 4). The host is
 * a numeric address in 127.0.0.0/8 or ::1. A name is refused (it would
 * be a resolver lookup), and so are 0.0.0.0, :: and a v4-mapped
 * address. The stored address is checked again before every connect.
 *
 * AGW and not KISS is still an agent's choice awaiting the owner, as
 * src/aprs_ax25.h says; the rulings of 2026-11-30 are worded agw://
 * but none of them is that choice.
 *
 * Nothing here blocks or sleeps. The caller owns the clock and calls
 * aprs_agw_reader_step() with a monotonic time; each step does at most
 * one connect attempt and a bounded number of reads. One reader has
 * one owner: no locking, and the callback must not step or close the
 * reader it was called from.
 *
 * The stream is whatever is listening on the port. A DataLen over
 * APRS_AGW_DATA_MAX drops the connection (an AGW stream cannot be
 * resynchronised); a partial frame waits for the next read. A 'K'
 * frame says a frame passed through the TNC, not that it was heard on
 * the air (src/aprs_ax25.h): the callback gets the bytes and decides
 * nothing. */

#define APRS_AGW_RD_BUF             (APRS_AGW_HDR_LEN + APRS_AGW_DATA_MAX)
#define APRS_AGW_RD_BACKOFF_MIN_MS  2000u    /* wait after the first failure */
#define APRS_AGW_RD_BACKOFF_MAX_MS  60000u   /* and the most it ever waits */
#define APRS_AGW_RD_CONNECT_MS      3000u    /* an unanswered connect is a failure */
#define APRS_AGW_RD_STEP_READS      8        /* reads per step, at most */

typedef enum {
    APRS_AGW_RD_OFF = 0,        /* never set up, or closed: a zeroed
                                 * struct is inert */
    APRS_AGW_RD_REFUSED,        /* the host was refused; never dials */
    APRS_AGW_RD_DISCONNECTED,   /* waiting for next_try_ms */
    APRS_AGW_RD_CONNECTING,     /* connect or the registration pending */
    APRS_AGW_RD_CONNECTED       /* registered, reading */
} aprs_agw_rd_state_t;

/* One received raw frame: the AX.25 bytes of a 'K' frame, len > 0,
 * valid for the call only. `port` is the AGW radio port. */
typedef void (*aprs_agw_rd_frame_fn)(void *ctx, uint8_t port,
                                     const uint8_t *ax25, size_t len);

/* Plain counters since aprs_agw_reader_init(). No JSONL field or
 * sensor_health block reads them yet (slice 4). */
typedef struct {
    unsigned long attempts;       /* connects tried */
    unsigned long connects;       /* reached CONNECTED */
    unsigned long connect_fails;  /* refused, timed out or failed first */
    unsigned long disconnects;    /* the server closed, or a read failed */
    unsigned long bad_streams;    /* dropped by sloth: DataLen over the cap */
    unsigned long frames;         /* whole AGW frames, any kind */
    unsigned long raw_frames;     /* 'K' frames handed to the callback */
    unsigned long bytes_out;      /* 36 a connection, and nothing else */
    unsigned long long bytes_in;
} aprs_agw_rd_counters_t;

typedef struct {
    aprs_agw_rd_state_t state;
    int       fd;                 /* a descriptor only while CONNECTING
                                   * or CONNECTED */
    struct sockaddr_storage addr; /* the checked loopback address */
    socklen_t addr_len;
    char      host[48];           /* its canonical text */
    int       port;
    aprs_agw_rd_frame_fn fn;
    void     *ctx;
    uint64_t  next_try_ms;        /* DISCONNECTED: dial at or after this */
    uint64_t  dial_ms;            /* CONNECTING: when the connect began */
    unsigned  backoff_ms;         /* the wait the next failure will set */
    int       last_errno;         /* why the last link went down; 0 for
                                   * a server that closed */
    size_t    reg_sent;           /* of the 36, this connection */
    size_t    n;                  /* bytes held in buf */
    aprs_agw_rd_counters_t c;
    uint8_t   buf[APRS_AGW_RD_BUF];
} aprs_agw_reader_t;

/* Set *r up for HOST (numeric, loopback) and PORT 1..65535. 0 with the
 * state DISCONNECTED and the first connect due at once, or -1 with err
 * and the state REFUSED, which no step ever leaves. Opens nothing. fn
 * may be NULL: frames are then framed, counted and dropped. */
int aprs_agw_reader_init(aprs_agw_reader_t *r, const char *host, int port,
                         aprs_agw_rd_frame_fn fn, void *ctx,
                         char *err, size_t errsz);

/* One non-blocking step at monotonic `mono_ms`: dial when one is due,
 * finish a connect and write the registration, read what has arrived
 * and call fn for each raw frame. Returns the state after it. A failed
 * connect, a server that closes and a bad stream each leave the reader
 * DISCONNECTED with the next attempt backoff_ms away, doubled per
 * failure from APRS_AGW_RD_BACKOFF_MIN_MS to APRS_AGW_RD_BACKOFF_MAX_MS
 * and back to the minimum once a whole frame has been framed. */
aprs_agw_rd_state_t aprs_agw_reader_step(aprs_agw_reader_t *r, uint64_t mono_ms);

/* Close the socket if one is open and leave the reader OFF. The
 * counters stay readable. Safe on a zeroed struct and on NULL. */
void aprs_agw_reader_close(aprs_agw_reader_t *r);

#endif /* CAPTURE_APRS_AGW_READER_H */
