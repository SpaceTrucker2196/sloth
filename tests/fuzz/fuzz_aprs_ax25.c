#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "sloth.h"
#include "aprs_ax25.h"

/* libFuzzer smoke target for the #254 slice 1 decoders.
 *
 * The bytes are read twice. First as what an AGW port would send: the
 * stream is walked frame by frame the way a reader will walk it, each
 * 'K' frame's AX.25 decoded and its information field given to the
 * three APRS decoders. Then as one bare AX.25 frame and one bare
 * information field, so the decoders are reached without the fuzzer
 * first having to find a well-formed header.
 *
 * Each inner slice is copied into an allocation of exactly its length
 * before it is decoded: a slice of the fuzzer's own buffer is followed
 * by more input, not by a redzone, and an over-read inside it would
 * pass unseen. */

static void info_decoders(const uint8_t *info, size_t len, int depth) {
    uint8_t *b = malloc(len ? len : 1);
    if (!b) return;
    if (len) memcpy(b, info, len);
    aprs_msg_t m;
    aprs_wx_t w;
    aprs_third_party_t t;
    (void)aprs_info_message_decode(b, len, &m);
    (void)aprs_info_weather_decode(b, len, &w);
    if (aprs_info_third_party(b, len, &t) == 0 && t.inner && depth < 2)
        info_decoders(t.inner, t.inner_len, depth + 1);
    free(b);
}

static void ax25_frame(const uint8_t *frame, size_t len) {
    uint8_t *b = malloc(len ? len : 1);
    if (!b) return;
    if (len) memcpy(b, frame, len);
    aprs_ax25_ui_t u;
    if (aprs_ax25_ui_decode(b, len, &u) == APRS_AX25_OK && u.info)
        info_decoders(u.info, u.info_len, 0);
    free(b);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const uint8_t *p = data;
    size_t left = size;
    for (;;) {
        aprs_agw_hdr_t h;
        long n = aprs_agw_frame_parse(p, left, &h);
        if (n <= 0 || (size_t)n > left) break;
        if (h.ax25) ax25_frame(h.ax25, h.ax25_len);
        p += n;
        left -= (size_t)n;
    }
    ax25_frame(data, size);
    info_decoders(data, size, 0);
    return 0;
}
