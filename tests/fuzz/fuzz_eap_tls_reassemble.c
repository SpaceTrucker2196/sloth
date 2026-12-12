#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "eap_tls_reassemble.h"
#include "eap_parse.h"

/* libFuzzer smoke target for the #273 week-1 slice.
 *
 * Every byte of a fragment -- the Flags octet and the TLS record bytes
 * after it -- comes from whichever side of the air link sent it, so
 * every field eap_tls_reasm_feed() reads is attacker-controlled. The
 * input is read as a script of fragments: op(1) selects one of four
 * (station, bssid) pairs and the Flags bits to apply (S, M, or
 * neither), len(1) bounds how many of the following bytes are this
 * fragment's TLS data. The reassembler is global and not reset between
 * inputs -- like tests/fuzz/fuzz_probe_feature.c, accumulated state
 * across many inputs is a harder test than a fresh table each time. */

static eap_tls_reasm_t g_r;
static int             g_init;

static const uint8_t PAIRS[4][12] = {
    { 0x02,0,0,0,0,0x01,  0x02,0,0,0,0,0x11 },
    { 0x02,0,0,0,0,0x02,  0x02,0,0,0,0,0x12 },
    { 0x02,0,0,0,0,0x03,  0x02,0,0,0,0,0x13 },
    { 0x02,0,0,0,0,0x04,  0x02,0,0,0,0,0x14 },
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) { eap_tls_reasm_init(&g_r); g_init = 1; }

    uint64_t now = 1000;
    const uint8_t *p = data;
    size_t left = size;

    while (left >= 2) {
        uint8_t op  = p[0];
        uint8_t len = p[1];
        p += 2; left -= 2;

        const uint8_t *pair = PAIRS[op & 0x03];
        int flags = 0;
        if (op & 0x04) flags |= EAP_TLS_FLAG_START;
        if (op & 0x08) flags |= EAP_TLS_FLAG_MORE;

        int take = len;
        if ((size_t)take > left) take = (int)left;

        const uint8_t *out_buf = NULL;
        int out_len = -1;
        int done = eap_tls_reasm_feed(&g_r, pair, pair + 6, flags,
                                      take > 0 ? p : NULL, take, now++,
                                      &out_buf, &out_len);

        if (g_r.n > EAP_TLS_REASM_MAX_SESSIONS) abort();
        if (done) {
            if (!out_buf || out_len <= 0 || out_len > EAP_TLS_REASM_MAX_BYTES)
                abort();
            if (eap_tls_reasm_truncated(&g_r, pair, pair + 6) &&
                out_len != EAP_TLS_REASM_MAX_BYTES)
                abort();
        } else if (out_len != -1) {
            abort();   /* out_len must stay untouched when not done */
        }

        p += take;
        left -= (size_t)take;
    }
    return 0;
}
