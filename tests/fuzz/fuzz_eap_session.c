#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "eap_session.h"
#include "eap_parse.h"

/* libFuzzer smoke target for the #273 week-2 slice: eap_session.c is
 * the first caller of eap_tls_reasm_feed() / tls_extract_leaf_cert() /
 * x509_leaf_parse(), so every byte that reaches the leaf decoder is
 * now attacker-controlled through one more hop than fuzz_x509_leaf.c
 * or fuzz_eap_tls_reassemble.c exercise alone.
 *
 * Input is read as a script of fragments, same shape as
 * fuzz_eap_tls_reassemble.c: op(1) selects one of four (station,
 * bssid) pairs and the Flags bits, len(1) bounds how many of the
 * following bytes are this fragment's TLS data. The table is global
 * and not reset between inputs -- accumulated state across many
 * inputs is a harder test than a fresh table each time. */

static eap_session_tab_t g_t;
static int               g_init;

static const uint8_t PAIRS[4][12] = {
    { 0x02,0,0,0,0,0x01,  0x02,0,0,0,0,0x11 },
    { 0x02,0,0,0,0,0x02,  0x02,0,0,0,0,0x12 },
    { 0x02,0,0,0,0,0x03,  0x02,0,0,0,0,0x13 },
    { 0x02,0,0,0,0,0x04,  0x02,0,0,0,0,0x14 },
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) { eap_session_init(&g_t); g_init = 1; }

    uint64_t now_us = 1000;
    time_t   now     = 1000;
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

        int rc = eap_session_tls_fragment(&g_t, pair, pair + 6, flags,
                                          take > 0 ? p : NULL, take,
                                          now_us++, now++);
        if (g_t.n > EAP_SESSION_MAX) abort();

        const sloth_eap_session_t *s = eap_session_find(&g_t, pair, pair + 6);
        if (rc && (!s || !s->have_cert)) abort();

        p += take;
        left -= (size_t)take;
    }
    return 0;
}
