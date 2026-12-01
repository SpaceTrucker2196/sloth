#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "remote_id.h"

/* libFuzzer smoke target for the #265 slice 1 decoders. The first byte
 * picks a decoder; the rest is its input, with the transport's fixed
 * prefix written in for the two modes that would otherwise spend the
 * run looking for it. The input is an allocation of exactly its length,
 * so an over-read meets the redzone. Holds beyond "no fault": a refused
 * frame is all zero, counts stay in bounds, and an undecoded message's
 * union is zero. */

static int all_zero(const void *v, size_t n) {
    const uint8_t *p = v;
    for (size_t i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

static void check_msg(const remote_id_msg_t *m) {
    if (!m->decoded && !all_zero(&m->u, sizeof(m->u))) abort();
    if (m->type == REMOTE_ID_T_PACK || m->version > 15) abort();
    if (m->decoded && m->type == REMOTE_ID_T_BASIC &&
        !memchr(m->u.basic.text, 0, sizeof(m->u.basic.text)))
        abort();
    if (m->decoded && m->type == REMOTE_ID_T_LOCATION &&
        m->u.location.track_deg > 359)
        abort();
}

static void check_frame(int rc, const remote_id_frame_t *f) {
    if (rc != REMOTE_ID_OK) {
        if (!all_zero(f, sizeof(*f))) abort();
        return;
    }
    if (f->n < 1 || f->n > REMOTE_ID_PACK_MAX) abort();
    for (int i = 0; i < f->n; i++) check_msg(&f->msg[i]);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    static remote_id_frame_t f;
    remote_id_msg_t m;
    unsigned mode = data[0] & 3;
    size_t n = size - 1;
    uint8_t *b = malloc(n ? n : 1);
    if (!b) return 0;
    if (n) memcpy(b, data + 1, n);
    if (mode == 0) {
        if (remote_id_msg_decode(b, n, &m) == REMOTE_ID_OK) check_msg(&m);
        else if (!all_zero(&m, sizeof(m))) abort();
    } else if (mode == 1) {
        if (n) b[0] = 0x0D;
        check_frame(remote_id_ble_decode(REMOTE_ID_UUID16, b, n, &f), &f);
    } else if (mode == 2) {
        static const uint8_t pre[4] = { 0xFA, 0x0B, 0xBC, 0x0D };
        if (n >= 4) memcpy(b, pre, 4);
        check_frame(remote_id_beacon_decode(b, n, &f), &f);
    } else {
        check_frame(remote_id_ble_decode((uint16_t)n, b, n, &f), &f);
        check_frame(remote_id_beacon_decode(b, n, &f), &f);
    }
    free(b);
    return 0;
}
