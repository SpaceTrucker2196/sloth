#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "probe_feature.h"

/* libFuzzer smoke target for the #229 slice A1 feature module.
 *
 * The bytes are read twice. First whole, as one probe request's element
 * list. Then as a script for the aggregator: records of an opcode and a
 * few fields, each frame record carrying its own element list, so the
 * fuzzer reaches bursts, hops, evictions and the pair functions without
 * first having to find a well-formed frame.
 *
 * Each element list is copied into an allocation of exactly its length
 * before it is walked: a slice of the fuzzer's own buffer is followed
 * by more input, not by a redzone, and an over-read inside it would
 * pass unseen.
 *
 * What it holds beyond "no fault": every record's counts stay inside
 * their arrays, a rejected list leaves a zeroed record, pfeat_pair()
 * gives the same answer in either argument order, and the shutdown
 * flush leaves nothing open. */

static const uint8_t KEY[16] = { 0x73, 0x6c, 0x6f, 0x74, 0x68, 0x2d, 0x66, 0x75,
                                 0x7a, 0x7a, 0x2d, 0x6b, 0x65, 0x79, 0x21, 0x21 };

#define KEEP 4
static pfeat_agg_t   g_a;
static pfeat_burst_t g_last[KEEP];
static pfeat_span_t  g_span[KEEP];
static int           g_n;

static void check_burst(const pfeat_burst_t *b) {
    if (b->n_frames > PFEAT_FRAMES_MAX || b->n_ssid > PFEAT_SSID_MAX ||
        b->ie.n_tags > PFEAT_TAGS_MAX || b->ie.n_vendor > PFEAT_VENDOR_MAX ||
        b->n_frames == 0 || b->frames_total < b->n_frames ||
        b->last_us < b->first_us || b->band < PFEAT_BAND_2G4 ||
        b->band > PFEAT_BAND_6G || (b->mac[0] & 1))
        abort();
}

static void on_burst(const pfeat_burst_t *b, void *ctx) {
    (void)ctx;
    check_burst(b);
    int slot = g_n % KEEP;
    memcpy(&g_last[slot], b, sizeof(*b));
    memset(&g_span[slot], 0, sizeof(g_span[slot]));
    if (pfeat_span_add(&g_span[slot], b) != 0) abort();
    g_n++;
    int have = g_n < KEEP ? g_n : KEEP;
    for (int i = 0; i < have; i++) {
        pfeat_pair_t p, q;
        pfeat_rules_t r;
        pfeat_pair(&g_last[slot], &g_last[i], &p);
        pfeat_pair(&g_last[i], &g_last[slot], &q);
        if (memcmp(&p, &q, sizeof(p)) != 0) abort();
        if (!p.ie_valid && (p.ie_bits || p.ie_presence || p.ie_tags_differ)) abort();
        pfeat_cannot_link(&g_span[slot], &g_last[slot], &g_span[i], &g_last[i], &r);
        if (r.invalid) abort();
    }
}

static void one_list(const uint8_t *data, size_t size) {
    if (size > 4096) size = 4096;
    uint8_t *b = malloc(size ? size : 1);
    if (!b) return;
    if (size) memcpy(b, data, size);
    pfeat_ie_t ie;
    pfeat_ssid_t ss;
    if (pfeat_ie_extract(b, (int)size, KEY, &ie, &ss) != 0) {
        const uint8_t *z = (const uint8_t *)&ie;
        for (size_t i = 0; i < sizeof(ie); i++) if (z[i]) abort();
        if (ss.present || ss.wildcard || ss.digest) abort();
    } else if (ie.n_tags > PFEAT_TAGS_MAX || ie.n_vendor > PFEAT_VENDOR_MAX) {
        abort();
    }
    free(b);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    one_list(data, size);

    pfeat_agg_init(&g_a, KEY, on_burst, NULL);
    g_n = 0;
    uint64_t now = 1000000;
    const uint8_t *p = data;
    size_t left = size;
    while (left >= 2) {
        uint8_t op = p[0], arg = p[1];
        p += 2;
        left -= 2;
        if ((op & 3) == 1) {
            pfeat_agg_hop(&g_a, arg, now);
            continue;
        }
        if ((op & 3) == 2) {
            (void)pfeat_agg_flush(&g_a, now + (uint64_t)arg * 1000u);
            continue;
        }
        if (left < 5) break;
        pfeat_frame_t f;
        memset(&f, 0, sizeof(f));
        f.ta[0]   = (uint8_t)(op & 0x0c);        /* bits 2-3: a few addresses,   */
        f.ta[5]   = (uint8_t)(op >> 4);          /* a group one when arg says so */
        if (arg == 0xff) f.ta[0] |= 1;
        f.band    = (uint8_t)(arg & 3);          /* 0 is refused on purpose      */
        f.ifidx   = (uint8_t)((arg >> 2) & 0x0f);/* 8..15 are refused            */
        f.channel = p[0];
        f.rssi    = (int8_t)p[1];
        f.seq     = (uint16_t)(((unsigned)p[2] << 8 | p[3]) & 0x1fff);
        /* Time moves by up to 255 x 1 ms, or steps back 1 ms. */
        if (p[4] == 0) { if (now > 1000u) now -= 1000u; }
        else           now += (uint64_t)p[4] * 1000u;
        p += 5;
        left -= 5;
        size_t n = left ? p[0] : 0;
        if (left) { p++; left--; }
        if (n > left) n = left;
        uint8_t *ies = malloc(n ? n : 1);
        if (!ies) break;
        if (n) memcpy(ies, p, n);
        f.ts_us = now;
        f.ies   = ies;
        f.ielen = (int)n;
        (void)pfeat_agg_observe(&g_a, &f);
        free(ies);
        p += n;
        left -= n;
    }
    (void)pfeat_agg_flush(&g_a, UINT64_MAX);
    if (pfeat_agg_open_count(&g_a) != 0) abort();
    if (g_a.n_bursts != (uint32_t)g_n) abort();
    return 0;
}
