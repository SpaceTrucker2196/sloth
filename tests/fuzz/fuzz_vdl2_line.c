#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "sloth.h"
#include "vdl2.h"

/* libFuzzer smoke target for --vdl2 (#301 slice 1, 2026-12-31).
 *
 * The bytes are what sits in the file sloth-rf was pointed at:
 * dumpvdl2's JSON lines or anything else - brackets nested past the
 * depth bound and closed by the wrong kind, strings with every escape
 * and none, numbers with exponents, bare nan and inf, NUL inside a
 * line, keys repeated, the payload node where an address should be.
 * The input is cut at '\n' as the reader cuts it; each line is parsed
 * in place (the last one ends where libFuzzer's own buffer does, so an
 * over-read there is caught) and fed into the table, which is then
 * polled and every row signed, so the merge, the eviction and the bands
 * run on whatever the parser let through. Nothing is kept between inputs and no corpus is saved. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static sloth_state_t s;
    vdl2_reset();
    vdl2_set_source("file:/fuzz/vdl2.json");
    const char *p = (const char *)data, *e = p + size;
    time_t wall = 1800000000;
    while (p < e) {
        const char *nl = memchr(p, '\n', (size_t)(e - p));
        size_t n = nl ? (size_t)(nl - p) : (size_t)(e - p);
        vdl2_msg_t m;
        int why = 0;
        (void)vdl2_line_parse(p, n, &m, &why);
        (void)vdl2_reject_name(why);
        (void)vdl2_feed_line(p, n, wall++);
        p += n + (nl ? 1 : 0);
    }
    vdl2_health_poll(&s, wall);
    for (int i = 0; s.vdl2_rows && i < s.vdl2_count; i++) {
        const vdl2_station_t *st = &s.vdl2_rows[i];
        (void)vdl2_station_sig(st);
        (void)vdl2_addr_type_name(st->type);
        (void)vdl2_status_name(st->status);
        (void)vdl2_cr_name(st->cr);
        (void)vdl2_frame_name(st->frame_type);
        (void)vdl2_cmd_name(st->cmd);
    }
    return 0;
}
