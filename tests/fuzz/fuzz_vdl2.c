#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "sloth.h"
#include "vdl2.h"

/* libFuzzer smoke target for --vdl2 (#301, 2026-12-31).
 *
 * The bytes are what sits in the file sloth was pointed at: dumpvdl2's
 * JSON (src/fmtr-json.c) or anything else - nested objects at every
 * depth this parser descends ("vdl2", "avlc", "src", "dst"), numbers
 * with exponents, overlong lines, truncated frames. The input is cut
 * at '\n' as the reader cuts it, each line parsed and fed into the
 * table at an input-chosen time, then polled, so the nested descent,
 * the two-stations-per-frame merge and the eviction policy all run on
 * whatever the parser let through. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static sloth_state_t s;
    vdl2_reset();
    vdl2_set_source("file:/fuzz/vdl2.jsonl");
    uint64_t step = size ? (uint64_t)data[0] * 1000u : 0;
    const char *p = (const char *)data, *e = p + size;
    while (p < e) {
        const char *nl = memchr(p, '\n', (size_t)(e - p));
        size_t n = nl ? (size_t)(nl - p) : (size_t)(e - p);
        if (n <= VDL2_MAX_LINE) {
            vdl2_msg_t m;
            int why;
            (void)vdl2_line_parse(p, n, &m, &why);
            (void)vdl2_feed_line(p, n, 1800000000 + step);
        }
        p += n + (nl ? 1 : 0);
    }
    vdl2_health_poll(&s, 1800000001 + step);
    return 0;
}
