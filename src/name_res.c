#include <ctype.h>
#include <stdint.h>
#include <string.h>

#include "name_res.h"
#include "netstr.h"

void name_res_init(name_res_table_t *t) {
    memset(t, 0, sizeof(*t));
}

size_t name_res_fold(const char *raw, char *out, size_t outsz) {
    if (outsz == 0) return 0;
    size_t len = 0;
    while (raw[len] != '\0' && raw[len] != '.') len++;

    char lower[NAME_RES_NAME_MAX];
    size_t n = len < sizeof(lower) ? len : sizeof(lower);
    for (size_t i = 0; i < n; i++)
        lower[i] = (char)tolower((unsigned char)raw[i]);

    return netstr_copy(out, outsz, (const uint8_t *)lower, n);
}

/* Index of responder's row, or -1. */
static int find_responder(const name_res_table_t *t, const char *responder) {
    for (int i = 0; i < t->n; i++)
        if (strncmp(t->rows[i].addr, responder, sizeof(t->rows[i].addr) - 1) == 0)
            return i;
    return -1;
}

/* Index of the row with the oldest last_seen, among t->rows[0..t->n). */
static int oldest_responder(const name_res_table_t *t) {
    int victim = 0;
    for (int i = 1; i < t->n; i++)
        if (t->rows[i].last_seen < t->rows[victim].last_seen) victim = i;
    return victim;
}

static int oldest_name(const name_res_responder_t *r) {
    int victim = 0;
    for (int i = 1; i < r->name_n; i++)
        if (r->names[i].last_seen < r->names[victim].last_seen) victim = i;
    return victim;
}

/* Drops every name in r whose last_seen is more than window_s before
 * now, compacting the array. window_s <= 0 keeps everything: a
 * detector with no configured window should not age data out under
 * this call's feet. */
static void age_out(name_res_responder_t *r, time_t now, int window_s) {
    if (window_s <= 0) return;
    int kept = 0;
    for (int i = 0; i < r->name_n; i++) {
        if (now - r->names[i].last_seen <= (time_t)window_s)
            r->names[kept++] = r->names[i];
    }
    r->name_n = kept;
}

void name_res_record(name_res_table_t *t, const char *responder,
                      const char *folded_name, name_res_proto_t proto,
                      time_t now, int window_s) {
    int idx = find_responder(t, responder);
    name_res_responder_t *r;

    if (idx < 0) {
        if (t->n < NAME_RES_MAX_RESPONDERS) {
            idx = t->n++;
        } else {
            idx = oldest_responder(t);
        }
        r = &t->rows[idx];
        memset(r, 0, sizeof(*r));
        netstr_copy(r->addr, sizeof(r->addr), (const uint8_t *)responder,
                    strlen(responder));
    } else {
        r = &t->rows[idx];
        age_out(r, now, window_s);
    }

    for (int i = 0; i < r->name_n; i++) {
        if (strncmp(r->names[i].name, folded_name, sizeof(r->names[i].name) - 1) == 0) {
            r->names[i].last_seen = now;
            r->last_seen = now;
            return;
        }
    }

    int slot;
    if (r->name_n < NAME_RES_MAX_NAMES) {
        slot = r->name_n++;
    } else {
        slot = oldest_name(r);
    }
    netstr_copy(r->names[slot].name, sizeof(r->names[slot].name),
                (const uint8_t *)folded_name, strlen(folded_name));
    r->names[slot].last_seen = now;
    r->names[slot].proto = proto;
    r->last_seen = now;
}

int name_res_distinct_count(const name_res_table_t *t, const char *responder,
                             time_t now, int window_s) {
    int idx = find_responder(t, responder);
    if (idx < 0) return 0;
    const name_res_responder_t *r = &t->rows[idx];

    if (window_s <= 0) return r->name_n;

    int count = 0;
    for (int i = 0; i < r->name_n; i++)
        if (now - r->names[i].last_seen <= (time_t)window_s) count++;
    return count;
}

int name_res_distinct_count_non_mdns(const name_res_table_t *t,
                                      const char *responder,
                                      time_t now, int window_s) {
    int idx = find_responder(t, responder);
    if (idx < 0) return 0;
    const name_res_responder_t *r = &t->rows[idx];

    int count = 0;
    for (int i = 0; i < r->name_n; i++) {
        if (r->names[i].proto == NAME_RES_PROTO_MDNS) continue;
        if (window_s <= 0 || now - r->names[i].last_seen <= (time_t)window_s)
            count++;
    }
    return count;
}
