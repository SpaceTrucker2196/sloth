#ifndef SLOTH_NAME_RES_H
#define SLOTH_NAME_RES_H

#include <stddef.h>
#include <time.h>

/* Name-resolution poisoning: rule (a)'s counter (#220).
 *
 * Fed from the capture path since the sender-IP-plumbing slice:
 * nbns_snoop, mdns_snoop and llmnr_snoop each call name_res_feed()
 * (name_res_feed.h, the one process-wide table) on a response that
 * resolves a name. Still no ALERT_TYPE_*, no schema, no JSONL, no
 * daemon switch and no view — nothing reads name_res_feed_count() yet,
 * so data flows in and nowhere out. The owner ruling 2026-11-28 that
 * started this module as "a pure module first with no alert kind"
 * still holds for the alert itself; this module remains the one piece
 * of the detector the owner has ruled on, 2026-12-02
 * (research/tools/responder.md): rule (a) fires, "one responder
 * answers N or more distinct names within T". Rule (b) (the answered
 * name differs from the responder's own known name) is a mark on top
 * of this, not built here — it needs the responder's own known name,
 * which this module does not read.
 *
 * research/tools/responder.md is why the count is by *distinct folded
 * name*, not by raw answer count: RFC 1001 §15.1.1 lets one NetBIOS
 * node own a unique name and a group name, and RFC 4795 §2.3's own
 * example host answers for "host1." and "host1.example.com." — both
 * ordinary, and neither should look like two names toward N. Folding
 * to the first label, case-folded, collapses the RFC 4795 pair; it does
 * not by itself collapse a NetBIOS unique/group pair, because those are
 * two genuinely different labels (that case is why the note recommends
 * N = 3, not N = 2).
 *
 * This module does not read the wire. It is handed a responder address
 * and an already-decoded name (nbns_snoop's decode_nb_name output, an
 * mDNS or LLMNR qname) by a caller that also decides which answers
 * qualify — the note's "counting only answers to a query heard on
 * multicast or broadcast" filter is the future caller's job, not this
 * table's.
 *
 * IPv4 only (owner ruling). The responder address is kept as the
 * dotted-quad text sloth already uses elsewhere, not a binary type, so
 * this header has no dependency on sloth.h.
 *
 * Shape: C99, fixed-size arrays, no allocation, no globals. All state
 * is in a name_res_table_t the caller owns.
 */

#define NAME_RES_MAX_RESPONDERS 64  /* distinct responder addresses tracked */
#define NAME_RES_MAX_NAMES       8  /* distinct names kept per responder    */
#define NAME_RES_NAME_MAX        32 /* bytes kept of one folded name        */
#define NAME_RES_ADDR_MAX        16 /* "255.255.255.255" + NUL              */

typedef struct {
    char   name[NAME_RES_NAME_MAX];
    time_t last_seen;
} name_res_entry_t;

typedef struct {
    char             addr[NAME_RES_ADDR_MAX];
    name_res_entry_t names[NAME_RES_MAX_NAMES];
    int              name_n;
    time_t           last_seen;
} name_res_responder_t;

typedef struct {
    name_res_responder_t rows[NAME_RES_MAX_RESPONDERS];
    int                  n;
} name_res_table_t;

void name_res_init(name_res_table_t *t);

/* Folds raw (a NUL-terminated name, already decoded off the wire) to
 * the form rule (a) counts by: the first label up to '.' or the end,
 * ASCII-lowercased, copied through netstr_copy (#138) so a control
 * octet in an attacker-supplied name becomes '?' rather than reaching
 * a later render. Writes at most outsz-1 bytes plus a NUL into out, or
 * writes nothing but the NUL if outsz is 0. Returns the folded length,
 * excluding the NUL. */
size_t name_res_fold(const char *raw, char *out, size_t outsz);

/* Records that responder answered for folded_name at now. folded_name
 * is compared as given — call name_res_fold() first. If the responder
 * has an existing row, this call first drops that row's names whose
 * last_seen is more than window_s before now, bounding the table's
 * growth over a run that never reaches N. If folded_name is already a
 * live name for this responder, only its last_seen advances. Otherwise
 * it is inserted; if the responder's name table is full, the name with
 * the oldest last_seen is evicted first. If responder is new and the
 * table of responders is itself full, the responder row with the
 * oldest last_seen is evicted first. responder longer than
 * NAME_RES_ADDR_MAX - 1 or folded_name longer than NAME_RES_NAME_MAX -
 * 1 is truncated, not refused. */
void name_res_record(name_res_table_t *t, const char *responder,
                      const char *folded_name, time_t now, int window_s);

/* The count of distinct folded names responder has answered that are
 * still within window_s of now. 0 if responder has no row. Read-only:
 * it does not evict a stale entry, only excludes it from the count, so
 * the table's growth bound is name_res_record()'s, not this call's. */
int name_res_distinct_count(const name_res_table_t *t, const char *responder,
                             time_t now, int window_s);

#endif /* SLOTH_NAME_RES_H */
