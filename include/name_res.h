#ifndef SLOTH_NAME_RES_H
#define SLOTH_NAME_RES_H

#include <stddef.h>
#include <time.h>

/* Name-resolution poisoning: rule (a)'s counter (#220).
 *
 * Fed from the capture path since the sender-IP-plumbing slice:
 * nbns_snoop, mdns_snoop and llmnr_snoop each call name_res_feed()
 * (name_res_feed.h, the one process-wide table) on a response that
 * resolves a name. Read since the alert slice (2026-12-10) by
 * `rule_nr_poison()` (src/alerts/rules_wired.c), which fires
 * `ALERT_TYPE_NR_POISON` WARN per the owner's 2026-12-02 ruling
 * (research/tools/responder.md): rule (a), "one responder answers N
 * or more distinct names within T", N operator-tunable
 * (`--tune nr.poison_n`), T the fixed 900 s above. Still no schema and
 * no JSONL change — the alert rides the existing generic alert
 * record. Rule (b) (the answered name differs from the responder's
 * own known name) is a mark on top of this, not built here — it needs
 * the responder's own known name, which this module does not read.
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

/* Which snoop fed a name (#288's field data: an honest mDNS host
 * routinely answers for several names of its own — service-instance
 * hosts, the sleep-proxy name, per-interface variants — in a way an
 * honest LLMNR/NBT-NS host does not; see name_res_distinct_count_non_mdns().
 * Set once, at the name's first insertion, and never changed on a
 * repeat answer — a folded name keeps the protocol it was first seen
 * under, matching name_res_record()'s existing "repeat only refreshes
 * last_seen" rule. */
typedef enum {
    NAME_RES_PROTO_MDNS = 0,
    NAME_RES_PROTO_LLMNR,
    NAME_RES_PROTO_NBNS,
} name_res_proto_t;

typedef struct {
    char             name[NAME_RES_NAME_MAX];
    time_t           last_seen;
    name_res_proto_t proto;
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

/* Records that responder answered for folded_name, via proto, at now.
 * folded_name is compared as given — call name_res_fold() first. If the
 * responder has an existing row, this call first drops that row's
 * names whose last_seen is more than window_s before now, bounding the
 * table's growth over a run that never reaches N. If folded_name is
 * already a live name for this responder, only its last_seen advances
 * (proto is left as first recorded). Otherwise it is inserted with
 * proto; if the responder's name table is full, the name with the
 * oldest last_seen is evicted first. If responder is new and the table
 * of responders is itself full, the responder row with the oldest
 * last_seen is evicted first. responder longer than NAME_RES_ADDR_MAX -
 * 1 or folded_name longer than NAME_RES_NAME_MAX - 1 is truncated, not
 * refused. */
void name_res_record(name_res_table_t *t, const char *responder,
                      const char *folded_name, name_res_proto_t proto,
                      time_t now, int window_s);

/* The count of distinct folded names responder has answered that are
 * still within window_s of now. 0 if responder has no row. Read-only:
 * it does not evict a stale entry, only excludes it from the count, so
 * the table's growth bound is name_res_record()'s, not this call's. */
int name_res_distinct_count(const name_res_table_t *t, const char *responder,
                             time_t now, int window_s);

/* The same count, restricted to names whose recorded proto is not
 * NAME_RES_PROTO_MDNS — i.e. LLMNR or NBT-NS. #288: an honest mDNS host
 * (avahi, an Apple sleep proxy) routinely answers 3+ distinct names of
 * its own, which the plain count above cannot tell apart from a
 * Responder/Inveigh run; LLMNR and NBT-NS answers carry no such benign
 * multi-name shape, so rule_nr_poison() gates its default threshold on
 * this count instead and reserves the plain count (above) for a much
 * higher, mDNS-inclusive bar. Same window and eviction rules as
 * name_res_distinct_count(). */
int name_res_distinct_count_non_mdns(const name_res_table_t *t,
                                      const char *responder,
                                      time_t now, int window_s);

#endif /* SLOTH_NAME_RES_H */
