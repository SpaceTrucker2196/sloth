#ifndef NAME_RES_FEED_H
#define NAME_RES_FEED_H

#include <time.h>
#include "name_res.h"   /* NAME_RES_ADDR_MAX, NAME_RES_MAX_NAMES, NAME_RES_MAX_RESPONDERS */

/* The shared sink for #220's rule (a) counter (name_res.h/.c).
 *
 * name_res.c is deliberately global-free: "all state is in a
 * name_res_table_t the caller owns". Three different parsers can learn
 * of a name-resolution answer — nbns_snoop, mdns_snoop and, since this
 * module, llmnr_snoop — and rule (a) is about one responder address
 * across all three protocols, so the table has to be one process-wide
 * instance, not one per parser. This file is that owner.
 *
 * research/tools/responder.md's recommendation (owner ruling
 * 2026-12-02): rule (a) fires at N = 3 distinct names within T = 900 s.
 * The window is fixed here; N is operator-tunable (`--tune
 * nr.poison_n`, src/tune.c) and read by rule_nr_poison()
 * (src/alerts/rules_wired.c), the alert this module now feeds.
 *
 * IPv4 only (owner ruling, name_res.h). A sender address with a ':' is
 * IPv6 and is dropped here rather than silently truncated into
 * NAME_RES_ADDR_MAX and risking two different IPv6 responders folding
 * onto the same stored prefix. */

#define NAME_RES_FEED_WINDOW_S 900

/* rule (a)'s N, before the operator moves it (src/tune.c "nr.poison_n").
 * The research note's floor: RFC 4795's own example host answers for
 * two names and a NetBIOS node for at least a unique name and usually
 * a group name, so N below 3 fires on hosts the RFCs describe. Applied
 * to the non-mDNS count (name_res_feed_count_non_mdns()) since #288. */
#define NAME_RES_POISON_N_DEFAULT 3

/* rule (a)'s mDNS-inclusive N (src/tune.c "nr.poison_n_mdns"), #288's
 * field data: an honest avahi/Bonjour host answers for several of its
 * own names (service-instance hosts, the sleep-proxy name, per-
 * interface variants) well past NAME_RES_POISON_N_DEFAULT in ordinary
 * operation, so a responder with no LLMNR/NBT-NS answers needs a much
 * higher bar before rule (a) fires. Capped at NAME_RES_MAX_NAMES like
 * nr.poison_n — above it the rule could never fire on this path either. */
#define NAME_RES_POISON_N_MDNS_DEFAULT NAME_RES_MAX_NAMES

/* Folds raw_name (name_res_fold) and records it for responder, tagged
 * with proto, at now. No-op if responder or raw_name is empty/NULL, or
 * responder is an IPv6 literal (contains ':'). Thread-safe. */
void name_res_feed(const char *responder, const char *raw_name,
                    name_res_proto_t proto, time_t now);

/* name_res_distinct_count() at the fixed window above. 0 if responder
 * has no row. Thread-safe. Read by rule_nr_poison()
 * (src/alerts/rules_wired.c) for every address name_res_feed_responders()
 * lists. */
int name_res_feed_count(const char *responder, time_t now);

/* name_res_distinct_count_non_mdns() at the fixed window above — the
 * count rule_nr_poison() gates its default (non-mDNS-inclusive)
 * threshold on, since #288. Same contract as name_res_feed_count()
 * otherwise. */
int name_res_feed_count_non_mdns(const char *responder, time_t now);

/* Copies up to max tracked responder addresses (NAME_RES_ADDR_MAX bytes
 * each, NUL-terminated) into out[]. Returns the number written. The
 * order is the table's own (insertion order modulo eviction) and is
 * not meaningful on its own — rule_nr_poison() reads each one back
 * through name_res_feed_count() to get its current windowed count.
 * Thread-safe. */
int name_res_feed_responders(char out[][NAME_RES_ADDR_MAX], int max);

/* Resets all fed state (for testing). */
void name_res_feed_clear(void);

#endif /* NAME_RES_FEED_H */
