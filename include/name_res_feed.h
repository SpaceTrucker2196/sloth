#ifndef NAME_RES_FEED_H
#define NAME_RES_FEED_H

#include <time.h>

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
 * Only the window is this module's: N is read where a count is
 * compared against it, which is not built yet (no ALERT_TYPE_* reads
 * name_res_feed_count() today — see name_res.h's own note).
 *
 * IPv4 only (owner ruling, name_res.h). A sender address with a ':' is
 * IPv6 and is dropped here rather than silently truncated into
 * NAME_RES_ADDR_MAX and risking two different IPv6 responders folding
 * onto the same stored prefix. */

#define NAME_RES_FEED_WINDOW_S 900

/* Folds raw_name (name_res_fold) and records it for responder at now.
 * No-op if responder or raw_name is empty/NULL, or responder is an
 * IPv6 literal (contains ':'). Thread-safe. */
void name_res_feed(const char *responder, const char *raw_name, time_t now);

/* name_res_distinct_count() at the fixed window above. 0 if responder
 * has no row. Thread-safe. Exposed for the slice that reads rule (a)
 * from an alert rule; nothing calls it yet. */
int name_res_feed_count(const char *responder, time_t now);

/* Resets all fed state (for testing). */
void name_res_feed_clear(void);

#endif /* NAME_RES_FEED_H */
