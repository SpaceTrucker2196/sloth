#ifndef NBNS_SNOOP_H
#define NBNS_SNOOP_H

#include <stdint.h>
#include <time.h>
#include "sloth.h"

/* Parse a NetBIOS Name Service datagram (UDP/137 payload).
   Decodes NAME_QUERY and NAME_REGISTRATION records, updates the internal
   name table, and calls dns_set_resolved() for NB responses with IPs.
   Fills info/infosz with a human-readable description (like dns_snoop).
   Returns 1 if the packet was recognised and info was filled, 0 otherwise. */
int  nbns_snoop(const uint8_t *msg, int len, char *info, int infosz);

/* Same, with the clock supplied. The name table reclaims a row only once
   it has gone 3600 s unseen (#110), so tests drive aging through this
   entry point rather than waiting on the wall clock. */
int  nbns_snoop_at(const uint8_t *msg, int len, char *info, int infosz,
                   time_t now);

/* Same as nbns_snoop() / nbns_snoop_at(), but also given the packet's
 * source IP (the responder, for a NAME_QUERY response). Each resolved
 * NB answer feeds (#220) name_res_feed(sender_ip, name, now) in
 * addition to everything nbns_snoop_at() already does. sender_ip may
 * be NULL, which behaves exactly like the plain entry points. */
int  nbns_snoop_from(const char *sender_ip, const uint8_t *msg, int len,
                     char *info, int infosz);
int  nbns_snoop_from_at(const char *sender_ip, const uint8_t *msg, int len,
                        char *info, int infosz, time_t now);

/* Copy the current name table into state under lock. */
void nbns_snapshot(sloth_state_t *s);

/* Clear the name table. */
void nbns_clear(void);

#endif /* NBNS_SNOOP_H */
