#ifndef LLMNR_SNOOP_H
#define LLMNR_SNOOP_H

#include <stdint.h>
#include <time.h>

/* Parse one LLMNR datagram (UDP/5355 payload, RFC 4795). The wire
 * format is the DNS header/question/answer shape (RFC 4795 §2.1); this
 * reader keeps no table of its own — unlike nbns_snoop / mdns_snoop,
 * LLMNR is a single question answered once, not a set of long-lived
 * names — and exists only to (a) describe the packet for the packets
 * view like dns_snoop/nbns_snoop do, and (b) feed #220's name_res
 * module: sender_ip is the packet's source IP (the responder), and
 * each A/AAAA answer feeds name_res_feed(sender_ip, name, now).
 * sender_ip may be NULL, in which case nothing is fed.
 * Fills info/infosz with a human-readable description.
 * Returns 1 if the packet was recognised and info was filled, 0
 * otherwise. */
int llmnr_snoop_from(const char *sender_ip, const uint8_t *msg, int len,
                     char *info, int infosz);

/* Same, with the clock supplied — tests drive the feed's window through
 * this entry point rather than the wall clock. */
int llmnr_snoop_from_at(const char *sender_ip, const uint8_t *msg, int len,
                        char *info, int infosz, time_t now);

#endif /* LLMNR_SNOOP_H */
