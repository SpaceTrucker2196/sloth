#ifndef BT_PKT_LOG_H
#define BT_PKT_LOG_H

#include <stddef.h>
#include <time.h>
#include "sloth.h"
#include "btle_ll.h"
#include "bredr_bb.h"

/* The live Bluetooth packet log: the newest MAX_BT_PKTS packets off the
 * Ubertooth stream (--bt-capture, docs/wiki/ubertooth.md), one entry per
 * record the link-layer parsers were given. It is what the [^] view
 * draws and what the `bt_packet` record carries to a data-socket
 * reader.
 *
 * Receive-only, like the stream: an entry is made from a record the
 * operator's own capture tool wrote. Nothing is asked of the dongle.
 *
 * What an entry holds is what src/btle_ll.c and src/bredr_bb.c decoded
 * inside the trusted length, and no payload octet. A packet whose CRC
 * failed is logged with its channel, signal and that verdict only: its
 * other octets are the suspects. A BR/EDR packet has a LAP, never an
 * address.
 *
 * An Ubertooth hears one RF channel at a time, so this is a sample of
 * the air and never all of it.
 *
 * Thread model: bt_stream.c's worker appends; the poll thread
 * snapshots and takes the new entries for the stream. One mutex, taken
 * after bt_stream's and never with another held. */

/* The entry for one parsed LE record / BR/EDR record. Pure: fills *out
 * (zeroed first, seq left 0). */
void bt_pkt_from_le(const btle_pkt_t *p, btle_verdict_t v, time_t ts,
                    bt_pkt_t *out);
void bt_pkt_from_bredr(const bredr_bb_t *b, time_t ts, bt_pkt_t *out);

/* Append, giving the entry the next seq. The oldest entry goes when
 * the ring is full. */
void bt_pkt_log_record(const bt_pkt_t *e);

/* Copy the ring into `s`, newest first, and the run's total. While
 * s->bt_pkt_paused the rows are left as they are and only the total
 * moves. Clamps s->bt_pkt_sel. */
void bt_pkt_log_snapshot(sloth_state_t *s);

/* The entries appended since the last take, oldest first, at most
 * `max` and at most what the ring still holds (older ones are gone;
 * their seq numbers show the gap). With out NULL the mark moves and
 * nothing is copied: a reader that connects later starts at the
 * present, not at a backlog. Returns the number copied. */
int  bt_pkt_log_take_new(bt_pkt_t *out, int max);

/* The view's [c]: the rows go, seq goes on (a reader must not see a
 * number twice in one run), and nothing pending is sent. */
void bt_pkt_log_drop_rows(void);

/* Back to nothing, seq included: a test's clean slate
 * (src/reset_all.h). */
void bt_pkt_log_clear(void);

/* "ADV_IND", "SCAN_REQ", ... for an LE entry's row; "DATA", "CRC_BAD",
 * "MALFORMED" by verdict; "BR/EDR" / "INQUIRY" for BT_PKT_BREDR. Stable:
 * the `pdu` member of the bt_packet record. */
const char *bt_pkt_kind_name(const bt_pkt_t *e);

#endif /* BT_PKT_LOG_H */
