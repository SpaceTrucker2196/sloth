#ifndef BCN_PROT_H
#define BCN_PROT_H

#include <stdint.h>
#include <time.h>
#include "sloth.h"
#include "beacon_snoop.h"

/* Beacon Protection (BIGTK), judged without the key (#300).
 *
 * IEEE 802.11-2020 adds a Management MIC Element (§9.4.2.90) as the last
 * element of every beacon of a BSS with the protection on: a Key ID, a
 * 48-bit packet number (BIPN) that only rises, and a MIC. A passive
 * sensor cannot check the MIC, but an outsider without the key cannot
 * keep the rest consistent with the AP's own beacons (Vanhoef, Adhikari
 * and Poepper, "Protecting Wi-Fi Beacons from Outsider Forgeries", ACM
 * WiSec 2020, §4).
 *
 * The rule everything here follows: one odd beacon proves nothing. An AP
 * that restarts, rotates its key or has the protection switched off also
 * sends beacons that do not fit, and from then on *all* of its beacons
 * are like that. So an odd beacon is held as pending and becomes a
 * finding only when the AP's own stream goes on after it: same Key ID,
 * same MIC length, a higher BIPN. Two transmitters are then using the
 * BSSID. A new stream that stays for bp.consec_mme beacons replaces the
 * one followed and drops what was pending, and a late beacon from
 * before its start is not judged against it.
 *
 * Not seen: a forgery while the AP itself is not heard (it is a loss of
 * protection then, BCN_PROT_DOWNGRADE), and a single frame with a BIPN
 * far above the AP's, which reads as beacons this sensor missed. */

#define BP_WHY_NONE      0
#define BP_WHY_NO_MME    1   /* no Management MIC Element */
#define BP_WHY_NOT_LAST  2   /* elements follow it */
#define BP_WHY_MIC_LEN   3   /* not the MIC length the BSSID uses */
#define BP_WHY_KEY_ID    4   /* a Key ID the AP did not move to */
#define BP_WHY_SAME_PN   5   /* the newest BIPN again, another body */
#define BP_WHY_STALE_PN  6   /* replay: a BIPN already passed */

/* A beacon is out of order, not stale, when everything newer was
 * captured at most this long before it: two radios' host timestamps
 * differ by the delivery delay of their drivers. Above that, below one
 * replayed by hand. Not measured. */
#define BP_SLACK_US      250000
/* The AP's stream must go on at least this long after the odd frame.
 * Pending frames are also kept apart by this much. */
#define BP_CONFIRM_US    50000
/* A capture time this far before the stream's start is the host's clock
 * set back, not a late frame. */
#define BP_STEP_US       10000000
/* No protected beacon for this long before protection counts as lost:
 * a forger sending faster than the AP fits many beacons between two
 * real ones, and a hopping radio hears the AP in short visits. */
#define BP_LOST_S        10
/* A finding is reported for this long after its newest frame. */
#define BP_EVENT_WIN_S   60

/* One element of a beacon, into rsn->bp_pl[]. ie is the element header. */
void bcn_prot_note_element(beacon_rsn_t *rsn, const uint8_t *ie, int tln);

/* Hash of the frame body from the Beacon Interval on. The Timestamp is
 * outside it, as it is outside the MIC: the sender's radio writes it. */
uint64_t bcn_prot_body_hash(const uint8_t *body, int len);

/* Learn and judge one beacon of `ap`. Caller holds the beacon table's
 * lock. event_id cites the frame (0: not retained). */
void bcn_prot_merge(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                    uint64_t event_id, time_t now);

const char *bcn_prot_why(int why);

/* What the sensor can say about an AP's beacon protection, from the
 * state above: the one reading behind the [b] list, the exposure report
 * and the beacon record's `bp`. */
typedef enum {
    BP_V_OFF = 0,     /* not announced in its newest beacon */
    BP_V_CAPABLE,     /* announced (Ext Cap bit 84), no usable MME */
    BP_V_LEARNING,    /* MMEs heard, fewer than bp.consec_mme in a row */
    BP_V_LOST,        /* was protected, and its beacons are not now */
    BP_V_PROTECTED
} bp_view_t;
bp_view_t bcn_prot_view(const beacon_ap_t *ap);
/* "off", "capable", "learning", "lost", "protected". */
const char *bcn_prot_view_name(bp_view_t v);

#endif
