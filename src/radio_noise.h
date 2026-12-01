#ifndef SLOTH_RADIO_NOISE_H
#define SLOTH_RADIO_NOISE_H

#include <stdint.h>

#include "radiotap.h"

/* Each radio's noise floor, from radiotap dBm Antenna Noise (present
 * bit 6), where its driver reports one (sloth-mesh#22, part A).
 *
 * Two tables of levels: sensor radios by mon_radios.c's index (0 is
 * probe.c's), direction-finding radios by df.c's index (1..; df radio 0
 * is sensor radio 0 and has no level of its own).
 *
 * The level: frames that passed their FCS and carried a value in
 * -127..-1 dBm (0 and -128 are what a driver with nothing to say
 * writes, and no receiver's floor is above 0). A plain mean of the first
 * RADIO_NOISE_WEIGHT of them, then an exponential one of that weight.
 * Read rounded to 1 dB. Under --hop it is a mean over the channels
 * visited. No frame for RADIO_NOISE_STALE_MS: no level, and the next
 * one starts a new mean. Monotonic clock.
 *
 * mac80211 drivers never set the bit, so for most radios there is no
 * level at all; an out-of-tree driver that sets it may write a constant. */

#define RADIO_NOISE_WEIGHT    64
#define RADIO_NOISE_STALE_MS  60000u
#define RADIO_NOISE_MAX       4      /* MON_RADIO_MAX and DF_MAX_RADIOS; asserted in the .c */

typedef enum { RADIO_NOISE_SENSOR = 0, RADIO_NOISE_DF } radio_noise_kind_t;

void radio_noise_reset(void);

/* One frame the radiotap gate admitted. Thread-safe; every capture
 * thread calls it. Takes no lock when the frame carries no noise. */
void radio_noise_frame(radio_noise_kind_t kind, int radio,
                       const radiotap_info_t *rt, uint64_t now_ms);

/* 1 and the level in dBm, or 0 (out untouched) when none is held. */
int  radio_noise_get(radio_noise_kind_t kind, int radio, uint64_t now_ms, int *out);

/* The level df.c's radio `i` reads: sensor radio 0's for 0. */
int  radio_noise_df(int i, uint64_t now_ms, int *out);

#endif
