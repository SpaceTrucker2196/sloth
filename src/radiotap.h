/* Radiotap header parser — roadmap B3.
 *
 * Extracted from src/capture/probe.c so it can be unit-tested. probe.c
 * is compiled only under WITH_PCAP and is not in the test build, so
 * this parser — a pure byte decoder of a documented layout, exactly the
 * kind of thing this repo tests from first principles — had no test
 * coverage at all while living there.
 *
 * The extraction also widened it. probe.c read only the antenna signal
 * and the channel, stepping over FLAGS and RATE with `off += 1`. FLAGS
 * carries the **FCS-failed** bit, which is the passive signature of
 * interference, a hidden node, or a jammer, and it was being discarded
 * one byte at a time.
 *
 * Layout reference: https://www.radiotap.org — an 8-byte header
 * (version, pad, length, present bitmap) followed by the present
 * fields in bit order, each naturally aligned. */

#ifndef SLOTH_RADIOTAP_H
#define SLOTH_RADIOTAP_H

#include <stdint.h>

#include "wifi_freq.h"   /* wifi_band_t, and the band plan both calls below use */

/* Present-bitmap bits this parser understands. */
#define RT_BIT_TSFT           0
#define RT_BIT_FLAGS          1
#define RT_BIT_RATE           2
#define RT_BIT_CHANNEL        3
#define RT_BIT_FHSS           4
#define RT_BIT_DBM_ANTSIGNAL  5
#define RT_BIT_DBM_ANTNOISE   6
#define RT_BIT_EXT           31   /* another present word follows */

/* FLAGS field bits (radiotap "Flags"). */
#define RT_F_CFP        0x01
#define RT_F_SHORTPRE   0x02
#define RT_F_WEP        0x04
#define RT_F_FRAG       0x08
#define RT_F_FCS        0x10   /* frame includes a trailing FCS */
#define RT_F_DATAPAD    0x20
#define RT_F_BADFCS     0x40   /* FCS check failed */

typedef struct {
    int8_t signal_dbm;   /* -100 when the field is absent */
    int    has_signal;
    int    freq_mhz;     /* 0 when absent */
    int    channel;      /* 0 when absent or unmapped */
    int    rate_kbps;    /* 0 when absent */
    int    bad_fcs;      /* 1 iff RT_F_BADFCS was set */
    int    fcs_present;  /* 1 iff RT_F_FCS: the frame ends in 4 FCS octets */
    int    datapad;      /* 1 iff RT_F_DATAPAD: 802.11 header padded to 4 */
    int    has_flags;
    int    hdr_len;      /* radiotap header length, for skipping to 802.11 */
    int      has_tsft;   /* 1 iff the TSFT field was present and whole */
    uint64_t tsft_us;    /* receiver TSF at the MPDU's first bit, µs; 0 when absent */
    /* dBm Antenna Noise, the first present word's only: a driver that
     * reports it per antenna, in a later word or a vendor namespace, is
     * not read. mac80211 drivers do not set the bit. */
    int8_t   noise_dbm;  /* meaningful only with has_noise */
    int      has_noise;
} radiotap_info_t;

/* Decode `buf` (at least `len` bytes). Returns 1 on a well-formed
 * header, 0 otherwise; `out` is always fully initialised first, so a
 * failed parse leaves usable defaults rather than garbage. */
int radiotap_parse(const uint8_t *buf, int len, radiotap_info_t *out);

/* The monitor-capture path's entry points into the band plan.
 *
 * Both are now one-line delegations to wifi_freq.h, which is the single
 * converter (#167). Until then this header claimed the mapping was
 * "shared so a monitor capture and a managed-mode scan cannot disagree"
 * while src/platform/linux_wifi.c carried its own copy accepting a
 * different 5 GHz range — the claim is true as of #167 and
 * tests/test_wifi_freq.c asserts it rather than asserting it in prose.
 *
 * They are kept as named entry points rather than inlined at the two
 * call sites precisely so that agreement is checkable from a test: a
 * wrapper that stopped delegating would redden
 * test_monitor_and_shared_converter_agree_across_bands. */
int         radiotap_freq_to_channel(int mhz);
wifi_band_t radiotap_freq_to_band(int mhz);

#endif /* SLOTH_RADIOTAP_H */
