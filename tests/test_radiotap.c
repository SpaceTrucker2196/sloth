/* Radiotap header decoding (roadmap B3).
 *
 * Headers are built byte by byte from the radiotap layout rather than
 * captured and replayed — the same rule the 802.11 and IP parsers
 * follow. A replayed capture would prove only that the parser agrees
 * with itself.
 *
 * This parser had no coverage at all before being extracted from
 * src/capture/probe.c, which is compiled only under WITH_PCAP and is
 * not in the test build. */

#include <string.h>
#include "runner.h"
#include "radiotap.h"

/* Build a header: version 0, pad 0, len, one present word, then body. */
static int rt_build(uint8_t *buf, uint32_t present,
                    const uint8_t *body, int blen) {
    int len = 8 + blen;
    buf[0] = 0;                       /* version */
    buf[1] = 0;                       /* pad     */
    buf[2] = (uint8_t)(len & 0xff);
    buf[3] = (uint8_t)(len >> 8);
    buf[4] = (uint8_t)(present & 0xff);
    buf[5] = (uint8_t)((present >> 8) & 0xff);
    buf[6] = (uint8_t)((present >> 16) & 0xff);
    buf[7] = (uint8_t)((present >> 24) & 0xff);
    if (blen > 0) memcpy(buf + 8, body, (size_t)blen);
    return len;
}

/* ── field decoding ──────────────────────────────────────── */

static void test_signal_only(void) {
    uint8_t body[1] = { (uint8_t)(int8_t)-42 };
    uint8_t buf[64];
    int len = rt_build(buf, 1u << RT_BIT_DBM_ANTSIGNAL, body, 1);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -42);
    ASSERT_EQ(rt.has_signal, 1);
}

/* CHANNEL is u16 freq + u16 flags, 2-byte aligned. */
static void test_channel_maps_frequency(void) {
    uint8_t body[4] = { 0x6c, 0x09, 0x00, 0x00 };   /* 2412 MHz */
    uint8_t buf[64];
    int len = rt_build(buf, 1u << RT_BIT_CHANNEL, body, 4);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.freq_mhz, 2412);
    ASSERT_EQ(rt.channel, 1);
}

/* The FCS-failed bit is the whole reason FLAGS stopped being skipped. */
static void test_flags_bad_fcs(void) {
    uint8_t body[1] = { RT_F_BADFCS };
    uint8_t buf[64];
    int len = rt_build(buf, 1u << RT_BIT_FLAGS, body, 1);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_flags, 1);
    ASSERT_EQ(rt.bad_fcs, 1);

    /* Other flag bits must not be mistaken for it. */
    uint8_t clean[1] = { RT_F_FCS | RT_F_SHORTPRE | RT_F_WEP };
    len = rt_build(buf, 1u << RT_BIT_FLAGS, clean, 1);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.bad_fcs, 0);
}

/* FCS and DATAPAD (#122): the two layout flags the 802.11 frame view
 * consumes. Each is read from its own bit and nothing else. */
static void test_flags_fcs_and_datapad(void) {
    uint8_t buf[64];
    radiotap_info_t rt;
    uint8_t fcs[1] = { RT_F_FCS };
    int len = rt_build(buf, 1u << RT_BIT_FLAGS, fcs, 1);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.fcs_present, 1);
    ASSERT_EQ(rt.datapad, 0);

    uint8_t pad[1] = { RT_F_DATAPAD };
    len = rt_build(buf, 1u << RT_BIT_FLAGS, pad, 1);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.fcs_present, 0);
    ASSERT_EQ(rt.datapad, 1);

    uint8_t both[1] = { RT_F_FCS | RT_F_DATAPAD | RT_F_BADFCS };
    len = rt_build(buf, 1u << RT_BIT_FLAGS, both, 1);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.fcs_present, 1);
    ASSERT_EQ(rt.datapad, 1);
    ASSERT_EQ(rt.bad_fcs, 1);

    /* No FLAGS field at all: neither is claimed. */
    len = rt_build(buf, 0, NULL, 0);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_flags, 0);
    ASSERT_EQ(rt.fcs_present, 0);
    ASSERT_EQ(rt.datapad, 0);
}

/* RATE is in 500 kbps units. */
static void test_rate_units(void) {
    uint8_t body[1] = { 12 };            /* 12 * 500 kbps = 6 Mbps */
    uint8_t buf[64];
    int len = rt_build(buf, 1u << RT_BIT_RATE, body, 1);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.rate_kbps, 6000);
}

/* Fields appear in bit order with natural alignment; a header carrying
 * several must land each one correctly, not just the first. */
static void test_multiple_fields_in_bit_order(void) {
    /* FLAGS(1) RATE(1) CHANNEL(pad to 2, then 4) ANTSIGNAL(1) */
    uint8_t body[8];
    body[0] = RT_F_BADFCS;               /* FLAGS  @ 8  */
    body[1] = 12;                        /* RATE   @ 9  */
    body[2] = 0x3c; body[3] = 0x14;      /* CHANNEL@10 → 5180 MHz */
    body[4] = 0x00; body[5] = 0x00;
    body[6] = (uint8_t)(int8_t)-67;      /* SIGNAL @14 */
    uint8_t buf[64];
    uint32_t pres = (1u << RT_BIT_FLAGS) | (1u << RT_BIT_RATE) |
                    (1u << RT_BIT_CHANNEL) | (1u << RT_BIT_DBM_ANTSIGNAL);
    int len = rt_build(buf, pres, body, 7);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.bad_fcs, 1);
    ASSERT_EQ(rt.rate_kbps, 6000);
    ASSERT_EQ(rt.freq_mhz, 5180);
    ASSERT_EQ(rt.channel, 36);
    ASSERT_EQ((int)rt.signal_dbm, -67);
}

/* TSFT (#187 S3): u64 little-endian, microseconds of the receiver's
 * TSF at the MPDU's first bit (radiotap.org TSFT). Octets chosen so a
 * byte-order slip or a 32-bit truncation reads a different value. */
static void test_tsft_value_is_read(void) {
    uint8_t body[8] = { 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01 };
    uint8_t buf[64];
    int len = rt_build(buf, 1u << RT_BIT_TSFT, body, 8);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_tsft, 1);
    ASSERT(rt.tsft_us == 0x0102030405060708ULL);
}

/* Present bit set, header ends inside the field: accepted (the partial
 * header rule) but no TSFT is claimed. Seen red with the length check
 * in front of the read removed. */
static void test_tsft_truncated_is_absent(void) {
    uint8_t body[4] = { 1, 2, 3, 4 };
    uint8_t buf[64];
    int len = rt_build(buf, 1u << RT_BIT_TSFT, body, 4);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_tsft, 0);
    ASSERT(rt.tsft_us == 0);
}

/* TSFT is 8-byte aligned, which shifts everything after it. Getting
 * the padding wrong silently misreads every later field. */
static void test_tsft_alignment_shifts_later_fields(void) {
    uint8_t body[16];
    memset(body, 0, sizeof(body));       /* TSFT @8..15 */
    body[8] = (uint8_t)(int8_t)-55;      /* SIGNAL @16  */
    uint8_t buf[64];
    uint32_t pres = (1u << RT_BIT_TSFT) | (1u << RT_BIT_DBM_ANTSIGNAL);
    int len = rt_build(buf, pres, body, 9);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -55);
}

/* ── extended present bitmaps ────────────────────────────── */

/* The regression this extraction was worth doing for. Drivers that
 * emit an extended present bitmap set bit 31 on the first word; the
 * fields then start after the extra word. The original loop in
 * probe.c re-tested the *first* word's bit 31 forever and advanced to
 * the end of the header, so every field was skipped and the frame
 * arrived with no signal and no channel. */
static void test_extended_present_bitmap_is_skipped_correctly(void) {
    uint8_t buf[64];
    /* word0: EXT | ANTSIGNAL   word1: (no ext)   then the signal byte */
    uint32_t w0 = (1u << RT_BIT_EXT) | (1u << RT_BIT_DBM_ANTSIGNAL);
    int len = 8 + 4 + 1;
    buf[0] = 0; buf[1] = 0;
    buf[2] = (uint8_t)len; buf[3] = 0;
    buf[4] = (uint8_t)(w0 & 0xff);
    buf[5] = (uint8_t)((w0 >> 8) & 0xff);
    buf[6] = (uint8_t)((w0 >> 16) & 0xff);
    buf[7] = (uint8_t)((w0 >> 24) & 0xff);
    buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;   /* word1, no ext */
    buf[12] = (uint8_t)(int8_t)-71;

    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -71);   /* was -100 before the fix */
    ASSERT_EQ(rt.has_signal, 1);
}

/* TSFT after one extended word (the shape mac80211 emits with more
 * than one present word): the bitmaps end at offset 12, so TSFT is
 * padded to 16 and the signal byte follows at 24. Octets chosen so a
 * TSFT read at 12 (no pad) gives a different value and moves the
 * signal. Review of #187 S3. */
static void test_tsft_after_extended_bitmap_is_aligned(void) {
    uint8_t buf[64];
    memset(buf, 0, sizeof buf);
    uint32_t w0 = (1u << RT_BIT_EXT) | (1u << RT_BIT_TSFT) |
                  (1u << RT_BIT_DBM_ANTSIGNAL);
    int len = 8 + 4 + 4 + 8 + 1;
    buf[2] = (uint8_t)len;
    buf[4] = (uint8_t)(w0 & 0xff);
    buf[5] = (uint8_t)((w0 >> 8) & 0xff);
    buf[6] = (uint8_t)((w0 >> 16) & 0xff);
    buf[7] = (uint8_t)((w0 >> 24) & 0xff);
    /* word1 = 0 at 8..11; pad 12..15 set non-zero so a missing pad is
     * read into the value. */
    buf[12] = 0xee; buf[13] = 0xee; buf[14] = 0xee; buf[15] = 0xee;
    for (int i = 0; i < 8; i++) buf[16 + i] = (uint8_t)(0x11 * (i + 1));
    buf[24] = (uint8_t)(int8_t)-58;

    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_tsft, 1);
    ASSERT(rt.tsft_us == 0x8877665544332211ULL);
    ASSERT_EQ((int)rt.signal_dbm, -58);
}

/* Two chained extended words. */
static void test_two_extended_bitmaps(void) {
    uint8_t buf[64];
    uint32_t w0 = (1u << RT_BIT_EXT) | (1u << RT_BIT_DBM_ANTSIGNAL);
    uint32_t w1 = (1u << RT_BIT_EXT);
    int len = 8 + 4 + 4 + 1;
    buf[0] = 0; buf[1] = 0; buf[2] = (uint8_t)len; buf[3] = 0;
    buf[4] = (uint8_t)(w0 & 0xff); buf[5] = (uint8_t)((w0 >> 8) & 0xff);
    buf[6] = (uint8_t)((w0 >> 16) & 0xff); buf[7] = (uint8_t)((w0 >> 24) & 0xff);
    buf[8] = (uint8_t)(w1 & 0xff); buf[9] = 0; buf[10] = 0;
    buf[11] = (uint8_t)((w1 >> 24) & 0xff);
    buf[12] = 0; buf[13] = 0; buf[14] = 0; buf[15] = 0;  /* word2, no ext */
    buf[16] = (uint8_t)(int8_t)-80;

    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -80);
}

/* An extended bitmap that runs off the end must be rejected, not
 * walked past. */
static void test_truncated_extended_bitmap_rejected(void) {
    uint8_t buf[12];
    uint32_t w0 = (1u << RT_BIT_EXT);
    buf[0] = 0; buf[1] = 0; buf[2] = 10; buf[3] = 0;   /* claims 10 bytes */
    buf[4] = (uint8_t)(w0 & 0xff); buf[5] = 0; buf[6] = 0;
    buf[7] = (uint8_t)((w0 >> 24) & 0xff);
    buf[8] = 0; buf[9] = 0;
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, 10, &rt), 0);
}

/* ── malformed input ─────────────────────────────────────── */

static void test_malformed_headers_rejected(void) {
    radiotap_info_t rt;
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));

    ASSERT_EQ(radiotap_parse(NULL, 32, &rt), 0);
    ASSERT_EQ(radiotap_parse(buf, 0, &rt), 0);
    ASSERT_EQ(radiotap_parse(buf, 4, &rt), 0);      /* shorter than header */
    ASSERT_EQ(radiotap_parse(buf, 8, NULL), 0);     /* no output */

    /* rt_len smaller than the fixed header */
    buf[2] = 4; buf[3] = 0;
    ASSERT_EQ(radiotap_parse(buf, 32, &rt), 0);

    /* rt_len longer than the buffer */
    buf[2] = 200; buf[3] = 0;
    ASSERT_EQ(radiotap_parse(buf, 32, &rt), 0);
}

/* A failed parse must still leave usable defaults, because the caller
 * uses the struct either way. */
static void test_failed_parse_leaves_defaults(void) {
    radiotap_info_t rt;
    memset(&rt, 0x5a, sizeof(rt));
    ASSERT_EQ(radiotap_parse(NULL, 0, &rt), 0);
    ASSERT_EQ((int)rt.signal_dbm, -100);
    ASSERT_EQ(rt.channel, 0);
    ASSERT_EQ(rt.bad_fcs, 0);
    ASSERT_EQ(rt.rate_kbps, 0);
}

/* A field present in the bitmap but truncated in the body must not be
 * read past the end. */
static void test_field_past_header_end_not_read(void) {
    uint8_t buf[16];
    /* Declares ANTSIGNAL present but rt_len leaves no room for it. */
    int len = rt_build(buf, 1u << RT_BIT_DBM_ANTSIGNAL, NULL, 0);
    radiotap_info_t rt;
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -100);   /* absent, not garbage */
    ASSERT_EQ(rt.has_signal, 0);
}

/* ── dBm Antenna Noise (bit 6, sloth-mesh#22) ───────────── */

#define P_SIG   (1u << RT_BIT_DBM_ANTSIGNAL)
#define P_NOISE (1u << RT_BIT_DBM_ANTNOISE)

static void test_noise_after_signal(void) {
    uint8_t body[2] = { 0xd6, 0x9f };              /* -42, -97 */
    uint8_t buf[64];
    radiotap_info_t rt;
    int len = rt_build(buf, P_SIG | P_NOISE, body, 2);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -42);
    ASSERT_EQ(rt.has_noise, 1);
    ASSERT_EQ((int)rt.noise_dbm, -97);
}

static void test_noise_without_signal(void) {
    uint8_t body[1] = { 0x9f };
    uint8_t buf[64];
    radiotap_info_t rt;
    int len = rt_build(buf, P_NOISE, body, 1);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_signal, 0);
    ASSERT_EQ((int)rt.signal_dbm, -100);
    ASSERT_EQ(rt.has_noise, 1);
    ASSERT_EQ((int)rt.noise_dbm, -97);
}

/* Bit clear: the octet after the signal (RX flags, say) is not noise. */
static void test_noise_bit_clear(void) {
    uint8_t body[2] = { 0xd6, 0x9f };
    uint8_t buf[64];
    radiotap_info_t rt;
    int len = rt_build(buf, P_SIG, body, 2);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_signal, 1);
    ASSERT_EQ(rt.has_noise, 0);
    ASSERT_EQ((int)rt.noise_dbm, 0);
}

/* TSFT at 8..15, FLAGS 16, RATE 17, CHANNEL 18..21 (2-aligned), FHSS
 * 22..23, signal 24, noise 25. */
static void test_noise_after_every_earlier_field(void) {
    uint8_t body[18] = { 1,0,0,0,0,0,0,0,  0x00, 0x02,
                         0x85,0x09, 0xa0,0x00,  0x11,0x22,  0xd6, 0x9f };
    uint8_t buf[64];
    radiotap_info_t rt;
    int len = rt_build(buf, 0x7f, body, 18);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.freq_mhz, 2437);
    ASSERT_EQ((int)rt.signal_dbm, -42);
    ASSERT_EQ(rt.has_noise, 1);
    ASSERT_EQ((int)rt.noise_dbm, -97);
}

/* CHANNEL's 2-alignment: FLAGS at 8, pad 9, CHANNEL 10..13, signal 14,
 * noise 15. */
static void test_noise_after_alignment_pad(void) {
    uint8_t body[8] = { 0x00, 0xee, 0x85,0x09, 0xa0,0x00, 0xd6, 0x9f };
    uint8_t buf[64];
    radiotap_info_t rt;
    int len = rt_build(buf, (1u << RT_BIT_FLAGS) | (1u << RT_BIT_CHANNEL) |
                            P_SIG | P_NOISE, body, 8);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -42);
    ASSERT_EQ((int)rt.noise_dbm, -97);
}

/* A second present word is stepped over; a noise bit in it is not the
 * first word's and is not read. */
static void test_noise_extended_present(void) {
    uint8_t body[6] = { 0x60,0,0,0, 0xd6, 0x9f };
    uint8_t buf[64];
    radiotap_info_t rt;
    int len = rt_build(buf, P_SIG | P_NOISE | (1u << RT_BIT_EXT), body, 6);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -42);
    ASSERT_EQ((int)rt.noise_dbm, -97);
    len = rt_build(buf, P_SIG | (1u << RT_BIT_EXT), body, 6);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -42);
    ASSERT_EQ(rt.has_noise, 0);
}

/* it_len ends before the noise octet, though the buffer goes on: not
 * read, not a refusal. */
static void test_noise_truncated(void) {
    uint8_t body[2] = { 0xd6, 0x9f };
    uint8_t buf[64];
    radiotap_info_t rt;
    int len = rt_build(buf, P_SIG | P_NOISE, body, 2);
    buf[2] = (uint8_t)(len - 1);
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ((int)rt.signal_dbm, -42);
    ASSERT_EQ(rt.has_noise, 0);
    ASSERT_EQ((int)rt.noise_dbm, 0);
    buf[2] = (uint8_t)(len - 2);                   /* signal cut as well */
    ASSERT_EQ(radiotap_parse(buf, len, &rt), 1);
    ASSERT_EQ(rt.has_signal, 0);
    ASSERT_EQ(rt.has_noise, 0);
}

/* ── frequency mapping ───────────────────────────────────── */

/* These cover the monitor path's entry point only.
 *
 * This comment used to claim the mapping was "shared with the nl80211
 * path so a monitor capture and a managed-mode scan cannot disagree
 * about a channel number". That was false for as long as it stood:
 * src/platform/linux_wifi.c carried its own copy accepting 5180..5900
 * against this path's 5160..5895, so the two disagreed by 20 MHz at the
 * bottom and 5 at the top, and the comment is what made the duplication
 * look deliberate and covered. #167 made it true by deleting the copy —
 * and the property is now ASSERTED, in
 * tests/test_wifi_freq.c :: test_monitor_and_shared_converter_agree_across_bands,
 * rather than claimed in prose here. */
static void test_freq_to_channel_all_bands(void) {
    ASSERT_EQ(radiotap_freq_to_channel(2412), 1);
    ASSERT_EQ(radiotap_freq_to_channel(2437), 6);
    ASSERT_EQ(radiotap_freq_to_channel(2472), 13);
    ASSERT_EQ(radiotap_freq_to_channel(2484), 14);   /* Japan special case */
    ASSERT_EQ(radiotap_freq_to_channel(5180), 36);
    ASSERT_EQ(radiotap_freq_to_channel(5745), 149);
    ASSERT_EQ(radiotap_freq_to_channel(5955), 1);    /* 6 GHz ch 1 */
    ASSERT_EQ(radiotap_freq_to_channel(6175), 45);
    ASSERT_EQ(radiotap_freq_to_channel(7115), 233);
}

static void test_freq_to_channel_unmapped_is_zero(void) {
    ASSERT_EQ(radiotap_freq_to_channel(0),    0);
    ASSERT_EQ(radiotap_freq_to_channel(900),  0);
    ASSERT_EQ(radiotap_freq_to_channel(2400), 0);
    ASSERT_EQ(radiotap_freq_to_channel(5000), 0);
    ASSERT_EQ(radiotap_freq_to_channel(9000), 0);
}

/* Same boundaries as test_freq_to_channel_all_bands, read as a band.
 * 5745 MHz (channel 149) and 6175 MHz (also channel 149, 6 GHz) prove
 * the point #149 is about: the frequency tells the two apart even
 * though radiotap_freq_to_channel() maps them to the same number. */
static void test_freq_to_band_all_bands(void) {
    ASSERT_EQ(radiotap_freq_to_band(2412), WIFI_BAND_2GHZ);
    ASSERT_EQ(radiotap_freq_to_band(2472), WIFI_BAND_2GHZ);
    ASSERT_EQ(radiotap_freq_to_band(2484), WIFI_BAND_2GHZ);   /* Japan ch 14 */
    ASSERT_EQ(radiotap_freq_to_band(5180), WIFI_BAND_5GHZ);
    ASSERT_EQ(radiotap_freq_to_band(5745), WIFI_BAND_5GHZ);   /* ch 149, 5 GHz */
    ASSERT_EQ(radiotap_freq_to_band(5955), WIFI_BAND_6GHZ);
    ASSERT_EQ(radiotap_freq_to_band(6175), WIFI_BAND_6GHZ);   /* ch 149, 6 GHz */
    ASSERT_EQ(radiotap_freq_to_band(7115), WIFI_BAND_6GHZ);
}

static void test_freq_to_band_unmapped_is_unknown(void) {
    ASSERT_EQ(radiotap_freq_to_band(0),    WIFI_BAND_UNKNOWN);
    ASSERT_EQ(radiotap_freq_to_band(900),  WIFI_BAND_UNKNOWN);
    ASSERT_EQ(radiotap_freq_to_band(2400), WIFI_BAND_UNKNOWN);
    ASSERT_EQ(radiotap_freq_to_band(5000), WIFI_BAND_UNKNOWN);
    ASSERT_EQ(radiotap_freq_to_band(9000), WIFI_BAND_UNKNOWN);
}

void run_radiotap_tests(void) {
    TEST_SUITE("radiotap: field decoding");
    RUN_TEST(test_signal_only);
    RUN_TEST(test_tsft_value_is_read);
    RUN_TEST(test_tsft_truncated_is_absent);
    RUN_TEST(test_channel_maps_frequency);
    RUN_TEST(test_flags_bad_fcs);
    RUN_TEST(test_flags_fcs_and_datapad);
    RUN_TEST(test_rate_units);
    RUN_TEST(test_multiple_fields_in_bit_order);
    RUN_TEST(test_tsft_alignment_shifts_later_fields);

    TEST_SUITE("radiotap: extended present bitmaps");
    RUN_TEST(test_extended_present_bitmap_is_skipped_correctly);
    RUN_TEST(test_two_extended_bitmaps);
    RUN_TEST(test_tsft_after_extended_bitmap_is_aligned);
    RUN_TEST(test_truncated_extended_bitmap_rejected);

    TEST_SUITE("radiotap: malformed input");
    RUN_TEST(test_malformed_headers_rejected);
    RUN_TEST(test_failed_parse_leaves_defaults);
    RUN_TEST(test_field_past_header_end_not_read);
    RUN_TEST(test_noise_after_signal);
    RUN_TEST(test_noise_without_signal);
    RUN_TEST(test_noise_bit_clear);
    RUN_TEST(test_noise_after_every_earlier_field);
    RUN_TEST(test_noise_after_alignment_pad);
    RUN_TEST(test_noise_extended_present);
    RUN_TEST(test_noise_truncated);

    TEST_SUITE("radiotap: frequency mapping");
    RUN_TEST(test_freq_to_channel_all_bands);
    RUN_TEST(test_freq_to_channel_unmapped_is_zero);
    RUN_TEST(test_freq_to_band_all_bands);
    RUN_TEST(test_freq_to_band_unmapped_is_unknown);
}
