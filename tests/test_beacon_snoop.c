#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include "runner.h"
#include "sloth.h"
#include "beacon_snoop.h"
#include "sloth_clock.h"
#include "views/beacon.h"
#include <stdlib.h>
#include "tmp_dir.h"
#include "fake_platform.h"
#include "jsonl.h"
#include "sys_status.h"
#include "tune.h"

/* ── Beacon frame builder helpers ────────────────────────── */

/*
 * Minimal 802.11 beacon frame layout:
 *   [0-1]   Frame Control  (0x80 0x00 = management/beacon)
 *   [2-3]   Duration
 *   [4-9]   DA             (ff:ff:ff:ff:ff:ff broadcast)
 *   [10-15] SA             (BSSID)
 *   [16-21] BSSID
 *   [22-23] Sequence Control
 *   [24-31] Timestamp      (8 bytes)
 *   [32-33] Beacon Interval (little-endian TUs)
 *   [34-35] Capability Information
 *   [36+]  Information Elements
 */

#define BEACON_HDR_LEN 36

static void fill_hdr(uint8_t *f, const uint8_t bssid[6],
                     uint16_t bi_tu, uint16_t cap)
{
    f[0] = 0x80; f[1] = 0x00;                        /* FC */
    f[2] = f[3] = 0x00;                              /* Duration */
    memset(f + 4, 0xff, 6);                           /* DA = broadcast */
    memcpy(f + 10, bssid, 6);                         /* SA = BSSID */
    memcpy(f + 16, bssid, 6);                         /* BSSID */
    f[22] = f[23] = 0x00;                             /* Seq ctrl */
    memset(f + 24, 0x00, 8);                          /* Timestamp */
    f[32] = (uint8_t)(bi_tu & 0xff);                  /* Beacon interval lo */
    f[33] = (uint8_t)(bi_tu >> 8);                    /* Beacon interval hi */
    f[34] = (uint8_t)(cap & 0xff);                    /* Capability lo */
    f[35] = (uint8_t)(cap >> 8);                      /* Capability hi */
}

static const uint8_t BSSID_A[6] = {0xaa,0xbb,0xcc,0x11,0x22,0x33};
static const uint8_t BSSID_B[6] = {0xde,0xad,0xbe,0xef,0x00,0x01};
static const uint8_t BSSID_ZERO[6]  = {0x00,0x00,0x00,0x00,0x00,0x00};
static const uint8_t BSSID_GROUP[6] = {0x01,0x00,0x5e,0x00,0x00,0x01};

/* ── beacon_parse tests ──────────────────────────────────── */

/* Malformed-IE instrumentation for the mgmt-frame fuzz detector (#33).
 * These feed hand-crafted malformed beacons and assert the parse-time
 * counters — validating the instrumentation without live attack radio. */
static void test_parse_oversize_ssid_counted(void) {
    uint8_t f[BEACON_HDR_LEN + 2 + 40];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00;        /* SSID tag */
    f[BEACON_HDR_LEN + 1] = 40;          /* length 40 > 32 = invalid */
    memset(f + BEACON_HDR_LEN + 2, 'A', 40);

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.oversize_ssid, 1);
    ASSERT_EQ(rsn.ie_overruns,   0);
}

static void test_parse_ie_overrun_counted(void) {
    /* Empty SSID, then a vendor tag claiming len 200 with no body. */
    uint8_t f[BEACON_HDR_LEN + 2 + 2];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;   /* SSID */
    f[BEACON_HDR_LEN + 2] = 0xDD; f[BEACON_HDR_LEN + 3] = 200; /* runs off end */

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.ie_overruns, 1);
}

static void test_parse_truncated_rsn_counted(void) {
    /* RSN IE (tag 48) present but only 3 bytes — too short to decode. */
    uint8_t f[BEACON_HDR_LEN + 2 + 5];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;   /* SSID */
    f[BEACON_HDR_LEN + 2] = 0x30; f[BEACON_HDR_LEN + 3] = 3;   /* tag 48, len 3 */
    f[BEACON_HDR_LEN + 4] = 0x01; f[BEACON_HDR_LEN + 5] = 0x00;
    f[BEACON_HDR_LEN + 6] = 0x00;

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.truncated_rsn, 1);
}

static void test_parse_wellformed_no_fuzz_counts(void) {
    uint8_t f[BEACON_HDR_LEN + 2 + 6];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 6;
    memcpy(f + BEACON_HDR_LEN + 2, "HomeAP", 6);

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.oversize_ssid, 0);
    ASSERT_EQ(rsn.ie_overruns,   0);
    ASSERT_EQ(rsn.truncated_rsn, 0);
}

static void test_parse_rejects_non_beacon(void) {
    uint8_t f[BEACON_HDR_LEN + 4];
    memset(f, 0, sizeof(f));
    fill_hdr(f, BSSID_A, 100, 0);
    f[0] = 0x40;   /* probe request, not beacon */

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, NULL), 0);
}

static void test_parse_rejects_too_short(void) {
    uint8_t f[30];
    memset(f, 0, sizeof(f));
    f[0] = 0x80;

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, NULL), 0);
}

static void test_parse_ssid(void) {
    uint8_t f[BEACON_HDR_LEN + 2 + 6];  /* header + SSID IE */
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00;        /* SSID tag */
    f[BEACON_HDR_LEN + 1] = 6;           /* length */
    memcpy(f + BEACON_HDR_LEN + 2, "HomeAP", 6);

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    int r = beacon_parse(f, (int)sizeof(f), -60, ssid, bssid, &ch, enc, &bms, NULL);
    ASSERT_EQ(r, 1);
    ASSERT_STR(ssid, "HomeAP");
    ASSERT_EQ(memcmp(bssid, BSSID_A, 6), 0);
}

static void test_parse_survives_the_htc_bit(void) {
    /* A beacon with the +HTC/Order bit set carries a 4-octet HT Control
       field between Sequence Control and the fixed params (IEEE
       802.11-2020 §9.2.4.1.10, §9.3.3.2), so the fixed params start at
       28 and the IEs at 40 — not the hardcoded 36 this file used until
       2026-10-14.

       Under that bug the beacon interval came out of HT Control, the
       Privacy bit out of the Timestamp, and the IE walk started four
       octets early inside the Timestamp — so SSID, channel, RSN and the
       vendor / IE-order fingerprints were all read from the wrong
       place. One attacker-set bit, and the frame either vanished or
       reported invented values. Same bug as src/dot11_data.c's data-frame
       case and action_snoop.c's Action case; dot11_mgmt_hdr_len() is now
       the single owner of the offset.

       Layout is built explicitly rather than via fill_hdr(), which
       hardcodes the 24/36 offsets. */
    uint8_t f[40 + 2 + 6 + 3];
    memset(f, 0, sizeof(f));
    f[0] = 0x80; f[1] = 0x80;                  /* beacon, +HTC/Order set */
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, BSSID_A, 6);
    memcpy(f + 16, BSSID_A, 6);
    /* HT Control at 24-27, recognisable: read as a beacon interval it
       would give a wildly wrong number, which is the point. */
    f[24] = 0xDE; f[25] = 0xAD; f[26] = 0xBE; f[27] = 0xEF;
    /* Timestamp 28-35 stays zero; Beacon Interval at 36-37 = 100 TU. */
    f[36] = 100; f[37] = 0;
    f[38] = 0x00; f[39] = 0x00;                /* Capability: no Privacy */
    f[40] = 0x00; f[41] = 6;                   /* SSID IE */
    memcpy(f + 42, "HomeAP", 6);
    f[48] = 0x03; f[49] = 1; f[50] = 11;       /* DS Param: channel 11 */

    char ssid[33]; uint8_t bssid[6]; int ch = 0; char enc[10]; uint16_t bms = 0;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -60, ssid, bssid, &ch, enc,
                           &bms, &rsn), 1);
    ASSERT_STR(ssid, "HomeAP");
    ASSERT_EQ(memcmp(bssid, BSSID_A, 6), 0);
    ASSERT_EQ(ch, 11);
    ASSERT_EQ(bms, 102);                       /* 100 TU = 102 ms */
    ASSERT_EQ((long long)rsn.tsf, 0LL);        /* Timestamp, not HT Control */
    ASSERT_EQ(rsn.has_tsf, 1);
}

static void test_parse_hidden_ssid(void) {
    uint8_t f[BEACON_HDR_LEN + 2];       /* header + zero-length SSID IE */
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00;
    f[BEACON_HDR_LEN + 1] = 0;           /* length 0 = hidden */

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -70, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(ssid, "");
}

static void test_parse_channel_ds_param(void) {
    /* SSID IE + DS Parameter Set IE (tag 3, len 1, channel) */
    uint8_t f[BEACON_HDR_LEN + 4 + 3];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 2;
    f[BEACON_HDR_LEN + 2] = 'A';  f[BEACON_HDR_LEN + 3] = 'P';
    f[BEACON_HDR_LEN + 4] = 0x03; f[BEACON_HDR_LEN + 5] = 1; /* DS Param */
    f[BEACON_HDR_LEN + 6] = 11;   /* channel 11 */

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_EQ(ch, 11);
}

static void test_parse_beacon_interval(void) {
    /* 100 TU = 100 * 1024 / 1000 = 102 ms */
    uint8_t f[BEACON_HDR_LEN + 2];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0; /* SSID "" */

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_EQ(bms, (uint16_t)(100 * 1024 / 1000));
}

static void test_parse_enc_open(void) {
    uint8_t f[BEACON_HDR_LEN + 2];
    fill_hdr(f, BSSID_A, 100, 0x0000);  /* cap = 0, no privacy bit */
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(enc, "OPEN");
}

static void test_parse_enc_wep(void) {
    /* Capability bit 4 = Privacy, no WPA/RSN IEs → WEP */
    uint8_t f[BEACON_HDR_LEN + 2];
    fill_hdr(f, BSSID_A, 100, 0x0010);  /* cap bit 4 set */
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(enc, "WEP");
}

static void test_parse_enc_wpa2(void) {
    /*
     * RSN IE (tag 48):
     *   version(2) + group_cipher(4) + pairwise_count(2) + pairwise(4)
     *   + akm_count(2) + akm(4) + rsn_cap(2) = 20 bytes
     * AKM = 00-0F-AC type 2 (PSK) → WPA2
     */
    static const uint8_t rsn_ie[] = {
        0x30, 0x14,                          /* tag 48, len 20 */
        0x01, 0x00,                          /* version = 1 */
        0x00, 0x0f, 0xac, 0x04,             /* group cipher: CCMP */
        0x01, 0x00,                          /* pairwise count = 1 */
        0x00, 0x0f, 0xac, 0x04,             /* pairwise: CCMP */
        0x01, 0x00,                          /* AKM count = 1 */
        0x00, 0x0f, 0xac, 0x02,             /* AKM: PSK → WPA2 */
        0x00, 0x00                           /* RSN capabilities */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(rsn_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);      /* privacy bit set */
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, rsn_ie, sizeof(rsn_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -45, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(enc, "WPA2");
}

static void test_parse_enc_wpa3(void) {
    /* RSN IE with AKM 00-0F-AC type 8 (SAE) → WPA3 */
    static const uint8_t rsn_ie[] = {
        0x30, 0x14,
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x08,              /* AKM: SAE → WPA3 */
        0x00, 0x00
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(rsn_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, rsn_ie, sizeof(rsn_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -45, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(enc, "WPA3");
}

static void test_parse_enc_wpa(void) {
    /* WPA vendor IE: tag 221, OUI 00:50:F2, type 0x01 */
    static const uint8_t wpa_ie[] = {
        0xdd, 0x16,                          /* tag 221, len 22 */
        0x00, 0x50, 0xf2, 0x01,             /* Microsoft OUI + type 1 */
        0x01, 0x00,                          /* WPA IE version */
        0x00, 0x50, 0xf2, 0x02,             /* multicast cipher: TKIP */
        0x01, 0x00,                          /* unicast count = 1 */
        0x00, 0x50, 0xf2, 0x02,             /* unicast: TKIP */
        0x01, 0x00,                          /* auth count = 1 */
        0x00, 0x50, 0xf2, 0x02              /* auth: WPA-PSK */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wpa_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);      /* privacy set */
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wpa_ie, sizeof(wpa_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -60, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(enc, "WPA");
}

static void test_parse_rsn_inventory_wpa2_psk_ccmp(void) {
    /* WPA2-PSK with CCMP, MFP not advertised. */
    static const uint8_t rsn_ie[] = {
        0x30, 0x14,
        0x01, 0x00,                              /* version */
        0x00, 0x0f, 0xac, 0x04,                  /* group: CCMP (4) */
        0x01, 0x00,                              /* pairwise count = 1 */
        0x00, 0x0f, 0xac, 0x04,                  /* pairwise: CCMP */
        0x01, 0x00,                              /* AKM count = 1 */
        0x00, 0x0f, 0xac, 0x02,                  /* AKM: PSK (2) */
        0x00, 0x00                               /* RSN caps = 0 */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(rsn_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, rsn_ie, sizeof(rsn_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.group,    "CCMP");
    ASSERT_STR(rsn.pairwise, "CCMP");
    ASSERT_STR(rsn.akm,      "PSK");
    ASSERT_EQ(rsn.mfp, 0);
}

static void test_parse_rsn_inventory_wpa3_sae_mfp_required(void) {
    /* WPA3-SAE with MFP REQUIRED (caps bit 6 = 0x40). */
    static const uint8_t rsn_ie[] = {
        0x30, 0x14,
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,                  /* group: CCMP */
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,                  /* pairwise: CCMP */
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x08,                  /* AKM: SAE (8) */
        0xc0, 0x00                               /* RSN caps: MFPR+MFPC */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(rsn_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, rsn_ie, sizeof(rsn_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.pairwise, "CCMP");
    ASSERT_STR(rsn.akm,      "SAE");
    ASSERT_EQ(rsn.mfp, 2);
}

static void test_parse_qbss_load(void) {
    /* SSID IE + QBSS Load IE (tag 11, len 5):
     *   station count (2 bytes LE) + channel util (1) + admission cap (2) */
    uint8_t f[BEACON_HDR_LEN + 4 + 7];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    int o = BEACON_HDR_LEN;
    f[o++] = 0x00; f[o++] = 2; f[o++] = 'A'; f[o++] = 'P';   /* SSID "AP" */
    f[o++] = 0x0b; f[o++] = 5;                                /* QBSS Load */
    f[o++] = 0x2a; f[o++] = 0x00;                             /* 42 stations (LE) */
    f[o++] = 128;                                            /* ~50% utilisation */
    f[o++] = 0x00; f[o++] = 0x00;                             /* admission cap */

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_qbss, 1);
    ASSERT_EQ(rsn.qbss_stations, 42);
    ASSERT_EQ(rsn.qbss_chan_util, 128);
}

static void test_parse_qbss_absent(void) {
    /* No QBSS IE → has_qbss stays 0 (distinguishable from a real 0). */
    uint8_t f[BEACON_HDR_LEN + 4];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 2;
    f[BEACON_HDR_LEN + 2] = 'A';  f[BEACON_HDR_LEN + 3] = 'P';

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_qbss, 0);
}

static void test_parse_truncated_ie(void) {
    /* IE length claims more bytes than remain — parser must not crash */
    uint8_t f[BEACON_HDR_LEN + 4];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00;  /* SSID tag */
    f[BEACON_HDR_LEN + 1] = 10;    /* length 10, but only 2 bytes follow */
    f[BEACON_HDR_LEN + 2] = 'A';
    f[BEACON_HDR_LEN + 3] = 'P';

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    int r = beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, NULL);
    ASSERT_EQ(r, 1);   /* still a valid beacon, just truncated IE walk */
    ASSERT_STR(ssid, "");  /* SSID not populated — IE was truncated */
}

/* ── beacon_record / beacon_snapshot tests ───────────────── */

static void test_record_new_entry(void) {
    beacon_clear();
    beacon_record(BSSID_A, "TestNet", -55, 6, "WPA2", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);

    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].ssid, "TestNet");
    ASSERT_EQ(s.beacon_aps[0].signal_dbm, -55);
    ASSERT_EQ(s.beacon_aps[0].channel, 6);
    ASSERT_STR(s.beacon_aps[0].enc, "WPA2");
    ASSERT_EQ(s.beacon_aps[0].beacon_ms, 102);
    ASSERT_EQ(memcmp(s.beacon_aps[0].bssid, BSSID_A, 6), 0);
}

static void test_record_update_existing(void) {
    beacon_clear();
    beacon_record(BSSID_A, "Net", -70, 1, "WPA2", 102, NULL);
    beacon_record(BSSID_A, "Net", -65, 1, "WPA2", 102, NULL);  /* update */

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);

    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].signal_dbm, -65);
    ASSERT_EQ(s.beacon_aps[0].frame_count, 2);
}

/* ── `enc` is upgrade-only within a record (#232) ──────────
 *
 * Before this, `enc` was written at slot creation and never again, so
 * the first beacon decided it for the entry's life — and the first
 * beacon is the one most likely to be wrong, because the Privacy-only
 * "WEP" arm of beacon_parse_ies is what a lost or truncated RSN IE
 * produces. The field case: one 5 GHz beacon at -86 dBm from a
 * dual-band car hotspot's far radio, labelled WEP, never corrected, and
 * EVIL_TWIN then read it as an OPEN/WEP clone of the hotspot's own WPA2
 * SSID on the other band.
 *
 * Asserts presence (the label changes), so no mutation is owed; the
 * reverse directions below are the absence claims and each was seen red
 * with the rank test in beacon_record reduced to a plain `enc[0]`
 * overwrite (2026-11-20). */
static void test_record_enc_upgrades_from_a_privacy_only_guess(void) {
    beacon_clear();
    /* Beacon 1: Privacy set, no RSN IE that parsed. */
    beacon_record(BSSID_A, "CarHotspot", -86, 149, "WEP",  102, NULL);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_STR(s.beacon_aps[0].enc, "WEP");

    /* Beacon 2, same BSSID, RSN IE intact: the guess is replaced. */
    beacon_record(BSSID_A, "CarHotspot", -70, 149, "WPA2", 102, NULL);
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].enc, "WPA2");
    ASSERT_EQ(s.beacon_aps[0].frame_count, 2);

    /* And on up: WPA2 -> WPA3 is still an upgrade. */
    beacon_record(BSSID_A, "CarHotspot", -70, 149, "WPA3", 102, NULL);
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_STR(s.beacon_aps[0].enc, "WPA3");
}

/* The other direction never moves, which is the whole of "upgrade-only"
 * and the reason a real downgrade on one BSSID is not visible in this
 * field by design: that belongs in ssid_akm_history's timestamped
 * per-AKM-set windows (src/db.c), which SAE_PSK_REGRESSION reads.
 *
 * A weaker parsed posture is one beacon that omitted an IE; a weaker
 * *inferred* posture (OPEN, WEP) is one bit of a capability field. The
 * second is refused outright — BEACON_ENC_RANK_PARSED — because a
 * flipped Privacy bit would otherwise hide an OPEN finding behind a
 * corrupted frame, and OPEN_SETUP_AP reads exactly that label. */
static void test_record_enc_never_downgrades(void) {
    beacon_clear();
    beacon_record(BSSID_A, "Corp", -50, 6, "WPA3", 102, NULL);
    beacon_record(BSSID_A, "Corp", -50, 6, "WPA2", 102, NULL);
    beacon_record(BSSID_A, "Corp", -50, 6, "WPA",  102, NULL);
    beacon_record(BSSID_A, "Corp", -50, 6, "WEP",  102, NULL);
    beacon_record(BSSID_A, "Corp", -50, 6, "OPEN", 102, NULL);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_STR(s.beacon_aps[0].enc, "WPA3");

    /* An OPEN entry is not talked into WEP by one Privacy bit — the
     * two weak labels are never ranked against each other for a store,
     * and an AP whose setup SSID is genuinely open stays OPEN. */
    beacon_clear();
    beacon_record(BSSID_B, "SharkNinja-Setup", -50, 6, "OPEN", 102, NULL);
    beacon_record(BSSID_B, "SharkNinja-Setup", -50, 6, "WEP",  102, NULL);
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_STR(s.beacon_aps[0].enc, "OPEN");

    /* ...but it is upgraded by a parsed one, which is the same bug in
     * its other form: a first beacon whose RSN IE AND Privacy bit were
     * both lost reads OPEN. */
    beacon_record(BSSID_B, "SharkNinja-Setup", -50, 6, "WPA2", 102, NULL);
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_STR(s.beacon_aps[0].enc, "WPA2");
}

/* The one rank table the repo has, pinned: beacon_record keeps `enc`
 * upgrade-only against it and rules_twin.c's rsn_downgrade_score ranks
 * a pair with it, so a reordering here would move both at once. */
static void test_enc_rank_order_is_pinned(void) {
    ASSERT_EQ(beacon_enc_rank("WPA3"), 4);
    ASSERT_EQ(beacon_enc_rank("WPA2"), 3);
    ASSERT_EQ(beacon_enc_rank("WPA"),  2);
    ASSERT_EQ(beacon_enc_rank("WEP"),  1);
    ASSERT_EQ(beacon_enc_rank("OPEN"), 0);
    /* Unknown and absent are both 0, the rank of "not protected as far
     * as this frame showed" — never a value that could overwrite. */
    ASSERT_EQ(beacon_enc_rank(""),     0);
    ASSERT_EQ(beacon_enc_rank("wpa2"), 0);   /* exact labels only */
    ASSERT_EQ(beacon_enc_rank(NULL),   0);
    /* WPA is the weakest label that required an IE to parse. */
    ASSERT_EQ(beacon_enc_rank("WPA"), BEACON_ENC_RANK_PARSED);
}

/* The issue's fourth fixture, as frame bytes: Privacy=1 with an RSN IE
 * cut short. The parser answers "WEP" — honestly, per frame — and
 * counts the truncation, and beacon_record carries both onto the entry,
 * where twin_weak_enc_unread() is what reads the counter
 * (tests/test_alerts.c). Hand-built per §9.4.2.24, no capture. */
static void test_record_truncated_rsn_keeps_the_fuzz_count_with_the_wep_guess(void) {
    /* Tag 48, length 3: inside Version and the Group Data Cipher
     * selector, so the full decoder (tln >= 8) never runs. */
    uint8_t f[BEACON_HDR_LEN + 2 + 4 + 2 + 3];
    fill_hdr(f, BSSID_A, 102, 0x0010);          /* capability: Privacy */
    int o = BEACON_HDR_LEN;
    f[o++] = 0x00; f[o++] = 4; memcpy(f + o, "Hots", 4); o += 4;
    f[o++] = 0x30; f[o++] = 3;                  /* RSN IE, truncated   */
    f[o++] = 0x01; f[o++] = 0x00; f[o++] = 0x00;

    char ssid[33]; uint8_t bssid[6]; int ch = 0; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -86, ssid, bssid,
                           &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(enc, "WEP");
    ASSERT_EQ(rsn.truncated_rsn, 1);

    beacon_clear();
    beacon_record(bssid, ssid, -86, 149, enc, bms, &rsn);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].enc, "WEP");
    ASSERT_EQ((int)s.beacon_aps[0].fuzz_truncated_rsn, 1);
    ASSERT_EQ(s.beacon_aps[0].frame_count, 1);
}

static void test_record_distinct_bssids(void) {
    beacon_clear();
    beacon_record(BSSID_A, "NetA", -50, 6,  "WPA2", 102, NULL);
    beacon_record(BSSID_B, "NetB", -80, 11, "OPEN", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);

    ASSERT_EQ(s.beacon_count, 2);
}

/* #269: no real AP sends an all-zero or group-bit BSSID. A single
 * corrupted/forged beacon carrying one got a frame_count of 1, which
 * is all MGMT_FUZZ's "per 100 frames" rate needs to read as a flood.
 * Seen red with the guard in beacon_record_ev() removed: both admit a
 * row with beacon_count 1 instead of staying at 0. */
static void test_record_rejects_null_bssid(void) {
    beacon_clear();
    beacon_record(BSSID_ZERO, "ghost", -50, 6, "OPEN", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 0);
}

static void test_record_rejects_group_bit_bssid(void) {
    beacon_clear();
    beacon_record(BSSID_GROUP, "ghost", -50, 6, "OPEN", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 0);
}

/* A legitimate BSSID recorded after a rejected one still gets its own
 * slot — the guard must not disturb g_count bookkeeping for the rows
 * that follow it. */
static void test_record_valid_bssid_after_rejected_one(void) {
    beacon_clear();
    beacon_record(BSSID_ZERO, "ghost", -50, 6, "OPEN", 102, NULL);
    beacon_record(BSSID_A, "RealNet", -55, 6, "WPA2", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].ssid, "RealNet");
}

static void test_snapshot_sorts_by_signal(void) {
    beacon_clear();
    beacon_record(BSSID_A, "Weak",   -80, 6,  "WPA2", 102, NULL);
    beacon_record(BSSID_B, "Strong", -40, 11, "WPA2", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);

    ASSERT_EQ(s.beacon_count, 2);
    /* strongest first */
    ASSERT_EQ(s.beacon_aps[0].signal_dbm, -40);
    ASSERT_EQ(s.beacon_aps[1].signal_dbm, -80);
}

static void test_clear_empties_table(void) {
    beacon_record(BSSID_A, "X", -50, 6, "WPA2", 102, NULL);
    beacon_clear();

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);

    ASSERT_EQ(s.beacon_count, 0);
}

static void test_snapshot_clamps_sel(void) {
    beacon_clear();
    beacon_record(BSSID_A, "X", -50, 6, "WPA2", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.beacon_sel = 99;  /* out of range */
    beacon_snapshot(&s);

    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_sel, 0);
}

/* ── view_beacon_draw ─────────────────────────────────────── */

static void test_view_draw_empty(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    view_beacon_draw(&s);
    ASSERT_LINE_HAS(0, "Passive beacons: 0");
    ASSERT_SCREEN_HAS("(no beacons seen");
}

static void test_view_draw_populated(void) {
    beacon_clear();
    beacon_record(BSSID_A, "HomeNet", -55, 6,  "WPA2", 102, NULL);
    beacon_record(BSSID_B, "Hidden",  -70, 11, "WPA3", 100, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    view_beacon_draw(&s);
    ASSERT_LINE_HAS(0, "Passive beacons: 2");
    int a = runner_screen_find("HomeNet ");
    int b = runner_screen_find("de:ad:be:ef:00:01");
    ASSERT(a >= 0 && b >= 0);
    /* The distance cell sits between Sig and Ch: -55 dBm at the assumed
     * 20 dBm on 2437 MHz is 10^((75 - 39.74) / 28) = 18.2 m. */
    ASSERT_LINE_HAS(a, "aa:bb:cc:11:22:33   -55  ~18m bldg     6        WPA2");
    /* An SSID literally named "Hidden" is a name, not the hidden flag. */
    ASSERT_LINE_HAS(b, "Hidden ");
    ASSERT_LINE_HAS(b, "-70  ~62m far      11       WPA3");   /* 61.9 m on 2462 MHz */
    ASSERT_SCREEN_LACKS("(hidden)");
}

static void test_view_draw_hidden_ssid(void) {
    beacon_clear();
    beacon_record(BSSID_A, "", -80, 1, "WPA2", 102, NULL);  /* hidden SSID */

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    view_beacon_draw(&s);
    ASSERT_LINE_HAS(runner_screen_find("aa:bb:cc:11:22:33"), "(hidden)");
}

/* ── view_beacon_key tests ───────────────────────────────── */

static void test_view_key_nav(void) {
    beacon_clear();
    beacon_record(BSSID_A, "A", -50, 6,  "WPA2", 102, NULL);
    beacon_record(BSSID_B, "B", -60, 11, "WPA2", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    s.beacon_sel = 0;

    view_beacon_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s.beacon_sel, 1);

    view_beacon_key(&s, SLOTH_KEY_DOWN);  /* already at end */
    ASSERT_EQ(s.beacon_sel, 1);

    view_beacon_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(s.beacon_sel, 0);

    view_beacon_key(&s, SLOTH_KEY_UP);   /* already at top */
    ASSERT_EQ(s.beacon_sel, 0);
}

static void test_parse_vendor_ie_apple(void) {
    /* Apple AirPort vendor IE: tag 221, OUI 00:17:F2 */
    static const uint8_t apple_ie[] = {
        0xdd, 0x04,
        0x00, 0x17, 0xf2, 0x01,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(apple_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, apple_ie, sizeof(apple_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.vendor, "Apple");
    ASSERT_EQ(rsn.has_wps, 0);
}

static void test_parse_vendor_ie_wps(void) {
    /* Microsoft WPS IE: tag 221, OUI 00:50:F2, type 0x04 */
    static const uint8_t wps_ie[] = {
        0xdd, 0x06,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x4a,         /* WPS attribute Type (version) */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
}

static void test_parse_vendor_ie_mikrotik(void) {
    static const uint8_t mt_ie[] = {
        0xdd, 0x04,
        0x4c, 0x5e, 0x0c, 0x01,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(mt_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, mt_ie, sizeof(mt_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.vendor, "Mikrotik");
}

static void test_parse_vendor_ie_unknown_oui_leaves_empty(void) {
    static const uint8_t unk_ie[] = {
        0xdd, 0x04,
        0xab, 0xcd, 0xef, 0x01,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(unk_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, unk_ie, sizeof(unk_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.vendor, "");
    ASSERT_EQ(rsn.has_wps, 0);
}

static void test_parse_vendor_first_match_wins(void) {
    /* Microsoft (skipped as a vendor hit) then Apple — Apple should win. */
    static const uint8_t ms_then_apple[] = {
        0xdd, 0x04, 0x00, 0x50, 0xf2, 0x02,   /* MS WMM */
        0xdd, 0x04, 0x00, 0x17, 0xf2, 0x01,   /* Apple */
        0xdd, 0x04, 0x00, 0x40, 0x96, 0x01,   /* Cisco — later, should NOT win */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(ms_then_apple)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, ms_then_apple, sizeof(ms_then_apple));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.vendor, "Apple");
}

static void test_record_persists_vendor_and_wps(void) {
    beacon_clear();
    beacon_rsn_t rsn = {0};
    snprintf(rsn.vendor, sizeof(rsn.vendor), "Mikrotik");
    rsn.has_wps = 1;
    beacon_record(BSSID_A, "MtNet", -55, 6, "WPA2", 102, &rsn);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].vendor, "Mikrotik");
    ASSERT_EQ(s.beacon_aps[0].has_wps, 1);
}

static void test_find_ssid_hit_and_miss(void) {
    beacon_clear();
    beacon_record(BSSID_A, "HomeWiFi", -50, 6, "WPA2", 102, NULL);
    beacon_record(BSSID_B, "",         -70, 11, "WPA2", 102, NULL); /* hidden */

    char ssid[33];
    /* Hit on known BSSID. */
    ASSERT_EQ(beacon_find_ssid(BSSID_A, ssid), 1);
    ASSERT_STR(ssid, "HomeWiFi");
    /* Miss when SSID is hidden — function reports 0 since there's
     * nothing useful to return. */
    ASSERT_EQ(beacon_find_ssid(BSSID_B, ssid), 0);
    ASSERT_STR(ssid, "");
    /* Miss on unknown BSSID. */
    static const uint8_t unknown[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00 };
    ASSERT_EQ(beacon_find_ssid(unknown, ssid), 0);
    ASSERT_STR(ssid, "");
}

static void test_view_key_clear(void) {
    beacon_clear();
    beacon_record(BSSID_A, "X", -55, 6, "WPA2", 102, NULL);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);

    view_beacon_key(&s, 'c');
    ASSERT_EQ(s.beacon_count, 0);
    ASSERT_EQ(s.beacon_sel,   0);
}

static void test_parse_neighbor_report_single(void) {
    /* Tag 52 Neighbor Report Element. Layout (per 802.11k):
     *   6 BSSID + 4 BSSID-Info + 1 OperClass + 1 Channel + 1 PHY type. */
    static const uint8_t nr_ie[] = {
        0x34, 0x0d,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01,  /* neighbor BSSID */
        0x00, 0x00, 0x00, 0x00,              /* BSSID Info */
        0x51,                                /* OperClass (2GHz) */
        0x0b,                                /* channel 11 */
        0x07,                                /* PHY type */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(nr_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, nr_ie, sizeof(nr_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.neighbor_count, 1);
    ASSERT_EQ((int)rsn.neighbors[0].bssid[5], 0x01);
    ASSERT_EQ(rsn.neighbors[0].channel,       11);
    ASSERT_EQ(rsn.neighbors[0].phy_type,      7);
}

static void test_parse_neighbor_report_multiple_dedup(void) {
    /* Two Neighbor Report IEs, both for the same neighbor BSSID
     * (sometimes APs send duplicates) — dedup keeps one. */
    static const uint8_t nr_ies[] = {
        0x34, 0x0d,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x51, 0x0b, 0x07,
        0x34, 0x0d,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x73, 0x24, 0x09,
        0x34, 0x0d,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01,   /* dup */
        0x00, 0x00, 0x00, 0x00, 0x51, 0x0b, 0x07,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(nr_ies)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, nr_ies, sizeof(nr_ies));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.neighbor_count, 2);
}

static void test_parse_reduced_neighbor_report_single_tbtt(void) {
    /* Tag 201 RNR — one Neighbor AP Info Field with one TBTT entry.
     *   TBTT Info Header: count = 1 (zero-based 0), len = 11 (0x0B)
     *     bytes:  0x00, 0x0B  (count nibble in low byte; len in high byte)
     *   Operating Class: 0x83 (131 = 6 GHz UNII-5)
     *   Channel: 0x05 (channel 5 in 6 GHz)
     *   TBTT entry (11 bytes):
     *     offset(1) + BSSID(6) + short-SSID(4) */
    static const uint8_t rnr_ie[] = {
        0xc9, 0x0f,                                /* tag 201, len 15 */
        0x00, 0x0b,                                /* hdr: count=1, len=11 */
        0x83, 0x05,                                /* oper class, channel 5 */
        0x00,                                      /* TBTT offset */
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x42,        /* BSSID */
        0xde, 0xad, 0xbe, 0xef                     /* short-SSID */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(rnr_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, rnr_ie, sizeof(rnr_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.neighbor_count, 1);
    ASSERT_EQ((int)rsn.neighbors[0].bssid[5], 0x42);
    ASSERT_EQ(rsn.neighbors[0].channel,       5);
}

static void test_parse_reduced_neighbor_report_two_tbtt(void) {
    /* RNR with one Neighbor AP Info Field carrying TWO TBTT entries
     * (count nibble = 1 = 0-based for 2 entries). */
    static const uint8_t rnr_ie[] = {
        0xc9, 0x1a,                                /* tag, len 26 */
        0x10, 0x0b,                                /* count=2 (nibble=1), len=11 */
        0x83, 0x09,                                /* oper class, channel 9 */
        /* entry 1 */
        0x00,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01,
        0xde, 0xad, 0xbe, 0xef,
        /* entry 2 */
        0x00,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02,
        0xde, 0xad, 0xbe, 0xef,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(rnr_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, rnr_ie, sizeof(rnr_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.neighbor_count, 2);
    ASSERT_EQ((int)rsn.neighbors[0].bssid[5], 0x01);
    ASSERT_EQ((int)rsn.neighbors[1].bssid[5], 0x02);
    ASSERT_EQ(rsn.neighbors[0].channel, 9);
    ASSERT_EQ(rsn.neighbors[1].channel, 9);
}

static void test_parse_rnr_and_tag52_merge(void) {
    /* Tag 52 entry first, then tag 201. Both feed the same
     * neighbors[] list; de-dup keeps the union. */
    static const uint8_t ies[] = {
        0x34, 0x0d,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x51, 0x06, 0x07,
        0xc9, 0x0f,
        0x00, 0x0b,
        0x83, 0x21,
        0x00,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02,
        0xde, 0xad, 0xbe, 0xef,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(ies)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, ies, sizeof(ies));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.neighbor_count, 2);
    /* Tag 52 was first, so its BSSID lands at index 0. */
    ASSERT_EQ((int)rsn.neighbors[0].bssid[5], 0x01);
    ASSERT_EQ((int)rsn.neighbors[1].bssid[5], 0x02);
}

static void test_parse_wps_state_configured_locked(void) {
    /* WPS IE with State=Configured (0x02) + AP-Locked=1.
     * IE body: OUI(3) + type(1) + attr(5) + attr(5) = 14 bytes. */
    static const uint8_t wps_ie[] = {
        0xdd, 0x0e,
        0x00, 0x50, 0xf2, 0x04,             /* MS OUI + WPS type */
        0x10, 0x44, 0x00, 0x01, 0x02,       /* attr 0x1044 len 1 = Configured */
        0x10, 0x57, 0x00, 0x01, 0x01,       /* attr 0x1057 len 1 = Locked */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps,    1);
    ASSERT_EQ(rsn.wps_state,  2);   /* Configured */
    ASSERT_EQ(rsn.wps_locked, 2);   /* locked */
}

static void test_parse_wps_state_notconfigured_unlocked(void) {
    /* The "PixieDust candidate" combo. */
    static const uint8_t wps_ie[] = {
        0xdd, 0x0e,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x44, 0x00, 0x01, 0x01,       /* NotConfigured */
        0x10, 0x57, 0x00, 0x01, 0x00,       /* Unlocked */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps,    1);
    ASSERT_EQ(rsn.wps_state,  1);   /* NotConfigured */
    ASSERT_EQ(rsn.wps_locked, 1);   /* Unlocked */
}

/* WPS vendor-string leakage (#77): Manufacturer(0x1021), Model
 * Name(0x1023), Model Number(0x1024), Serial Number(0x1042) — all four
 * in one IE, per WFA WPS 2.0 §12. */
static void test_parse_wps_vendor_strings(void) {
    static const uint8_t wps_ie[] = {
        0xdd, 45,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x21, 0x00, 0x07, 'T','P','-','L','i','n','k',
        0x10, 0x23, 0x00, 0x09, 'A','r','c','h','e','r',' ','C','7',
        0x10, 0x24, 0x00, 0x02, 'v','2',
        0x10, 0x42, 0x00, 0x07, 'S','N','1','2','3','4','5',
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    ASSERT_STR(rsn.wps_manufacturer, "TP-Link");
    ASSERT_STR(rsn.wps_model_name,   "Archer C7");
    ASSERT_STR(rsn.wps_model_number, "v2");
    ASSERT_STR(rsn.wps_serial,       "SN12345");
}

/* WPS present but no vendor-string attributes — the common case. Must
 * not fabricate data; empty means absent, same convention as every
 * other optional field in this parser. */
static void test_parse_wps_vendor_strings_absent(void) {
    static const uint8_t wps_ie[] = {
        0xdd, 0x0e,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x44, 0x00, 0x01, 0x02,
        0x10, 0x57, 0x00, 0x01, 0x01,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    ASSERT_STR(rsn.wps_manufacturer, "");
    ASSERT_STR(rsn.wps_model_name,   "");
    ASSERT_STR(rsn.wps_model_number, "");
    ASSERT_STR(rsn.wps_serial,       "");
}

/* Model Name's destination buffer is 33 bytes (32 usable + NUL), but the
 * attribute's own length field can claim anything the enclosing IE has
 * room for — up to 255, since a hostile AP does not have to respect its
 * own spec's 32-byte ceiling. The copy must clamp to the destination,
 * not the claimed length, or a beacon like this overflows the field. */
static void test_parse_wps_vendor_string_truncates_oversized(void) {
    uint8_t wps_ie[2 + 4 + 4 + 40];
    wps_ie[0] = 0xdd;
    wps_ie[1] = (uint8_t)(4 + 4 + 40);     /* OUI+type + attr hdr + data */
    wps_ie[2] = 0x00; wps_ie[3] = 0x50; wps_ie[4] = 0xf2; wps_ie[5] = 0x04;
    wps_ie[6] = 0x10; wps_ie[7] = 0x23;    /* Model Name */
    wps_ie[8] = 0x00; wps_ie[9] = 40;      /* claims 40 bytes of data */
    memset(wps_ie + 10, 'A', 40);

    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ((int)strlen(rsn.wps_model_name), 32);
    for (int i = 0; i < 32; i++)
        ASSERT_EQ(rsn.wps_model_name[i], 'A');
}

/* beacon_record propagation, mirroring test_record_persists_vendor_and_wps. */
static void test_record_persists_wps_vendor_strings(void) {
    beacon_clear();
    beacon_rsn_t rsn = {0};
    rsn.has_wps = 1;
    snprintf(rsn.wps_manufacturer, sizeof(rsn.wps_manufacturer), "Netgear");
    snprintf(rsn.wps_model_name,   sizeof(rsn.wps_model_name),   "R7000");
    snprintf(rsn.wps_model_number, sizeof(rsn.wps_model_number), "v1.0");
    snprintf(rsn.wps_serial,       sizeof(rsn.wps_serial),       "SN00001");
    beacon_record(BSSID_A, "NetgearNet", -55, 6, "WPA2", 102, &rsn);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].wps_manufacturer, "Netgear");
    ASSERT_STR(s.beacon_aps[0].wps_model_name,   "R7000");
    ASSERT_STR(s.beacon_aps[0].wps_model_number, "v1.0");
    ASSERT_STR(s.beacon_aps[0].wps_serial,       "SN00001");
}

/* A later beacon that still has WPS but no vendor-string attributes
 * (has_wps=1, wps_manufacturer=="") must not wipe a manufacturer string
 * learned from an earlier beacon — same "only overwrite if we found new
 * info" contract as `vendor` above it. Passing rsn=NULL would not
 * exercise this: the whole `if (rsn) {...}` update block is skipped in
 * that case, so the per-field guard never runs. The per-field emptiness
 * has to arrive inside a non-NULL rsn to test the guard at all. */
static void test_record_wps_vendor_strings_preserved_on_bare_rerecord(void) {
    beacon_clear();
    beacon_rsn_t rsn = {0};
    rsn.has_wps = 1;
    snprintf(rsn.wps_manufacturer, sizeof(rsn.wps_manufacturer), "Netgear");
    beacon_record(BSSID_A, "Net", -70, 1, "WPA2", 102, &rsn);

    beacon_rsn_t rsn2 = {0};
    rsn2.has_wps = 1;   /* WPS IE present again, but no vendor attrs this time */
    beacon_record(BSSID_A, "Net", -65, 1, "WPA2", 102, &rsn2);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].wps_manufacturer, "Netgear");
}

/* Every byte of a WPS string attribute is chosen by whoever is
 * transmitting, so the four tests below are the hostile-input half of
 * the five above (whose inputs are all conforming printable ASCII).
 * wps_attr_str() filters to 0x20..0x7e: WFA WPS 2.0 §12 defines these
 * attributes as ASCII strings - a stricter rule than the #138 render
 * floor (TPRINT is tui_printf in every build and already turns control
 * octets into '?'), and the one this filter enforces. */
#define WPS_ATTR_FRAME_MAX (BEACON_HDR_LEN + 2 + 2 + 4 + 4 + 247)

/* One beacon carrying exactly one WPS string attribute, so each test
 * below differs only in the attribute's bytes. Returns the frame
 * length. `body_len` is what the attribute *claims*, which is also what
 * it carries here — the claim-exceeds-destination case is the clamp
 * test, not this helper's job. */
static int build_wps_attr_frame(uint8_t *f, uint16_t aid,
                                const uint8_t *body, uint8_t body_len)
{
    int n = BEACON_HDR_LEN;
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[n++] = 0x00; f[n++] = 0x00;                 /* SSID element, length 0 */
    f[n++] = 0xdd;                                /* vendor-specific */
    f[n++] = (uint8_t)(4 + 4 + body_len);
    f[n++] = 0x00; f[n++] = 0x50; f[n++] = 0xf2; f[n++] = 0x04;  /* WFA, WPS */
    f[n++] = (uint8_t)(aid >> 8); f[n++] = (uint8_t)(aid & 0xff);
    f[n++] = 0x00; f[n++] = body_len;             /* attribute length, BE */
    memcpy(f + n, body, body_len);
    return n + body_len;
}

/* Assert a stored attribute holds nothing outside printable ASCII. The
 * byte property is the actual contract; the expected strings the callers
 * also assert are a second, narrower layer over the same bound. */
static void assert_printable_ascii(const char *s) {
    for (int i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        ASSERT(c >= 0x20 && c <= 0x7e);
    }
}

/* A CSI/OSC-shaped payload interleaved with legitimate text. ']' '0' ';'
 * 'x' are printable and must survive — only 0x1b and 0x07 go, which is
 * enough to disarm the sequence, since the escape introducer is what
 * makes the rest control data rather than letters. */
static void test_parse_wps_vendor_string_strips_control_bytes(void) {
    static const uint8_t body[] = {
        'T','P', 0x1b, 0x5d, '0', ';', 'x', 0x07, '-','L','i','n','k'
    };
    uint8_t f[WPS_ATTR_FRAME_MAX];
    int flen = build_wps_attr_frame(f, 0x1021, body, (uint8_t)sizeof(body));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    assert_printable_ascii(rsn.wps_manufacturer);
    ASSERT_STR(rsn.wps_manufacturer, "TP]0;x-Link");
}

/* 0x7f DEL sits above the control block but is not printable, so the
 * upper bound is `< 0x7f` and not `<= 0x7f`. */
static void test_parse_wps_vendor_string_strips_del(void) {
    static const uint8_t body[] = { 'v','1', 0x7f, '.','0' };
    uint8_t f[WPS_ATTR_FRAME_MAX];
    int flen = build_wps_attr_frame(f, 0x1024, body, (uint8_t)sizeof(body));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    assert_printable_ascii(rsn.wps_model_number);
    ASSERT_STR(rsn.wps_model_number, "v1.0");
}

/* Bytes >= 0x80 are dropped too. The original reason was the forensic
 * log: json_escape() used to pass the high range through unmodified,
 * emitting invalid UTF-8. Since #138 json_escape itself always emits
 * valid UTF-8, so what this pins now is the WPS fields' own ASCII-only
 * rule (WFA WPS 2.0 §12), not the log's validity. */
static void test_parse_wps_vendor_string_strips_high_bytes(void) {
    static const uint8_t body[] = { 'R', 0x80, 'T', 0xff, 'L', 0xc3, 0xa9 };
    uint8_t f[WPS_ATTR_FRAME_MAX];
    int flen = build_wps_attr_frame(f, 0x1023, body, (uint8_t)sizeof(body));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    assert_printable_ascii(rsn.wps_model_name);
    ASSERT_STR(rsn.wps_model_name, "RTL");
}

/* An attribute that is present but carries no printable byte collapses
 * to "", which is the same value as absent. That is deliberate: the
 * `[0]` presence checks in src/views/beacon.c and src/jsonl.c then treat
 * it as a missing attribute, so nothing renders and no non-empty field
 * is logged for a string that had no conforming content. */
static void test_parse_wps_vendor_string_all_nonprintable_reads_absent(void) {
    static const uint8_t body[] = { 0x1b, 0x00, 0x07, 0xff, 0x7f };
    uint8_t f[WPS_ATTR_FRAME_MAX];
    int flen = build_wps_attr_frame(f, 0x1042, body, (uint8_t)sizeof(body));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    ASSERT_STR(rsn.wps_serial, "");
    ASSERT_EQ(rsn.wps_serial[0], '\0');
}

/* The clamp and the filter have to compose in the right order. Bounding
 * the loop on the *write* index means a long attribute of mostly control
 * bytes still yields the printable bytes sitting past the first dst_sz
 * of input; pre-clamping `len` to the destination first would silently
 * discard them. Both halves below are wrong under a pre-clamp: 40
 * alternating bytes would yield 16 'A' instead of 20, and 70 would yield
 * 16 'B' instead of a full 32. */
static void test_parse_wps_vendor_string_clamp_composes_with_filter(void) {
    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    uint8_t f[WPS_ATTR_FRAME_MAX];
    uint8_t body[70];
    int flen, i;

    /* 40 claimed bytes, every other one an ESC: 20 printable, all of
     * which fit wps_model_name[33]. */
    for (i = 0; i < 40; i++) body[i] = (i % 2 == 0) ? 'A' : 0x1b;
    flen = build_wps_attr_frame(f, 0x1023, body, 40);
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ((int)strlen(rsn.wps_model_name), 20);
    assert_printable_ascii(rsn.wps_model_name);
    for (i = 0; i < 20; i++) ASSERT_EQ(rsn.wps_model_name[i], 'A');

    /* 70 claimed bytes: 35 printable, so the destination bound still has
     * to bite after the filter has run. */
    for (i = 0; i < 70; i++) body[i] = (i % 2 == 0) ? 'B' : 0x1b;
    flen = build_wps_attr_frame(f, 0x1023, body, 70);
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ((int)strlen(rsn.wps_model_name), 32);
    assert_printable_ascii(rsn.wps_model_name);
    for (i = 0; i < 32; i++) ASSERT_EQ(rsn.wps_model_name[i], 'B');
}

/* Stripping rather than rejecting is what stops a hostile AP erasing a
 * leak it already emitted, but only together with the per-field `if
 * (rsn->wps_model_name[0])` guard in beacon_record(): the junk beacon
 * filters down to "", and "" does not overwrite. Driven through
 * beacon_parse() rather than a hand-filled rsn so the filter and the
 * guard are exercised as the one chain the radio actually feeds. */
static void test_record_wps_vendor_strings_survive_a_junk_beacon(void) {
    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    uint8_t f[WPS_ATTR_FRAME_MAX];
    int flen;
    beacon_clear();

    static const uint8_t good[] = { 'R','T','L','8','1','9','6','E' };
    flen = build_wps_attr_frame(f, 0x1023, good, (uint8_t)sizeof(good));
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.wps_model_name, "RTL8196E");
    beacon_record(BSSID_A, "Net", -50, 6, "WPA2", 100, &rsn);

    static const uint8_t junk[] = { 0x1b, 0x1b, 0x07, 0x00 };
    flen = build_wps_attr_frame(f, 0x1023, junk, (uint8_t)sizeof(junk));
    ASSERT_EQ(beacon_parse(f, flen, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_STR(rsn.wps_model_name, "");
    beacon_record(BSSID_A, "Net", -48, 6, "WPA2", 100, &rsn);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_STR(s.beacon_aps[0].wps_model_name, "RTL8196E");
}

/* Config Methods (0x1008) and Device Password ID (0x1012) — #82, same
 * WFA WPS 2.0 §12 attribute table as the vendor strings above. Both are
 * 2-byte big-endian fields. Device Password ID 0x0004 is Push Button. */
static void test_parse_wps_config_methods_and_pwd_id(void) {
    static const uint8_t wps_ie[] = {
        0xdd, 16,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x08, 0x00, 0x02, 0x00, 0x80, /* Config Methods: PushButton bit */
        0x10, 0x12, 0x00, 0x02, 0x00, 0x04, /* Device Password ID: PBC */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    ASSERT_EQ(rsn.wps_config_methods, 0x0080);
    ASSERT_EQ(rsn.wps_device_pwd_id,  0x0004);
}

/* WPS present but neither attribute sent — the resting state most
 * beacons are in outside an active session. Must read as 0, the same
 * "not observed" sentinel as an idle Default/PIN password ID, per the
 * struct comment. */
static void test_parse_wps_config_methods_and_pwd_id_absent(void) {
    static const uint8_t wps_ie[] = {
        0xdd, 0x0e,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x44, 0x00, 0x01, 0x02,
        0x10, 0x57, 0x00, 0x01, 0x01,
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    ASSERT_EQ(rsn.wps_config_methods, 0);
    ASSERT_EQ(rsn.wps_device_pwd_id,  0);
}

/* Device Password ID's own attribute is 2 bytes (WFA WPS 2.0 §12); a
 * length of 1 is malformed and must be skipped by the `alen >= 2`
 * guard, not read as a truncated value — the walk still has to advance
 * past it correctly to reach nothing else in this IE. */
static void test_parse_wps_pwd_id_short_length_ignored(void) {
    static const uint8_t wps_ie[] = {
        0xdd, 9,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x12, 0x00, 0x01, 0x04,   /* claims 1 byte, not 2 */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    ASSERT_EQ(rsn.wps_device_pwd_id, 0);
}

/* Device Password ID is a *live* session flag, not an identity string:
 * unlike wps_manufacturer et al. (sticky — preserved across a bare
 * re-record), it must update on every beacon and clear back to 0 once
 * the AP's beacon stops carrying an active session, or the [PBC ACTIVE]
 * indicator would latch on forever after one real pairing window. */
static void test_record_wps_device_pwd_id_live_not_sticky(void) {
    beacon_clear();
    beacon_rsn_t rsn = {0};
    rsn.has_wps = 1;
    rsn.wps_config_methods = 0x0080;
    rsn.wps_device_pwd_id  = 0x0004;   /* PBC session active */
    beacon_record(BSSID_A, "Net", -55, 6, "WPA2", 102, &rsn);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].wps_config_methods, 0x0080);
    ASSERT_EQ(s.beacon_aps[0].wps_device_pwd_id,  0x0004);

    /* Session ends: the next beacon's WPS IE reverts to idle/Default
     * and changes its advertised Config Methods too. */
    beacon_rsn_t rsn2 = {0};
    rsn2.has_wps = 1;
    rsn2.wps_config_methods = 0x0100;
    rsn2.wps_device_pwd_id  = 0;
    beacon_record(BSSID_A, "Net", -55, 6, "WPA2", 102, &rsn2);

    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].wps_config_methods, 0x0100);
    ASSERT_EQ(s.beacon_aps[0].wps_device_pwd_id,  0);
}

static void test_record_tracks_ssid_history(void) {
    beacon_clear();
    /* Same BSSID, four different SSIDs over time. */
    beacon_record(BSSID_A, "homewifi",  -50, 6, "WPA2", 102, NULL);
    beacon_record(BSSID_A, "Starbucks", -50, 6, "OPEN", 102, NULL);
    beacon_record(BSSID_A, "Starbucks", -50, 6, "OPEN", 102, NULL); /* dup */
    beacon_record(BSSID_A, "ACME-Corp", -50, 6, "WPA2", 102, NULL);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].ssid_history_n, 3);
    ASSERT_STR(s.beacon_aps[0].ssid_history[0], "homewifi");
    ASSERT_STR(s.beacon_aps[0].ssid_history[1], "Starbucks");
    ASSERT_STR(s.beacon_aps[0].ssid_history[2], "ACME-Corp");
}

static void test_record_ssid_history_fingerprints(void) {
    /* Same security posture across SSIDs -> identical per-SSID IE
     * fingerprints (the PineAP ie_uniformity signal, #30). */
    beacon_clear();
    beacon_record(BSSID_A, "netA", -50, 6, "OPEN", 102, NULL);
    beacon_record(BSSID_A, "netB", -50, 6, "OPEN", 102, NULL);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_aps[0].ssid_history_n, 2);
    ASSERT(s.beacon_aps[0].ssid_history_fp[0] != 0);
    ASSERT_EQ(s.beacon_aps[0].ssid_history_fp[0],
              s.beacon_aps[0].ssid_history_fp[1]);

    /* Differing enc -> differing fingerprints. */
    beacon_clear();
    beacon_record(BSSID_A, "netA", -50, 6, "OPEN", 102, NULL);
    beacon_record(BSSID_A, "netB", -50, 6, "WPA2", 102, NULL);
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT(s.beacon_aps[0].ssid_history_fp[0] !=
           s.beacon_aps[0].ssid_history_fp[1]);
}

static void test_record_persists_neighbors(void) {
    beacon_clear();
    beacon_rsn_t rsn = {0};
    rsn.neighbor_count = 2;
    rsn.neighbors[0].bssid[5] = 0x01;
    rsn.neighbors[0].channel  = 6;
    rsn.neighbors[1].bssid[5] = 0x02;
    rsn.neighbors[1].channel  = 11;
    beacon_record(BSSID_A, "Net", -55, 6, "WPA2", 102, &rsn);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].neighbor_count, 2);
    ASSERT_EQ(s.beacon_aps[0].neighbors[0].channel, 6);
    ASSERT_EQ(s.beacon_aps[0].neighbors[1].channel, 11);
}

static void test_view_key_detail_toggle(void) {
    beacon_clear();
    beacon_record(BSSID_A, "X", -55, 6, "WPA2", 102, NULL);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);

    /* Enter opens detail. */
    view_beacon_key(&s, '\n');
    ASSERT_EQ(s.beacon_detail, 1);
    /* Nav keys are swallowed in detail mode. */
    int sel_before = s.beacon_sel;
    view_beacon_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s.beacon_sel, sel_before);
    /* Enter or Esc returns. */
    view_beacon_key(&s, 27);
    ASSERT_EQ(s.beacon_detail, 0);

    /* No row -> Enter does nothing. */
    beacon_clear();
    s.beacon_count  = 0;
    s.beacon_detail = 0;
    view_beacon_key(&s, '\n');
    ASSERT_EQ(s.beacon_detail, 0);
}

/* ── Evil-twin fingerprint (Phase 2) parser tests ───────── */

/* HT Capabilities = tag 45. Minimum length is 26 bytes per 802.11-2016
 * 9.4.2.56, but the parser only needs the tag to be present to set
 * AP_FP_FLAG_HT_PRESENT; we ship a stub-sized payload here so the IE
 * walker advances cleanly. */
static void test_parse_fp_ht_flag(void) {
    static const uint8_t ie[] = {
        0x2d, 0x1a,                                        /* tag 45, len 26 */
        0x00, 0x00,                                        /* HT cap info */
        0x00,                                              /* A-MPDU params */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,    /* MCS set [0..7] */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,    /* MCS set [8..15] */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00           /* ext + remaining */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(ie)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;   /* empty SSID */
    memcpy(f + BEACON_HDR_LEN + 2, ie, sizeof(ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT((rsn.fp.flags & AP_FP_FLAG_HT_PRESENT) != 0);
    ASSERT((rsn.fp.flags & AP_FP_FLAG_VHT_PRESENT) == 0);
    ASSERT((rsn.fp.flags & AP_FP_FLAG_HE_PRESENT) == 0);
}

/* VHT Capabilities = tag 191. Body shape is 12 bytes (4 caps + 8 MCS
 * set) per 802.11-2016 9.4.2.158. Same intent as HT — presence is what
 * we test. */
static void test_parse_fp_vht_flag(void) {
    static const uint8_t ie[] = {
        0xbf, 0x0c,                                        /* tag 191, len 12 */
        0x00, 0x00, 0x00, 0x00,                            /* VHT caps */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00     /* VHT MCS set */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(ie)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, ie, sizeof(ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT((rsn.fp.flags & AP_FP_FLAG_VHT_PRESENT) != 0);
}

/* HE Capabilities = tag 255 with element-ID extension 35 (802.11ax
 * D5.0 9.4.2.248). Minimum payload (after ext-ID byte) is the 5-byte
 * HE MAC capabilities header; we ship a small filler past it. */
static void test_parse_fp_he_flag(void) {
    static const uint8_t ie[] = {
        0xff, 0x08,         /* tag 255, len 8 */
        0x23,               /* ext ID 35 = HE Capabilities */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00   /* 7 filler bytes */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(ie)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, ie, sizeof(ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT((rsn.fp.flags & AP_FP_FLAG_HE_PRESENT) != 0);
}

/* WPS UUID-E attribute (ID 0x1047, len 16) with all-zero data — a known
 * Pineapple firmware tell. Carrier IE is the Microsoft WPS vendor-spec
 * (OUI 00:50:F2, type 4). */
static void test_parse_fp_wps_uuid_zero(void) {
    static const uint8_t wps_ie[] = {
        0xdd, 0x18,                              /* tag 221, len 24 */
        0x00, 0x50, 0xf2, 0x04,                  /* MS OUI + WPS type */
        0x10, 0x47, 0x00, 0x10,                  /* attr 0x1047, len 16 */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00   /* UUID-E = zero */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_wps, 1);
    ASSERT((rsn.fp.flags & AP_FP_FLAG_WPS_UUID_ZERO) != 0);
}

/* WPS UUID-E with non-zero data → flag NOT set. Boundary check. */
static void test_parse_fp_wps_uuid_nonzero_clears(void) {
    static const uint8_t wps_ie[] = {
        0xdd, 0x18,
        0x00, 0x50, 0xf2, 0x04,
        0x10, 0x47, 0x00, 0x10,
        0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00   /* one non-zero byte */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(wps_ie)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, wps_ie, sizeof(wps_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT((rsn.fp.flags & AP_FP_FLAG_WPS_UUID_ZERO) == 0);
}

/* Vendor-IE hash: an IE-free beacon yields hash 0 (the "no signal"
 * sentinel); the Microsoft WPS IE (00:50:F2 OUI) does NOT contribute
 * to the hash; a non-Microsoft vendor IE DOES. */
static void test_parse_fp_vendor_hash_excludes_microsoft(void) {
    static const uint8_t ms_only[] = {
        0xdd, 0x06,                        /* tag 221, len 6 */
        0x00, 0x50, 0xf2, 0x04,            /* MS OUI + WPS type */
        0x00, 0x00                         /* (extra bytes, not WPS attrs) */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(ms_only)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, ms_only, sizeof(ms_only));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.fp.vendor_ies_hash, 0u);
}

static void test_parse_fp_vendor_hash_includes_non_ms(void) {
    /* Apple vendor IE (00:17:F2) — should contribute to the hash. */
    static const uint8_t apple_ie[] = {
        0xdd, 0x08,                        /* tag 221, len 8 */
        0x00, 0x17, 0xf2, 0x05,            /* Apple OUI + arbitrary type */
        0x00, 0x00, 0x00, 0x00             /* 4 filler bytes */
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(apple_ie)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, apple_ie, sizeof(apple_ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT(rsn.fp.vendor_ies_hash != 0u);
}

/* Two beacons with identical non-MS vendor IEs produce equal hashes
 * (the FNV-1a is order-deterministic). */
static void test_parse_fp_vendor_hash_stable(void) {
    static const uint8_t ie[] = {
        0xdd, 0x08,
        0x00, 0x17, 0xf2, 0x05,
        0xaa, 0xbb, 0xcc, 0xdd
    };
    uint8_t f[BEACON_HDR_LEN + 2 + sizeof(ie)];
    fill_hdr(f, BSSID_A, 100, 0);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    memcpy(f + BEACON_HDR_LEN + 2, ie, sizeof(ie));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t r1, r2;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &r1), 1);
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -55, ssid, bssid, &ch, enc, &bms, &r2), 1);
    ASSERT_EQ(r1.fp.vendor_ies_hash, r2.fp.vendor_ies_hash);
}

/* Two beacons with DIFFERENT non-MS vendor IEs produce different hashes
 * — the central premise of Phase 2's same-cipher-twin escalation. */
static void test_parse_fp_vendor_hash_distinguishes(void) {
    static const uint8_t ie_a[] = {
        0xdd, 0x08,
        0x00, 0x17, 0xf2, 0x05,
        0xaa, 0xbb, 0xcc, 0xdd
    };
    static const uint8_t ie_b[] = {
        0xdd, 0x08,
        0x00, 0x40, 0x96, 0x05,         /* Cisco OUI instead of Apple */
        0xaa, 0xbb, 0xcc, 0xdd
    };

    uint8_t fa[BEACON_HDR_LEN + 2 + sizeof(ie_a)];
    fill_hdr(fa, BSSID_A, 100, 0);
    fa[BEACON_HDR_LEN + 0] = 0x00; fa[BEACON_HDR_LEN + 1] = 0;
    memcpy(fa + BEACON_HDR_LEN + 2, ie_a, sizeof(ie_a));

    uint8_t fb[BEACON_HDR_LEN + 2 + sizeof(ie_b)];
    fill_hdr(fb, BSSID_B, 100, 0);
    fb[BEACON_HDR_LEN + 0] = 0x00; fb[BEACON_HDR_LEN + 1] = 0;
    memcpy(fb + BEACON_HDR_LEN + 2, ie_b, sizeof(ie_b));

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t ra, rb;
    ASSERT_EQ(beacon_parse(fa, (int)sizeof(fa), -55, ssid, bssid, &ch, enc, &bms, &ra), 1);
    ASSERT_EQ(beacon_parse(fb, (int)sizeof(fb), -55, ssid, bssid, &ch, enc, &bms, &rb), 1);
    ASSERT(ra.fp.vendor_ies_hash != rb.fp.vendor_ies_hash);
}

/* AP_FP_FLAG_HAK5_OUI / AP_FP_FLAG_ESPRESSIF_OUI are set by
 * beacon_record (which knows the BSSID), not by beacon_parse. Drive
 * a record through end-to-end and snapshot to verify the bits land
 * in the public state. */
static void test_record_sets_hak5_flag_for_pineapple_oui(void) {
    beacon_clear();
    static const uint8_t hak5_bssid[6] = {0x00, 0x13, 0x37, 0x44, 0x55, 0x66};
    beacon_record(hak5_bssid, "RogueNet", -45, 6, "WPA2", 100, NULL);

    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT((s.beacon_aps[0].fp.flags & AP_FP_FLAG_HAK5_OUI)      != 0);
    ASSERT((s.beacon_aps[0].fp.flags & AP_FP_FLAG_ESPRESSIF_OUI) == 0);
}

static void test_record_sets_espressif_flag_for_esp32_oui(void) {
    beacon_clear();
    static const uint8_t esp_bssid[6] = {0x24, 0x0a, 0xc4, 0x44, 0x55, 0x66};
    beacon_record(esp_bssid, "RogueNet", -45, 6, "WPA2", 100, NULL);

    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT((s.beacon_aps[0].fp.flags & AP_FP_FLAG_ESPRESSIF_OUI) != 0);
    ASSERT((s.beacon_aps[0].fp.flags & AP_FP_FLAG_HAK5_OUI)      == 0);
}

static void test_record_no_attacker_flag_for_clean_oui(void) {
    beacon_clear();
    static const uint8_t apple_bssid[6] = {0x00, 0x17, 0xf2, 0x11, 0x22, 0x33};
    beacon_record(apple_bssid, "Home", -55, 6, "WPA2", 100, NULL);

    sloth_state_t s;
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT((s.beacon_aps[0].fp.flags & AP_FP_FLAG_HAK5_OUI)      == 0);
    ASSERT((s.beacon_aps[0].fp.flags & AP_FP_FLAG_ESPRESSIF_OUI) == 0);
}

/* ── Suite entry point ───────────────────────────────────── */


/* ── shared IE walker, entered directly (roadmap B3b) ─────
 *
 * beacon_parse_ies() is the seam the managed-mode nl80211 path uses:
 * it hands over NL80211_BSS_INFORMATION_ELEMENTS, which is an IE blob
 * with no 802.11 header in front of it. These build that blob by hand
 * rather than wrapping a frame, because that is exactly how the other
 * caller enters — a test that only ever went through beacon_parse()
 * would not prove the entry point works. */

/* Append one IE: tag, length, body. */
static int ie_put(uint8_t *buf, int off, uint8_t tag,
                  const uint8_t *body, int blen) {
    buf[off++] = tag;
    buf[off++] = (uint8_t)blen;
    if (blen > 0) memcpy(buf + off, body, (size_t)blen);
    return off + blen;
}

static void test_ies_direct_ssid_and_channel(void) {
    uint8_t ies[128];
    int off = 0;
    off = ie_put(ies, off, 0, (const uint8_t *)"CorpWiFi", 8);
    uint8_t ds[1] = { 11 };
    off = ie_put(ies, off, 3, ds, 1);

    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL), 1);
    ASSERT_STR(ssid, "CorpWiFi");
    ASSERT_EQ(ch, 11);
    /* No RSN, no WPA, privacy clear → open. Note the convention: this
     * parser says "OPEN"; linux_wifi.c maps it to "Open" for the
     * wire format it already publishes. */
    ASSERT_STR(enc, "OPEN");
}

/* An empty SSID IE is a hidden network and stays empty here — the
 * "<hidden>" spelling belongs to the nl80211 path, not the parser. */
static void test_ies_direct_hidden_ssid_stays_empty(void) {
    uint8_t ies[64];
    int off = ie_put(ies, 0, 0, NULL, 0);
    char ssid[33] = "x"; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ((int)ssid[0], 0);
}

/* Privacy bit with no RSN/WPA IE is WEP — the capability field is a
 * parameter here because nl80211 supplies it separately from the IEs. */
static void test_ies_direct_privacy_bit_is_wep(void) {
    uint8_t ies[64];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"Old", 3);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1 /* privacy */, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_STR(enc, "WEP");
}

/* The depth the managed-mode path previously threw away: a full RSN IE
 * yields ciphers, AKM and MFP, not just "there was an RSN IE". */
static void test_ies_direct_rsn_depth(void) {
    /* RSN: version 1, group CCMP, 1 pairwise CCMP, 1 AKM PSK,
     * RSN caps with MFPC set (bit 7 of the low byte). */
    const uint8_t rsn_ie[] = {
        0x01, 0x00,                    /* version 1            */
        0x00, 0x0f, 0xac, 0x04,        /* group  = CCMP        */
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,  /* pairwise CCMP  */
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,  /* AKM PSK        */
        0x80, 0x00,                    /* RSN caps: MFPC       */
    };
    uint8_t ies[128];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"Corp", 4);
    off = ie_put(ies, off, 48, rsn_ie, (int)sizeof(rsn_ie));

    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_STR(enc, "WPA2");
    ASSERT_STR(rsn.pairwise, "CCMP");
    ASSERT_STR(rsn.group,    "CCMP");
    ASSERT_STR(rsn.akm,      "PSK");
    ASSERT_EQ(rsn.mfp, 1);          /* capable, not required */
}

/* MFP required is a distinct posture from MFP capable, and the
 * difference is the whole point of the field — "capable" is the
 * downgrade-exposed transition mode, "required" is not. Found by
 * mutation: flipping the required branch to capable broke no test. */
static void test_ies_direct_mfp_required(void) {
    const uint8_t rsn_ie[] = {
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x08,  /* AKM SAE */
        0xc0, 0x00,                          /* RSN caps: MFPR|MFPC */
    };
    uint8_t ies[128];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"Corp", 4);
    off = ie_put(ies, off, 48, rsn_ie, (int)sizeof(rsn_ie));

    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.mfp, 2);                   /* required */
    ASSERT_STR(rsn.akm, "SAE");
    ASSERT_STR(enc, "WPA3");                 /* SAE ⇒ WPA3 */
}

/* ...and neither bit set is MFP off, so all three states are pinned. */
static void test_ies_direct_mfp_off(void) {
    const uint8_t rsn_ie[] = {
        0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
        0x00, 0x00,                          /* RSN caps: neither */
    };
    uint8_t ies[128];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"Corp", 4);
    off = ie_put(ies, off, 48, rsn_ie, (int)sizeof(rsn_ie));

    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.mfp, 0);
}

/* QBSS Load (tag 11) — free occupancy metric, and one of the fields
 * the managed path could not previously see. */
static void test_ies_direct_qbss(void) {
    const uint8_t qbss[5] = { 0x2a, 0x00, 0x80, 0x00, 0x00 }; /* 42 stations, util 128 */
    uint8_t ies[64];
    int off = ie_put(ies, 0, 11, qbss, 5);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.has_qbss, 1);
    ASSERT_EQ(rsn.qbss_stations, 42);
    ASSERT_EQ(rsn.qbss_chan_util, 128);
}

/* rsn_out is fully zeroed on entry, so a caller reusing one struct
 * across BSSes cannot leak the previous AP's posture into the next —
 * the nl80211 loop does exactly that. */
static void test_ies_direct_zeroes_output_on_entry(void) {
    beacon_rsn_t rsn;
    memset(&rsn, 0xff, sizeof(rsn));
    uint8_t ies[32];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"N", 1);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ((int)rsn.pairwise[0], 0);
    ASSERT_EQ((int)rsn.akm[0],      0);
    ASSERT_EQ(rsn.mfp,              0);
    ASSERT_EQ(rsn.has_wps,          0);
    ASSERT_EQ(rsn.has_qbss,         0);
    ASSERT_EQ(rsn.neighbor_count,   0);
}

/* A truncated blob must not walk off the end, and must record the
 * overrun for the mgmt-fuzz detector. */
static void test_ies_direct_overrun_is_counted(void) {
    uint8_t ies[4] = { 0, 200, 'a', 'b' };   /* claims 200 bytes, has 2 */
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, 4, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.ie_overruns, 1);
}

static void test_ies_direct_empty_blob_is_safe(void) {
    char ssid[33] = "x"; char enc[10] = ""; int ch = 9;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse_ies(NULL, 0, 0, 0, ssid, &ch, enc, &rsn, NULL), 1);
    ASSERT_EQ((int)ssid[0], 0);
    ASSERT_EQ(ch, 0);
    ASSERT_STR(enc, "OPEN");
}

/* NULL rsn_out is allowed — beacon_parse's own contract permits it. */
static void test_ies_direct_null_rsn_is_safe(void) {
    uint8_t ies[32];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"N", 1);
    char ssid[33]; char enc[10]; int ch = 0;
    ASSERT_EQ(beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, NULL, NULL), 1);
    ASSERT_STR(ssid, "N");
}

/* ── RSN suite bitmaps (#60) ─────────────────────────────── */

/* Build a beacon carrying one RSN IE with the given pairwise and AKM
 * suite-type lists, and parse it. Keeps the bitmap tests to their
 * subject instead of repeating the IE skeleton per case. */
static void parse_rsn_suites(const uint8_t *pw, int pw_n,
                             const uint8_t *akm, int akm_n,
                             uint16_t caps, beacon_rsn_t *rsn_out) {
    uint8_t ie[128];
    int n = 0;
    ie[n++] = 0x30;                              /* tag 48 = RSN */
    int len_at = n++;                            /* length, back-filled */
    ie[n++] = 0x01; ie[n++] = 0x00;              /* version */
    ie[n++] = 0x00; ie[n++] = 0x0f; ie[n++] = 0xac; ie[n++] = 0x04;  /* group */
    ie[n++] = (uint8_t)pw_n; ie[n++] = 0x00;
    for (int i = 0; i < pw_n; i++) {
        ie[n++] = 0x00; ie[n++] = 0x0f; ie[n++] = 0xac; ie[n++] = pw[i];
    }
    ie[n++] = (uint8_t)akm_n; ie[n++] = 0x00;
    for (int i = 0; i < akm_n; i++) {
        ie[n++] = 0x00; ie[n++] = 0x0f; ie[n++] = 0xac; ie[n++] = akm[i];
    }
    ie[n++] = (uint8_t)(caps & 0xff); ie[n++] = (uint8_t)(caps >> 8);
    ie[len_at] = (uint8_t)(n - 2);

    uint8_t f[BEACON_HDR_LEN + 2 + 128];
    fill_hdr(f, BSSID_A, 100, 0x0010);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;   /* empty SSID */
    memcpy(f + BEACON_HDR_LEN + 2, ie, (size_t)n);

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, BEACON_HDR_LEN + 2 + n, -50,
                           ssid, bssid, &ch, enc, &bms, rsn_out), 1);
}

static void test_akm_bits_single_psk(void) {
    static const uint8_t pw[]  = {4};    /* CCMP */
    static const uint8_t akm[] = {2};    /* PSK  */
    beacon_rsn_t r;
    parse_rsn_suites(pw, 1, akm, 1, 0, &r);
    ASSERT_EQ(r.akm_bits, RSN_AKM_PSK);
    ASSERT_EQ(r.pairwise_bits, RSN_CIPHER_CCMP);
    ASSERT(r.akm_bits & RSN_AKM_PSK_FAMILY);
    ASSERT_EQ(r.akm_bits & RSN_AKM_SAE_FAMILY, 0u);
}

static void test_akm_bits_sae_is_not_ft_sae(void) {
    /* The reason the bitmap exists. strstr(akm,"SAE") is true for a
     * pure FT-SAE BSS, so a substring test cannot tell the two apart —
     * but they are different suites and only one is plain SAE. */
    static const uint8_t pw[]   = {4};
    static const uint8_t sae[]  = {8};
    static const uint8_t ftsae[]= {9};
    beacon_rsn_t a, b;
    parse_rsn_suites(pw, 1, sae,   1, 0, &a);
    parse_rsn_suites(pw, 1, ftsae, 1, 0, &b);

    ASSERT(a.akm_bits & RSN_AKM_SAE);
    ASSERT_EQ(a.akm_bits & RSN_AKM_FT_SAE, 0u);
    ASSERT(b.akm_bits & RSN_AKM_FT_SAE);
    ASSERT_EQ(b.akm_bits & RSN_AKM_SAE, 0u);
    /* Both are still the SAE family — that is the useful grouping. */
    ASSERT(a.akm_bits & RSN_AKM_SAE_FAMILY);
    ASSERT(b.akm_bits & RSN_AKM_SAE_FAMILY);
    /* And the display string is genuinely ambiguous between them. */
    ASSERT(strstr(a.akm, "SAE") != NULL);
    ASSERT(strstr(b.akm, "SAE") != NULL);
}

static void test_akm_bits_transition_mode_psk_and_sae(void) {
    /* WPA2/WPA3 transition: both lanes advertised at once. This is the
     * exact state #62's alert keys on. */
    static const uint8_t pw[]  = {4};
    static const uint8_t akm[] = {2, 8};   /* PSK + SAE */
    beacon_rsn_t r;
    parse_rsn_suites(pw, 1, akm, 2, 0, &r);
    ASSERT(r.akm_bits & RSN_AKM_PSK_FAMILY);
    ASSERT(r.akm_bits & RSN_AKM_SAE_FAMILY);
}

static void test_akm_bits_survive_past_display_cap(void) {
    /* The display string joins at most three AKMs. A fourth suite must
     * still reach the bitmap — a crowded transition BSS is precisely
     * where the downgrade lane hides. */
    static const uint8_t pw[]  = {4};
    static const uint8_t akm[] = {1, 5, 6, 8};   /* 802.1X, -SHA256, PSK-SHA256, SAE */
    beacon_rsn_t r;
    parse_rsn_suites(pw, 1, akm, 4, 0, &r);

    ASSERT(strstr(r.akm, "SAE") == NULL);        /* truncated out of the string */
    ASSERT(r.akm_bits & RSN_AKM_SAE);            /* but present in the bitmap */
    ASSERT(r.akm_bits & RSN_AKM_PSK_SHA256);
    ASSERT(r.akm_bits & RSN_AKM_PSK_FAMILY);
}

static void test_akm_bits_sae_ext_key(void) {
    /* WPA3 R3. Type 24 alongside PSK is a transition path just as
     * type 8 is, so the family mask has to cover it. */
    static const uint8_t pw[]  = {4};
    static const uint8_t akm[] = {2, 24};
    beacon_rsn_t r;
    parse_rsn_suites(pw, 1, akm, 2, 0, &r);
    ASSERT(r.akm_bits & RSN_AKM_SAE_EXT);
    ASSERT(r.akm_bits & RSN_AKM_SAE_FAMILY);
    ASSERT(r.akm_bits & RSN_AKM_PSK_FAMILY);
    ASSERT_STR(r.akm, "PSK,SAE-EXT-KEY");
}

static void test_pairwise_bits_tkip_alongside_ccmp(void) {
    /* The display string keeps only the first cipher, so a TKIP suite
     * listed second is invisible to it — and TKIP on offer is the
     * finding. */
    static const uint8_t pw[]  = {4, 2};   /* CCMP then TKIP */
    static const uint8_t akm[] = {2};
    beacon_rsn_t r;
    parse_rsn_suites(pw, 2, akm, 1, 0, &r);
    ASSERT_STR(r.pairwise, "CCMP");
    ASSERT(r.pairwise_bits & RSN_CIPHER_CCMP);
    ASSERT(r.pairwise_bits & RSN_CIPHER_TKIP);
}

static void test_suite_bits_zero_when_no_rsn(void) {
    /* An open BSS has no RSN IE at all; the bitmaps must read empty
     * rather than carrying anything from a previous parse. */
    uint8_t f[BEACON_HDR_LEN + 2];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;
    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t r;
    memset(&r, 0xFF, sizeof(r));
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -50, ssid, bssid, &ch, enc, &bms, &r), 1);
    ASSERT_EQ(r.akm_bits, 0u);
    ASSERT_EQ(r.pairwise_bits, 0u);
}


/* ── AKM suite-bitmap display label (#60 slice 5b) ────────── */

static void test_akm_label_single_families(void) {
    char b[12];
    rsn_akm_label(RSN_AKM_SAE, b, sizeof(b));  ASSERT_STR(b, "SAE");
    rsn_akm_label(RSN_AKM_PSK, b, sizeof(b));  ASSERT_STR(b, "PSK");
    rsn_akm_label(RSN_AKM_OWE, b, sizeof(b));  ASSERT_STR(b, "OWE");
    rsn_akm_label(RSN_SUITE_BIT(1), b, sizeof(b)); ASSERT_STR(b, "802.1X");
}

static void test_akm_label_collapses_roaming_variants(void) {
    /* FT-SAE and SAE-EXT-KEY are the SAE lane. A row answering "which
     * lane is this client on" should not have to know the difference —
     * that is what the substring bug in slice 1 was about. */
    char b[12];
    rsn_akm_label(RSN_AKM_FT_SAE,     b, sizeof(b)); ASSERT_STR(b, "SAE");
    rsn_akm_label(RSN_AKM_SAE_EXT,    b, sizeof(b)); ASSERT_STR(b, "SAE");
    rsn_akm_label(RSN_AKM_FT_SAE_EXT, b, sizeof(b)); ASSERT_STR(b, "SAE");
    rsn_akm_label(RSN_AKM_FT_PSK,     b, sizeof(b)); ASSERT_STR(b, "PSK");
}

static void test_akm_label_transition_mode_shows_both(void) {
    /* The whole point: PSK and SAE simultaneously is the downgrade lane
     * (#62), and a label that showed only one would hide it. Strongest
     * lane first — the weaker one is the finding. */
    char b[12];
    rsn_akm_label(RSN_AKM_SAE | RSN_AKM_PSK, b, sizeof(b));
    ASSERT_STR(b, "SAE+PSK");
}

static void test_akm_label_open_and_unknown(void) {
    char b[12];
    rsn_akm_label(0, b, sizeof(b));
    ASSERT_STR(b, "open");
    /* A suite this build does not name must not read as "open" — that
     * would report an encrypted BSS as an unencrypted one. */
    rsn_akm_label(RSN_SUITE_BIT(30), b, sizeof(b));
    ASSERT_STR(b, "?");
    rsn_akm_label(RSN_AKM_SAE | RSN_SUITE_BIT(30), b, sizeof(b));
    ASSERT_STR(b, "SAE+?");
}

static void test_akm_label_never_overruns(void) {
    /* Every family at once, into a buffer too small for it. */
    char b[6];
    memset(b, 0x7f, sizeof(b));
    rsn_akm_label(RSN_AKM_SAE | RSN_AKM_PSK | RSN_AKM_OWE |
                  RSN_SUITE_BIT(1) | RSN_SUITE_BIT(30), b, sizeof(b));
    ASSERT_EQ((int)strnlen(b, sizeof(b)), (int)strlen(b));
    ASSERT(strlen(b) < sizeof(b));
}


/* ── WPA1 and OWE-transition IE detection (#62) ───────────── */

/* RSN IE body: version 1, group CCMP, one pairwise CCMP, then the
 * caller's AKM suite types, then RSN capabilities. */
static int put_rsn(uint8_t *buf, int off, const uint8_t *akm_types,
                   int n_akm, uint16_t rsn_caps) {
    uint8_t body[64];
    int b = 0;
    body[b++] = 0x01; body[b++] = 0x00;                       /* version */
    body[b++] = 0x00; body[b++] = 0x0f; body[b++] = 0xac; body[b++] = 0x04;
    body[b++] = 0x01; body[b++] = 0x00;                       /* 1 pairwise */
    body[b++] = 0x00; body[b++] = 0x0f; body[b++] = 0xac; body[b++] = 0x04;
    body[b++] = (uint8_t)n_akm; body[b++] = 0x00;
    for (int i = 0; i < n_akm; i++) {
        body[b++] = 0x00; body[b++] = 0x0f; body[b++] = 0xac;
        body[b++] = akm_types[i];
    }
    body[b++] = (uint8_t)(rsn_caps & 0xff);
    body[b++] = (uint8_t)(rsn_caps >> 8);
    return ie_put(buf, off, 48, body, b);
}

static void test_ies_wpa1_alongside_rsn_flagged(void) {
    /* Microsoft OUI 00:50:F2 type 1 is the legacy WPA IE. Beside an RSN
     * IE it means TKIP is still on offer to anything that asks. */
    uint8_t ies[160];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"legacy", 6);
    uint8_t akm[1] = { 2 };                       /* PSK */
    off = put_rsn(ies, off, akm, 1, 0x0000);
    uint8_t wpa1[] = { 0x00, 0x50, 0xf2, 0x01, 0x01, 0x00 };
    off = ie_put(ies, off, 221, wpa1, (int)sizeof(wpa1));

    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL), 1);
    ASSERT_EQ(rsn.has_wpa1, 1);
    ASSERT(rsn.akm_bits & RSN_AKM_PSK);
}

static void test_ies_no_wpa1_when_absent(void) {
    uint8_t ies[160];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"modern", 6);
    uint8_t akm[1] = { 8 };                       /* SAE */
    off = put_rsn(ies, off, akm, 1, 0x00c0);      /* MFPC|MFPR */
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.has_wpa1, 0);
    ASSERT_EQ(rsn.owe_trans, 0);
}

static void test_ies_owe_transition_element_flagged(void) {
    /* Wi-Fi Alliance OUI 50:6F:9A, type 0x1C. */
    uint8_t ies[160];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"owe-net", 7);
    uint8_t akm[1] = { 18 };                      /* OWE */
    off = put_rsn(ies, off, akm, 1, 0x00c0);
    uint8_t owe[] = { 0x50, 0x6f, 0x9a, 0x1c,
                      0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01, 0x06 };
    off = ie_put(ies, off, 221, owe, (int)sizeof(owe));
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.owe_trans, 1);
    ASSERT(rsn.akm_bits & RSN_AKM_OWE);
}

static void test_ies_other_wfa_vendor_types_are_not_owe(void) {
    /* Same OUI, different type. Matching on the OUI alone would flag
     * every WFA vendor IE — Wi-Fi Direct, WMM, Hotspot 2.0 — as an OWE
     * transition. */
    uint8_t ies[160];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"p2p", 3);
    uint8_t akm[1] = { 8 };
    off = put_rsn(ies, off, akm, 1, 0x00c0);
    uint8_t wfa[] = { 0x50, 0x6f, 0x9a, 0x09, 0x01, 0x02 };   /* P2P */
    off = ie_put(ies, off, 221, wfa, (int)sizeof(wfa));
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.owe_trans, 0);
}

static void test_ies_transition_mode_bitmap_has_both_lanes(void) {
    /* PSK and SAE simultaneously. The display string would show both
     * here, but four AKMs would push one out — the bitmap is what the
     * #62 rule reads. */
    uint8_t ies[160];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"trans", 5);
    uint8_t akm[2] = { 2, 8 };
    off = put_rsn(ies, off, akm, 2, 0x0080);      /* MFPC only */
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 1, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT(rsn.akm_bits & RSN_AKM_PSK_FAMILY);
    ASSERT(rsn.akm_bits & RSN_AKM_SAE_FAMILY);
    ASSERT_EQ(rsn.mfp, 1);                        /* capable, not required */
}


/* ── Operation-IE decode (#66) ───────────────────────────── */

static void test_ht_operation_20mhz(void) {
    /* STA Channel Width set but no secondary offset. "May use more than
     * 20" is not the same as "is using 40" — reading the width bit
     * alone reports 40 MHz for a 20 MHz BSS. */
    uint8_t ies[64];
    uint8_t ht[2] = { 6, 0x04 };          /* primary 6, width=1, offset=0 */
    int off = ie_put(ies, 0, 61, ht, 2);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_20);
    ASSERT_EQ(rsn.oper_primary_channel, 6);
    ASSERT_EQ(rsn.oper_channel_source, CH_SRC_HT_OPER);
}

static void test_ht_operation_40mhz_needs_both(void) {
    uint8_t ies[64];
    uint8_t ht[2] = { 6, 0x05 };          /* width=1, offset=1 (above) */
    int off = ie_put(ies, 0, 61, ht, 2);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_40);
    ASSERT_EQ(rsn.oper_secondary_offset, 1);
}

static void test_vht_operation_80mhz(void) {
    uint8_t ies[64];
    uint8_t vht[3] = { 1, 42, 0 };        /* width=1, CCFS0=42, no CCFS1 */
    int off = ie_put(ies, 0, 192, vht, 3);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_80);
    ASSERT_EQ(rsn.oper_center_seg0, 42);
}

static void test_vht_operation_160_vs_80p80(void) {
    /* Two 80 MHz segments 8 apart are one contiguous 160; further
     * apart is genuinely 80+80. Reporting 80+80 as 160 would overstate
     * contiguous spectrum by a factor of two. */
    uint8_t ies[64];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;

    uint8_t contig[3] = { 1, 50, 58 };    /* gap 8 */
    int off = ie_put(ies, 0, 192, contig, 3);
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_160);

    uint8_t split[3] = { 1, 42, 155 };    /* far apart */
    off = ie_put(ies, 0, 192, split, 3);
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_80P80);
}

static void test_vht_width_zero_defers_to_ht(void) {
    /* VHT width 0 means "defer to HT". Overwriting the HT decision with
     * it would narrow every 40 MHz BSS that also carries a VHT IE. */
    uint8_t ies[64];
    uint8_t ht[2]  = { 36, 0x05 };
    uint8_t vht[3] = { 0, 0, 0 };
    int off = ie_put(ies, 0, 61, ht, 2);
    off = ie_put(ies, off, 192, vht, 3);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_40);
}

/* HE Operation: ext(1) params(3) colour(1) basic-MCS(2) then optionals. */
static int put_he_oper(uint8_t *buf, int off, int with_vht, int with_cohost,
                       int with_6ghz, uint8_t prim, uint8_t control,
                       uint8_t ccfs0, uint8_t ccfs1) {
    uint8_t body[32];
    int b = 0;
    body[b++] = 36;                                   /* ext ID */
    body[b++] = 0x00;
    body[b++] = (uint8_t)((with_vht ? 0x40 : 0) | (with_cohost ? 0x80 : 0));
    body[b++] = (uint8_t)(with_6ghz ? 0x02 : 0x00);
    body[b++] = 0x00;                                 /* BSS colour */
    body[b++] = 0x00; body[b++] = 0x00;               /* basic MCS */
    if (with_vht)    { body[b++] = 0; body[b++] = 0; body[b++] = 0; }
    if (with_cohost) { body[b++] = 0; }
    if (with_6ghz) {
        body[b++] = prim; body[b++] = control;
        body[b++] = ccfs0; body[b++] = ccfs1; body[b++] = 0;
    }
    return ie_put(buf, off, 255, body, b);
}

static void test_he_6ghz_supplies_the_primary_channel(void) {
    /* The durable 6 GHz fix: much 6 GHz gear omits the DS Parameter
     * Set entirely, so this is the only channel there is. */
    uint8_t ies[96];
    int off = put_he_oper(ies, 0, 0, 0, 1, 37, 0x02, 39, 0);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_primary_channel, 37);
    ASSERT_EQ(rsn.oper_channel_source, CH_SRC_HE_6GHZ);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_80);
    /* And it becomes the reported channel, since nothing else named one. */
    ASSERT_EQ(ch, 37);
}

static void test_he_optional_field_order_matters(void) {
    /* The three optional fields appear in a fixed order. Skipping the
     * wrong number of bytes reads the 6 GHz block from the wrong
     * offset, which yields a plausible channel rather than a failure —
     * so both preceding optionals are exercised here. */
    uint8_t ies[96];
    int off = put_he_oper(ies, 0, 1 /* VHT op */, 1 /* co-host */, 1,
                          53, 0x01, 55, 0);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_primary_channel, 53);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_40);
}

static void test_he_operation_channel_beats_ds_param(void) {
    /* Both present and disagreeing. The operation IE is what the BSS is
     * actually on; IE order in a beacon is not guaranteed, so the DS
     * Param appears *after* here to prove the resolution is not
     * order-dependent. */
    uint8_t ies[96];
    int off = put_he_oper(ies, 0, 0, 0, 1, 37, 0x00, 37, 0);
    uint8_t ds[1] = { 11 };
    off = ie_put(ies, off, 3, ds, 1);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(ch, 37);
    ASSERT_EQ(rsn.oper_channel_source, CH_SRC_HE_6GHZ);
}

static void test_ds_param_is_the_source_when_alone(void) {
    uint8_t ies[32];
    uint8_t ds[1] = { 11 };
    int off = ie_put(ies, 0, 3, ds, 1);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(ch, 11);
    ASSERT_EQ(rsn.oper_channel_source, CH_SRC_DS_PARAM);
}

/* ap_band_label() (#91) — a 5 GHz and a 6 GHz channel can share a
 * number (37, 149, ...), so the label is not decidable from the number
 * alone. channel_source settles it: CH_SRC_HE_6GHZ only ever comes from
 * the 6 GHz Operation Info subfield, which no other band's AP sends. */
static void test_band_label_6ghz_source_overrides_5ghz_numeric_range(void) {
    /* 37 is squarely inside the old band_for()'s 32-177 "5 GHz" range —
     * the exact collision that made a 6 GHz AP read as 5 GHz. */
    ASSERT_STR(ap_band_label(37, CH_SRC_HE_6GHZ), "6 GHz");
}

static void test_band_label_same_number_without_6ghz_source_is_5ghz(void) {
    ASSERT_STR(ap_band_label(37, CH_SRC_DS_PARAM), "5 GHz");
    ASSERT_STR(ap_band_label(37, CH_SRC_UNKNOWN),  "5 GHz");
}

static void test_band_label_149_collision_both_ways(void) {
    /* 149 is a real channel number in 5 GHz UNII-3 *and* in 6 GHz. */
    ASSERT_STR(ap_band_label(149, CH_SRC_HE_6GHZ),  "6 GHz");
    ASSERT_STR(ap_band_label(149, CH_SRC_DS_PARAM), "5 GHz");
}

static void test_band_label_24ghz_unaffected(void) {
    ASSERT_STR(ap_band_label(6, CH_SRC_DS_PARAM), "2.4 GHz");
    ASSERT_STR(ap_band_label(6, CH_SRC_UNKNOWN),  "2.4 GHz");
}

static void test_band_label_6ghz_source_wins_above_177_too(void) {
    /* A 6 GHz channel above the 5 GHz table's top (229) must not read
     * as unknown just because it is outside the numeric fallback range
     * — the source is what settles it, not the number's size. */
    ASSERT_STR(ap_band_label(229, CH_SRC_HE_6GHZ), "6 GHz");
}

static void test_band_label_unattributable_is_unknown(void) {
    ASSERT_STR(ap_band_label(0,   CH_SRC_UNKNOWN), "?");
    ASSERT_STR(ap_band_label(-1,  CH_SRC_UNKNOWN), "?");
    /* 229 with no 6 GHz source: no known range claims it, so honest
     * "?" rather than a guessed band — same posture as the old
     * function's dead 181-233 branch, minus the wrong guess. */
    ASSERT_STR(ap_band_label(229, CH_SRC_DS_PARAM), "?");
}

static void test_eht_operation_320mhz(void) {
    uint8_t ies[64];
    uint8_t body[10];
    int b = 0;
    body[b++] = 106;                      /* ext ID */
    body[b++] = 0x01;                     /* params: info present */
    body[b++] = 0; body[b++] = 0; body[b++] = 0; body[b++] = 0;  /* MCS */
    body[b++] = 0x04;                     /* control: width 4 = 320 */
    body[b++] = 31; body[b++] = 0;
    int off = ie_put(ies, 0, 255, body, b);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_320);
    ASSERT_EQ(rsn.oper_center_seg0, 31);
}

static void test_no_operation_ie_leaves_width_unknown(void) {
    /* Absence must be distinguishable from 20 MHz — an AP we have not
     * decoded is not an AP we know is narrow. */
    uint8_t ies[32];
    int off = ie_put(ies, 0, 0, (const uint8_t *)"x", 1);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_UNKNOWN);
    ASSERT_EQ(rsn.oper_channel_source, CH_SRC_UNKNOWN);
}

static void test_truncated_operation_ies_are_safe(void) {
    /* Each operation IE one byte shorter than its own minimum. */
    uint8_t ies[64];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    uint8_t one[1] = { 6 };
    int off = ie_put(ies, 0, 61, one, 1);
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_UNKNOWN);
    uint8_t two[2] = { 1, 42 };
    off = ie_put(ies, 0, 192, two, 2);
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.oper_width, CH_WIDTH_UNKNOWN);
}


/* ── PHY tier from the capability IEs ─────────────────────
 *
 * These exist because #66 silently dropped the line that sets has_eht
 * while restructuring this branch, and nothing caught it: every AP
 * stopped being labelled Wi-Fi 7 and the suite stayed green. The tier
 * ladder now has a test per rung. */

static void test_phy_tier_ladder(void) {
    uint8_t ies[64];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;

    int off = ie_put(ies, 0, 0, (const uint8_t *)"x", 1);
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_STR(rsn.phy, "legacy");

    uint8_t none[1] = { 0 };
    off = ie_put(ies, 0, 45, none, 1);                  /* HT Capabilities */
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_STR(rsn.phy, "Wi-Fi 4");

    off = ie_put(ies, 0, 191, none, 1);                 /* VHT Capabilities */
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_STR(rsn.phy, "Wi-Fi 5");

    uint8_t he[1] = { 35 };                             /* ext 35 = HE Cap */
    off = ie_put(ies, 0, 255, he, 1);
    beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_STR(rsn.phy, "Wi-Fi 6");
}

static void test_phy_tier_wifi7_from_each_eht_element(void) {
    /* Any of the 802.11be extended IDs means Wi-Fi 7. The capability
     * IE (108) is the one always present — an AP advertising Wi-Fi 7
     * without an EHT *Operation* element is ordinary, so tying the tier
     * to the operation IE would label it Wi-Fi 6. */
    uint8_t ies[64];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    /* 81 was in this list until #127: it is not a Multi-Link element
     * (that is 107), and tests/test_dot11_ie.c pins it as "legacy". */
    const uint8_t exts[] = { 106, 107, 108 };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        uint8_t body[1] = { exts[i] };
        int off = ie_put(ies, 0, 255, body, 1);
        beacon_parse_ies(ies, off, 0, 0, ssid, &ch, enc, &rsn, NULL);
        ASSERT_STR(rsn.phy, "Wi-Fi 7");
    }
}

/* ── IE-ordering fingerprint (#77) ────────────────────────
 *
 * fp.ie_order_hash is FNV-1a 32 over the *identity* of each element in
 * the order it appears: the Element ID, plus the Element ID Extension
 * for tag 255 and the OUI + OUI type for tag 221. Element bodies are
 * not hashed — that is vendor_ies_hash's job — so an SSID rename or a
 * channel change leaves the order hash alone.
 *
 * The expected constants below were computed outside the tree (a
 * three-line Python FNV-1a over the listed token bytes), not by calling
 * the parser, so the known-answer test pins the definition rather than
 * whatever the implementation happens to produce. */

/* A realistic hostapd-shaped element list: SSID, Supported Rates, DS
 * Parameter Set, TIM, RSN, HT Capabilities, HE Capabilities (255/35),
 * WMM (221 00:50:F2 type 2). Returns the blob length. */
static int build_ordered_ies(uint8_t *ies, const char *ssid, uint8_t chan,
                             int swap_rates_and_ds) {
    static const uint8_t rates[] = { 0x82, 0x84, 0x8b, 0x96 };
    static const uint8_t tim[]   = { 0x00, 0x01, 0x00, 0x00 };
    static const uint8_t rsn[]   = {
        0x01, 0x00,                         /* version 1          */
        0x00, 0x0f, 0xac, 0x04,             /* group CCMP         */
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, /* 1 pairwise: CCMP   */
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, /* 1 AKM: PSK         */
        0x00, 0x00                          /* RSN capabilities   */
    };
    static const uint8_t ht_cap[26] = { 0 };
    static const uint8_t he_cap[]   = { 35, 0, 0, 0, 0, 0, 0 };
    static const uint8_t wmm[]      = { 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00 };
    uint8_t ds[1] = { chan };
    int off = 0;
    off = ie_put(ies, off, 0, (const uint8_t *)ssid, (int)strlen(ssid));
    if (swap_rates_and_ds) {
        off = ie_put(ies, off, 3, ds, 1);
        off = ie_put(ies, off, 1, rates, sizeof(rates));
    } else {
        off = ie_put(ies, off, 1, rates, sizeof(rates));
        off = ie_put(ies, off, 3, ds, 1);
    }
    off = ie_put(ies, off, 5,   tim,    sizeof(tim));
    off = ie_put(ies, off, 48,  rsn,    sizeof(rsn));
    off = ie_put(ies, off, 45,  ht_cap, sizeof(ht_cap));
    off = ie_put(ies, off, 255, he_cap, sizeof(he_cap));
    off = ie_put(ies, off, 221, wmm,    sizeof(wmm));
    return off;
}

/* Tokens 00 01 03 05 30 2d ff 23 dd 00 50 f2 02 -> 0xb6770ade. */
static void test_ie_order_known_answer(void) {
    uint8_t ies[256];
    int n = build_ordered_ies(ies, "Lab", 6, 0);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, n, 1, 102, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.fp.ie_order_hash, 0xb6770adeu);
    ASSERT_EQ(rsn.fp.ie_order_count, 8);
}

/* Same element list, different contents (SSID, channel) — same hash.
 * That is the property that makes it a *stack* fingerprint rather than
 * a per-network one. */
static void test_ie_order_ignores_element_bodies(void) {
    uint8_t a[256], b[256];
    int na = build_ordered_ies(a, "Lab", 6, 0);
    int nb = build_ordered_ies(b, "SomethingElseEntirely", 11, 0);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t ra, rb;
    beacon_parse_ies(a, na, 1, 102, ssid, &ch, enc, &ra, NULL);
    beacon_parse_ies(b, nb, 1, 102, ssid, &ch, enc, &rb, NULL);
    ASSERT(ra.fp.ie_order_hash != 0u);
    ASSERT_EQ(ra.fp.ie_order_hash, rb.fp.ie_order_hash);
}

/* Same set of elements, two of them swapped — different hash, same
 * count. Tokens 00 03 01 05 30 2d ff 23 dd 00 50 f2 02 -> 0x8aa818f2. */
static void test_ie_order_swap_changes_hash(void) {
    uint8_t a[256], b[256];
    int na = build_ordered_ies(a, "Lab", 6, 0);
    int nb = build_ordered_ies(b, "Lab", 6, 1);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t ra, rb;
    beacon_parse_ies(a, na, 1, 102, ssid, &ch, enc, &ra, NULL);
    beacon_parse_ies(b, nb, 1, 102, ssid, &ch, enc, &rb, NULL);
    ASSERT(ra.fp.ie_order_hash != rb.fp.ie_order_hash);
    ASSERT_EQ(rb.fp.ie_order_hash, 0x8aa818f2u);
    ASSERT_EQ(ra.fp.ie_order_count, rb.fp.ie_order_count);
}

/* Every 802.11ax/be element is tag 255; without the extension ID an HE
 * Capabilities and an HE Operation element would hash identically. */
static void test_ie_order_extension_id_is_part_of_identity(void) {
    uint8_t ies[16];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t r35, r36;
    uint8_t he_cap[1] = { 35 }, he_op[1] = { 36 };
    int n = ie_put(ies, 0, 255, he_cap, 1);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r35, NULL);
    n = ie_put(ies, 0, 255, he_op, 1);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r36, NULL);
    ASSERT(r35.fp.ie_order_hash != r36.fp.ie_order_hash);
    /* Tokens ff 23 -> 0x8d1e5197; ff 24 -> 0x8a1e4cde. */
    ASSERT_EQ(r35.fp.ie_order_hash, 0x8d1e5197u);
    ASSERT_EQ(r36.fp.ie_order_hash, 0x8a1e4cdeu);
}

/* Likewise tag 221: WMM (00:50:F2/2) and WPS (00:50:F2/4) at the same
 * position are different elements. The OUI type byte must count, not
 * just the OUI. */
static void test_ie_order_vendor_oui_type_is_part_of_identity(void) {
    uint8_t ies[16];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rw, rp;
    static const uint8_t wmm[] = { 0x00, 0x50, 0xf2, 0x02, 0x00 };
    static const uint8_t wps[] = { 0x00, 0x50, 0xf2, 0x04, 0x00 };
    int n = ie_put(ies, 0, 221, wmm, sizeof(wmm));
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &rw, NULL);
    n = ie_put(ies, 0, 221, wps, sizeof(wps));
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &rp, NULL);
    /* dd 00 50 f2 02 -> 0xd6f5b0d4; dd 00 50 f2 04 -> 0xd4f5adae. */
    ASSERT_EQ(rw.fp.ie_order_hash, 0xd6f5b0d4u);
    ASSERT_EQ(rp.fp.ie_order_hash, 0xd4f5adaeu);
}

/* An AP mid-channel-switch or scheduling a quiet period carries extra
 * elements for a few beacons (CSA 37, Quiet 40, ECSA 60, Channel Switch
 * Wrapper 196, Quiet Channel 198). Those announce an event, not the
 * stack, so they must not move the fingerprint. */
static void test_ie_order_skips_transient_elements(void) {
    uint8_t base[256], busy[512];
    int nb = build_ordered_ies(base, "Lab", 6, 0);
    memcpy(busy, base, (size_t)nb);
    int n = nb;
    static const uint8_t csa[]  = { 1, 11, 5 };
    static const uint8_t quiet[] = { 1, 1, 10, 0, 0, 0 };
    static const uint8_t ecsa[] = { 1, 81, 11, 5 };
    static const uint8_t wrap[] = { 0 };
    static const uint8_t qchan[] = { 0 };
    n = ie_put(busy, n, 37,  csa,   sizeof(csa));
    n = ie_put(busy, n, 40,  quiet, sizeof(quiet));
    n = ie_put(busy, n, 60,  ecsa,  sizeof(ecsa));
    n = ie_put(busy, n, 196, wrap,  sizeof(wrap));
    n = ie_put(busy, n, 198, qchan, sizeof(qchan));

    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rb, rx;
    beacon_parse_ies(base, nb, 1, 102, ssid, &ch, enc, &rb, NULL);
    beacon_parse_ies(busy, n,  1, 102, ssid, &ch, enc, &rx, NULL);
    ASSERT_EQ(rx.csa_present, 1);             /* the CSA was still parsed */
    ASSERT_EQ(rx.fp.ie_order_hash,  rb.fp.ie_order_hash);
    ASSERT_EQ(rx.fp.ie_order_count, rb.fp.ie_order_count);
}

/* A beacon that ends in an overrun is a partial element list. Hashing
 * the prefix would report a stack that does not exist, so the frame
 * contributes no fingerprint at all. */
static void test_ie_order_zero_on_overrun(void) {
    uint8_t ies[256];
    int n = build_ordered_ies(ies, "Lab", 6, 0);
    ies[n++] = 50;       /* Extended Supported Rates ... */
    ies[n++] = 40;       /* ... claiming 40 bytes that are not there */
    ies[n++] = 0x0c;
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, n, 1, 102, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.ie_overruns, 1);
    ASSERT_EQ(rsn.fp.ie_order_hash, 0u);
    ASSERT_EQ(rsn.fp.ie_order_count, 0);
}

/* No elements at all — 0 is "unknown", never a hash. */
static void test_ie_order_zero_when_no_elements(void) {
    uint8_t ies[1] = { 0 };
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, 0, 0, 0, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.fp.ie_order_hash, 0u);
    ASSERT_EQ(rsn.fp.ie_order_count, 0);
}

/* The AP table keeps the latest non-zero order hash: a malformed frame
 * (hash 0) must not erase a good fingerprint, but a genuinely different
 * order — firmware update, or someone else on this BSSID — replaces it.
 * Same contract as vendor_ies_hash beside it. */
static void test_record_ie_order_latest_nonzero_wins(void) {
    beacon_clear();
    beacon_rsn_t r1 = {0};
    r1.fp.ie_order_hash  = 0x11111111u;
    r1.fp.ie_order_count = 9;
    beacon_record(BSSID_A, "Net", -60, 6, "WPA2", 102, &r1);

    beacon_rsn_t r2 = {0};          /* overrun frame: no fingerprint */
    beacon_record(BSSID_A, "Net", -60, 6, "WPA2", 102, &r2);

    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].fp.ie_order_hash, 0x11111111u);
    ASSERT_EQ(s.beacon_aps[0].fp.ie_order_count, 9);

    beacon_rsn_t r3 = {0};
    r3.fp.ie_order_hash  = 0x22222222u;
    r3.fp.ie_order_count = 7;
    beacon_record(BSSID_A, "Net", -60, 6, "WPA2", 102, &r3);
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_aps[0].fp.ie_order_hash, 0x22222222u);
    ASSERT_EQ(s.beacon_aps[0].fp.ie_order_count, 7);
}

/* End to end through a real beacon frame, so the monitor-mode path
 * (beacon_parse -> beacon_record -> snapshot) is proven to carry it. */
static void test_record_ie_order_from_parsed_frame(void) {
    uint8_t ies[256];
    int n = build_ordered_ies(ies, "Lab", 6, 0);
    uint8_t f[BEACON_HDR_LEN + 256];
    fill_hdr(f, BSSID_B, 100, 0x0010);
    memcpy(f + BEACON_HDR_LEN, ies, (size_t)n);

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, BEACON_HDR_LEN + n, -50, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    beacon_clear();
    beacon_record(bssid, ssid, -50, ch, enc, bms, &rsn);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].fp.ie_order_hash, 0xb6770adeu);
    ASSERT_EQ(s.beacon_aps[0].fp.ie_order_count, 8);
}

/* ── Beacon TBTT jitter (#77) ─────────────────────────────
 *
 * The residual between the TSF delta across two beacons and the nearest
 * whole multiple of the Beacon Interval is the AP's own medium-access
 * deferral, on the AP's clock (IEEE 802.11-2020 §11.1.3 schedules TBTTs
 * at whole multiples of the interval; §9.3.3.2 order 1 / §9.4.1.10 puts
 * the transmitter's TSF in the beacon body). Everything below is built
 * from that definition, never from the parser's own output.
 *
 * BI 100 TU = 102400 µs throughout, so a residual stays well inside the
 * ±BI/2 window where rounding to the nearest TBTT is unambiguous. */
#define TBTT_BI_TU 100
#define TBTT_BI_US 102400ull

/* Write a little-endian 64-bit TSF into a frame built by fill_hdr. */
static void put_tsf(uint8_t *f, uint64_t tsf) {
    for (int b = 0; b < 8; b++) f[24 + b] = (uint8_t)(tsf >> (8 * b));
}

/* A bare rsn carrier holding only what the accumulator reads — the same
 * shape beacon_parse hands beacon_record. */
static beacon_rsn_t tsf_rsn(uint64_t tsf, uint16_t bi_tu) {
    beacon_rsn_t r;
    memset(&r, 0, sizeof(r));
    r.has_tsf   = 1;
    r.tsf       = tsf;
    r.tsf_bi_tu = bi_tu;
    return r;
}

static void rec_tsf(const uint8_t *bssid, uint64_t tsf, uint16_t bi_tu) {
    beacon_rsn_t r = tsf_rsn(tsf, bi_tu);
    beacon_record(bssid, "Net", -60, 6, "WPA2",
                  (uint16_t)(((uint32_t)bi_tu * 1024u) / 1000u), &r);
}

/* Snapshot the table and copy out the first AP's accumulator. */
static ap_beacon_timing_t tbtt_of_first(void) {
    static sloth_state_t s;      /* static: sloth_state_t is large */
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    return s.beacon_aps[0].tbtt;
}

/* Timestamp is bytes 24-31, little-endian, and is carried out of the
 * parser alongside the interval it must be normalised against. */
static void test_parse_tsf_little_endian(void) {
    uint8_t f[BEACON_HDR_LEN + 2];
    fill_hdr(f, BSSID_A, TBTT_BI_TU, 0x0010);
    put_tsf(f, 0x0123456789abcdefull);
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;   /* SSID */

    char ssid[33]; uint8_t bssid[6]; int ch = 0; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, sizeof(f), -40, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_tsf, 1);
    ASSERT(rsn.tsf == 0x0123456789abcdefull);
    ASSERT_EQ(rsn.tsf_bi_tu, TBTT_BI_TU);
}

/* A just-booted AP really does beacon with TSF 0. "No timestamp
 * observed" and "timestamp is zero" must not be the same state. */
static void test_parse_tsf_zero_is_still_present(void) {
    uint8_t f[BEACON_HDR_LEN + 2];
    fill_hdr(f, BSSID_A, TBTT_BI_TU, 0x0010);   /* fill_hdr zeroes the TSF */
    f[BEACON_HDR_LEN + 0] = 0x00; f[BEACON_HDR_LEN + 1] = 0;

    char ssid[33]; uint8_t bssid[6]; int ch = 0; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, sizeof(f), -40, ssid, bssid, &ch, enc, &bms, &rsn), 1);
    ASSERT_EQ(rsn.has_tsf, 1);
    ASSERT(rsn.tsf == 0ull);
}

/* The shared nl80211 managed-mode path is handed an IE blob with no
 * frame around it, so it has no timestamp to report and must say so. */
static void test_ies_path_reports_no_tsf(void) {
    uint8_t ies[256];
    int n = build_ordered_ies(ies, "Lab", 6, 0);
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t rsn;
    beacon_parse_ies(ies, n, 1, 102, ssid, &ch, enc, &rsn, NULL);
    ASSERT_EQ(rsn.has_tsf, 0);
    ASSERT_EQ(rsn.tsf_bi_tu, 0);
}

/* One beacon establishes the baseline and is not itself a sample —
 * a residual needs two timestamps. */
static void test_tbtt_first_beacon_is_baseline_only(void) {
    beacon_clear();
    rec_tsf(BSSID_A, 1000000ull, TBTT_BI_TU);
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.have_last, 1);
    ASSERT_EQ(t.samples, 0u);
    ASSERT_EQ(t.resets,  0u);
    uint32_t sd = 7; int64_t mean = 7;
    ASSERT_EQ(beacon_tbtt_jitter(&t, &sd, &mean), 0);
    ASSERT_EQ(sd, 0u);
    ASSERT(mean == 0);
}

/* A delta that is an exact multiple of the interval is a legitimate
 * zero residual, not a frame to skip: a perfectly-scheduled AP has
 * zero jitter, and that is a measurement. */
static void test_tbtt_exact_multiple_is_a_zero_sample(void) {
    beacon_clear();
    uint64_t t0 = 5000000ull;
    rec_tsf(BSSID_A, t0, TBTT_BI_TU);
    rec_tsf(BSSID_A, t0 + TBTT_BI_US,     TBTT_BI_TU);
    rec_tsf(BSSID_A, t0 + TBTT_BI_US * 2, TBTT_BI_TU);
    rec_tsf(BSSID_A, t0 + TBTT_BI_US * 5, TBTT_BI_TU);   /* 3 TBTTs missed */
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 3u);
    ASSERT_EQ(t.resets,  0u);
    ASSERT(t.sum_us == 0);
    uint32_t sd = 7; int64_t mean = 7;
    ASSERT_EQ(beacon_tbtt_jitter(&t, &sd, &mean), 1);
    ASSERT_EQ(sd, 0u);
    ASSERT(mean == 0);
}

/* Known answer, computed from the definition rather than from the code:
 * residuals +200, -100, +500, -200 µs.
 *   mean = 400/4 = 100
 *   E[x²] = (40000+10000+250000+40000)/4 = 85000
 *   var = 85000 - 100² = 75000 ; sqrt = 273.86 -> 274 */
static void test_tbtt_jitter_known_answer(void) {
    beacon_clear();
    static const int64_t resid[] = { 200, -100, 500, -200 };
    uint64_t tsf = 9000000ull;
    rec_tsf(BSSID_A, tsf, TBTT_BI_TU);
    for (size_t i = 0; i < sizeof(resid) / sizeof(resid[0]); i++) {
        tsf = (uint64_t)((int64_t)(tsf + TBTT_BI_US) + resid[i]);
        rec_tsf(BSSID_A, tsf, TBTT_BI_TU);
    }
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 4u);
    ASSERT(t.sum_us   == 400);
    ASSERT(t.sumsq_us == 340000ull);
    uint32_t sd = 0; int64_t mean = 0;
    ASSERT_EQ(beacon_tbtt_jitter(&t, &sd, &mean), 1);
    ASSERT_EQ(sd, 274u);
    ASSERT(mean == 100);
}

/* No interval means nothing to normalise against — and 0 is not a
 * divisor. The beacon is recorded, the residual is not. */
static void test_tbtt_zero_interval_records_no_sample(void) {
    beacon_clear();
    rec_tsf(BSSID_A, 1000000ull, 0);
    rec_tsf(BSSID_A, 1102400ull, 0);
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.have_last, 0);
    ASSERT_EQ(t.samples,   0u);
    ASSERT_EQ(t.resets,    0u);
}

/* A carrier with no timestamp (the managed-mode path) contributes
 * nothing and does not disturb an existing baseline. has_tsf is what
 * gates this, not tsf == 0: the carrier below names an interval and a
 * zero timestamp, exactly the shape that would be read as "this AP's
 * TSF just reset to 0" if the two states were conflated. */
static void test_tbtt_absent_tsf_records_no_sample(void) {
    beacon_clear();
    rec_tsf(BSSID_A, 1000000ull, TBTT_BI_TU);
    beacon_rsn_t bare = tsf_rsn(0ull, TBTT_BI_TU);
    bare.has_tsf = 0;
    beacon_record(BSSID_A, "Net", -60, 6, "WPA2", 102, &bare);
    rec_tsf(BSSID_A, 1000000ull + TBTT_BI_US, TBTT_BI_TU);
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 1u);
    ASSERT_EQ(t.resets,  0u);
    ASSERT(t.sum_us == 0);
}

/* TSF running backwards is a new timer, not a new beacon — an AP
 * reboot, or another radio adopting the BSSID. Samples taken against
 * the old timer describe a different clock and are discarded. */
static void test_tbtt_backwards_tsf_rebases(void) {
    beacon_clear();
    uint64_t t0 = 800000000ull;
    rec_tsf(BSSID_A, t0, TBTT_BI_TU);
    rec_tsf(BSSID_A, t0 + TBTT_BI_US + 300, TBTT_BI_TU);
    ASSERT_EQ(tbtt_of_first().samples, 1u);

    rec_tsf(BSSID_A, 4000ull, TBTT_BI_TU);        /* TSF reset to near zero */
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 0u);
    ASSERT_EQ(t.resets,  1u);
    ASSERT(t.last_tsf == 4000ull);
    ASSERT(t.sumsq_us == 0ull);
}

/* An absence longer than BEACON_AGE_SECS cannot have come from an entry
 * this table tracked continuously — it ages BSSIDs out at that bound —
 * so it is a reset timer, not a long hop away. Exactly at the cap is
 * still a measurement; past it is a rebase. */
static void test_tbtt_gap_at_age_cap_still_samples(void) {
    beacon_clear();
    uint64_t t0 = 1000000ull;
    rec_tsf(BSSID_A, t0, TBTT_BI_TU);
    /* 300 s = 2929.69 TBTTs -> nearest 2930 -> residual -32000 µs. */
    rec_tsf(BSSID_A, t0 + (uint64_t)BEACON_AGE_SECS * 1000000ull, TBTT_BI_TU);
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 1u);
    ASSERT_EQ(t.resets,  0u);
    ASSERT(t.sum_us == -32000);
}

static void test_tbtt_gap_past_age_cap_rebases(void) {
    beacon_clear();
    uint64_t t0 = 1000000ull;
    rec_tsf(BSSID_A, t0, TBTT_BI_TU);
    rec_tsf(BSSID_A, t0 + (uint64_t)BEACON_AGE_SECS * 1000000ull + 1ull, TBTT_BI_TU);
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 0u);
    ASSERT_EQ(t.resets,  1u);
}

/* Two frames on the same TBTT — a retransmission, or the same beacon
 * captured twice — mean no interval elapsed. Rounding would put them
 * 0 TBTTs apart, and a residual against 0 TBTTs is not a deferral. The
 * baseline must stand rather than being dragged by the duplicate. */
static void test_tbtt_same_tbtt_is_not_a_sample(void) {
    beacon_clear();
    uint64_t t0 = 2000000ull;
    rec_tsf(BSSID_A, t0, TBTT_BI_TU);
    rec_tsf(BSSID_A, t0, TBTT_BI_TU);                  /* identical timestamp */
    rec_tsf(BSSID_A, t0 + 900, TBTT_BI_TU);            /* < BI/2 later */
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 0u);
    ASSERT_EQ(t.resets,  0u);
    ASSERT(t.last_tsf == t0);
    /* The next real TBTT is still measured from the original baseline. */
    rec_tsf(BSSID_A, t0 + TBTT_BI_US + 700, TBTT_BI_TU);
    t = tbtt_of_first();
    ASSERT_EQ(t.samples, 1u);
    ASSERT(t.sum_us == 700);
}

/* Changing the Beacon Interval changes what "the nearest TBTT" means;
 * residuals either side of the change are not the same measurement. */
static void test_tbtt_interval_change_rebases(void) {
    beacon_clear();
    uint64_t t0 = 3000000ull;
    rec_tsf(BSSID_A, t0, TBTT_BI_TU);
    rec_tsf(BSSID_A, t0 + TBTT_BI_US + 400, TBTT_BI_TU);
    ASSERT_EQ(tbtt_of_first().samples, 1u);

    uint64_t t2 = t0 + TBTT_BI_US * 3;
    rec_tsf(BSSID_A, t2, 200);                    /* AP moved to 200 TU */
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 0u);
    ASSERT_EQ(t.resets,  1u);
    ASSERT_EQ(t.bi_tu,   200);
}

/* A garbage or hostile timestamp must not overflow, sign-flip, or wrap
 * a delta into a plausible-looking residual. Both directions of the
 * 64-bit extreme land on a rebase and leave the accumulator empty. */
static void test_tbtt_hostile_tsf_cannot_overflow(void) {
    beacon_clear();
    rec_tsf(BSSID_A, 1000000ull, TBTT_BI_TU);
    rec_tsf(BSSID_A, 1000000ull + TBTT_BI_US, TBTT_BI_TU);
    ASSERT_EQ(tbtt_of_first().samples, 1u);

    rec_tsf(BSSID_A, 0xffffffffffffffffull, TBTT_BI_TU);   /* forward extreme */
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 0u);
    ASSERT_EQ(t.resets,  1u);

    rec_tsf(BSSID_A, 0ull, TBTT_BI_TU);                    /* wraps backwards */
    t = tbtt_of_first();
    ASSERT_EQ(t.samples, 0u);
    ASSERT_EQ(t.resets,  2u);

    /* Still usable afterwards: the accumulator was rebased, not wedged. */
    rec_tsf(BSSID_A, TBTT_BI_US, TBTT_BI_TU);
    ASSERT_EQ(tbtt_of_first().samples, 1u);
}

/* The accumulator decays at its cap instead of saturating, so a
 * long-lived AP keeps reporting a rolling figure and the sums stay
 * bounded. A constant-magnitude alternating residual has a stddev that
 * survives the halving exactly. */
static void test_tbtt_accumulator_decays_at_cap(void) {
    beacon_clear();
    uint64_t tsf = 10000000ull;
    rec_tsf(BSSID_A, tsf, TBTT_BI_TU);
    for (int i = 0; i < TBTT_JITTER_MAX_SAMPLES * 2 + 3; i++) {
        tsf = (uint64_t)((int64_t)(tsf + TBTT_BI_US) + ((i & 1) ? -1000 : 1000));
        rec_tsf(BSSID_A, tsf, TBTT_BI_TU);
    }
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.resets, 0u);
    ASSERT(t.samples <= (uint32_t)TBTT_JITTER_MAX_SAMPLES);
    ASSERT_GE(t.samples, (uint32_t)(TBTT_JITTER_MAX_SAMPLES / 2));
    uint32_t sd = 0; int64_t mean = 0;
    ASSERT_EQ(beacon_tbtt_jitter(&t, &sd, &mean), 1);
    ASSERT_NEAR((int)sd, 1000, 2);
}

/* Two BSSIDs are measured independently — the accumulator is per-AP,
 * not global. */
static void test_tbtt_is_per_bssid(void) {
    beacon_clear();
    uint64_t a = 400000ull, b = 77777777ull;
    rec_tsf(BSSID_A, a, TBTT_BI_TU);
    rec_tsf(BSSID_B, b, TBTT_BI_TU);
    rec_tsf(BSSID_A, a + TBTT_BI_US + 250, TBTT_BI_TU);
    rec_tsf(BSSID_A, a + TBTT_BI_US * 2 - 250, TBTT_BI_TU);

    static sloth_state_t s;
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 2);
    for (int i = 0; i < 2; i++) {
        int is_a = memcmp(s.beacon_aps[i].bssid, BSSID_A, 6) == 0;
        ASSERT_EQ(s.beacon_aps[i].tbtt.samples, is_a ? 2u : 0u);
    }
}

/* beacon_tbtt_jitter is the read API: below the minimum sample count,
 * and on a NULL accumulator, it reports "no figure" and zeroes its
 * outputs rather than returning a number built from one sample. */
static void test_tbtt_jitter_needs_two_samples(void) {
    ap_beacon_timing_t t;
    memset(&t, 0, sizeof(t));
    uint32_t sd = 9; int64_t mean = 9;
    ASSERT_EQ(beacon_tbtt_jitter(NULL, &sd, &mean), 0);
    ASSERT_EQ(sd, 0u);
    ASSERT(mean == 0);

    t.samples = 1; t.sum_us = 5000; t.sumsq_us = 25000000ull;
    sd = 9; mean = 9;
    ASSERT_EQ(beacon_tbtt_jitter(&t, &sd, &mean), 0);
    ASSERT_EQ(sd, 0u);
    ASSERT(mean == 0);

    t.samples = 2; t.sum_us = 0; t.sumsq_us = 2 * 1000ull * 1000ull;
    ASSERT_EQ(beacon_tbtt_jitter(&t, &sd, &mean), 1);
    ASSERT_EQ(sd, 1000u);
}

/* End to end through real frames, so the monitor-mode path
 * (beacon_parse -> beacon_record -> snapshot) is proven to carry the
 * timestamp all the way to a jitter figure. Residuals +600 and -600
 * about a zero mean give a stddev of exactly 600. */
static void test_tbtt_end_to_end_from_parsed_frames(void) {
    uint8_t ies[256];
    int n = build_ordered_ies(ies, "Lab", 6, 0);
    uint64_t t0 = 123456789ull;
    /* Residuals are measured between *consecutive* beacons: the second
     * defers 600 µs past its TBTT, the third lands back exactly on
     * schedule, so its residual against the second is -600. */
    const uint64_t stamps[3] = {
        t0,
        t0 + TBTT_BI_US + 600,
        t0 + TBTT_BI_US * 2
    };
    beacon_clear();
    for (int i = 0; i < 3; i++) {
        uint8_t f[BEACON_HDR_LEN + 256];
        fill_hdr(f, BSSID_B, TBTT_BI_TU, 0x0010);
        put_tsf(f, stamps[i]);
        memcpy(f + BEACON_HDR_LEN, ies, (size_t)n);
        char ssid[33]; uint8_t bssid[6]; int ch = 0; char enc[10]; uint16_t bms;
        beacon_rsn_t rsn;
        ASSERT_EQ(beacon_parse(f, BEACON_HDR_LEN + n, -50,
                               ssid, bssid, &ch, enc, &bms, &rsn), 1);
        beacon_record(bssid, ssid, -50, ch, enc, bms, &rsn);
    }
    ap_beacon_timing_t t = tbtt_of_first();
    ASSERT_EQ(t.samples, 2u);
    ASSERT(t.sum_us == 0);
    uint32_t sd = 0; int64_t mean = 0;
    ASSERT_EQ(beacon_tbtt_jitter(&t, &sd, &mean), 1);
    ASSERT_EQ(sd, 600u);
    ASSERT(mean == 0);
}

/* ââ AP Setup Locked transition ring (#82, wave 6) âââââââââ */

static void wps_lock_record(const uint8_t *bssid, int locked) {
    beacon_rsn_t rsn;
    memset(&rsn, 0, sizeof(rsn));
    rsn.has_wps    = 1;
    rsn.wps_state  = 2;
    rsn.wps_locked = locked;
    beacon_record(bssid, "WpsNet", -50, 6, "WPA2", 102, &rsn);
}

static const beacon_ap_t *wps_lock_ap(const uint8_t *bssid) {
    static sloth_state_t st;
    beacon_snapshot(&st);
    for (int i = 0; i < st.beacon_count; i++)
        if (memcmp(st.beacon_aps[i].bssid, bssid, 6) == 0)
            return &st.beacon_aps[i];
    return NULL;
}

static void test_wps_lock_transitions_recorded(void) {
    beacon_clear();
    wps_lock_record(BSSID_A, 1);          /* first sight: baseline, no transition */
    wps_lock_record(BSSID_A, 2);          /* unlocked -> locked */
    wps_lock_record(BSSID_A, 2);          /* unchanged: no entry */
    wps_lock_record(BSSID_A, 1);          /* locked -> unlocked = one cycle */
    const beacon_ap_t *ap = wps_lock_ap(BSSID_A);
    ASSERT(ap != NULL);
    ASSERT_EQ(ap->wps_lock_n, 2);
    ASSERT_EQ(ap->wps_lock_cycles, 1);
    ASSERT_EQ(ap->wps_lock_to[0], 2);
    ASSERT_EQ(ap->wps_lock_to[1], 1);
    ASSERT(ap->wps_lock_ts[0] != 0);
    beacon_clear();
}

static void test_wps_lock_unknown_never_transitions(void) {
    beacon_clear();
    /* A beacon omitting the attribute (0) is not a state change, in
       either direction. */
    wps_lock_record(BSSID_A, 0);
    wps_lock_record(BSSID_A, 2);          /* unknown -> locked: baseline only */
    wps_lock_record(BSSID_A, 0);          /* attribute dropped: nothing */
    wps_lock_record(BSSID_A, 2);          /* still locked: nothing */
    const beacon_ap_t *ap = wps_lock_ap(BSSID_A);
    ASSERT(ap != NULL);
    ASSERT_EQ(ap->wps_lock_n, 0);
    ASSERT_EQ(ap->wps_lock_cycles, 0);
    beacon_clear();
}

static void test_wps_lock_ring_bounds_and_lifetime_count(void) {
    beacon_clear();
    wps_lock_record(BSSID_A, 1);
    /* 6 full lock/unlock cycles = 12 transitions through an 8-slot
       ring: the lifetime counters keep counting, the ring wraps. */
    for (int c = 0; c < 6; c++) {
        wps_lock_record(BSSID_A, 2);
        wps_lock_record(BSSID_A, 1);
    }
    const beacon_ap_t *ap = wps_lock_ap(BSSID_A);
    ASSERT(ap != NULL);
    ASSERT_EQ(ap->wps_lock_n, 12);
    ASSERT_EQ(ap->wps_lock_cycles, 6);
    /* Ring holds the last 8; slot for transition #12 is index 11%8=3,
       and the alternation is preserved in the wrapped window. */
    ASSERT_EQ(ap->wps_lock_to[3], 1);
    ASSERT_EQ(ap->wps_lock_to[2], 2);
    beacon_clear();
}

static void test_wps_lock_rings_are_per_bssid(void) {
    beacon_clear();
    wps_lock_record(BSSID_A, 1);
    wps_lock_record(BSSID_B, 2);
    wps_lock_record(BSSID_A, 2);
    const beacon_ap_t *a = wps_lock_ap(BSSID_A);
    const beacon_ap_t *b = wps_lock_ap(BSSID_B);
    ASSERT(a != NULL && b != NULL);
    ASSERT_EQ(a->wps_lock_n, 1);
    ASSERT_EQ(b->wps_lock_n, 0);
    beacon_clear();
}

/* ── Ring readers: wps_lock_history / _dropped (#82) ─────── *
 *
 * Stamped into a local beacon_ap_t rather than driven through
 * wps_lock_record() above, because beacon_record() takes its own
 * `time(NULL)` (src/beacon_snoop.c) and has no clock seam: every
 * transition pushed through it lands on the same second, so no
 * assertion about ts values or their ordering can be expressed that
 * way. Same approach tests/test_alerts.c::seed_lock_cycles() takes.
 *
 * `to` alternates 2 (locked) then 1 (unlocked) starting at 2, which is
 * the only sequence the ring can hold — a transition between known
 * states cannot repeat its destination. */
static void seed_lock_ring(beacon_ap_t *a, int n, time_t base, int step) {
    for (int k = 0; k < n; k++) {
        int i = a->wps_lock_n % WPS_LOCK_RING;
        a->wps_lock_ts[i] = base + (time_t)k * step;
        a->wps_lock_to[i] = (k % 2 == 0) ? 2 : 1;
        a->wps_lock_n++;
        if (k % 2 == 1) a->wps_lock_cycles++;
    }
}

static void test_wps_lock_history_pre_wrap(void) {
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    seed_lock_ring(&a, 3, 1700000000, 60);
    wps_lock_evt_t out[WPS_LOCK_RING];
    ASSERT_EQ(wps_lock_history(&a, out, WPS_LOCK_RING), 3);
    ASSERT_EQ(out[0].to, 2);
    ASSERT_EQ(out[1].to, 1);
    ASSERT_EQ(out[2].to, 2);
    ASSERT(out[0].ts == (time_t)1700000000);
    ASSERT(out[0].ts < out[1].ts);
    ASSERT(out[1].ts < out[2].ts);
}

static void test_wps_lock_history_after_wrap_is_chronological(void) {
    /* 11 transitions through an 8-slot ring. Entry 3 is the oldest
     * survivor and lives at slot 3, while slot 0 now holds entry 8 —
     * a reader iterating slots would hand back entry 8 first. */
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    seed_lock_ring(&a, 11, 1700000000, 60);
    wps_lock_evt_t out[WPS_LOCK_RING];
    ASSERT_EQ(wps_lock_history(&a, out, WPS_LOCK_RING), WPS_LOCK_RING);
    ASSERT(out[0].ts == (time_t)(1700000000 + 3 * 60));
    ASSERT(out[WPS_LOCK_RING - 1].ts == (time_t)(1700000000 + 10 * 60));
    for (int j = 1; j < WPS_LOCK_RING; j++)
        ASSERT(out[j - 1].ts < out[j].ts);
    /* Entry 3 is odd-numbered, so its destination is unlocked. */
    ASSERT_EQ(out[0].to, 1);
}

static void test_wps_lock_history_refuses_bad_args(void) {
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    seed_lock_ring(&a, 4, 1700000000, 60);
    wps_lock_evt_t out[WPS_LOCK_RING];
    memset(out, 0xee, sizeof(out));
    ASSERT_EQ(wps_lock_history(NULL, out, WPS_LOCK_RING), 0);
    ASSERT_EQ(wps_lock_history(&a, NULL, WPS_LOCK_RING), 0);
    ASSERT_EQ(wps_lock_history(&a, out, 0), 0);
    ASSERT_EQ(wps_lock_history(&a, out, -1), 0);
    /* Nothing was written on any of those four. */
    for (size_t i = 0; i < sizeof(out); i++)
        ASSERT_EQ(((const uint8_t *)out)[i], 0xee);
    ASSERT_EQ(wps_lock_dropped(NULL), 0);
}

static void test_wps_lock_history_max_keeps_newest(void) {
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    seed_lock_ring(&a, 5, 1700000000, 60);
    wps_lock_evt_t out[2];
    ASSERT_EQ(wps_lock_history(&a, out, 2), 2);
    ASSERT(out[0].ts == (time_t)(1700000000 + 3 * 60));
    ASSERT(out[1].ts == (time_t)(1700000000 + 4 * 60));
    ASSERT_EQ(out[0].to, 1);     /* entry 3: odd  -> unlocked */
    ASSERT_EQ(out[1].to, 2);     /* entry 4: even -> locked   */
}

static void test_wps_lock_history_empty_for_unknown_only(void) {
    /* Production-path restatement of "unknown is not a state": a
     * beacon that omits the attribute leaves nothing for a reader.
     * Counts only, no timestamps, so beacon_record()'s internal clock
     * does not matter here. */
    beacon_clear();
    wps_lock_record(BSSID_A, 0);
    wps_lock_record(BSSID_A, 0);
    const beacon_ap_t *ap = wps_lock_ap(BSSID_A);
    ASSERT(ap != NULL);
    wps_lock_evt_t out[WPS_LOCK_RING];
    ASSERT_EQ(wps_lock_history(ap, out, WPS_LOCK_RING), 0);
    ASSERT_EQ(wps_lock_dropped(ap), 0);
    beacon_clear();
}

static void test_wps_lock_dropped_is_ring_capacity(void) {
    /* The figure the detail screen prints must come from what the ring
     * can hold, not from how many rows a caller rendered. */
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    seed_lock_ring(&a, 5, 1700000000, 60);
    ASSERT_EQ(wps_lock_dropped(&a), 0);

    beacon_ap_t b; memset(&b, 0, sizeof(b));
    seed_lock_ring(&b, 13, 1700000000, 60);
    ASSERT_EQ(wps_lock_dropped(&b), 13 - WPS_LOCK_RING);
    /* And a two-row render still reports five dropped, not eleven. */
    wps_lock_evt_t out[2];
    ASSERT_EQ(wps_lock_history(&b, out, 2), 2);
    ASSERT_EQ(wps_lock_dropped(&b), 13 - WPS_LOCK_RING);
}

static void test_wps_lock_window_counts_completed_cycles(void) {
    /* Same counter the WPS_LOCKOUT_CYCLING rule reads, exercised here
     * on its own: three completed cycles inside the window, none when
     * the window has moved past them. */
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    seed_lock_ring(&a, 6, 1700000000, 60);        /* 3 cycles */
    ASSERT_EQ(a.wps_lock_cycles, 3);
    ASSERT_EQ(wps_lock_cycles_in_window(&a, 1700000000 + 6 * 60, 3600), 3);
    ASSERT_EQ(wps_lock_cycles_in_window(&a, 1700000000 + 2 * 3600, 3600), 0);
    ASSERT_EQ(wps_lock_cycles_in_window(NULL, 1700000000, 3600), 0);
}

/* A view's rendered output can be read back and asserted. Since #116
 * that is the offscreen ncurses screen (tui_test_screen()); before it,
 * the same capture was a dup2/tmpfile redirect of stdout, because the
 * test build compiled TPRINT as printf.
 *
 * Recorded because the first version of these tests asserted the
 * opposite: it claimed "the detail screen writes to the terminal, so
 * nothing here can read the rendered bytes back" and that "isolating it
 * needs a draw seam that captures output, which this slice does not
 * add". Both sentences were false when written — the seam was already in
 * two test files in the same tree — and the effect was that the slice's
 * only user-facing deliverable shipped with no assertions on it at all,
 * behind a rationale the next agent would have read and repeated. */
static void capture_draw(void (*draw)(const sloth_state_t *),
                         const sloth_state_t *st, char *buf, int sz) {
    /* Rendered through ncurses into the offscreen screen (#116), and
     * read back from the cells rather than from a redirected stdout. */
    tui_test_erase();
    draw(st);
    tui_test_screen(buf, (size_t)sz);
}

static void test_wps_lock_detail_draw_renders_the_sawtooth(void) {
    beacon_clear();
    wps_lock_record(BSSID_A, 1);
    for (int c = 0; c < 6; c++) {       /* 12 transitions, ring wraps */
        wps_lock_record(BSSID_A, 2);
        wps_lock_record(BSSID_A, 1);
    }
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, 1);
    ASSERT_EQ(s.beacon_aps[0].wps_lock_n, 12);
    ASSERT_EQ(wps_lock_dropped(&s.beacon_aps[0]), 12 - WPS_LOCK_RING);
    s.beacon_detail = 1;
    s.beacon_sel    = 0;

    char out[8192];
    capture_draw(view_beacon_draw, &s, out, sizeof(out));

    /* The block is present. Note what this does NOT prove: the seeding
       helper above sets rsn.has_wps = 1, so this AP satisfies the
       guard's FIRST term and narrowing `has_wps || wps_lock_n > 0` to
       `has_wps` leaves this case green. The second term is covered
       separately below — written down because the first version of this
       comment claimed the opposite and the mutation proved it wrong. */
    ASSERT(strstr(out, "WPS ACTIVITY") != NULL);
    ASSERT(strstr(out, "Lock cycles:") != NULL);
    ASSERT(strstr(out, "lifetime") != NULL);

    /* Both ends of the sawtooth are labelled, oldest-first, so the
       sequence reads as alternating rather than as a count. */
    ASSERT(strstr(out, "LOCKED") != NULL);
    ASSERT(strstr(out, "unlocked") != NULL);

    /* The ring overflowed, so the aged-out notice must say so — a
       screen that silently showed 8 of 12 transitions would read as a
       complete history. */
    ASSERT(strstr(out, "aged out") != NULL);

    /* And the threshold is named, so an operator can tell the figure
       is measured against the rule rather than against nothing. */
    ASSERT(strstr(out, "WPS_LOCKOUT_CYCLING threshold") != NULL);
    beacon_clear();
}

static void test_wps_lock_detail_draw_states_when_nothing_transitioned(void) {
    /* The other arm: an AP advertising WPS that has never changed lock
       state. The block must still appear and must say the absence is a
       posture, not render an empty list — "no transitions" and "not
       observed" are different claims to an operator. */
    beacon_clear();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.beacon_count = 1;
    beacon_ap_t *ap = &s.beacon_aps[0];
    memset(ap, 0, sizeof(*ap));
    memcpy(ap->bssid, BSSID_A, 6);
    snprintf(ap->ssid, sizeof(ap->ssid), "wps-quiet");
    ap->has_wps     = 1;
    ap->wps_lock_n  = 0;
    s.beacon_detail = 1;
    s.beacon_sel    = 0;

    char out[8192];
    capture_draw(view_beacon_draw, &s, out, sizeof(out));
    ASSERT(strstr(out, "WPS ACTIVITY") != NULL);
    ASSERT(strstr(out, "no lock-state transitions observed") != NULL);
    /* No transition rows, so neither label may appear. */
    ASSERT(strstr(out, "unlocked") == NULL);
    beacon_clear();
}

static void test_wps_lock_detail_block_survives_a_withdrawn_wps_ie(void) {
    /* The guard's SECOND term, which nothing else reaches. The block
       must still render for an AP with no current WPS IE but a
       transition history, because the production comment's reason is
       sound: an AP that stops advertising WPS mid-attack must not erase
       what was already observed from the screen.
       
       Seeded by hand rather than through beacon_record(), and that is
       the interesting part. src/beacon_snoop.c:1121 is
       `if (rsn->has_wps) g_aps[i].has_wps = 1;` — has_wps is STICKY, so
       no sequence of beacons can take an AP from has_wps=1 back to 0
       while keeping its ring. The second term is therefore defensive
       rather than currently reachable from the capture path, and the
       honest way to pin it is a constructed state plus this note. If
       has_wps ever stops being sticky, this case is already here. */
    beacon_clear();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.beacon_count = 1;
    beacon_ap_t *ap = &s.beacon_aps[0];
    memset(ap, 0, sizeof(*ap));
    memcpy(ap->bssid, BSSID_A, 6);
    snprintf(ap->ssid, sizeof(ap->ssid), "wps-withdrawn");
    ap->has_wps = 0;                     /* no WPS IE in the latest beacon */
    ap->wps_lock_n = 2;                  /* but two transitions were seen */
    ap->wps_lock_ts[0] = 1700000000;
    ap->wps_lock_to[0] = 2;              /* -> LOCKED   */
    ap->wps_lock_ts[1] = 1700000060;
    ap->wps_lock_to[1] = 1;              /* -> unlocked */
    ap->wps_lock_cycles = 1;
    s.beacon_detail = 1;
    s.beacon_sel    = 0;

    char out[8192];
    capture_draw(view_beacon_draw, &s, out, sizeof(out));
    ASSERT(strstr(out, "WPS ACTIVITY") != NULL);
    ASSERT(strstr(out, "LOCKED")   != NULL);
    ASSERT(strstr(out, "unlocked") != NULL);
    beacon_clear();
}

static void test_wps_lock_detail_block_absent_without_wps(void) {
    /* An AP with no WPS IE and no transition history gets no block at
       all. Without this the two cases above would pass just as happily
       if the guard were deleted entirely. */
    beacon_clear();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.beacon_count = 1;
    beacon_ap_t *ap = &s.beacon_aps[0];
    memset(ap, 0, sizeof(*ap));
    memcpy(ap->bssid, BSSID_A, 6);
    snprintf(ap->ssid, sizeof(ap->ssid), "no-wps");
    s.beacon_detail = 1;
    s.beacon_sel    = 0;

    char out[8192];
    capture_draw(view_beacon_draw, &s, out, sizeof(out));
    ASSERT(strstr(out, "WPS ACTIVITY") == NULL);
    beacon_clear();
}

static void test_wps_lock_history_clamps_to_the_ring(void) {
    /* wps_lock_history()'s documented clamp, which had no coverage at
       all: review verified that replacing
       `int keep = max < WPS_LOCK_RING ? max : WPS_LOCK_RING;` with
       `int keep = max;` left the suite byte-for-byte green.
       Unclamped, a caller asking for more than the ring holds gets
       fabricated duplicate rows — a history that invents transitions
       that were never observed, which is the worst failure this screen
       could have. */
    beacon_clear();
    wps_lock_record(BSSID_A, 1);
    for (int c = 0; c < 6; c++) {
        wps_lock_record(BSSID_A, 2);
        wps_lock_record(BSSID_A, 1);
    }
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    const beacon_ap_t *ap = &s.beacon_aps[0];
    ASSERT_EQ(ap->wps_lock_n, 12);

    /* Ask for far more than the ring can hold. */
    wps_lock_evt_t hist[64];
    memset(hist, 0, sizeof(hist));
    int hn = wps_lock_history(ap, hist, 64);
    ASSERT_EQ(hn, WPS_LOCK_RING);

    /* And nothing past the clamp was written, so an oversized caller
       buffer is left untouched rather than partly filled. */
    for (int i = WPS_LOCK_RING; i < 64; i++) {
        ASSERT_EQ((long long)hist[i].ts, 0);
        ASSERT_EQ(hist[i].to, 0);
    }
    beacon_clear();
}

/* -- Regulatory envelope retention (#101, slice 2) -------- *
 *
 * reg_ie.c's own parse is covered byte by byte in tests/test_reg_ie.c.
 * These are about what the AP table keeps: elements hand-built per
 * IEEE 802.11-2020 S9.4.2.8 (Country), S9.4.2.13 (Power Constraint)
 * and S9.4.2.16 (TPC Report), driven through the production monitor
 * path (beacon_parse -> beacon_record -> beacon_snapshot) rather than
 * poked into a beacon_rsn_t, so the plumbing is part of the subject. */

/* Country element: alpha-2 code, environment octet, then triplets. */
static int reg_country_ie(uint8_t *buf, int off, const char *cc, uint8_t env,
                          const uint8_t *trip, int tlen) {
    uint8_t body[3 + 48];
    body[0] = (uint8_t)cc[0];
    body[1] = (uint8_t)cc[1];
    body[2] = env;
    if (tlen > 0) memcpy(body + 3, trip, (size_t)tlen);
    return ie_put(buf, off, 7, body, 3 + tlen);
}

/* SSID + DS Parameter Set, the skeleton every case below starts from. */
static int reg_base_ies(uint8_t *buf, const char *ssid, uint8_t chan) {
    int off = ie_put(buf, 0, 0, (const uint8_t *)ssid, (int)strlen(ssid));
    return ie_put(buf, off, 3, &chan, 1);
}

static void reg_record_ies(const uint8_t *bssid, const uint8_t *ies, int n) {
    uint8_t f[BEACON_HDR_LEN + 256];
    fill_hdr(f, bssid, 100, 0x0010);
    memcpy(f + BEACON_HDR_LEN, ies, (size_t)n);

    char ssid[33]; uint8_t got[6]; int ch = 0; char enc[10]; uint16_t bms;
    beacon_rsn_t rsn;
    ASSERT_EQ(beacon_parse(f, BEACON_HDR_LEN + n, -50,
                           ssid, got, &ch, enc, &bms, &rsn), 1);
    beacon_record(got, ssid, -50, ch, enc, bms, &rsn);
}

static const reg_ie_t *reg_of(const uint8_t *bssid) {
    static sloth_state_t st;
    beacon_snapshot(&st);
    for (int i = 0; i < st.beacon_count; i++)
        if (memcmp(st.beacon_aps[i].bssid, bssid, 6) == 0)
            return &st.beacon_aps[i].reg;
    return NULL;
}

/* ── Beacon Protection (#300 slice 1): Ext Cap bit 84 + MME parse,
 * and the per-BSSID bp_state promotion this slice ships. No rule
 * reads bp_state yet (the FORGED/REPLAY/DOWNGRADE rules are a later
 * slice), so these tests stop at the state the next slice will read. */

static int bp_ext_cap_ie(uint8_t *buf, int off, int bit84, int elem_len) {
    uint8_t body[11] = {0};
    if (bit84) body[10] = 0x10;
    return ie_put(buf, off, 127, body, elem_len);
}

static int bp_mme_ie(uint8_t *buf, int off, uint16_t key_id, uint64_t bipn,
                     int mic16) {
    uint8_t body[2 + 6 + 16];
    body[0] = (uint8_t)(key_id & 0xff);
    body[1] = (uint8_t)(key_id >> 8);
    for (int b = 0; b < 6; b++)
        body[2 + b] = (uint8_t)((bipn >> (8 * b)) & 0xff);
    int mic_len = mic16 ? 16 : 8;
    memset(body + 8, 0xaa, (size_t)mic_len);
    return ie_put(buf, off, 76, body, 8 + mic_len);
}

/* SSID + Ext Cap bit 84 set + a valid, last-element MIC-8 MME: the
 * shape a beacon from a BIGTK-protected BSSID has. */
static int protected_beacon_ies(uint8_t *buf, uint16_t key_id, uint64_t bipn) {
    int off = ie_put(buf, 0, 0, (const uint8_t *)"Lab", 3);
    off = bp_ext_cap_ie(buf, off, 1, 11);
    off = bp_mme_ie(buf, off, key_id, bipn, 0);
    return off;
}

/* SSID only — no Ext Cap, no MME. What a beacon from an AP that has
 * never turned beacon protection on looks like, and also what a
 * forgery that strips the MME looks like on a BSSID that has. */
static int unprotected_beacon_ies(uint8_t *buf) {
    return ie_put(buf, 0, 0, (const uint8_t *)"Lab", 3);
}

static const beacon_ap_t *bp_of(const uint8_t *bssid) {
    static sloth_state_t st;
    beacon_snapshot(&st);
    for (int i = 0; i < st.beacon_count; i++)
        if (memcmp(st.beacon_aps[i].bssid, bssid, 6) == 0)
            return &st.beacon_aps[i];
    return NULL;
}

static void test_bp_ext_cap_bit84_set_and_clear(void) {
    uint8_t ies[32];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t r;

    int n = bp_ext_cap_ie(ies, 0, 1, 11);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r, NULL);
    ASSERT_EQ(r.bp_ext_cap84, 1);

    n = bp_ext_cap_ie(ies, 0, 0, 11);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r, NULL);
    ASSERT_EQ(r.bp_ext_cap84, 0);
}

/* IEEE 802.11-2020's own convention for Extended Capabilities: octets
 * the element does not carry read as 0, not malformed. An element one
 * octet short of reaching bit 84 (byte index 10) must read absent, not
 * crash or guess. */
static void test_bp_ext_cap_short_element_reads_as_absent(void) {
    uint8_t ies[32];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t r;
    /* Element body is 10 octets — byte index 10 (bit 84) is not there,
     * even though bp_ext_cap_ie() would have set it at full length. */
    int n = bp_ext_cap_ie(ies, 0, 1, 10);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r, NULL);
    ASSERT_EQ(r.bp_ext_cap84, 0);
}

static void test_bp_mme_mic8_parsed_as_last_element(void) {
    uint8_t ies[32];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t r;
    int n = bp_mme_ie(ies, 0, 1, 100, 0);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r, NULL);
    ASSERT_EQ(r.mme_present, 1);
    ASSERT_EQ(r.mme_is_last, 1);
    ASSERT_EQ(r.mme_valid, 1);
    ASSERT_EQ((int)r.mme_mic_len, 8);
    ASSERT_EQ((int)r.mme_key_id, 1);
    ASSERT_EQ((long long)r.mme_bipn, 100);
}

static void test_bp_mme_mic16_parsed(void) {
    uint8_t ies[32];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t r;
    int n = bp_mme_ie(ies, 0, 2, 555, 1);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r, NULL);
    ASSERT_EQ(r.mme_valid, 1);
    ASSERT_EQ((int)r.mme_mic_len, 16);
}

/* The MME must be the last element of the frame (§9.4.2.90) — one more
 * element after it, even an unrelated one, means this is not a
 * protected beacon's MME regardless of its own contents. */
static void test_bp_mme_not_last_element(void) {
    uint8_t ies[32];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t r;
    int n = bp_mme_ie(ies, 0, 1, 1, 0);
    uint8_t trailer[1] = { 0 };
    n = ie_put(ies, n, 221, trailer, 1);
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r, NULL);
    ASSERT_EQ(r.mme_present, 1);
    ASSERT_EQ(r.mme_is_last, 0);
}

static void test_bp_mme_wrong_length_is_invalid(void) {
    uint8_t ies[32];
    char ssid[33]; char enc[10]; int ch = 0;
    beacon_rsn_t r;
    uint8_t body[10] = { 0 };
    int n = ie_put(ies, 0, 76, body, 10);   /* neither 16 nor 24 */
    beacon_parse_ies(ies, n, 0, 0, ssid, &ch, enc, &r, NULL);
    ASSERT_EQ(r.mme_present, 1);
    ASSERT_EQ(r.mme_valid, 0);
}

/* Promotion needs bp.consec_mme (default 5) *consecutive* qualifying
 * beacons — four is not enough, the fifth is. Mutation: changing the
 * merge's `>=` to `>` leaves this red (needs 6), proving the boundary
 * is checked, not just "eventually promotes". */
static void test_bp_state_promotes_after_consec_mme(void) {
    beacon_clear();
    tune_reset();
    uint8_t ies[64];
    for (int i = 0; i < 4; i++) {
        int n = protected_beacon_ies(ies, 1, (uint64_t)(100 + i));
        reg_record_ies(BSSID_A, ies, n);
        ASSERT_EQ((int)bp_of(BSSID_A)->bp_state, BP_STATE_UNKNOWN);
    }
    int n = protected_beacon_ies(ies, 1, 104);
    reg_record_ies(BSSID_A, ies, n);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_state, BP_STATE_PROTECTED);
}

/* One disqualifying beacon mid-run resets the streak to 0: four good
 * beacons followed by a bad one needs a fresh five, not one more. */
static void test_bp_state_consec_resets_on_bad_beacon(void) {
    beacon_clear();
    tune_reset();
    uint8_t ies[64];
    for (int i = 0; i < 4; i++) {
        int n = protected_beacon_ies(ies, 1, (uint64_t)(200 + i));
        reg_record_ies(BSSID_A, ies, n);
    }
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_consec_mme, 4);

    int n = unprotected_beacon_ies(ies);
    reg_record_ies(BSSID_A, ies, n);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_state, BP_STATE_UNKNOWN);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_consec_mme, 0);

    for (int i = 0; i < 4; i++) {
        n = protected_beacon_ies(ies, 1, (uint64_t)(300 + i));
        reg_record_ies(BSSID_A, ies, n);
    }
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_state, BP_STATE_UNKNOWN);
    n = protected_beacon_ies(ies, 1, 304);
    reg_record_ies(BSSID_A, ies, n);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_state, BP_STATE_PROTECTED);
}

/* Once PROTECTED, a later MME-less beacon on the same BSSID (what a
 * stripped forgery looks like) must not demote the state or touch the
 * frozen counter — that is the future DOWNGRADE/FORGED rules' job, and
 * demoting here would erase the very baseline they need. bp_capable
 * does flip, because it reports only the latest frame's bit. */
static void test_bp_state_frozen_once_protected(void) {
    beacon_clear();
    tune_reset();
    uint8_t ies[64];
    for (int i = 0; i < 5; i++) {
        int n = protected_beacon_ies(ies, 1, (uint64_t)(400 + i));
        reg_record_ies(BSSID_A, ies, n);
    }
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_state, BP_STATE_PROTECTED);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_consec_mme, 5);

    int n = unprotected_beacon_ies(ies);
    reg_record_ies(BSSID_A, ies, n);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_state, BP_STATE_PROTECTED);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_consec_mme, 5);
    ASSERT_EQ((int)bp_of(BSSID_A)->bp_capable, 0);
}

/* The MME baseline (key id, BIPN, MIC length) is kept from the first
 * valid MME, not only once PROTECTED — a later REPLAY rule needs it
 * from there. */
static void test_bp_mme_baseline_tracked_before_protected(void) {
    beacon_clear();
    tune_reset();
    uint8_t ies[64];
    int n = protected_beacon_ies(ies, 7, 12345);
    reg_record_ies(BSSID_A, ies, n);
    const beacon_ap_t *a = bp_of(BSSID_A);
    ASSERT_EQ((int)a->bp_state, BP_STATE_UNKNOWN);
    ASSERT_EQ((int)a->mme_key_id, 7);
    ASSERT_EQ((long long)a->mme_bipn_max, 12345);
    ASSERT_EQ((int)a->mme_mic_len, 8);
}

static void test_reg_envelope_retained_per_bssid(void) {
    beacon_clear();
    /* NL, indoor only, one subband triplet for UNII-1 at 23 dBm; a
     * 3 dB local constraint and a TPC Report of -10 dBm. */
    const uint8_t trip[3] = { 36, 8, 23 };
    uint8_t ies[128];
    int off = reg_base_ies(ies, "lab1", 36);
    off = reg_country_ie(ies, off, "NL", 'I', trip, 3);
    const uint8_t pc[1]  = { 3 };
    off = ie_put(ies, off, 32, pc, 1);
    const uint8_t tpc[2] = { 0xf6, 0x00 };
    off = ie_put(ies, off, 35, tpc, 2);
    reg_record_ies(BSSID_A, ies, off);

    const reg_ie_t *r = reg_of(BSSID_A);
    ASSERT(r != NULL);
    ASSERT_EQ((int)r->country_present, 1);
    ASSERT_STR(r->country, "NL");
    ASSERT_EQ((int)r->env, REG_ENV_INDOOR);
    ASSERT_EQ((int)r->triplet_count, 1);
    ASSERT_EQ((int)r->triplets[0].first_channel, 36);
    ASSERT_EQ((int)r->triplets[0].num_channels, 8);
    ASSERT_EQ((int)r->triplets[0].max_tx_power_dbm, 23);
    ASSERT_EQ((int)r->power_constraint_present, 1);
    ASSERT_EQ((int)r->power_constraint_db, 3);
    ASSERT_EQ((int)r->tpc_present, 1);
    ASSERT_EQ((int)r->tpc_tx_power_dbm, -10);
    ASSERT_EQ((int)r->tpc_link_margin_db, 0);
}

static void test_reg_second_beacon_updates_rather_than_duplicates(void) {
    beacon_clear();
    const uint8_t t_nl[3] = { 36, 8, 23 };
    uint8_t ies[128];
    int off = reg_base_ies(ies, "lab1", 36);
    off = reg_country_ie(ies, off, "NL", 'I', t_nl, 3);
    reg_record_ies(BSSID_A, ies, off);

    /* Same BSSID, a different regulatory claim - a re-homed AP, or a
     * rogue adopting the BSSID. One entry, latest claim. */
    const uint8_t t_de[3] = { 100, 11, 30 };
    off = reg_base_ies(ies, "lab1", 36);
    off = reg_country_ie(ies, off, "DE", ' ', t_de, 3);
    reg_record_ies(BSSID_A, ies, off);

    sloth_state_t st; memset(&st, 0, sizeof(st));
    beacon_snapshot(&st);
    ASSERT_EQ(st.beacon_count, 1);
    ASSERT_STR(st.beacon_aps[0].reg.country, "DE");
    ASSERT_EQ((int)st.beacon_aps[0].reg.env, REG_ENV_ANY);
    ASSERT_EQ((int)st.beacon_aps[0].reg.triplets[0].first_channel, 100);
    ASSERT_EQ((int)st.beacon_aps[0].reg.triplets[0].max_tx_power_dbm, 30);
}

static void test_reg_envelopes_are_isolated_per_bssid(void) {
    beacon_clear();
    const uint8_t t_us[3] = { 1, 11, 30 };
    const uint8_t t_jp[3] = { 1, 13, 20 };
    uint8_t ies[128];

    int off = reg_base_ies(ies, "netA", 6);
    off = reg_country_ie(ies, off, "US", ' ', t_us, 3);
    reg_record_ies(BSSID_A, ies, off);

    off = reg_base_ies(ies, "netB", 6);
    off = reg_country_ie(ies, off, "JP", 'O', t_jp, 3);
    const uint8_t pc[1] = { 6 };
    off = ie_put(ies, off, 32, pc, 1);
    reg_record_ies(BSSID_B, ies, off);

    const reg_ie_t *a = reg_of(BSSID_A);
    ASSERT(a != NULL);
    char a_country[3];
    memcpy(a_country, a->country, 3);
    int a_env = a->env, a_chans = a->triplets[0].num_channels;
    int a_pc  = a->power_constraint_present;

    const reg_ie_t *b = reg_of(BSSID_B);
    ASSERT(b != NULL);
    ASSERT_STR(a_country, "US");
    ASSERT_EQ(a_env, REG_ENV_ANY);
    ASSERT_EQ(a_chans, 11);
    /* A's beacon carried no Power Constraint; B's did. The two must
     * not bleed into each other. */
    ASSERT_EQ(a_pc, 0);
    ASSERT_STR(b->country, "JP");
    ASSERT_EQ((int)b->env, REG_ENV_OUTDOOR);
    ASSERT_EQ((int)b->triplets[0].num_channels, 13);
    ASSERT_EQ((int)b->power_constraint_present, 1);
    ASSERT_EQ((int)b->power_constraint_db, 6);
}

/* The distinction the *_present flags exist for. An AP that advertises
 * no regulatory element has made no claim; storing a zeroed envelope
 * without saying so would read as "country unknown, 0 dB constraint,
 * 0 dBm transmit power" - three assertions the AP never made. */
static void test_reg_absent_elements_store_no_envelope(void) {
    beacon_clear();
    uint8_t ies[128];
    int off = reg_base_ies(ies, "bare", 6);
    reg_record_ies(BSSID_A, ies, off);

    const reg_ie_t *r = reg_of(BSSID_A);
    ASSERT(r != NULL);
    ASSERT_EQ((int)r->country_present, 0);
    ASSERT_STR(r->country, "");
    ASSERT_EQ((int)r->env, REG_ENV_ABSENT);
    ASSERT_EQ((int)r->triplet_count, 0);
    ASSERT_EQ((int)r->power_constraint_present, 0);
    ASSERT_EQ((int)r->tpc_present, 0);
    ASSERT_EQ(r->malformed_country, 0);
    ASSERT_EQ(r->malformed_power_constraint, 0);
    ASSERT_EQ(r->malformed_tpc, 0);
}

/* A Country String is three octets or it is not a Country element
 * (S9.4.2.8). Two octets must leave the stored envelope empty while
 * still recording that something arrived malformed. */
static void test_reg_unparseable_country_stores_nothing_but_counts(void) {
    beacon_clear();
    uint8_t ies[128];
    int off = reg_base_ies(ies, "lab1", 36);
    off = ie_put(ies, off, 7, (const uint8_t *)"US", 2);
    reg_record_ies(BSSID_A, ies, off);

    const reg_ie_t *r = reg_of(BSSID_A);
    ASSERT(r != NULL);
    ASSERT_EQ((int)r->country_present, 0);
    ASSERT_STR(r->country, "");
    ASSERT_EQ((int)r->env, REG_ENV_ABSENT);
    ASSERT_EQ(r->malformed_country, 1);
}

/* On a hopping radio the beacon that carried the Country element is
 * missed far more often than the AP retracts it, so an omitted element
 * leaves the stored one standing. The alternative - assigning the
 * whole struct every frame - would replace a real "NL, -10 dBm" with
 * an all-zero envelope the next time the radio caught a bare beacon. */
static void test_reg_omitted_element_does_not_retract_the_stored_one(void) {
    beacon_clear();
    const uint8_t trip[3] = { 36, 8, 23 };
    uint8_t ies[128];
    int off = reg_base_ies(ies, "lab1", 36);
    off = reg_country_ie(ies, off, "NL", 'I', trip, 3);
    const uint8_t tpc[2] = { 0xf6, 0x00 };
    off = ie_put(ies, off, 35, tpc, 2);
    reg_record_ies(BSSID_A, ies, off);

    off = reg_base_ies(ies, "lab1", 36);     /* bare beacon */
    reg_record_ies(BSSID_A, ies, off);

    const reg_ie_t *r = reg_of(BSSID_A);
    ASSERT(r != NULL);
    ASSERT_EQ((int)r->country_present, 1);
    ASSERT_STR(r->country, "NL");
    ASSERT_EQ((int)r->tpc_present, 1);
    ASSERT_EQ((int)r->tpc_tx_power_dbm, -10);
}

/* beacon_record(rsn == NULL) is the no-IE-information path. It must
 * leave the envelope alone rather than clear it. */
static void test_reg_envelope_survives_a_bare_rerecord(void) {
    beacon_clear();
    const uint8_t trip[3] = { 36, 8, 23 };
    uint8_t ies[128];
    int off = reg_base_ies(ies, "lab1", 36);
    off = reg_country_ie(ies, off, "NL", 'I', trip, 3);
    reg_record_ies(BSSID_A, ies, off);

    beacon_record(BSSID_A, "lab1", -55, 36, "OPEN", 100, NULL);

    const reg_ie_t *r = reg_of(BSSID_A);
    ASSERT(r != NULL);
    ASSERT_STR(r->country, "NL");
}

/* Per-frame in the parse, per-BSSID in the table - the same relation
 * beacon_ap_t's fuzz_* counters have to beacon_rsn_t's. */
static void test_reg_malformed_counts_accumulate_across_frames(void) {
    beacon_clear();
    uint8_t ies[128];
    for (int i = 0; i < 3; i++) {
        int off = reg_base_ies(ies, "lab1", 36);
        off = ie_put(ies, off, 35, NULL, 0);   /* zero-length TPC Report */
        reg_record_ies(BSSID_A, ies, off);
    }
    const reg_ie_t *r = reg_of(BSSID_A);
    ASSERT(r != NULL);
    ASSERT_EQ(r->malformed_tpc, 3);
    ASSERT_EQ((int)r->tpc_present, 0);
}

/* A shorter Country element must not leave the tail of a longer
 * previous one readable: triplet_count shrinks, and what sits past it
 * is zero rather than the old channel plan. */
static void test_reg_shorter_country_leaves_no_triplet_tail(void) {
    beacon_clear();
    const uint8_t three[9] = { 1, 11, 30,  36, 8, 23,  100, 11, 27 };
    uint8_t ies[128];
    int off = reg_base_ies(ies, "lab1", 36);
    off = reg_country_ie(ies, off, "US", ' ', three, 9);
    reg_record_ies(BSSID_A, ies, off);
    ASSERT_EQ((int)reg_of(BSSID_A)->triplet_count, 3);

    const uint8_t one[3] = { 1, 11, 30 };
    off = reg_base_ies(ies, "lab1", 36);
    off = reg_country_ie(ies, off, "US", ' ', one, 3);
    reg_record_ies(BSSID_A, ies, off);

    const reg_ie_t *r = reg_of(BSSID_A);
    ASSERT_EQ((int)r->triplet_count, 1);
    ASSERT_EQ((int)r->triplets[1].first_channel, 0);
    ASSERT_EQ((int)r->triplets[1].num_channels, 0);
    ASSERT_EQ((int)r->triplets[2].first_channel, 0);
}

/* The AP table is bounded and evicts its stalest entry. A BSSID that
 * lands in a reused slot must start with no regulatory claim, not the
 * evicted AP's - which is what the whole-struct memset on insert is
 * for, and what a named-member init would quietly break. */
static void test_reg_envelope_does_not_survive_slot_reuse(void) {
    beacon_clear();
    const uint8_t trip[3] = { 36, 8, 23 };
    uint8_t ies[128];
    int off = reg_base_ies(ies, "first", 36);
    off = reg_country_ie(ies, off, "NL", 'I', trip, 3);
    reg_record_ies(BSSID_A, ies, off);            /* oldest entry */

    for (int i = 1; i < MAX_BEACON_APS; i++) {
        uint8_t b[6] = { 0x02, 0x00, 0x00, 0x00,
                         (uint8_t)(i >> 8), (uint8_t)i };
        off = reg_base_ies(ies, "filler", 6);
        reg_record_ies(b, ies, off);
    }
    /* One past full: BSSID_A's slot is the stalest and is recycled. */
    const uint8_t late[6] = { 0x02, 0xff, 0xff, 0xff, 0xff, 0xff };
    off = reg_base_ies(ies, "late", 6);
    reg_record_ies(late, ies, off);

    ASSERT(reg_of(BSSID_A) == NULL);
    const reg_ie_t *r = reg_of(late);
    ASSERT(r != NULL);
    ASSERT_EQ((int)r->country_present, 0);
    ASSERT_STR(r->country, "");
    ASSERT_EQ((int)r->triplet_count, 0);
}

/* ── BSSIDs the table has forgotten (#188) ─────────────────────
 *
 * The table rebuilds an entry it dropped, for age (BEACON_AGE_SECS) or
 * for room, under a new first_seen. It keeps a memory of what it has
 * dropped, keyed on BSSID and SSID, and stamps beacon_ap_t.arrival so
 * the twin scorer can tell a return from an arrival. Driven through
 * beacon_record() / beacon_snapshot() on stubbed clocks; no frames are
 * needed, the table is the unit. */
static time_t   g_rc_wall;
static uint64_t g_rc_mono;
static time_t   rc_wall(void) { return g_rc_wall; }
static uint64_t rc_mono(void) { return g_rc_mono; }

static const beacon_ap_t *snap_find(const sloth_state_t *s,
                                    const uint8_t bssid[6]) {
    for (int i = 0; i < s->beacon_count; i++)
        if (memcmp(s->beacon_aps[i].bssid, bssid, 6) == 0)
            return &s->beacon_aps[i];
    return NULL;
}

static void rc_start(void) {
    beacon_clear();
    sloth_clock_test_set(rc_mono, rc_wall);
    g_rc_wall = 1700000000;
    g_rc_mono = 5000000;
}

static void rc_hear(const uint8_t bssid[6], const char *ssid) {
    beacon_record(bssid, ssid, -60, 6, "WPA2", 100, NULL);
}

/* Everything in the table falls silent for longer than the table keeps
 * it, and a snapshot drops it. */
static void rc_age_out(sloth_state_t *s) {
    g_rc_wall += BEACON_AGE_SECS + 1;
    g_rc_mono += (uint64_t)(BEACON_AGE_SECS + 1) * 1000u;
    memset(s, 0, sizeof(*s));
    beacon_snapshot(s);
}

/* The stamp on `bssid` in a fresh snapshot, -1 when it is not there. */
static int rc_arrival(sloth_state_t *s, const uint8_t bssid[6]) {
    memset(s, 0, sizeof(*s));
    beacon_snapshot(s);
    const beacon_ap_t *ap = snap_find(s, bssid);
    return ap ? (int)ap->arrival : -1;
}

/* An AP that drops out and comes back is a return; one never heard is
 * an arrival; and the memory is of a name on an address, so an address
 * heard under another name is no alibi for the name it carries now.
 *
 * Mutations (2026-11-11), each red here:
 *   - recall_note_dropped() removed from the age-out in
 *     beacon_snapshot(): every RETURN row read NEW;
 *   - the SSID left out of the match in recall_find(): the "another
 *     name" row and the "fresh" row read RETURN;
 *   - the stamp removed from the rename in beacon_record_ev(): the row
 *     where a live entry takes its remembered name read NEW, and the
 *     one where it then takes a fresh name read RETURN;
 *   - the stamp removed from beacon_reveal_hidden_ssid(): the revealed
 *     row read NEW;
 *   - the `!ap->ssid[0]` return dropped from recall_note_dropped(), so
 *     a hidden entry is remembered under the empty name: the "dropped
 *     while hidden" insert read RETURN;
 *   - the insert left unstamped: the first RETURN row read NEW;
 *   - the memory left standing by beacon_clear(): the last row. */
static void test_recall_a_dropped_bssid_is_a_return(void) {
    static sloth_state_t s;
    const uint8_t x[6] = { 0x80, 0xd0, 0x4a, 0x10, 0x20, 0x30 };
    const uint8_t y[6] = { 0x02, 0x9a, 0x3c, 0x71, 0x5e, 0x08 };
    const uint8_t z[6] = { 0x3c, 0x52, 0xa1, 0x01, 0x02, 0x03 };
    const uint8_t h[6] = { 0x3c, 0x52, 0xa1, 0x01, 0x02, 0x04 };

    rc_start();
    rc_hear(x, "home");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);
    time_t first = snap_find(&s, x)->first_seen;

    rc_age_out(&s);
    ASSERT_EQ(s.beacon_count, 0);
    rc_hear(x, "home");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_RETURN);
    /* first_seen is the rebuilt entry's own: the rules that read it as
     * "watched since" are not told a longer story than the entry has. */
    ASSERT_EQ((long long)snap_find(&s, x)->first_seen,
              (long long)first + BEACON_AGE_SECS + 1);
    /* A second BSSID never heard, beside it. */
    rc_hear(y, "home");
    ASSERT_EQ(rc_arrival(&s, y), BEACON_ARRIVAL_NEW);

    /* Back again under another name: not the network that left. */
    rc_age_out(&s);
    rc_hear(x, "elsewhere");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);
    /* The live entry then takes the name it was dropped under, and
     * after that one it has never had. */
    rc_hear(x, "home");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_RETURN);
    rc_hear(x, "fresh");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);

    /* A hidden AP has no name to ask about until it is revealed. */
    rc_hear(z, "");
    beacon_reveal_hidden_ssid(z, "corp");
    ASSERT_EQ(rc_arrival(&s, z), BEACON_ARRIVAL_NEW);
    rc_age_out(&s);
    rc_hear(z, "");
    beacon_reveal_hidden_ssid(z, "corp");
    ASSERT_EQ(rc_arrival(&s, z), BEACON_ARRIVAL_RETURN);

    /* One dropped while still hidden left nothing to remember. */
    rc_hear(h, "");
    rc_age_out(&s);
    rc_hear(h, "");
    ASSERT_EQ(rc_arrival(&s, h), BEACON_ARRIVAL_NEW);
    beacon_reveal_hidden_ssid(h, "lab");
    ASSERT_EQ(rc_arrival(&s, h), BEACON_ARRIVAL_NEW);

    /* Clearing the table clears what it remembers. */
    rc_age_out(&s);
    beacon_clear();
    rc_hear(z, "corp");
    ASSERT_EQ(rc_arrival(&s, z), BEACON_ARRIVAL_NEW);

    sloth_clock_test_set(NULL, NULL);
    beacon_clear();
}

/* A full table drops the entry heard longest ago to admit a new one,
 * and that AP is back on the next hop pass. It is remembered like one
 * dropped for age, so its re-insert is a return, and the BSSID that
 * took its slot, never heard before, is still an arrival. (Until the
 * memory existed a full table refused every insert for the wait after
 * an eviction, the genuine arrival with the re-insert.)
 *
 * Mutation (2026-11-11): recall_note_dropped() removed from the
 * eviction in beacon_record_ev(); the re-admitted row read NEW. */
static void test_recall_a_full_table_eviction_is_a_return(void) {
    static sloth_state_t s;
    const uint8_t first[6]   = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const uint8_t evictor[6] = { 0x02, 0xee, 0x00, 0x00, 0x00, 0x01 };
    uint8_t b[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };

    rc_start();
    for (int i = 0; i < MAX_BEACON_APS; i++) {
        b[4] = (uint8_t)(i >> 8); b[5] = (uint8_t)i;
        rc_hear(b, "filler");
        g_rc_wall += 1;             /* so the first is the stalest */
        g_rc_mono += 1000;
    }
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    ASSERT_EQ(s.beacon_count, MAX_BEACON_APS);

    rc_hear(evictor, "late");                   /* one past full */
    ASSERT_EQ(rc_arrival(&s, evictor), BEACON_ARRIVAL_NEW);
    ASSERT_EQ(rc_arrival(&s, first), -1);       /* it lost its slot */

    g_rc_wall += 5;
    g_rc_mono += 5000;
    rc_hear(first, "filler");                   /* the next hop pass */
    ASSERT_EQ(rc_arrival(&s, first), BEACON_ARRIVAL_RETURN);

    sloth_clock_test_set(NULL, NULL);
    beacon_clear();
}

/* The memory is of the name, not of a digest of it. The transmitter
 * chooses its SSID, and a second name with the same 32-bit FNV-1a as
 * the one it means to copy is seconds of arithmetic: beaconed once and
 * left to age out, it made the copied name a "return" five minutes
 * later, which is the alibi the name is in the key to refuse. The two
 * names below have the same FNV-1a 32 (0xcbee4f7f).
 *
 * Seen red (2026-11-11) with the memory keyed on recall_fnv(ssid):
 * the second row read RETURN. */
static void test_recall_is_of_the_name_not_its_hash(void) {
    static sloth_state_t s;
    const uint8_t x[6] = { 0x02, 0x9a, 0x3c, 0x71, 0x5e, 0x09 };

    rc_start();
    rc_hear(x, "net-948199");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);
    rc_age_out(&s);
    rc_hear(x, "net-1123634");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);
    /* And the name it did carry is still a return. */
    rc_age_out(&s);
    rc_hear(x, "net-948199");
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_RETURN);

    sloth_clock_test_set(NULL, NULL);
    beacon_clear();
}

/* The memory is a ring of BEACON_RECALL_MAX (4096). While it has lost
 * nothing, "not found" is "never heard". Once it has overwritten a
 * live memory it can no longer say that, and an entry it does not know
 * is UNSURE, which the scorer does not count, until it again reaches
 * back BEACON_RECALL_TRUST_S (a day). Literals for both, for the reason
 * the twin tests give: a test written in the constant follows it.
 *
 * The first two BSSIDs are dropped one at a time so the two oldest
 * memories are known; the other 4094 go sixteen tables' worth at a go.
 *
 * Mutations (2026-11-11), each red here:
 *   - BEACON_RECALL_MAX 4095: the oldest memory was already gone at
 *     "exactly full" (UNSURE, and the never-heard one beside it);
 *     4097: f1 was still remembered after the overflow (RETURN);
 *   - `g_recall_lost = 1` removed, and separately the `g_recall_lost &&`
 *     test: every UNSURE row read NEW;
 *   - `g_recall_reach_ms = r->dropped_ms` removed: every UNSURE row
 *     read NEW (the reach stayed at the clock's zero, a day and more
 *     back);
 *   - the trust comparison made `<=`: the row at exactly a day read
 *     UNSURE; BEACON_RECALL_TRUST_S 86399: the row one millisecond
 *     short read NEW; 86401: the row at a day read UNSURE;
 *   - the reset of g_recall_lost in beacon_clear(): the last row;
 *   - the older memory of a pair left standing when the pair is
 *     dropped again (`old->used = 0` removed): the flapping AP's block,
 *     where the never-heard BSSID read UNSURE. */
static void test_recall_overflow_fails_quiet(void) {
    static sloth_state_t s;
    const uint8_t f0[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const uint8_t f1[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const uint8_t f2[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x02 };
    const uint8_t u1[6] = { 0x0a, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const uint8_t u2[6] = { 0x0a, 0x00, 0x00, 0x00, 0x00, 0x02 };
    const uint8_t u3[6] = { 0x0a, 0x00, 0x00, 0x00, 0x00, 0x03 };
    const uint8_t u4[6] = { 0x0a, 0x00, 0x00, 0x00, 0x00, 0x04 };
    uint8_t b[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00 };

    /* One AP at the edge of range, in and out 4097 times, is one
     * memory, not 4097: it costs the others nothing. */
    rc_start();
    for (int i = 0; i < 4097; i++) {
        rc_hear(f0, "net");
        /* Aged by the wall clock; a millisecond apart on the monotonic
         * one, so every memory is well inside the day the ring is
         * trusted over and a lost one would show. */
        g_rc_wall += BEACON_AGE_SECS + 1;
        g_rc_mono += 1;
        memset(&s, 0, sizeof(s));
        beacon_snapshot(&s);
    }
    rc_hear(u1, "net");
    ASSERT_EQ(rc_arrival(&s, u1), BEACON_ARRIVAL_NEW);
    rc_hear(f0, "net");
    ASSERT_EQ(rc_arrival(&s, f0), BEACON_ARRIVAL_RETURN);

    rc_start();
    rc_hear(f0, "net");
    rc_age_out(&s);
    rc_hear(f1, "net");
    rc_age_out(&s);
    uint64_t f1_dropped = g_rc_mono;
    for (int i = 2; i < 4096; ) {
        for (int k = 0; k < MAX_BEACON_APS && i < 4096; k++, i++) {
            b[4] = (uint8_t)(i >> 8); b[5] = (uint8_t)i;
            rc_hear(b, "net");
        }
        rc_age_out(&s);
    }

    /* Exactly full, nothing lost: the oldest memory still answers, and
     * a BSSID it has never held is an arrival. */
    rc_hear(f0, "net");
    ASSERT_EQ(rc_arrival(&s, f0), BEACON_ARRIVAL_RETURN);
    rc_hear(u1, "net");
    ASSERT_EQ(rc_arrival(&s, u1), BEACON_ARRIVAL_NEW);

    /* Those two drop out: 4097 distinct memories now, one too many,
     * and the one overwritten is f1's. */
    rc_age_out(&s);
    rc_hear(f1, "net");
    ASSERT_EQ(rc_arrival(&s, f1), BEACON_ARRIVAL_UNSURE);
    rc_hear(f2, "net");                         /* still held */
    ASSERT_EQ(rc_arrival(&s, f2), BEACON_ARRIVAL_RETURN);
    rc_hear(u2, "net");                         /* never heard: cannot say */
    ASSERT_EQ(rc_arrival(&s, u2), BEACON_ARRIVAL_UNSURE);

    /* The memory reaches back to when f1 was dropped. A day after
     * that, what it does not know has been gone a day or was never
     * here, and counts as new again. */
    g_rc_mono = f1_dropped + 86400ull * 1000u - 1u;
    rc_hear(u3, "net");
    ASSERT_EQ(rc_arrival(&s, u3), BEACON_ARRIVAL_UNSURE);
    g_rc_mono = f1_dropped + 86400ull * 1000u;
    rc_hear(u4, "net");
    ASSERT_EQ(rc_arrival(&s, u4), BEACON_ARRIVAL_NEW);

    /* A cleared table has lost nothing. */
    g_rc_mono = f1_dropped + 1000u;
    beacon_clear();
    rc_hear(u1, "net");
    ASSERT_EQ(rc_arrival(&s, u1), BEACON_ARRIVAL_NEW);

    sloth_clock_test_set(NULL, NULL);
    beacon_clear();
}

/* The memory's state for sensor health (beacon_recall_stat()): slots in
 * use of 4096, whether it has overflowed, how far back it reaches and
 * whether the late-arrival signal is quiet because of it, and for how
 * long. Literals, as above. f0 is dropped first, so it is the memory
 * the 4097th overwrites, and the reach is measured from its drop.
 *
 * Mutations (2026-11-11), each red here:
 *   - `out->overflowed = g_recall_lost` made 0: the overflowed rows;
 *   - the quiet test made `back <= trust`: the row at exactly a day;
 *   - quiet_s rounded down (`+ 999u` removed): the one-millisecond-short
 *     row read 0 s left while still quiet. */
static void test_recall_stat_reports_the_overflow(void) {
    static sloth_state_t s;
    beacon_recall_stat_t st;
    const uint8_t f0[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t b[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00 };

    rc_start();
    beacon_recall_stat(&st, g_rc_mono);
    ASSERT_EQ(st.slots, 0);
    ASSERT_EQ(st.max, 4096);
    ASSERT_EQ(st.overflowed, 0);
    ASSERT_EQ(st.reach_s, -1);
    ASSERT_EQ(st.quiet, 0);
    ASSERT_EQ(st.quiet_s, 0);

    rc_hear(f0, "net");
    rc_age_out(&s);
    uint64_t f0_dropped = g_rc_mono;
    for (int i = 1; i < 4096; ) {
        for (int k = 0; k < MAX_BEACON_APS && i < 4096; k++, i++) {
            b[4] = (uint8_t)(i >> 8); b[5] = (uint8_t)i;
            rc_hear(b, "net");
        }
        rc_age_out(&s);
    }
    beacon_recall_stat(&st, g_rc_mono);
    ASSERT_EQ(st.slots, 4096);              /* exactly full, nothing lost */
    ASSERT_EQ(st.overflowed, 0);
    ASSERT_EQ(st.quiet, 0);

    b[4] = 0x10; b[5] = 0x00;
    rc_hear(b, "net");
    rc_age_out(&s);                         /* the 4097th: f0's is overwritten */
    beacon_recall_stat(&st, g_rc_mono);
    ASSERT_EQ(st.slots, 4096);
    ASSERT_EQ(st.overflowed, 1);
    ASSERT_EQ(st.reach_s, (long long)((g_rc_mono - f0_dropped) / 1000u));
    ASSERT_EQ(st.quiet, 1);
    ASSERT_EQ(st.quiet_s, 86400 - (long long)((g_rc_mono - f0_dropped) / 1000u));

    /* One millisecond short of a day after f0's drop: still quiet, one
     * second left (rounded up); at the day: on again, still overflowed. */
    beacon_recall_stat(&st, f0_dropped + 86400ull * 1000u - 1u);
    ASSERT_EQ(st.quiet, 1);
    ASSERT_EQ(st.quiet_s, 1);
    beacon_recall_stat(&st, f0_dropped + 86400ull * 1000u);
    ASSERT_EQ(st.quiet, 0);
    ASSERT_EQ(st.quiet_s, 0);
    ASSERT_EQ(st.overflowed, 1);
    ASSERT_EQ(st.reach_s, 86400);

    beacon_clear();
    beacon_recall_stat(&st, g_rc_mono);
    ASSERT_EQ(st.slots, 0);
    ASSERT_EQ(st.overflowed, 0);
    ASSERT_EQ(st.reach_s, -1);
    sloth_clock_test_set(NULL, NULL);
}

/* The same state on the sys_status record, and its overflow written at
 * once rather than at the next minute's batch. Seen red (one batch, not
 * two) with the two recall bands dropped from sys_status_poll()'s
 * early-batch comparison. */
static void test_recall_stat_on_sys_status(void) {
    static sloth_state_t s;
    uint8_t b[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00 };
    char path[TEST_TMP_MAX] = "";
    int fd = mkstemp(test_tmp_tpl(path, sizeof(path), "sloth_recall_XXXXXX"));
    if (fd >= 0) close(fd);
    jsonl_close();
    unlink(path);
    ASSERT(jsonl_open(path));

    rc_start();
    fake_net_reset();
    sys_status_reset();
    memset(&s, 0, sizeof(s));
    uint64_t first_dropped = 0;
    for (int i = 0; i < 4096; ) {
        for (int k = 0; k < MAX_BEACON_APS && i < 4096; k++, i++) {
            b[4] = (uint8_t)(i >> 8); b[5] = (uint8_t)i;
            rc_hear(b, "net");
        }
        rc_age_out(&s);
        if (!first_dropped) first_dropped = g_rc_mono;
    }
    sys_status_poll(&s, g_rc_wall, g_rc_mono);
    sys_status_emit(&s);
    ASSERT_EQ(sys_status_get()->seq, 1u);

    /* Ten seconds on, one more memory: an overflow, and a batch now. */
    b[4] = 0x10; b[5] = 0x00;
    rc_hear(b, "net");
    g_rc_wall += BEACON_AGE_SECS + 1;
    g_rc_mono += 10000;
    memset(&s, 0, sizeof(s));
    beacon_snapshot(&s);
    sys_status_poll(&s, g_rc_wall, g_rc_mono);
    sys_status_emit(&s);
    ASSERT_EQ(sys_status_get()->seq, 2u);

    jsonl_close();
    static char buf[65536];
    FILE *fp = fopen(path, "r");
    size_t n = fp ? fread(buf, 1, sizeof(buf) - 1, fp) : 0;
    buf[n] = '\0';
    if (fp) fclose(fp);
    unlink(path);
    ASSERT(strstr(buf, "\"receivers\":0,\"beacon_recall_slots\":4096,\"beacon_recall_max\":4096,"
                       "\"beacon_recall_overflowed\":0,\"beacon_recall_quiet\":0}") != NULL);
    long long reach = (long long)((g_rc_mono - first_dropped) / 1000u);
    char want[200];
    snprintf(want, sizeof(want), "\"beacon_recall_slots\":4096,\"beacon_recall_max\":4096,"
             "\"beacon_recall_overflowed\":1,\"beacon_recall_reach_s\":%lld,"
             "\"beacon_recall_quiet\":1,\"beacon_recall_quiet_s\":%lld}", reach, 86400 - reach);
    ASSERT(strstr(buf, want) != NULL);

    sys_status_reset();
    fake_net_reset();
    sloth_clock_test_set(NULL, NULL);
    beacon_clear();
}

/* ── Two ways round the memory (#194) ──────────────────────────
 *
 * Announce ahead: one beacon under the name to be copied, sent as some
 * other radio (another band, another security, no or other vendor
 * IEs), then silence, made the real start a return. A memory keeps the
 * radio as well as the name, and a return is a return only as the
 * same radio. */
static void rc_hear_as(const uint8_t bssid[6], const char *ssid, int ch,
                       const char *enc, uint32_t vhash) {
    static beacon_rsn_t rsn;
    memset(&rsn, 0, sizeof(rsn));
    rsn.fp.vendor_ies_hash = vhash;
    beacon_record(bssid, ssid, -60, ch, enc, 100, &rsn);
}

/* Mutations (2026-11-12), each red here:
 *   - the band test removed from recall_arrival(): the 5 GHz row read
 *     RETURN; made to ignore an unknown band in the memory as well
 *     (`r->band != WIFI_BAND_UNKNOWN &&`): the channel-0 announcement
 *     row read RETURN;
 *   - the enc test removed: the WPA3 row read RETURN;
 *   - the vendor-IE test removed: the other-IEs row and the
 *     no-IEs-announcement row read RETURN; made to ignore an unknown
 *     hash in the memory (`r->vendor_ies_hash &&`): the
 *     no-IEs-announcement row alone;
 *   - the rename stamp moved back above the vendor-IE merge in
 *     beacon_record_ev(): the renamed row read RETURN. */
static void test_recall_a_return_is_the_same_radio(void) {
    static sloth_state_t s;
    const uint8_t x[6] = { 0x02, 0x9a, 0x3c, 0x71, 0x5e, 0x10 };

    /* The same radio: a return, also on another channel of its band,
     * when this beacon carries no vendor IEs, and on channel 0. */
    rc_start();
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 11, "WPA2", 0xaaaa);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_RETURN);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 0, "WPA2", 0xaaaa);    /* band unknown */
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_RETURN);
    /* Heard on channel 6 again before it drops, so the memory keeps
     * 2.4 GHz; then back with no vendor IEs in its beacon. */
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_RETURN);

    /* Announced on 2.4 GHz, started on 5 GHz. */
    rc_start();
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 36, "WPA2", 0xaaaa);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);

    /* Announced under another security. */
    rc_start();
    rc_hear_as(x, "CorpWiFi", 6, "WPA3", 0xaaaa);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);

    /* Announced with other vendor IEs, and with none. */
    rc_start();
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xbbbb);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);
    rc_start();
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);

    /* Announced on channel 0, a band nobody can name. */
    rc_start();
    rc_hear_as(x, "CorpWiFi", 0, "WPA2", 0xaaaa);
    rc_age_out(&s);
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);

    /* A live entry that takes a remembered name is judged on the radio
     * this beacon shows, not the one its old name had. */
    rc_start();
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    rc_age_out(&s);
    rc_hear_as(x, "decoy", 6, "WPA2", 0xaaaa);
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xbbbb);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_NEW);
    rc_hear_as(x, "decoy2", 6, "WPA2", 0xaaaa);
    rc_hear_as(x, "CorpWiFi", 6, "WPA2", 0xaaaa);
    ASSERT_EQ(rc_arrival(&s, x), BEACON_ARRIVAL_RETURN);

    sloth_clock_test_set(NULL, NULL);
    beacon_clear();
}

/* `n` distinct BSSIDs in one wall-clock second: b[3] = tag, b[4..5] =
 * index. Over beacon.flood_thresh (40 in 10 s) once settled. */
static void rc_burst(uint8_t tag, int n) {
    uint8_t b[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00 };
    b[3] = tag;
    for (int i = 0; i < n; i++) {
        b[4] = (uint8_t)(i >> 8); b[5] = (uint8_t)i;
        rc_hear(b, "net");
    }
}
static int rc_burst_arrival(sloth_state_t *s, uint8_t tag, int i) {
    uint8_t b[6] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00 };
    b[3] = tag; b[4] = (uint8_t)(i >> 8); b[5] = (uint8_t)i;
    rc_hear(b, "net");
    return rc_arrival(s, b);
}

/* Beacon flood: about 4,400 beacons from random addresses overflowed
 * the ring and turned the late-arrival signal off for a day. An entry
 * first heard while the new-BSSID rate is at a flood is not
 * remembered; the first minute after the table was empty is exempt,
 * up to a table's worth of entries, since everything in range arrives
 * at once at sensor start. Literals: 40 is beacon.flood_thresh, 60 s
 * BEACON_RECALL_SETTLE_S, 256 MAX_BEACON_APS.
 *
 * Mutations (2026-11-12), each red here:
 *   - the `ap->flood_born` return removed from recall_note_dropped():
 *     the flooded rows read RETURN, the memory overflowed and the
 *     never-heard row read UNSURE;
 *   - the settle removed (`settled` always 1): the sensor-start rows
 *     and the after-a-dead-zone row read NEW (and the three overflow
 *     tests above, which drop a table's worth at a time);
 *   - the table's-worth cap removed (`g_listen_new > MAX_BEACON_APS`):
 *     the 300th of the start burst read RETURN;
 *   - the restart on an empty table removed (`|| g_count == 1`): the
 *     after-a-dead-zone row read NEW (and the three overflow tests);
 *   - `>=` the threshold made `>`: the 40th of the flood read RETURN. */
static void test_recall_a_flood_is_not_remembered(void) {
    static sloth_state_t s;
    beacon_recall_stat_t st;
    const uint8_t home[6] = { 0x80, 0xd0, 0x4a, 0x10, 0x20, 0x31 };
    const uint8_t u1[6]   = { 0x0a, 0x00, 0x00, 0x00, 0x00, 0x11 };

    /* Sensor start in a dense street: 300 in one second. The first
     * table's worth is remembered; past it, a burst is a flood. */
    rc_start();
    rc_burst(1, 300);
    rc_age_out(&s);
    ASSERT_EQ(rc_burst_arrival(&s, 1, 0), BEACON_ARRIVAL_RETURN);
    ASSERT_EQ(rc_burst_arrival(&s, 1, 255), BEACON_ARRIVAL_RETURN);
    ASSERT_EQ(rc_burst_arrival(&s, 1, 299), BEACON_ARRIVAL_NEW);

    /* Settled: one AP heard for a minute and more, then a flood. The
     * 39 before the rate reaches 40 are remembered; from the 40th on,
     * nothing. */
    rc_start();
    rc_hear(home, "home");
    for (int k = 0; k < 7; k++) {
        g_rc_wall += 10; g_rc_mono += 10000;
        rc_hear(home, "home");
    }
    rc_burst(2, 50);
    rc_age_out(&s);
    ASSERT_EQ(rc_burst_arrival(&s, 2, 38), BEACON_ARRIVAL_RETURN);
    ASSERT_EQ(rc_burst_arrival(&s, 2, 39), BEACON_ARRIVAL_NEW);
    ASSERT_EQ(rc_burst_arrival(&s, 2, 49), BEACON_ARRIVAL_NEW);
    /* The AP that was there before is still a return. */
    rc_hear(home, "home");
    ASSERT_EQ(rc_arrival(&s, home), BEACON_ARRIVAL_RETURN);

    /* The issue's flood: 4,400 random addresses, the table full and
     * churning, the AP heard throughout. The memory does not fill, and
     * a BSSID never heard is still an arrival. */
    rc_start();
    rc_hear(home, "home");
    g_rc_wall += 61; g_rc_mono += 61000;
    for (int r = 0; r < 44; r++) {
        rc_burst((uint8_t)(0x40 + r), 100);
        rc_hear(home, "home");
        g_rc_wall += 1; g_rc_mono += 1000;
    }
    beacon_recall_stat(&st, g_rc_mono);
    ASSERT(st.slots < 256);
    ASSERT_EQ(st.overflowed, 0);
    rc_age_out(&s);
    rc_hear(u1, "net");
    ASSERT_EQ(rc_arrival(&s, u1), BEACON_ARRIVAL_NEW);
    ASSERT_EQ(rc_burst_arrival(&s, 0x50, 70), BEACON_ARRIVAL_NEW);
    rc_hear(home, "home");
    ASSERT_EQ(rc_arrival(&s, home), BEACON_ARRIVAL_RETURN);

    /* After a dead zone (the table empty) the street ahead is heard
     * at once: a sensor start again, not a flood. */
    rc_age_out(&s);
    ASSERT_EQ(s.beacon_count, 0);
    rc_burst(3, 100);
    rc_age_out(&s);
    ASSERT_EQ(rc_burst_arrival(&s, 3, 99), BEACON_ARRIVAL_RETURN);

    sloth_clock_test_set(NULL, NULL);
    beacon_clear();
}

/* #138: the SSID is stored through netstr_copy() at the one choke point,
 * dot11_ie_ssid_copy(). '\n' (which ncurses acts on — a row-spoofing
 * SSID) and DEL become '?'. Mutation-proved: restoring the memcpy in
 * dot11_ie_ssid_copy() reddens this and the probe / association /
 * RRM equivalents in test_capture_path.c and test_action_snoop.c. */
static void test_parse_ssid_control_octets_stored_as_marks(void) {
    uint8_t f[BEACON_HDR_LEN + 2 + 4];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00;        /* SSID tag */
    f[BEACON_HDR_LEN + 1] = 4;
    f[BEACON_HDR_LEN + 2] = 'x';
    f[BEACON_HDR_LEN + 3] = 0x0a;
    f[BEACON_HDR_LEN + 4] = 'y';
    f[BEACON_HDR_LEN + 5] = 0x7f;

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -60, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(ssid, "x?y?");
}

/* High octets are an SSID's own business (§9.4.2.2 does not require
 * UTF-8): they are stored as received, not marked. */
static void test_parse_ssid_high_octets_kept(void) {
    uint8_t f[BEACON_HDR_LEN + 2 + 3];
    fill_hdr(f, BSSID_A, 100, 0x0000);
    f[BEACON_HDR_LEN + 0] = 0x00;
    f[BEACON_HDR_LEN + 1] = 3;
    f[BEACON_HDR_LEN + 2] = 0xff;
    f[BEACON_HDR_LEN + 3] = 'N';
    f[BEACON_HDR_LEN + 4] = 0xe9;

    char ssid[33]; uint8_t bssid[6]; int ch; char enc[10]; uint16_t bms;
    ASSERT_EQ(beacon_parse(f, (int)sizeof(f), -60, ssid, bssid, &ch, enc, &bms, NULL), 1);
    ASSERT_STR(ssid, "\xff" "N\xe9");
}

void run_beacon_snoop_tests(void) {
    TEST_SUITE("beacon: shared IE walker (B3b)");
    RUN_TEST(test_ies_direct_ssid_and_channel);
    RUN_TEST(test_ies_direct_hidden_ssid_stays_empty);
    RUN_TEST(test_ies_direct_privacy_bit_is_wep);
    RUN_TEST(test_ies_direct_rsn_depth);
    RUN_TEST(test_ies_direct_mfp_required);
    RUN_TEST(test_ies_direct_mfp_off);
    RUN_TEST(test_ies_direct_qbss);
    RUN_TEST(test_ies_direct_zeroes_output_on_entry);
    RUN_TEST(test_ies_direct_overrun_is_counted);
    RUN_TEST(test_ies_direct_empty_blob_is_safe);
    RUN_TEST(test_ies_direct_null_rsn_is_safe);

    TEST_SUITE("beacon_snoop");
    RUN_TEST(test_parse_rejects_non_beacon);
    RUN_TEST(test_parse_rejects_too_short);
    RUN_TEST(test_parse_ssid);
    RUN_TEST(test_parse_survives_the_htc_bit);
    RUN_TEST(test_parse_hidden_ssid);
    RUN_TEST(test_parse_channel_ds_param);
    RUN_TEST(test_parse_beacon_interval);
    RUN_TEST(test_parse_enc_open);
    RUN_TEST(test_parse_enc_wep);
    RUN_TEST(test_parse_enc_wpa2);
    RUN_TEST(test_parse_enc_wpa3);
    RUN_TEST(test_parse_qbss_load);
    RUN_TEST(test_parse_qbss_absent);
    RUN_TEST(test_parse_rsn_inventory_wpa2_psk_ccmp);
    RUN_TEST(test_akm_bits_single_psk);
    RUN_TEST(test_akm_bits_sae_is_not_ft_sae);
    RUN_TEST(test_akm_bits_transition_mode_psk_and_sae);
    RUN_TEST(test_akm_bits_survive_past_display_cap);
    RUN_TEST(test_akm_bits_sae_ext_key);
    RUN_TEST(test_pairwise_bits_tkip_alongside_ccmp);
    RUN_TEST(test_suite_bits_zero_when_no_rsn);
    RUN_TEST(test_parse_rsn_inventory_wpa3_sae_mfp_required);
    RUN_TEST(test_parse_vendor_ie_apple);
    RUN_TEST(test_parse_vendor_ie_wps);
    RUN_TEST(test_parse_vendor_ie_mikrotik);
    RUN_TEST(test_parse_vendor_ie_unknown_oui_leaves_empty);
    RUN_TEST(test_parse_vendor_first_match_wins);
    RUN_TEST(test_record_persists_vendor_and_wps);
    RUN_TEST(test_parse_enc_wpa);
    RUN_TEST(test_parse_truncated_ie);
    RUN_TEST(test_record_new_entry);
    RUN_TEST(test_record_update_existing);
    /* #232 — `enc` is upgrade-only within a record. */
    RUN_TEST(test_record_enc_upgrades_from_a_privacy_only_guess);
    RUN_TEST(test_record_enc_never_downgrades);
    RUN_TEST(test_enc_rank_order_is_pinned);
    RUN_TEST(test_record_truncated_rsn_keeps_the_fuzz_count_with_the_wep_guess);
    RUN_TEST(test_find_ssid_hit_and_miss);
    RUN_TEST(test_record_distinct_bssids);
    RUN_TEST(test_record_rejects_null_bssid);
    RUN_TEST(test_record_rejects_group_bit_bssid);
    RUN_TEST(test_record_valid_bssid_after_rejected_one);
    RUN_TEST(test_snapshot_sorts_by_signal);
    RUN_TEST(test_clear_empties_table);
    RUN_TEST(test_snapshot_clamps_sel);
    RUN_TEST(test_view_draw_empty);
    RUN_TEST(test_view_draw_populated);
    RUN_TEST(test_view_draw_hidden_ssid);
    RUN_TEST(test_view_key_nav);
    RUN_TEST(test_view_key_clear);
    RUN_TEST(test_view_key_detail_toggle);
    RUN_TEST(test_parse_neighbor_report_single);
    RUN_TEST(test_parse_neighbor_report_multiple_dedup);
    RUN_TEST(test_parse_reduced_neighbor_report_single_tbtt);
    RUN_TEST(test_parse_reduced_neighbor_report_two_tbtt);
    RUN_TEST(test_parse_rnr_and_tag52_merge);
    RUN_TEST(test_parse_wps_state_configured_locked);
    RUN_TEST(test_parse_wps_state_notconfigured_unlocked);
    RUN_TEST(test_parse_wps_vendor_strings);
    RUN_TEST(test_parse_wps_vendor_strings_absent);
    RUN_TEST(test_parse_wps_vendor_string_truncates_oversized);
    RUN_TEST(test_record_persists_wps_vendor_strings);
    RUN_TEST(test_record_wps_vendor_strings_preserved_on_bare_rerecord);
    RUN_TEST(test_parse_wps_vendor_string_strips_control_bytes);
    RUN_TEST(test_parse_wps_vendor_string_strips_del);
    RUN_TEST(test_parse_wps_vendor_string_strips_high_bytes);
    RUN_TEST(test_parse_wps_vendor_string_all_nonprintable_reads_absent);
    RUN_TEST(test_parse_wps_vendor_string_clamp_composes_with_filter);
    RUN_TEST(test_record_wps_vendor_strings_survive_a_junk_beacon);
    RUN_TEST(test_parse_wps_config_methods_and_pwd_id);
    RUN_TEST(test_parse_wps_config_methods_and_pwd_id_absent);
    RUN_TEST(test_parse_wps_pwd_id_short_length_ignored);
    RUN_TEST(test_record_wps_device_pwd_id_live_not_sticky);
    RUN_TEST(test_record_tracks_ssid_history);
    RUN_TEST(test_record_ssid_history_fingerprints);
    RUN_TEST(test_record_persists_neighbors);
    RUN_TEST(test_parse_fp_ht_flag);
    RUN_TEST(test_parse_fp_vht_flag);
    RUN_TEST(test_parse_fp_he_flag);
    RUN_TEST(test_parse_fp_wps_uuid_zero);
    RUN_TEST(test_parse_fp_wps_uuid_nonzero_clears);
    RUN_TEST(test_parse_fp_vendor_hash_excludes_microsoft);
    RUN_TEST(test_parse_fp_vendor_hash_includes_non_ms);
    RUN_TEST(test_parse_fp_vendor_hash_stable);
    RUN_TEST(test_parse_fp_vendor_hash_distinguishes);
    RUN_TEST(test_record_sets_hak5_flag_for_pineapple_oui);
    RUN_TEST(test_record_sets_espressif_flag_for_esp32_oui);
    RUN_TEST(test_record_no_attacker_flag_for_clean_oui);
    RUN_TEST(test_parse_oversize_ssid_counted);
    RUN_TEST(test_parse_ie_overrun_counted);
    RUN_TEST(test_parse_truncated_rsn_counted);
    RUN_TEST(test_parse_wellformed_no_fuzz_counts);
    TEST_SUITE("RSN AKM display label (#60)");
    RUN_TEST(test_akm_label_single_families);
    RUN_TEST(test_akm_label_collapses_roaming_variants);
    RUN_TEST(test_akm_label_transition_mode_shows_both);
    RUN_TEST(test_akm_label_open_and_unknown);
    RUN_TEST(test_akm_label_never_overruns);
    TEST_SUITE("WPA1 / OWE-transition IE detection (#62)");
    RUN_TEST(test_ies_wpa1_alongside_rsn_flagged);
    RUN_TEST(test_ies_no_wpa1_when_absent);
    RUN_TEST(test_ies_owe_transition_element_flagged);
    RUN_TEST(test_ies_other_wfa_vendor_types_are_not_owe);
    RUN_TEST(test_ies_transition_mode_bitmap_has_both_lanes);
    TEST_SUITE("HT/VHT/HE/EHT operation IEs (#66)");
    RUN_TEST(test_ht_operation_20mhz);
    RUN_TEST(test_ht_operation_40mhz_needs_both);
    RUN_TEST(test_vht_operation_80mhz);
    RUN_TEST(test_vht_operation_160_vs_80p80);
    RUN_TEST(test_vht_width_zero_defers_to_ht);
    RUN_TEST(test_he_6ghz_supplies_the_primary_channel);
    RUN_TEST(test_he_optional_field_order_matters);
    RUN_TEST(test_he_operation_channel_beats_ds_param);
    RUN_TEST(test_ds_param_is_the_source_when_alone);
    TEST_SUITE("ap_band_label (#91)");
    RUN_TEST(test_band_label_6ghz_source_overrides_5ghz_numeric_range);
    RUN_TEST(test_band_label_same_number_without_6ghz_source_is_5ghz);
    RUN_TEST(test_band_label_149_collision_both_ways);
    RUN_TEST(test_band_label_24ghz_unaffected);
    RUN_TEST(test_band_label_6ghz_source_wins_above_177_too);
    RUN_TEST(test_band_label_unattributable_is_unknown);
    TEST_SUITE("HT/VHT/HE/EHT operation IEs (#66), cont'd");
    RUN_TEST(test_eht_operation_320mhz);
    RUN_TEST(test_no_operation_ie_leaves_width_unknown);
    RUN_TEST(test_truncated_operation_ies_are_safe);
    TEST_SUITE("PHY tier ladder");
    RUN_TEST(test_phy_tier_ladder);
    RUN_TEST(test_phy_tier_wifi7_from_each_eht_element);
    TEST_SUITE("IE-ordering fingerprint (#77)");
    RUN_TEST(test_ie_order_known_answer);
    RUN_TEST(test_ie_order_ignores_element_bodies);
    RUN_TEST(test_ie_order_swap_changes_hash);
    RUN_TEST(test_ie_order_extension_id_is_part_of_identity);
    RUN_TEST(test_ie_order_vendor_oui_type_is_part_of_identity);
    RUN_TEST(test_ie_order_skips_transient_elements);
    RUN_TEST(test_ie_order_zero_on_overrun);
    RUN_TEST(test_ie_order_zero_when_no_elements);
    RUN_TEST(test_record_ie_order_latest_nonzero_wins);
    RUN_TEST(test_record_ie_order_from_parsed_frame);

    TEST_SUITE("beacon: TBTT jitter (#77)");
    RUN_TEST(test_parse_tsf_little_endian);
    RUN_TEST(test_parse_tsf_zero_is_still_present);
    RUN_TEST(test_ies_path_reports_no_tsf);
    RUN_TEST(test_tbtt_first_beacon_is_baseline_only);
    RUN_TEST(test_tbtt_exact_multiple_is_a_zero_sample);
    RUN_TEST(test_tbtt_jitter_known_answer);
    RUN_TEST(test_tbtt_zero_interval_records_no_sample);
    RUN_TEST(test_tbtt_absent_tsf_records_no_sample);
    RUN_TEST(test_tbtt_backwards_tsf_rebases);
    RUN_TEST(test_tbtt_gap_at_age_cap_still_samples);
    RUN_TEST(test_tbtt_gap_past_age_cap_rebases);
    RUN_TEST(test_tbtt_same_tbtt_is_not_a_sample);
    RUN_TEST(test_tbtt_interval_change_rebases);
    RUN_TEST(test_tbtt_hostile_tsf_cannot_overflow);
    RUN_TEST(test_tbtt_accumulator_decays_at_cap);
    RUN_TEST(test_tbtt_is_per_bssid);
    RUN_TEST(test_tbtt_jitter_needs_two_samples);
    RUN_TEST(test_tbtt_end_to_end_from_parsed_frames);

    TEST_SUITE("beacon snoop: AP Setup Locked transitions (#82)");
    RUN_TEST(test_wps_lock_transitions_recorded);
    RUN_TEST(test_wps_lock_unknown_never_transitions);
    RUN_TEST(test_wps_lock_ring_bounds_and_lifetime_count);
    RUN_TEST(test_wps_lock_rings_are_per_bssid);
    RUN_TEST(test_wps_lock_history_pre_wrap);
    RUN_TEST(test_wps_lock_history_after_wrap_is_chronological);
    RUN_TEST(test_wps_lock_history_refuses_bad_args);
    RUN_TEST(test_wps_lock_history_max_keeps_newest);
    RUN_TEST(test_wps_lock_history_empty_for_unknown_only);
    RUN_TEST(test_wps_lock_dropped_is_ring_capacity);
    RUN_TEST(test_wps_lock_window_counts_completed_cycles);
    RUN_TEST(test_wps_lock_detail_draw_renders_the_sawtooth);
    RUN_TEST(test_wps_lock_detail_draw_states_when_nothing_transitioned);
    RUN_TEST(test_wps_lock_detail_block_survives_a_withdrawn_wps_ie);
    RUN_TEST(test_wps_lock_detail_block_absent_without_wps);
    RUN_TEST(test_wps_lock_history_clamps_to_the_ring);

    TEST_SUITE("beacon snoop: Beacon Protection parse + state (#300 slice 1)");
    RUN_TEST(test_bp_ext_cap_bit84_set_and_clear);
    RUN_TEST(test_bp_ext_cap_short_element_reads_as_absent);
    RUN_TEST(test_bp_mme_mic8_parsed_as_last_element);
    RUN_TEST(test_bp_mme_mic16_parsed);
    RUN_TEST(test_bp_mme_not_last_element);
    RUN_TEST(test_bp_mme_wrong_length_is_invalid);
    RUN_TEST(test_bp_state_promotes_after_consec_mme);
    RUN_TEST(test_bp_state_consec_resets_on_bad_beacon);
    RUN_TEST(test_bp_state_frozen_once_protected);
    RUN_TEST(test_bp_mme_baseline_tracked_before_protected);

    TEST_SUITE("beacon snoop: regulatory envelope retention (#101)");
    RUN_TEST(test_reg_envelope_retained_per_bssid);
    RUN_TEST(test_reg_second_beacon_updates_rather_than_duplicates);
    RUN_TEST(test_reg_envelopes_are_isolated_per_bssid);
    RUN_TEST(test_reg_absent_elements_store_no_envelope);
    RUN_TEST(test_reg_unparseable_country_stores_nothing_but_counts);
    RUN_TEST(test_reg_omitted_element_does_not_retract_the_stored_one);
    RUN_TEST(test_reg_envelope_survives_a_bare_rerecord);
    RUN_TEST(test_reg_malformed_counts_accumulate_across_frames);
    RUN_TEST(test_reg_shorter_country_leaves_no_triplet_tail);
    RUN_TEST(test_reg_envelope_does_not_survive_slot_reuse);
    RUN_TEST(test_recall_a_dropped_bssid_is_a_return);
    RUN_TEST(test_recall_a_full_table_eviction_is_a_return);
    RUN_TEST(test_recall_is_of_the_name_not_its_hash);
    RUN_TEST(test_recall_overflow_fails_quiet);
    RUN_TEST(test_recall_stat_reports_the_overflow);
    RUN_TEST(test_recall_stat_on_sys_status);
    RUN_TEST(test_recall_a_return_is_the_same_radio);
    RUN_TEST(test_recall_a_flood_is_not_remembered);
    RUN_TEST(test_parse_ssid_control_octets_stored_as_marks);
    RUN_TEST(test_parse_ssid_high_octets_kept);
}
