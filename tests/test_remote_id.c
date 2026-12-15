#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "runner.h"
#include "ble_snoop.h"
#include "remote_id.h"
#include "drone.h"
#include "ble_hci.h"
#include "jsonl.h"
#include "tmp_dir.h"

/* tests/test_remote_id.c - drone Remote ID decoders (#265 slice 1,
 * include/remote_id.h, which names the documents each layout is from).
 *
 * Every frame is written octet by octet from those layouts, with the
 * expected values worked out by hand. No capture, no real serial, no
 * real position. */

/* Serial, aeroplane. Version 2. */
static const uint8_t BASIC[25] = {
    0x02, 0x11,
    'T','E','S','T','0','0','0','1', 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0, 0, 0
};
/* Airborne (2), over ground, E/W, no multiplier: byte 1 = 0x26.
 * Track 35+180 = 215; speed 17*0.25 = 4.25 m/s; climb -3*0.5 = -1.5.
 * Lat 10.0 deg = 100000000 = 0x05F5E100; lon -20.5 deg = -205000000 =
 * 0xF3C7F2C0. Pressure altitude raw 2100 = 50.0 m; geodetic 2101 =
 * 50.5 m; height 1990 = -5.0 m. Accuracies v 4 h 10, baro 1 speed 3.
 * 3611 tenths; time accuracy 2 with the reserved nibble set. */
static const uint8_t LOC[25] = {
    0x12, 0x26, 35, 17, 0xFD,
    0x00,0xE1,0xF5,0x05, 0xC0,0xF2,0xC7,0xF3,
    0x34,0x08, 0x35,0x08, 0xC6,0x07,
    0x4A, 0x13, 0x1B,0x0E, 0xF2, 0x00
};
/* EU (1), live (1): byte 1 = 0x05. Position as in LOC. Count 300, radius 7*10, ceiling 2200 =
 * 100.0 m, floor 2000 = 0.0 m, category 2 class 5, operator altitude
 * 2050 = 25.0 m, time 0x01020304. */
static const uint8_t SYS[25] = {
    0x42, 0x05,
    0x00,0xE1,0xF5,0x05, 0xC0,0xF2,0xC7,0xF3,
    0x2C,0x01, 7, 0x98,0x08, 0xD0,0x07, 0x25, 0x02,0x08,
    0x04,0x03,0x02,0x01, 0x00
};

static remote_id_msg_t   g_m;
static remote_id_frame_t g_f;

static int all_zero(const void *v, size_t n) {
    const uint8_t *p = v;
    for (size_t i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

static int msg(const uint8_t *p) {
    memset(&g_m, 0xa5, sizeof(g_m));
    return remote_id_msg_decode(p, 25, &g_m);
}

static int frame_refused(int rc, int want) {
    return rc == want && all_zero(&g_f, sizeof(g_f));
}

/* ── Messages ───────────────────────────────────────────────────── */

static void test_basic_id(void) {
    ASSERT_EQ(msg(BASIC), REMOTE_ID_OK);
    ASSERT_EQ(g_m.type, REMOTE_ID_T_BASIC);
    ASSERT_EQ(g_m.version, 2);
    ASSERT_EQ(g_m.decoded, 1);
    ASSERT_EQ(g_m.u.basic.id_type, 1);
    ASSERT_EQ(g_m.u.basic.ua_type, 1);
    ASSERT_STR(g_m.u.basic.text, "TEST0001");
    ASSERT_EQ(memcmp(g_m.u.basic.raw, BASIC + 2, 20), 0);
    uint8_t b[25];
    memcpy(b, BASIC, 25);
    b[1] = 0x2E;                          /* registration, type 14 */
    memset(b + 2, 'Z', 20);               /* the whole field, no NUL */
    memset(b + 22, '!', 3);               /* reserved, not the ID */
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(g_m.u.basic.ua_type, 14);
    ASSERT_STR(g_m.u.basic.text, "ZZZZZZZZZZZZZZZZZZZZ");
}

/* Only printable ASCII then NULs is text: no control character, escape
 * or high octet from the air can reach a terminal through `text`. */
static void test_basic_id_hostile_text(void) {
    static const uint8_t bad[] = { 0x00, 0x01, 0x0a, 0x1b, 0x1f, 0x7f, 0x80, 0xff };
    uint8_t b[25];
    for (size_t i = 0; i < sizeof(bad); i++) {
        memcpy(b, BASIC, 25);
        b[5] = bad[i];
        ASSERT_EQ(msg(b), REMOTE_ID_OK);
        ASSERT_STR(g_m.u.basic.text, "");
        ASSERT_EQ(g_m.u.basic.raw[3], bad[i]);
    }
    memcpy(b, BASIC, 25);
    b[21] = 'x';                          /* after the padding began */
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_STR(g_m.u.basic.text, "");
    for (int t = 0; t < 16; t++) {        /* binary ID types: never text */
        memcpy(b, BASIC, 25);
        b[1] = (uint8_t)(t << 4);
        ASSERT_EQ(msg(b), REMOTE_ID_OK);
        ASSERT_EQ(g_m.u.basic.text[0] != 0, t == 1 || t == 2);
    }
}

static void test_location(void) {
    ASSERT_EQ(msg(LOC), REMOTE_ID_OK);
    const remote_id_location_t *l = &g_m.u.location;
    ASSERT_EQ(g_m.type, REMOTE_ID_T_LOCATION);
    ASSERT_EQ(l->status, 2);
    ASSERT_EQ(l->height_over_ground, 1);
    ASSERT_EQ(l->have_pos, 1);
    ASSERT_EQ(l->lat_e7, 100000000);
    ASSERT_EQ(l->lon_e7, -205000000);
    ASSERT_EQ(l->have_track, 1);
    ASSERT_EQ(l->track_deg, 215);
    ASSERT_EQ(l->have_speed, 1);
    ASSERT_EQ(l->speed_cms, 425);
    ASSERT_EQ(l->have_vspeed, 1);
    ASSERT_EQ(l->vspeed_cms, -150);
    ASSERT_EQ(l->have_alt_baro, 1);
    ASSERT_EQ(l->alt_baro_dm, 500);
    ASSERT_EQ(l->have_alt_geo, 1);
    ASSERT_EQ(l->alt_geo_dm, 505);
    ASSERT_EQ(l->have_height, 1);
    ASSERT_EQ(l->height_dm, -50);
    ASSERT_EQ(l->v_acc, 4);
    ASSERT_EQ(l->h_acc, 10);
    ASSERT_EQ(l->baro_acc, 1);
    ASSERT_EQ(l->speed_acc, 3);
    ASSERT_EQ(l->have_time, 1);
    ASSERT_EQ(l->time_ds, 3611);
    ASSERT_EQ(l->time_acc, 2);
}

static void vel(uint8_t flags, uint8_t dir, uint8_t spd, uint8_t vs) {
    uint8_t b[25];
    memcpy(b, LOC, 25);
    b[1] = flags; b[2] = dir; b[3] = spd; b[4] = vs;
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
}

static void test_velocity_edges(void) {
    const remote_id_location_t *l = &g_m.u.location;
    vel(0x00, 179, 255, 124);             /* 179, 63.75 m/s, 62 m/s */
    ASSERT_EQ(l->height_over_ground, 0);
    ASSERT_EQ(l->track_deg, 179);
    ASSERT_EQ(l->speed_cms, 6375);
    ASSERT_EQ(l->vspeed_cms, 6200);
    vel(0x03, 179, 254, 0x84);            /* 359, 254.25 m/s, -62 m/s */
    ASSERT_EQ(l->track_deg, 359);
    ASSERT_EQ(l->speed_cms, 25425);
    ASSERT_EQ(l->vspeed_cms, -6200);
    vel(0x01, 0, 0, 0);                   /* the multiplier's offset */
    ASSERT_EQ(l->have_track, 1);
    ASSERT_EQ(l->speed_cms, 6375);
    ASSERT_EQ(l->have_vspeed, 1);
    vel(0x03, 181, 255, 126);             /* 361, 255, 63: unknown */
    ASSERT_EQ(l->have_track, 0);
    ASSERT_EQ(l->have_speed, 0);
    ASSERT_EQ(l->have_vspeed, 0);
    ASSERT_EQ(l->track_deg | l->speed_cms | l->vspeed_cms, 0);
    vel(0x02, 180, 1, 125);               /* 360: [ODID], [MAV] stop below
                                           * it; 62.5: past MAX_SPEED_V */
    ASSERT_EQ(l->have_track, 0);
    ASSERT_EQ(l->speed_cms, 25);
    ASSERT_EQ(l->have_vspeed, 0);
    vel(0x00, 0, 0, 0x83);
    ASSERT_EQ(l->have_vspeed, 0);
}

static void test_location_unknowns(void) {
    uint8_t b[25];
    const remote_id_location_t *l = &g_m.u.location;
    memcpy(b, LOC, 25);
    memset(b + 5, 0, 14);                 /* 0,0 and altitude raw 0 */
    b[21] = b[22] = 0xFF;
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(l->have_pos | l->have_alt_baro | l->have_alt_geo |
              l->have_height | l->have_time, 0);
    ASSERT_EQ(l->alt_baro_dm | l->alt_geo_dm | l->height_dm, 0);
    b[21] = 0xA0; b[22] = 0x8C;           /* 36000: the hour's end */
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(l->have_time, 1);
    b[21] = 0xA1;                         /* 36001 */
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(l->have_time, 0);
    b[13] = 1;                            /* raw 1 = -999.5 m */
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(l->alt_baro_dm, -9995);
    memset(b + 13, 0xFF, 2);              /* 65535 = 31767.5 m */
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(l->alt_baro_dm, 317675);
}

static void pos(uint32_t lat, uint32_t lon) {
    uint8_t b[25];
    memcpy(b, LOC, 25);
    for (int i = 0; i < 4; i++) {
        b[5 + i] = (uint8_t)(lat >> (8 * i));
        b[9 + i] = (uint8_t)(lon >> (8 * i));
    }
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
}

static void test_position_edges(void) {
    const remote_id_location_t *l = &g_m.u.location;
    pos(900000000u, 1800000000u);
    ASSERT_EQ(l->have_pos, 1);
    pos(0u - 900000000u, 0u - 1800000000u);
    ASSERT_EQ(l->have_pos, 1);
    ASSERT_EQ(l->lat_e7, -900000000);
    ASSERT_EQ(l->lon_e7, -1800000000);
    pos(0, 0u - 1u);                      /* the equator is a place */
    ASSERT_EQ(l->have_pos, 1);
    ASSERT_EQ(l->lon_e7, -1);
    pos(900000001u, 0);
    ASSERT_EQ(l->have_pos, 0);
    ASSERT_EQ(l->lat_e7, 0);
    pos(0u - 900000001u, 0);
    ASSERT_EQ(l->have_pos, 0);
    pos(1, 1800000001u);
    ASSERT_EQ(l->have_pos, 0);
    pos(1, 0u - 1800000001u);
    ASSERT_EQ(l->have_pos, 0);
    pos(0x80000000u, 0x80000000u);
    ASSERT_EQ(l->have_pos, 0);
}

static void test_system(void) {
    ASSERT_EQ(msg(SYS), REMOTE_ID_OK);
    const remote_id_system_t *s = &g_m.u.system;
    ASSERT_EQ(g_m.type, REMOTE_ID_T_SYSTEM);
    ASSERT_EQ(s->op_loc_type, 1);
    ASSERT_EQ(s->classification, 1);
    ASSERT_EQ(s->have_op_pos, 1);
    ASSERT_EQ(s->op_lat_e7, 100000000);
    ASSERT_EQ(s->op_lon_e7, -205000000);
    ASSERT_EQ(s->area_count, 300);
    ASSERT_EQ(s->area_radius_m, 70);
    ASSERT_EQ(s->have_ceiling, 1);
    ASSERT_EQ(s->ceiling_dm, 1000);
    ASSERT_EQ(s->have_floor, 1);
    ASSERT_EQ(s->floor_dm, 0);
    ASSERT_EQ(s->have_eu, 1);
    ASSERT_EQ(s->eu_category, 2);
    ASSERT_EQ(s->eu_class, 5);
    ASSERT_EQ(s->have_op_alt, 1);
    ASSERT_EQ(s->op_alt_dm, 250);
    ASSERT_EQ(s->have_time, 1);
    ASSERT_EQ(s->time_2019, 0x01020304u);
}

static void test_system_conditional_fields(void) {
    const remote_id_system_t *s = &g_m.u.system;
    uint8_t b[25];
    memcpy(b, SYS, 25);
    b[0] = 0x41;                          /* version 1: no timestamp */
    b[1] = 0x02;                          /* undeclared, fixed */
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(g_m.version, 1);
    ASSERT_EQ(s->have_time, 0);
    ASSERT_EQ(s->time_2019, 0);
    ASSERT_EQ(s->op_loc_type, 2);
    ASSERT_EQ(s->have_eu, 0);
    ASSERT_EQ(s->eu_category | s->eu_class, 0);
    memset(b + 2, 0, 8);                  /* no operator position */
    b[18] = b[19] = 0;
    ASSERT_EQ(msg(b), REMOTE_ID_OK);
    ASSERT_EQ(s->have_op_pos, 0);
    ASSERT_EQ(s->have_op_alt, 0);
}

/* Authentication, Self-ID, Operator ID and every unassigned type are
 * recognised by number and nothing of the body reaches the record. */
static void test_other_bodies_do_not_reach_the_record(void) {
    uint8_t b[25];
    memset(b, 'P', sizeof(b));
    for (int t = 0; t < 15; t++) {
        if (t == REMOTE_ID_T_BASIC || t == REMOTE_ID_T_LOCATION ||
            t == REMOTE_ID_T_SYSTEM)
            continue;
        b[0] = (uint8_t)(t << 4 | 2);
        ASSERT_EQ(msg(b), REMOTE_ID_OK);
        ASSERT_EQ(g_m.type, t);
        ASSERT_EQ(g_m.version, 2);
        ASSERT_EQ(g_m.decoded, 0);
        ASSERT(all_zero(&g_m.u, sizeof(g_m.u)));
    }
}

static void test_message_length_is_exact(void) {
    uint8_t b[40];
    memset(b, 0, sizeof(b));
    memcpy(b, LOC, 25);
    for (size_t n = 0; n <= sizeof(b); n++) {
        memset(&g_m, 0xa5, sizeof(g_m));
        int rc = remote_id_msg_decode(b, n, &g_m);
        ASSERT_EQ(rc, n == 25 ? REMOTE_ID_OK : REMOTE_ID_LEN);
        if (n != 25) ASSERT(all_zero(&g_m, sizeof(g_m)));
    }
    ASSERT_EQ(remote_id_msg_decode(NULL, 25, &g_m), REMOTE_ID_LEN);
    b[0] = 0xF2;
    ASSERT_EQ(msg(b), REMOTE_ID_PACK);
    ASSERT(all_zero(&g_m, sizeof(g_m)));
}

/* ── Transports ─────────────────────────────────────────────────── */

/* Pack of n messages at p, cycling the three; returns its length. */
static size_t put_pack(uint8_t *p, int n) {
    static const uint8_t *const m[3] = { BASIC, LOC, SYS };
    p[0] = 0xF2; p[1] = 25; p[2] = (uint8_t)n;
    for (int i = 0; i < n; i++) memcpy(p + 3 + 25 * i, m[i % 3], 25);
    return 3 + 25 * (size_t)n;
}

/* A whole legacy advertisement's AD field, through the AD parser that
 * reads it off the air: 30 octets after the length. */
static void test_ble_legacy_advertisement(void) {
    uint8_t ad[31] = { 0x1E, 0x16, 0xFA, 0xFF, 0x0D, 0x37 };
    memcpy(ad + 6, LOC, 25);
    ble_adv_report_t rep;
    memset(&rep, 0, sizeof(rep));
    ble_ad_parse(ad, sizeof(ad), &rep);
    ASSERT(rep.has_svc_data16);
    ASSERT(!rep.svc_data_clipped);
    ASSERT_EQ(remote_id_ble_decode(rep.svc_data_uuid16, rep.svc_data,
                                   rep.svc_data_len, &g_f), REMOTE_ID_OK);
    ASSERT_EQ(g_f.counter, 0x37);
    ASSERT_EQ(g_f.is_pack, 0);
    ASSERT_EQ(g_f.n, 1);
    ASSERT_EQ(g_f.msg[0].u.location.lat_e7, 100000000);
}

static void test_ble_refusals(void) {
    uint8_t b[28] = { 0x0D, 1 };
    memcpy(b + 2, LOC, 25);
    for (size_t n = 0; n <= sizeof(b); n++) {
        memset(&g_f, 0xa5, sizeof(g_f));
        int rc = remote_id_ble_decode(0xFFFA, b, n, &g_f);
        if (n == 27) ASSERT_EQ(rc, REMOTE_ID_OK);
        else ASSERT(frame_refused(rc, REMOTE_ID_LEN));
    }
    memset(&g_f, 0xa5, sizeof(g_f));
    ASSERT(frame_refused(remote_id_ble_decode(0xFAFF, b, 27, &g_f), REMOTE_ID_NOT));
    ASSERT(frame_refused(remote_id_ble_decode(0xFFFA, NULL, 27, &g_f), REMOTE_ID_LEN));
    b[0] = 0x0C;
    memset(&g_f, 0xa5, sizeof(g_f));
    ASSERT(frame_refused(remote_id_ble_decode(0xFFFA, b, 27, &g_f), REMOTE_ID_NOT));
}

static void test_ble_pack_lengths(void) {
    uint8_t b[2 + 3 + 25 * 9 + 1] = { 0x0D, 9 };
    for (int n = 1; n <= 9; n++) {
        size_t full = 2 + put_pack(b + 2, n);
        for (size_t len = 0; len <= full + 1; len++) {
            memset(&g_f, 0xa5, sizeof(g_f));
            int rc = remote_id_ble_decode(0xFFFA, b, len, &g_f);
            if (len == full) ASSERT_EQ(rc, REMOTE_ID_OK);
            else ASSERT(frame_refused(rc, REMOTE_ID_LEN));
        }
        ASSERT_EQ(remote_id_ble_decode(0xFFFA, b, full, &g_f), REMOTE_ID_OK);
        ASSERT_EQ(g_f.n, n);
        ASSERT_EQ(g_f.is_pack, 1);
        ASSERT_EQ(g_f.msg[n - 1].type, n % 3 == 1 ? 0 : n % 3 == 2 ? 1 : 4);
    }
}

static void test_beacon_element(void) {
    uint8_t b[5 + 3 + 25 * 9 + 1] = { 0xFA, 0x0B, 0xBC, 0x0D, 0x42 };
    size_t full = 5 + put_pack(b + 5, 3);
    ASSERT_EQ(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_OK);
    ASSERT_EQ(g_f.counter, 0x42);
    ASSERT_EQ(g_f.n, 3);
    ASSERT_STR(g_f.msg[0].u.basic.text, "TEST0001");
    ASSERT_EQ(g_f.msg[1].u.location.lon_e7, -205000000);
    ASSERT_EQ(g_f.msg[2].u.system.op_alt_dm, 250);
    for (size_t len = 0; len <= full + 1; len++) {
        if (len == full) continue;
        memset(&g_f, 0xa5, sizeof(g_f));
        ASSERT(frame_refused(remote_id_beacon_decode(b, len, &g_f), REMOTE_ID_LEN));
    }
    for (int i = 0; i < 4; i++) {         /* another OUI, another type */
        b[i] ^= 1;
        memset(&g_f, 0xa5, sizeof(g_f));
        ASSERT(frame_refused(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_NOT));
        b[i] ^= 1;
    }
    ASSERT(frame_refused(remote_id_beacon_decode(NULL, full, &g_f), REMOTE_ID_LEN));
    b[5] = 0x12;                          /* a pack in all but its type */
    memset(&g_f, 0xa5, sizeof(g_f));
    ASSERT(frame_refused(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_PACK));
}

/* The size and count are the transmitter's claim; a bad one, or a pack
 * inside a pack, refuses the whole frame, the good messages with it. */
static void test_pack_refusals(void) {
    uint8_t b[5 + 3 + 25 * 10] = { 0xFA, 0x0B, 0xBC, 0x0D, 0 };
    size_t full = 5 + put_pack(b + 5, 9);
    ASSERT_EQ(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_OK);
    for (int size = 0; size < 256; size++) {
        if (size == 25) continue;
        b[6] = (uint8_t)size;
        ASSERT(frame_refused(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_PACK));
    }
    full = 5 + put_pack(b + 5, 10);
    ASSERT(frame_refused(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_PACK));
    b[7] = 255;
    ASSERT(frame_refused(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_PACK));
    b[7] = 0;
    ASSERT(frame_refused(remote_id_beacon_decode(b, 8, &g_f), REMOTE_ID_PACK));
    full = 5 + put_pack(b + 5, 3);
    b[8 + 50] = 0xF2;                     /* the last message a pack */
    memset(&g_f, 0xa5, sizeof(g_f));
    ASSERT(frame_refused(remote_id_beacon_decode(b, full, &g_f), REMOTE_ID_PACK));
}

/* Every length of a valid frame, laid against the end of a page whose
 * successor cannot be read: an octet read past the length is a fault in
 * a plain build too, not only under ASan. */
static void test_nothing_is_read_past_the_length(void) {
    long pg = sysconf(_SC_PAGESIZE);
    uint8_t *m = mmap(NULL, (size_t)pg * 2, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ASSERT(m != MAP_FAILED);
    if (m == MAP_FAILED) return;
    ASSERT_EQ(mprotect(m + pg, (size_t)pg, PROT_NONE), 0);
    uint8_t ble[2 + 3 + 75] = { 0x0D, 1 };
    uint8_t bcn[5 + 3 + 75] = { 0xFA, 0x0B, 0xBC, 0x0D, 1 };
    put_pack(ble + 2, 3);
    put_pack(bcn + 5, 3);
    for (size_t n = 0; n <= sizeof(bcn); n++) {
        uint8_t *p = m + pg - n;
        memcpy(p, bcn, n);
        ASSERT_EQ(remote_id_beacon_decode(p, n, &g_f) == REMOTE_ID_OK,
                  n == sizeof(bcn));
        if (n > sizeof(ble)) continue;
        memcpy(p, ble, n);
        ASSERT_EQ(remote_id_ble_decode(0xFFFA, p, n, &g_f) == REMOTE_ID_OK,
                  n == sizeof(ble));
        if (n > 25) continue;
        memcpy(p, SYS, n);
        ASSERT_EQ(remote_id_msg_decode(p, n, &g_m) == REMOTE_ID_OK, n == 25);
    }
    munmap(m, (size_t)pg * 2);
}

/* ── Wired to nothing ───────────────────────────────────────────── */

static int file_names(const char *path, const char *needle) {
    FILE *f = fopen(path, "rb");
    if (!f) return 1;
    char line[4096];
    int hit = 0;
    while (!hit && fgets(line, sizeof(line), f))
        hit = strstr(line, needle) != NULL;
    fclose(f);
    return hit;
}

typedef struct { int own, files, hits; } walk_t;

/* Every file below dir, at any depth: a list of directories would miss
 * the next program's. What cannot be listed, opened or classified
 * counts as a hit, not as clean. */
static void walk(const char *dir, walk_t *w) {
    DIR *d = opendir(dir);
    if (!d) { w->hits++; return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char path[512];
        struct stat st;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        int n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (n < 0 || (size_t)n >= sizeof(path) || lstat(path, &st) != 0) {
            w->hits++;
            continue;
        }
        if (S_ISDIR(st.st_mode)) { walk(path, w); continue; }
        w->files++;
        if (!strcmp(path, "src/remote_id.c") ||
            !strcmp(path, "include/remote_id.h") ||
            !strcmp(path, "src/drone.c") || !strcmp(path, "src/drone.h"))
            w->own++;
        else if (!strcmp(path, "src/db.c") || !strcmp(path, "src/jsonl.c"))
            ;   /* slices 3 and 4: sloth.db and the drone record */
        else if (!S_ISREG(st.st_mode) || file_names(path, "remote_id_") ||
                 file_names(path, "remote_id.h"))
            w->hits++;
    }
    closedir(d);
}

/* Slice 2 (2026-12-15) connects the decoders to one consumer,
 * src/drone.c, and that table to two callers, the BLE path and the
 * beacon path, plus reset_all.c's drone_clear(). Nothing else names either: no record, store, view or
 * export reads a drone yet. The store comes next (owner, 2026-12-15:
 * keep the operator's position in sloth.db, never in the fleet export);
 * widening this list is that slice's, on purpose. */
static int drone_allowed(const char *path) {
    return !strcmp(path, "src/drone.c") || !strcmp(path, "src/drone.h") ||
           !strcmp(path, "src/ble_hci.c") || !strcmp(path, "src/capture/probe.c") ||
           !strcmp(path, "src/reset_all.c") ||  /* drone_clear() only */
           !strcmp(path, "src/db.c") ||         /* slice 3: sloth.db */
           !strcmp(path, "src/jsonl.c");        /* slice 4: the record */
}

typedef struct { int files, hits, callers; } dwalk_t;

static void dwalk(const char *dir, dwalk_t *w) {
    DIR *d = opendir(dir);
    if (!d) { w->hits++; return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char path[512];
        struct stat st;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        int n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (n < 0 || (size_t)n >= sizeof(path) || lstat(path, &st) != 0) {
            w->hits++;
            continue;
        }
        if (S_ISDIR(st.st_mode)) { dwalk(path, w); continue; }
        w->files++;
        int names = !S_ISREG(st.st_mode) || file_names(path, "drone.h") ||
                    file_names(path, "drone_note_") ||
                    file_names(path, "drone_snapshot");
        if (!names) continue;
        if (drone_allowed(path)) w->callers++;
        else w->hits++;
    }
    closedir(d);
}

static void test_only_the_drone_table_calls_the_module(void) {
    walk_t w = { 0, 0, 0 };
    walk("include", &w);
    walk("src", &w);
    ASSERT_EQ(w.own, 4);
    ASSERT_GT(w.files, 300);
    ASSERT_EQ(w.hits, 0);
}

static void test_only_two_paths_feed_the_drone_table(void) {
    dwalk_t w = { 0, 0, 0 };
    dwalk("include", &w);
    dwalk("src", &w);
    ASSERT_GT(w.files, 300);
    ASSERT_EQ(w.callers, 7);
    ASSERT_EQ(w.hits, 0);
}

/* ── The drone table (#265 slice 2) ─────────────────────────────── */

static drone_t g_rows[DRONE_MAX + 1];
static const uint8_t MAC_A[6] = { 0x02, 0x00, 0x5E, 0x00, 0x53, 0x01 };
static const uint8_t MAC_B[6] = { 0x02, 0x00, 0x5E, 0x00, 0x53, 0x02 };

static void test_drone_ble(void) {
    drone_clear();
    uint8_t b[27] = { 0x0D, 0x01 };
    memcpy(b + 2, BASIC, 25);
    ASSERT_EQ(drone_note_ble(MAC_A, 0xFFFA, b, 27, 0, 1, -61, 1000), 1);
    memcpy(b + 2, LOC, 25);
    ASSERT_EQ(drone_note_ble(MAC_A, 0xFFFA, b, 27, 0, 1, -58, 1005), 1);
    ASSERT_EQ(drone_snapshot(g_rows, DRONE_MAX), 1);
    ASSERT(memcmp(g_rows[0].mac, MAC_A, 6) == 0);
    ASSERT_EQ(g_rows[0].via, DRONE_VIA_BLE);
    ASSERT_EQ(g_rows[0].frames, 2);
    ASSERT_EQ(g_rows[0].first_seen, 1000);
    ASSERT_EQ(g_rows[0].last_seen, 1005);
    ASSERT_EQ(g_rows[0].rssi, -58);
    ASSERT_EQ(g_rows[0].have_basic, 1);
    ASSERT_STR(g_rows[0].id, "TEST0001");
    ASSERT_EQ(g_rows[0].have_location, 1);
    ASSERT_EQ(g_rows[0].loc.lat_e7, 100000000);
    ASSERT_EQ(g_rows[0].loc.lon_e7, -205000000);
    /* refused: clipped, another UUID, a bad length */
    ASSERT_EQ(drone_note_ble(MAC_B, 0xFFFA, b, 27, 1, 1, -50, 1010), 0);
    ASSERT_EQ(drone_note_ble(MAC_B, 0xFAFF, b, 27, 0, 1, -50, 1010), 0);
    ASSERT_EQ(drone_note_ble(MAC_B, 0xFFFA, b, 26, 0, 1, -50, 1010), 0);
    ASSERT_EQ(drone_snapshot(g_rows, DRONE_MAX), 1);
}

/* ── The drone record (#265 slice 4, JSONL 2.24.0) ──────────────── */

static char g_jl[TEST_TMP_MAX];

static char *jl_slurp(void) {
    static char buf[16384];
    FILE *fp = fopen(g_jl, "r");
    size_t n = 0;
    if (fp) { n = fread(buf, 1, sizeof(buf) - 1, fp); fclose(fp); }
    buf[n] = '\0';
    return buf;
}

static int jl_count(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p++) n++;
    return n;
}

/* One line per drone with what Basic ID and Location claimed. The
 * operator's position is never on it (owner, 2026-12-15, "Store it,
 * never share"): only op_seen says a System message came. Seen red with
 * a kv of y->op_lat_e7 added to jsonl_emit_drones() ("op_lat" found).
 * Change-only: the same drone heard again in the same 10 s bucket, its
 * position moved, writes nothing; the next bucket writes one line. Seen
 * red with l->lat_e7 added to the signature (a second line). */
static void test_drone_record(void) {
    drone_clear();
    int fd = mkstemp(test_tmp_tpl(g_jl, sizeof(g_jl), "sloth_drone_XXXXXX"));
    if (fd >= 0) close(fd);
    jsonl_close();
    unlink(g_jl);
    ASSERT(jsonl_open(g_jl));
    uint8_t b[27] = { 0x0D, 0x01 };
    memcpy(b + 2, BASIC, 25);
    ASSERT_EQ(drone_note_ble(MAC_A, 0xFFFA, b, 27, 0, 1, -61, 1000), 1);
    memcpy(b + 2, LOC, 25);
    ASSERT_EQ(drone_note_ble(MAC_A, 0xFFFA, b, 27, 0, 1, -58, 1001), 1);
    memcpy(b + 2, SYS, 25);
    ASSERT_EQ(drone_note_ble(MAC_A, 0xFFFA, b, 27, 0, 1, -57, 1002), 1);
    jsonl_emit_drones();
    char *out = jl_slurp();
    ASSERT_EQ(jl_count(out, "\"type\":\"drone\""), 1);
    ASSERT(strstr(out, "\"mac\":\"02:00:5e:00:53:01\",\"via\":1,"
                       "\"first_seen\":1000,\"last_seen\":1002,"
                       "\"frames\":3,\"rssi\":-57,\"id_type\":1,"
                       "\"ua_type\":1,\"uas_id\":\"TEST0001\","
                       "\"status\":2,\"lat\":10.0000000,"
                       "\"lon\":-20.5000000,\"alt_geo_m\":50.5,"
                       "\"alt_baro_m\":50.0,\"height_m\":-5.0,"
                       "\"height_ref\":1,\"speed_mps\":4.25,"
                       "\"track_deg\":215,\"vspeed_mps\":-1.50,"
                       "\"loc_seen\":1001,\"op_seen\":1002}") != NULL);
    ASSERT(strstr(out, "op_lat") == NULL);
    ASSERT(strstr(out, "op_lon") == NULL);
    ASSERT(strstr(out, "op_alt") == NULL);
    ASSERT(strstr(out, "op_loc") == NULL);

    /* Same bucket, the drone moved: no line. */
    uint8_t moved[25];
    memcpy(moved, LOC, 25);
    moved[5] ^= 0x10;
    memcpy(b + 2, moved, 25);
    ASSERT_EQ(drone_note_ble(MAC_A, 0xFFFA, b, 27, 0, 1, -58, 1005), 1);
    jsonl_emit_drones();
    ASSERT_EQ(jl_count(jl_slurp(), "\"type\":\"drone\""), 1);
    /* The next bucket: one line. */
    ASSERT_EQ(drone_note_ble(MAC_A, 0xFFFA, b, 27, 0, 1, -58, 1011), 1);
    jsonl_emit_drones();
    jsonl_emit_drones();
    ASSERT_EQ(jl_count(jl_slurp(), "\"type\":\"drone\""), 2);
    jsonl_close();
    unlink(g_jl);
    drone_clear();
}

/* The real BLE path: an advertisement through ble_dev_observe(). */
static void test_drone_through_ble_path(void) {
    drone_clear();
    ble_clear();
    uint8_t ad[31] = { 0x1E, 0x16, 0xFA, 0xFF, 0x0D, 0x09 };
    memcpy(ad + 6, LOC, 25);
    ble_adv_report_t rep;
    memset(&rep, 0, sizeof(rep));
    ble_ad_parse(ad, sizeof(ad), &rep);
    for (int i = 0; i < 6; i++) rep.addr[i] = MAC_A[5 - i];  /* HCI order */
    rep.has_rssi = 1;
    rep.rssi = -70;
    ble_obs_t o = { &rep, SENSOR_BLE, "hci0", 0, -1, 0, 2000 };
    ble_dev_observe(&o);
    ASSERT_EQ(drone_snapshot(g_rows, DRONE_MAX), 1);
    ASSERT(memcmp(g_rows[0].mac, MAC_A, 6) == 0);
    ASSERT_EQ(g_rows[0].loc.lat_e7, 100000000);
    ASSERT_EQ(g_rows[0].rssi, -70);
    ble_clear();
    drone_clear();
}

static void test_drone_beacon_ies(void) {
    drone_clear();
    /* SSID, a WMM-like vendor element, then Remote ID's, then another */
    uint8_t ies[2 + 4 + 2 + 7 + 2 + 5 + 3 + 25 * 3 + 2 + 4];
    size_t o = 0;
    ies[o++] = 0; ies[o++] = 4; memcpy(ies + o, "dron", 4); o += 4;
    ies[o++] = 221; ies[o++] = 7;
    memcpy(ies + o, "\x00\x50\xF2\x02\x00\x01\x00", 7); o += 7;
    ies[o++] = 221;
    size_t lenat = o++;
    uint8_t *v = ies + o;
    v[0] = 0xFA; v[1] = 0x0B; v[2] = 0xBC; v[3] = 0x0D; v[4] = 0x21;
    size_t vl = 5 + put_pack(v + 5, 3);
    ies[lenat] = (uint8_t)vl;
    o += vl;
    ies[o++] = 221; ies[o++] = 4; ies[o++] = 0xFA; ies[o++] = 0x0B;
    ies[o++] = 0xBC; ies[o++] = 0x0C;          /* not type 0x0D */
    ASSERT_EQ(o, sizeof(ies));
    ASSERT_EQ(drone_note_beacon_ies(MAC_B, ies, (int)o, -66, 3000), 1);
    ASSERT_EQ(drone_snapshot(g_rows, DRONE_MAX), 1);
    ASSERT(memcmp(g_rows[0].mac, MAC_B, 6) == 0);
    ASSERT_EQ(g_rows[0].via, DRONE_VIA_BEACON);
    ASSERT_STR(g_rows[0].id, "TEST0001");
    ASSERT_EQ(g_rows[0].loc.lon_e7, -205000000);
    ASSERT_EQ(g_rows[0].have_system, 1);
    ASSERT_EQ(g_rows[0].sys.op_alt_dm, 250);
    ASSERT_EQ(g_rows[0].sys.area_count, 300);
    /* a region cut inside the Remote ID element keeps nothing */
    drone_clear();
    ASSERT_EQ(drone_note_beacon_ies(MAC_B, ies, (int)(lenat + 10), -66, 3000), 0);
    ASSERT_EQ(drone_snapshot(g_rows, DRONE_MAX), 0);
}

/* A full table drops the transmitter heard longest ago. */
static void test_drone_table_full(void) {
    drone_clear();
    uint8_t b[27] = { 0x0D, 0x01 };
    memcpy(b + 2, LOC, 25);
    uint8_t mac[6] = { 0x02, 0x00, 0x5E, 0x00, 0x53, 0x00 };
    for (int i = 0; i < DRONE_MAX; i++) {
        mac[5] = (uint8_t)(0x10 + i);
        ASSERT_EQ(drone_note_ble(mac, 0xFFFA, b, 27, 0, 0, 0, 100 + i), 1);
    }
    mac[5] = 0x10;                       /* the oldest hears again */
    ASSERT_EQ(drone_note_ble(mac, 0xFFFA, b, 27, 0, 0, 0, 500), 1);
    mac[5] = 0x7F;                       /* a new one: 0x11 goes */
    ASSERT_EQ(drone_note_ble(mac, 0xFFFA, b, 27, 0, 0, 0, 501), 1);
    ASSERT_EQ(drone_snapshot(g_rows, DRONE_MAX + 1), DRONE_MAX);
    ASSERT_EQ(g_rows[0].mac[5], 0x7F);
    ASSERT_EQ(g_rows[1].mac[5], 0x10);
    int has11 = 0;
    for (int i = 0; i < DRONE_MAX; i++) has11 |= g_rows[i].mac[5] == 0x11;
    ASSERT_EQ(has11, 0);
    drone_clear();
}

void run_remote_id_tests(void) {
    TEST_SUITE("remote_id: messages (#265 slice 1)");
    RUN_TEST(test_basic_id);
    RUN_TEST(test_basic_id_hostile_text);
    RUN_TEST(test_location);
    RUN_TEST(test_velocity_edges);
    RUN_TEST(test_location_unknowns);
    RUN_TEST(test_position_edges);
    RUN_TEST(test_system);
    RUN_TEST(test_system_conditional_fields);
    RUN_TEST(test_other_bodies_do_not_reach_the_record);
    RUN_TEST(test_message_length_is_exact);

    TEST_SUITE("remote_id: transports");
    RUN_TEST(test_ble_legacy_advertisement);
    RUN_TEST(test_ble_refusals);
    RUN_TEST(test_ble_pack_lengths);
    RUN_TEST(test_beacon_element);
    RUN_TEST(test_pack_refusals);
    RUN_TEST(test_nothing_is_read_past_the_length);

    TEST_SUITE("remote_id: the drone table (#265 slice 2)");
    RUN_TEST(test_drone_ble);
    RUN_TEST(test_drone_through_ble_path);
    RUN_TEST(test_drone_beacon_ies);
    RUN_TEST(test_drone_table_full);
    RUN_TEST(test_drone_record);
    RUN_TEST(test_only_the_drone_table_calls_the_module);
    RUN_TEST(test_only_two_paths_feed_the_drone_table);
}
