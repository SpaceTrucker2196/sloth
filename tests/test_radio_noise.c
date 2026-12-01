/* Per-radio noise floor (src/radio_noise.h, sloth-mesh#22 part A): the
 * level, when it is held, and the JSONL members it becomes. Headers are
 * hand-built (radiotap.org, dBm Antenna Noise); no radio in reach
 * reports the field. */
#include "runner.h"
#include "radio_noise.h"
#include "capture/probe.h"
#include "df.h"
#include "frame_build.h"
#include "jsonl.h"
#include "mon_radios.h"
#include "sloth.h"
#include "sloth_clock.h"
#include "tmp_dir.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uint64_t g_now;
static uint64_t fake_mono(void) { return g_now; }
static time_t   fake_wall(void) { return (time_t)1800000000; }

static void note(radio_noise_kind_t kind, int radio, int dbm) {
    radiotap_info_t rt;
    memset(&rt, 0, sizeof(rt));
    rt.has_noise = 1;
    rt.noise_dbm = (int8_t)dbm;
    radio_noise_frame(kind, radio, &rt, g_now);
}

/* The sensor's level, or 1 (no radio reports +1 dBm) when none. */
static int lev(int radio) {
    int v = 1;
    radio_noise_get(RADIO_NOISE_SENSOR, radio, g_now, &v);
    return v;
}

static void fresh(void) { radio_noise_reset(); g_now = 1000000; }

static void test_mean_is_per_radio_and_rounded(void) {
    fresh();
    ASSERT_EQ(lev(0), 1);
    note(RADIO_NOISE_SENSOR, 0, -90);
    note(RADIO_NOISE_SENSOR, 0, -95);
    note(RADIO_NOISE_SENSOR, 0, -96);
    ASSERT_EQ(lev(0), -94);                        /* -93.67 */
    note(RADIO_NOISE_SENSOR, 2, -80);
    note(RADIO_NOISE_DF, 2, -70);
    ASSERT_EQ(lev(0), -94);
    ASSERT_EQ(lev(1), 1);
    ASSERT_EQ(lev(2), -80);
    int v = 1;
    ASSERT_EQ(radio_noise_df(2, g_now, &v), 1);
    ASSERT_EQ(v, -70);
    /* DF radio 0 is sensor radio 0. */
    ASSERT_EQ(radio_noise_df(0, g_now, &v), 1);
    ASSERT_EQ(v, -94);
    ASSERT_EQ(radio_noise_df(1, g_now, &v), 0);
}

/* After RADIO_NOISE_WEIGHT frames the mean is exponential: one frame
 * 64 dB away moves it by one, where a plain mean of 1000 would not. */
static void test_mean_is_recent(void) {
    fresh();
    for (int i = 0; i < 1000; i++) note(RADIO_NOISE_SENSOR, 0, -96);
    note(RADIO_NOISE_SENSOR, 0, -32);
    ASSERT_EQ(lev(0), -95);
}

static void test_frames_that_do_not_count(void) {
    fresh();
    radiotap_info_t rt;
    memset(&rt, 0, sizeof(rt));
    rt.noise_dbm = -90;                            /* the field absent */
    radio_noise_frame(RADIO_NOISE_SENSOR, 0, &rt, g_now);
    rt.has_noise = 1; rt.bad_fcs = 1;
    radio_noise_frame(RADIO_NOISE_SENSOR, 0, &rt, g_now);
    note(RADIO_NOISE_SENSOR, 0, 0);
    note(RADIO_NOISE_SENSOR, 0, 5);
    note(RADIO_NOISE_SENSOR, 0, -128);
    note(RADIO_NOISE_SENSOR, -1, -90);
    note(RADIO_NOISE_SENSOR, RADIO_NOISE_MAX, -90);
    radio_noise_frame(RADIO_NOISE_SENSOR, 0, NULL, g_now);
    for (int i = 0; i < RADIO_NOISE_MAX; i++) ASSERT_EQ(lev(i), 1);
    ASSERT_EQ(lev(-1), 1);
    ASSERT_EQ(lev(RADIO_NOISE_MAX), 1);
    note(RADIO_NOISE_SENSOR, 0, -127);             /* the lowest counted */
    note(RADIO_NOISE_SENSOR, 1, -1);               /* and the highest */
    ASSERT_EQ(lev(0), -127);
    ASSERT_EQ(lev(1), -1);
}

static void test_a_stale_level_is_not_held(void) {
    fresh();
    note(RADIO_NOISE_SENSOR, 0, -90);
    g_now += RADIO_NOISE_STALE_MS;
    ASSERT_EQ(lev(0), -90);
    g_now += 1;
    ASSERT_EQ(lev(0), 1);
    /* The next frame starts a new mean: the old -90 is not in it. */
    note(RADIO_NOISE_SENSOR, 0, -70);
    ASSERT_EQ(lev(0), -70);
    /* A reader that took its stamp before another's frame: age 0. */
    g_now -= 500;
    ASSERT_EQ(lev(0), -70);
}

/* ── JSONL ──────────────────────────────────────────────────── */

static char          g_path[TEST_TMP_MAX];
static char          g_body[32768];
static sloth_state_t g_s;

static void open_log(void) {
    int fd = mkstemp(test_tmp_tpl(g_path, sizeof(g_path), "sloth_noise_XXXXXX"));
    if (fd >= 0) close(fd);
    jsonl_close();
    unlink(g_path);
    ASSERT(jsonl_open(g_path));
}

static int read_log(void) {
    jsonl_close();
    FILE *fp = fopen(g_path, "r");
    if (!fp) return -1;
    size_t n = fread(g_body, 1, sizeof(g_body) - 1, fp);
    g_body[n] = '\0';
    fclose(fp);
    unlink(g_path);
    int lines = 0;
    for (const char *p = g_body; *p; p++) if (*p == '\n') lines++;
    return lines;
}

static void jsonl_begin(void) {
    fresh();
    sloth_clock_test_set(fake_mono, fake_wall);
    memset(&g_s, 0, sizeof(g_s));
    mon_radios_reset();
    df_reset();
    open_log();
}

static int jsonl_end(void) {
    int lines = read_log();
    sloth_clock_test_set(NULL, NULL);
    mon_radios_reset();
    df_reset();
    radio_noise_reset();
    return lines;
}

/* One radio, DF off: monitor_noise_dbm is there only while a level is
 * held, and a level arriving does not by itself write a line. */
static void test_sensor_health_one_radio(void) {
    jsonl_begin();
    jsonl_emit_sensor_health(&g_s);
    note(RADIO_NOISE_SENSOR, 0, -97);
    jsonl_emit_sensor_health(&g_s);                /* suppressed */
    ASSERT_EQ(read_log(), 1);
    ASSERT(strstr(g_body, "noise") == NULL);
    open_log();
    jsonl_emit_sensor_health(&g_s);
    ASSERT_EQ(read_log(), 1);
    ASSERT(strstr(g_body, ",\"monitor_noise_dbm\":-97,") != NULL);
    ASSERT(strstr(g_body, "mon_r0_noise") == NULL);
    g_now += RADIO_NOISE_STALE_MS + 1;
    open_log();
    jsonl_emit_sensor_health(&g_s);
    ASSERT_EQ(jsonl_end(), 1);
    ASSERT(strstr(g_body, "noise") == NULL);
}

static void test_sensor_health_several_radios(void) {
    jsonl_begin();
    mon_radios_add("mon0"); mon_radios_add("mon1"); mon_radios_add("mon2");
    note(RADIO_NOISE_SENSOR, 0, -97);
    note(RADIO_NOISE_SENSOR, 2, -88);
    note(RADIO_NOISE_DF, 1, -60);                  /* not a sensor radio's */
    jsonl_emit_sensor_health(&g_s);
    ASSERT_EQ(jsonl_end(), 1);
    ASSERT(strstr(g_body, "\"monitor_noise_dbm\":-97") != NULL);
    ASSERT(strstr(g_body, "\"mon_r0_noise_dbm\":-97") != NULL);
    ASSERT(strstr(g_body, "mon_r1_noise_dbm") == NULL);
    ASSERT(strstr(g_body, "\"mon_r2_noise_dbm\":-88") != NULL);
}

static void test_df_radio_noise(void) {
    jsonl_begin();
    df_radio_add("mon0", 0, 0); df_radio_add("dfx", 0, 0);
    jsonl_emit_wifi_df(&g_s);                      /* a line each, no level */
    ASSERT_EQ(read_log(), 2);
    ASSERT(strstr(g_body, "noise") == NULL);

    open_log();
    note(RADIO_NOISE_SENSOR, 0, -97);
    note(RADIO_NOISE_SENSOR, 1, -50);              /* not the DF radio's */
    jsonl_emit_wifi_df(&g_s);
    ASSERT_EQ(read_log(), 2);
    const char *r1 = strchr(g_body, '\n');
    ASSERT(strstr(g_body, "\"noise_dbm\":-97") != NULL);
    ASSERT(r1 && strstr(r1, "noise") == NULL);
    jsonl_end();
}

/* The signature: has / has not, and 3 dB bands (-97 is in the same one
 * as -98, -95 is not). */
static void test_df_radio_signature(void) {
    jsonl_begin();
    df_radio_add("mon0", 0, 0); df_radio_add("dfx", 0, 0);
    jsonl_emit_wifi_df(&g_s);                      /* 2 lines */
    note(RADIO_NOISE_DF, 1, -97);
    jsonl_emit_wifi_df(&g_s);                      /* 3: a level held */
    note(RADIO_NOISE_DF, 1, -99);                  /* -98 */
    jsonl_emit_wifi_df(&g_s);                      /* suppressed */
    note(RADIO_NOISE_DF, 1, -89);                  /* -95 */
    jsonl_emit_wifi_df(&g_s);                      /* 4: another band */
    g_now += RADIO_NOISE_STALE_MS + 1;
    jsonl_emit_wifi_df(&g_s);                      /* 5: none held */
    ASSERT_EQ(jsonl_end(), 5);
    ASSERT(strstr(g_body, "\"noise_dbm\":-97") != NULL);
    ASSERT(strstr(g_body, "\"noise_dbm\":-98") == NULL);
    ASSERT(strstr(g_body, "\"noise_dbm\":-95") != NULL);
}

/* ── The 802.11 path ────────────────────────────────────────── */

#ifdef WITH_PCAP
/* Radiotap (bit 6 when `noise`), then a Probe Request header
 * (IEEE 802.11-2020 9.2.4.1, subtype 4) and a wildcard SSID. */
static int rt_frame(uint8_t *f, int cap, int noise, uint8_t flags) {
    static const uint8_t bc[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
    static const uint8_t sa[6] = {0x02,0x00,0x00,0x22,0x00,0x01};
    fb_t b; fb_init(&b, f, cap);
    fb_rt_t rt; memset(&rt, 0, sizeof(rt));
    rt.has_flags = 1;   rt.flags = flags;
    rt.has_channel = 1; rt.freq_mhz = 2437;
    rt.has_signal = 1;  rt.dbm = -48;
    rt.has_noise = noise != 0; rt.noise = (int8_t)noise;
    fb_radiotap(&b, &rt);
    fb_hdr_t h; memset(&h, 0, sizeof(h));
    h.type = 0; h.subtype = 4;
    h.a1 = bc; h.a2 = sa; h.a3 = bc;
    fb_dot11_hdr(&b, &h);
    fb_u8(&b, 0); fb_u8(&b, 0);
    return fb_ok(&b) ? b.len : -1;
}

static void dispatch(int radio, int noise, uint8_t flags) {
    uint8_t f[96];
    const uint8_t *fs[1] = { f };
    int ls[1] = { rt_frame(f, sizeof(f), noise, flags) };
    uint32_t sec = 1700000000, usec = 1000;
    ASSERT(ls[0] > 0);
    ASSERT_EQ(probe_test_dispatch_radio(radio, fs, ls, &sec, &usec, 1), 1);
}

/* A frame reaches the level of the radio it came from, a copy the
 * de-duplication drops included. */
static void test_path_feeds_the_radio_it_came_from(void) {
    fresh();
    sloth_clock_test_set(fake_mono, fake_wall);
    memset(&g_s, 0, sizeof(g_s));
    probe_clear();
    mon_radios_reset();
    mon_radios_add("mon0"); mon_radios_add("mon1");
    dispatch(0, 0, 0);                             /* bit 6 clear */
    ASSERT_EQ(lev(0), 1);
    dispatch(0, -97, RT_F_BADFCS);
    ASSERT_EQ(lev(0), 1);
    dispatch(0, -97, 0);
    dispatch(1, -88, 0);                           /* the same frame: dropped */
    ASSERT_EQ((long long)mon_radios_dup_total() > 0, 1);
    ASSERT_EQ(lev(0), -97);
    ASSERT_EQ(lev(1), -88);
    sloth_clock_test_set(NULL, NULL);
    mon_radios_reset();
    radio_noise_reset();
    probe_clear();
}
#endif

void run_radio_noise_tests(void) {
    TEST_SUITE("radio_noise - per-radio noise floor");
    RUN_TEST(test_mean_is_per_radio_and_rounded);
    RUN_TEST(test_mean_is_recent);
    RUN_TEST(test_frames_that_do_not_count);
    RUN_TEST(test_a_stale_level_is_not_held);
    RUN_TEST(test_sensor_health_one_radio);
    RUN_TEST(test_sensor_health_several_radios);
    RUN_TEST(test_df_radio_noise);
    RUN_TEST(test_df_radio_signature);
#ifdef WITH_PCAP
    RUN_TEST(test_path_feeds_the_radio_it_came_from);
#endif
}
