#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "aprs.h"
#include "aprs_ax25.h"
#include "run_flag.h"
#include "capture/aprs_agw_source.h"
#include "sloth_clock.h"
#include "worker_thread.h"

/* Contract in aprs_agw_source.h. */

#define APRS_AGW_SOURCE_STEP_MS 100  /* stop is noticed within this */

static int                 g_configured;
static pthread_t           g_thread;
static capture_run_flag_t  g_running = CAPTURE_RUN_FLAG_INIT;
static aprs_agw_reader_t   g_reader;  /* worker-owned (or the test's) */

/* The full digipeater path as a monitor-style string: each element
 * "CALL" or "CALL*" (repeated), comma-joined, newest (rightmost) last.
 * Bounded; an element that would not fit whole is never started, so
 * the string never ends mid-call. */
static void build_path(const aprs_ax25_ui_t *ui, char *out, size_t outsz) {
    size_t o = 0;
    out[0] = '\0';
    for (int i = 0; i < ui->ndigi; i++) {
        char elem[APRS_CALL_MAX + 2];
        snprintf(elem, sizeof(elem), "%s%s", ui->digi[i].call,
                 ui->digi[i].repeated ? "*" : "");
        size_t el = strlen(elem);
        size_t need = el + (o ? 1 : 0);
        if (o + need >= outsz) break;
        if (o) out[o++] = ',';
        memcpy(out + o, elem, el);
        o += el;
        out[o] = '\0';
    }
}

/* One raw AX.25 frame off the AGW socket: decoded and, when it is a
 * well-formed UI frame, fed into the station/packet table. A frame
 * that is not a UI frame (digipeater overflow, no end-of-address, a
 * control or PID this is not, an address that is not a callsign) is
 * dropped here with no counter of its own - aprs_agw_reader_t already
 * counts every raw frame it hands back (aprs_agw_source_configure()'s
 * caller can read those).
 *
 * #254 slice 4: the destination (tocall), the full digipeater path,
 * and the three shapes the information field can take beyond a plain
 * position/status/comment - a third-party header (the sender is
 * gating RF: aprs_ax25.h), a positionless weather report, and a
 * message/ack/rej/bulletin/announcement (addressee and kind only,
 * never the text - owner ruling 2026-11-30). The three are mutually
 * exclusive by data type indicator, so trying each costs nothing when
 * the frame is none of them. */
static void on_frame(void *ctx, uint8_t port, const uint8_t *ax25, size_t len) {
    (void)ctx;
    aprs_ax25_ui_t ui;
    if (aprs_ax25_ui_decode(ax25, len, &ui) != APRS_AX25_OK) return;

    /* The digipeater nearest the receiver: the last (rightmost) one
     * whose H bit says it has repeated the frame, else the source
     * itself (heard direct). */
    const char *heard = ui.source;
    for (int i = ui.ndigi - 1; i >= 0; i--) {
        if (ui.digi[i].repeated) { heard = ui.digi[i].call; break; }
    }

    time_t   wall    = sloth_wall();
    uint64_t mono_ms = sloth_mono_ms();

    aprs_packet_t p;
    memset(&p, 0, sizeof(p));
    p.chan  = port;
    p.utime = wall;
    snprintf(p.source, sizeof(p.source), "%s", ui.source);
    snprintf(p.heard,  sizeof(p.heard),  "%s", heard);
    snprintf(p.name,   sizeof(p.name),   "%s", ui.source);
    p.level = -1;    /* absent: no Dire Wolf audio level on this path */
    p.error = -1;    /* absent: no Dire Wolf decode-error bits either */
    p.dti   = ui.info_len > 0 ? (char)ui.info[0] : '\0';
    snprintf(p.tocall, sizeof(p.tocall), "%s", ui.dest);
    build_path(&ui, p.path, sizeof(p.path));

    aprs_third_party_t tp;
    if (aprs_info_third_party(ui.info, ui.info_len, &tp) == 0) p.is_igate = 1;

    aprs_wx_t wx;
    if (aprs_info_weather_decode(ui.info, ui.info_len, &wx) == 0) {
        p.wx_has             = (int)wx.has;
        p.wx_wind_dir_deg    = wx.wind_dir_deg;
        p.wx_wind_mph        = wx.wind_mph;
        p.wx_gust_mph        = wx.gust_mph;
        p.wx_temp_f          = wx.temp_f;
        p.wx_rain_1h_cin     = wx.rain_1h_cin;
        p.wx_rain_24h_cin    = wx.rain_24h_cin;
        p.wx_rain_mid_cin    = wx.rain_midnight_cin;
        p.wx_humidity_pct    = wx.humidity_pct;
        p.wx_pressure_dmbar  = wx.pressure_dmbar;
        p.wx_luminosity_wm2  = wx.luminosity_wm2;
    }

    aprs_msg_t msg;
    if (aprs_info_message_decode(ui.info, ui.info_len, &msg) == 0) {
        p.msg_kind = (int)msg.kind;
        snprintf(p.msg_addressee, sizeof(p.msg_addressee), "%s", msg.addressee);
        /* msg.text and msg.id are never copied onto p: owner ruling
         * 2026-11-30, #254 - addressee and counts only. */
    }

    aprs_feed_packet(&p, wall, mono_ms);
}

int aprs_agw_source_configure(const char *host, int port, char *err, size_t errsz) {
    g_configured = 0;
    if (aprs_agw_reader_init(&g_reader, host, port, on_frame, NULL,
                             err, errsz) != 0)
        return -1;
    g_configured = 1;
    return 0;
}

int aprs_agw_source_configured(void) { return g_configured; }

aprs_agw_rd_state_t aprs_agw_source_step_once(uint64_t mono_ms) {
    return aprs_agw_reader_step(&g_reader, mono_ms);
}

static void *aprs_agw_source_thread(void *arg) {
    (void)arg;
    while (capture_run_flag_get(&g_running)) {
        aprs_agw_reader_step(&g_reader, sloth_mono_ms());
        struct timespec ts = { 0, APRS_AGW_SOURCE_STEP_MS * 1000000L };
        nanosleep(&ts, NULL);
    }
    return NULL;
}

void aprs_agw_source_run(void) {
    if (!g_configured || capture_run_flag_get(&g_running)) return;
    capture_run_flag_set(&g_running, 1);
    if (worker_thread_create(&g_thread, aprs_agw_source_thread, NULL) != 0)
        capture_run_flag_set(&g_running, 0);
}

void aprs_agw_source_stop(void) {
    if (capture_run_flag_take(&g_running))
        pthread_join(g_thread, NULL);
    aprs_agw_reader_close(&g_reader);
    g_configured = 0;
}
