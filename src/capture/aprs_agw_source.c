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

/* One raw AX.25 frame off the AGW socket: decoded and, when it is a
 * well-formed UI frame, fed into the station/packet table with the
 * fields this slice can read. A frame that is not a UI frame
 * (digipeater overflow, no end-of-address, a control or PID this is
 * not, an address that is not a callsign) is dropped here with no
 * counter of its own - aprs_agw_reader_t already counts every raw
 * frame it hands back (aprs_agw_source_configure()'s caller can read
 * those), and a new drop counter is a stored field, which is #254
 * slice 4. */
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
