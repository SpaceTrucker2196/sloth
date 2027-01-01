#include <stdio.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/time.h>
#include <unistd.h>
#include "runner.h"
#include "sloth.h"
#include "sloth_clock.h"
#include "reset_all.h"
#include "fake_platform.h"
#include "alerts.h"
#include "alerts/rules.h"
#include "sys_status.h"
#include "adsb.h"
#include "aprs.h"
#include "rtl433.h"
#include "rf_side.h"
#include "rf_trim.h"
#include "capture_side.h"
#include "capture/adsb_reader.h"
#include "capture/aprs_reader.h"
#include "capture/rtl433_reader.h"
#include "capture/victron_reader.h"
#include "capture/vdl2_reader.h"
#include "rf/rf_args.h"

/*
 * sloth-rf's startup trim (src/rf_trim.h, owner 2026-11-18).
 *
 * The host's USB devices are served through the fake platform's /sys
 * table (tests/fake_platform.h), the seam src/sys_status.c reads every
 * /sys file through; sys_path_ok() admits nothing outside /proc and
 * /sys, so a tree in a temporary directory could not be read by the
 * code under test, and the fake is how every other sysfs read in this
 * suite is stood in. The IDs are the ones sys_usb_table[] cites
 * (usb.ids): 0bda:2838 RTL2838, 1546:01a8 u-blox 8, 0bda:0811 the
 * Realtek Wi-Fi adapter, 1d6b:0002 the Linux root hub (not in the
 * table). Nothing opens a device; the decoder SPECs name files that do
 * not exist and no worker thread is started.
 *
 * Every absence assertion names the mutation it was seen red under
 * (agents/AGENTS.md).
 */

#define USB "/sys/bus/usb/devices/"

/* A trimmed SPEC is NULL: compared as text, so a wrong trim fails the
 * assertion instead of crashing the suite. */
#define S(x) ((x) ? (x) : "(null)")

static void usb_dev(const char *port, const char *vid, const char *pid) {
    char p[96], v[16];
    snprintf(p, sizeof(p), USB "%s/idVendor", port);
    snprintf(v, sizeof(v), "%s\n", vid);
    ASSERT_EQ(fake_sys_put(p, v), 0);
    snprintf(p, sizeof(p), USB "%s/idProduct", port);
    snprintf(v, sizeof(v), "%s\n", pid);
    ASSERT_EQ(fake_sys_put(p, v), 0);
}

/* W9FJC's shape: a root hub, a GNSS receiver, a Wi-Fi adapter and the
 * Bluetooth controller's interface, no SDR. */
static void host_without_sdr(void) {
    fake_net_reset();
    usb_dev("usb1", "1d6b", "0002");
    usb_dev("1-3", "1546", "01a8");
    usb_dev("1-4", "0bda", "0811");
    ASSERT_EQ(fake_sys_put(USB "1-4:1.0/uevent", "DRIVER=rtl88xxau\n"), 0);
}

static void host_with_sdr(void) {
    host_without_sdr();
    usb_dev("1-1.2", "0bda", "2838");
}

/* ── detection ───────────────────────────────────────────────────── */

static int g_full_calls;
static int full_list(const char *dir, char *names, int name_sz, int max) {
    (void)dir;
    g_full_calls++;
    for (int i = 0; i < max; i++)
        snprintf(names + (size_t)i * (size_t)name_sz, (size_t)name_sz, "1-%d", i + 1);
    return max;
}

/* An RTL-SDR among the others is present and named; without it absent.
 * A root hub or an interface whose IDs would match is not a device
 * (usb_dev_name()). A sysfs that cannot be listed, or a list that fills
 * the buffer, is unknown: a "no SDR" read off a list cut short would
 * trim a decoder on a host that has one. Seen red with the n >= max
 * test removed from sys_usb_has_kind() (absent, not unknown). */
static void test_detect(void) {
    char d[128];
    host_with_sdr();
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_PRESENT);
    ASSERT_STR(d, "Realtek RTL2838 DVB-T (RTL-SDR) (0bda:2838 at usb:1-1.2)");

    host_without_sdr();
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_ABSENT);
    ASSERT_STR(d, "");
    /* The root hub given an SDR's ID is still a root hub. */
    usb_dev("usb2", "0bda", "2838");
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_ABSENT);

    /* Every SDR row of the table counts, not only the RTL2832U. */
    host_without_sdr();
    usb_dev("1-2", "1d50", "6089");
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_PRESENT);
    ASSERT(strstr(d, "HackRF One") != NULL);

    /* An RTL2832U stick under its maker's own ID (systemd's
     * software-radio hwdb, osmocom librtlsdr's known_devices[]) is an
     * SDR, not "no SDR". Seen red with that row removed from
     * sys_usb_table[] (absent, so the decoders would be trimmed). */
    host_without_sdr();
    usb_dev("1-2", "0ccd", "00d3");
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_PRESENT);
    ASSERT(strstr(d, "Terratec") != NULL);

    /* A device whose ID cannot be read might be the SDR: with none
     * found, cannot tell. Its idProduct alone is unreadable here (the
     * idVendor parses). Seen red with the unread flag ignored in
     * sys_usb_has_kind() (absent). */
    host_without_sdr();
    ASSERT_EQ(fake_sys_put(USB "1-2/idVendor", "0bda\n"), 0);
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_UNKNOWN);
    /* ... and an SDR found elsewhere still decides it. */
    usb_dev("1-1.2", "0bda", "2838");
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_PRESENT);

    /* No /sys/bus/usb at all. */
    fake_net_reset();
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_UNKNOWN);

    /* A list as long as the buffer: cannot tell. */
    int (*saved)(const char *, char *, int, int) = g_platform.sys_list;
    g_platform.sys_list = full_list;
    g_full_calls = 0;
    ASSERT_EQ(rf_trim_detect(d, (int)sizeof(d)), RF_SDR_UNKNOWN);
    ASSERT_EQ(g_full_calls, 1);
    g_platform.sys_list = saved;
    fake_net_reset();
}

/* ── the trim ────────────────────────────────────────────────────── */

static char g_log[2048];

static int apply(rf_flags_t *f, int have_gps, int no_trim, int sdr) {
    FILE *fp = tmpfile();
    ASSERT(fp != NULL);
    int r = rf_trim_apply(f, have_gps, no_trim, sdr, "Realtek RTL2838 DVB-T (RTL-SDR)", fp);
    g_log[0] = '\0';
    if (fp) {
        rewind(fp);
        size_t n = fread(g_log, 1, sizeof(g_log) - 1, fp);
        g_log[n] = '\0';
        fclose(fp);
    }
    return r;
}

static rf_flags_t beta_site(void) {
    rf_flags_t f = RF_FLAGS_INIT;
    f.adsb = "/run/readsb/aircraft.json";
    f.aprs = "/var/lib/direwolf/aprs.log";
    f.aprs_freq = 144390000u;
    f.aprs_silent_h = 4;
    f.rtl433 = "/var/lib/rtl_433/events.jsonl";
    f.victron = "/var/lib/sloth-va/victron.jsonl";
    return f;
}

/* An SDR attached: every input kept, and it says which SDR. Seen red
 * with rf_trim_apply()'s RF_SDR_PRESENT return removed. */
static void test_present_keeps_all(void) {
    rf_flags_t f = beta_site();
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_PRESENT), RF_TRIM_GO);
    ASSERT_STR(S(f.adsb), "/run/readsb/aircraft.json");
    ASSERT_STR(S(f.aprs), "/var/lib/direwolf/aprs.log");
    ASSERT_EQ(f.aprs_freq, 144390000u);
    ASSERT_EQ(f.aprs_silent_h, 4);
    ASSERT_STR(S(f.rtl433), "/var/lib/rtl_433/events.jsonl");
    ASSERT_STR(S(f.victron), "/var/lib/sloth-va/victron.jsonl");
    ASSERT_STR(g_log, "sloth-rf: SDR attached: Realtek RTL2838 DVB-T (RTL-SDR); "
                      "decoder inputs kept\n");
    for (int i = 0; i < SYS_SRC_COUNT; i++) ASSERT_EQ(rf_trim_trimmed(i, NULL, 0), 0);
    rf_trim_reset();
}

/* No SDR: the three local decoder files go, each named with the reason,
 * --aprs with its two qualifiers; --gps (have_gps) and --victron stay.
 * Seen red with the --rtl433 branch removed from rf_trim_apply() (the
 * file kept, its line and its trimmed mark absent). */
static void test_absent_trims_local(void) {
    rf_flags_t f = beta_site();
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT(f.adsb == NULL);
    ASSERT(f.aprs == NULL);
    ASSERT_EQ(f.aprs_freq, 0u);
    ASSERT_EQ(f.aprs_silent_h, -1);
    ASSERT(f.rtl433 == NULL);
    ASSERT_STR(S(f.victron), "/var/lib/sloth-va/victron.jsonl");
    ASSERT_STR(g_log,
        "sloth-rf: --adsb /run/readsb/aircraft.json not started: no SDR on USB "
        "at startup (no known SDR USB ID under /sys/bus/usb/devices); "
        "--no-sdr-trim keeps it\n"
        "sloth-rf: --aprs /var/lib/direwolf/aprs.log not started (with its "
        "--aprs-freq / --aprs-silent-hours): no SDR on USB at startup (no known "
        "SDR USB ID under /sys/bus/usb/devices); --no-sdr-trim keeps it\n"
        "sloth-rf: --rtl433 /var/lib/rtl_433/events.jsonl not started: no SDR on "
        "USB at startup (no known SDR USB ID under /sys/bus/usb/devices); "
        "--no-sdr-trim keeps it\n");
    char spec[64];
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_ADSB, spec, (int)sizeof(spec)), 1);
    ASSERT_STR(spec, "/run/readsb/aircraft.json");
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_APRS, spec, (int)sizeof(spec)), 1);
    ASSERT_STR(spec, "/var/lib/direwolf/aprs.log");
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_RTL433, spec, (int)sizeof(spec)), 1);
    ASSERT_STR(spec, "/var/lib/rtl_433/events.jsonl");
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_VICTRON, NULL, 0), 0);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_GNSS, NULL, 0), 0);
    rf_trim_reset();
}

/* A decoder's socket is never trimmed: what feeds it may take its
 * samples from an SDR on another machine. With it left, the run has
 * something to read even with no --gps. Seen red with the
 * ADSB_SPEC_FILE test removed from rf_trim_apply() (sbs:// trimmed and
 * NOTHING_LEFT returned). */
static void test_network_adsb_kept(void) {
    rf_flags_t f = RF_FLAGS_INIT;
    f.adsb = "sbs://127.0.0.1:30003";
    f.rtl433 = "file:///var/lib/rtl_433/events.jsonl";
    ASSERT_EQ(apply(&f, 0, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.adsb), "sbs://127.0.0.1:30003");
    ASSERT(f.rtl433 == NULL);
    ASSERT(strstr(g_log, "--adsb") == NULL);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_ADSB, NULL, 0), 0);
    f.adsb = "beast://127.0.0.1";
    ASSERT_EQ(apply(&f, 0, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.adsb), "beast://127.0.0.1");
    rf_trim_reset();
}

/* --no-sdr-trim keeps every input with no SDR in sight, and says so.
 * Seen red with the no_trim return removed. */
static void test_override_keeps_all(void) {
    rf_flags_t f = beta_site();
    ASSERT_EQ(apply(&f, 0, 1, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.adsb), "/run/readsb/aircraft.json");
    ASSERT_STR(S(f.aprs), "/var/lib/direwolf/aprs.log");
    ASSERT_EQ(f.aprs_freq, 144390000u);
    ASSERT_STR(S(f.rtl433), "/var/lib/rtl_433/events.jsonl");
    ASSERT_STR(g_log, "sloth-rf: --no-sdr-trim: every decoder input is started "
                      "whatever USB lists\n");
    for (int i = 0; i < SYS_SRC_COUNT; i++) ASSERT_EQ(rf_trim_trimmed(i, NULL, 0), 0);
    rf_trim_reset();
}

/* sysfs could not tell: nothing trimmed. Seen red with the
 * RF_SDR_UNKNOWN return removed (treated as absent). */
static void test_unknown_trims_nothing(void) {
    rf_flags_t f = beta_site();
    ASSERT_EQ(apply(&f, 0, 0, RF_SDR_UNKNOWN), RF_TRIM_GO);
    ASSERT_STR(S(f.adsb), "/run/readsb/aircraft.json");
    ASSERT_STR(S(f.aprs), "/var/lib/direwolf/aprs.log");
    ASSERT_STR(S(f.rtl433), "/var/lib/rtl_433/events.jsonl");
    ASSERT_STR(g_log, "sloth-rf: cannot list /sys/bus/usb/devices: no input trimmed\n");
    rf_trim_reset();
}

/* A SPEC that does not parse is not trimmed, so rf_flags_check()
 * refuses it on a host with no SDR exactly as on one with: a typo is
 * not hidden until the day an SDR is plugged in. Seen red with the
 * parse guard dropped from the --adsb branch (an unparsed SPEC trimmed). */
static void test_bad_spec_is_left_to_refuse(void) {
    rf_flags_t f = RF_FLAGS_INIT;
    f.adsb = "relative.json";
    f.aprs = "relative.log";
    f.rtl433 = "relative.jsonl";
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.adsb), "relative.json");
    ASSERT_STR(S(f.aprs), "relative.log");
    ASSERT_STR(S(f.rtl433), "relative.jsonl");
    ASSERT_STR(g_log, "");
    rf_trim_reset();
}

/* Everything trimmed and nothing else: NOTHING_LEFT, which main()
 * says on stderr before running on idle (its socket then serves the
 * not_installed rows). --gps or --victron left over is a run. No input
 * at all is today's run (nothing trimmed, so not this case). Seen red
 * with have_gps dropped from the NOTHING_LEFT test. */
static void test_nothing_left(void) {
    rf_flags_t f = RF_FLAGS_INIT;
    f.adsb = "/run/readsb/aircraft.json";
    f.rtl433 = "/var/lib/rtl_433/events.jsonl";
    ASSERT_EQ(apply(&f, 0, 0, RF_SDR_ABSENT), RF_TRIM_NOTHING_LEFT);
    f.adsb = "/run/readsb/aircraft.json";
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    f.adsb = "/run/readsb/aircraft.json";
    f.victron = "/var/lib/sloth-va/victron.jsonl";
    ASSERT_EQ(apply(&f, 0, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    rf_flags_t none = RF_FLAGS_INIT;
    ASSERT_EQ(apply(&none, 0, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(g_log, "");
    rf_trim_reset();
}

/* ── end to end: the rows and SENSOR_SOURCE_DOWN ─────────────────── */

TEST_STATE(g_s);

static uint64_t g_mono;
static time_t   g_wall;
static uint64_t pin_mono(void) { return g_mono; }
static time_t   pin_wall(void) { return g_wall; }
static int g_down_created;

static void hook(const alert_t *a, time_t now, const char *reason) {
    (void)now;
    if (a->type == ALERT_TYPE_SENSOR_SOURCE_DOWN && !reason && a->event_seq == 1)
        g_down_created++;
}

/* main()'s order on W9FJC's /etc/default/sloth-rf: parse, detect,
 * trim, check (which configures the readers left); then the poll's
 * health stages, sys_status and the rules, for long enough that a
 * configured decoder whose file never appears is judged stale. Returns
 * the SENSOR_SOURCE_DOWN incidents opened. */
static int run_w9fjc(int sdr_attached) {
    static const char *const args[] = {
        "sloth-rf", "--gps", "gpsd://127.0.0.1:2947",
        "--adsb", "/nonexistent/sloth-test/aircraft.json",
        "--aprs", "/nonexistent/sloth-test/aprs.log", "--aprs-freq", "144390000",
        "--rtl433", "/nonexistent/sloth-test/events.jsonl",
    };
    const int argc = (int)(sizeof(args) / sizeof(args[0]));
    if (sdr_attached) host_with_sdr(); else host_without_sdr();
    g_mono = 5000000;
    g_wall = (time_t)1800000000;
    sloth_clock_test_set(pin_mono, pin_wall);
    sys_status_reset();
    alerts_clear();
    memset(&g_s, 0, sizeof(g_s));
    /* sloth-rf's shape: its side and no capture's. */
    rf_side_install();
    sys_status_set_capture_side(NULL);
    g_down_created = 0;
    alerts_set_incident_hook(hook);

    rf_args_t a;
    FILE *devnull = fopen("/dev/null", "w");
    ASSERT_EQ(rf_args_parse(argc, (char **)args, &a), -1);
    char d[128] = "";
    int sdr = rf_trim_detect(d, (int)sizeof(d));
    ASSERT_EQ(sdr, sdr_attached ? RF_SDR_PRESENT : RF_SDR_ABSENT);
    ASSERT_EQ(rf_trim_apply(&a.rf, a.gnss.gps != NULL, a.no_sdr_trim, sdr, d,
                            devnull ? devnull : stderr), RF_TRIM_GO);
    if (devnull) fclose(devnull);
    /* The check announces each reader it configures on stderr; that is
     * tests/test_rf_args.c's to pin, and noise here. */
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    int null_fd = open("/dev/null", O_WRONLY);
    if (null_fd >= 0) { dup2(null_fd, STDERR_FILENO); close(null_fd); }
    int rc = rf_args_check(&a);
    fflush(stderr);
    if (saved >= 0) { dup2(saved, STDERR_FILENO); close(saved); }
    ASSERT_EQ(rc, 0);

    for (int i = 0; i < SENSOR_SRC_STALE_S + 60; i++) {
        g_mono += 1000;
        g_wall += 1;
        adsb_health_poll(&g_s, g_wall, g_mono);
        aprs_health_poll(&g_s, g_wall, g_mono);
        rtl433_health_poll(&g_s, g_wall);
        sys_status_poll(&g_s, g_wall, g_mono);
        alerts_update(&g_s);
    }
    return g_down_created;
}

static void run_end(void) {
    alerts_set_incident_hook(NULL);
    adsb_reader_stop();
    aprs_reader_stop();
    rtl433_reader_stop();
    victron_reader_stop();
    vdl2_reader_stop();
    capture_side_install();
    sloth_reset_all();
    fake_net_reset();
    sys_status_reset();
    sloth_clock_test_set(NULL, NULL);
}

/* No SDR: the three rows read not_installed with the SPEC that was
 * given, and SENSOR_SOURCE_DOWN never opens for them, past the stale
 * span. The control is the same run with an SDR on USB: the readers
 * are configured, their files never appear, every row is stale and the
 * rule opens three incidents - so the zero below is the trim's and not
 * a run that judged nothing. Seen red with the trim skipped
 * (rf_trim_apply() returning RF_TRIM_GO before trimming: three rows
 * stale, three incidents) and, separately, with the not_installed test
 * removed from rule_sensor_source_down() (three incidents on the
 * not_installed rows once SENSOR_SRC_STALE_S had passed). */
static void test_rows_and_source_down(void) {
    ASSERT_EQ(run_w9fjc(1), 3);
    const sys_snapshot_t *sn = sys_status_get();
    ASSERT_EQ(sn->src[SYS_SRC_ADSB].state, SYS_ST_STALE);
    ASSERT_EQ(sn->src[SYS_SRC_RTL433].state, SYS_ST_STALE);
    run_end();

    ASSERT_EQ(run_w9fjc(0), 0);
    sn = sys_status_get();
    static const int ids[] = { SYS_SRC_ADSB, SYS_SRC_APRS, SYS_SRC_RTL433 };
    static const char *const eps[] = {
        "/nonexistent/sloth-test/aircraft.json", "/nonexistent/sloth-test/aprs.log",
        "/nonexistent/sloth-test/events.jsonl",
    };
    for (int i = 0; i < 3; i++) {
        const sys_source_t *o = &sn->src[ids[i]];
        ASSERT_EQ(o->state, SYS_ST_NOT_INSTALLED);
        ASSERT_STR(o->endpoint, eps[i]);
        ASSERT_STR(o->detail, "not started: no SDR on USB at startup "
                              "(--no-sdr-trim keeps it)");
    }
    ASSERT_STR(sys_src_state_name(SYS_ST_NOT_INSTALLED), "not_installed");
    /* --victron was not given: not_configured, not trimmed. */
    ASSERT_EQ(sn->src[SYS_SRC_VICTRON].state, SYS_ST_NOT_CONFIGURED);
    /* The readers were never configured. */
    ASSERT_EQ(adsb_reader_configured(), 0);
    run_end();
}

/* ── the fail-open guard: a recently written input file is kept ──── */

/* The mtime table the guard reads through rf_trim_test_set_mtime(): a
 * path not listed is a file that is not there. Ages are against the
 * pinned wall clock g_wall. */
static struct { const char *path; time_t mtime; int err; } g_mt[4];
static int g_mt_n;

static int fake_mtime(const char *path, time_t *mtime) {
    for (int i = 0; i < g_mt_n; i++)
        if (strcmp(g_mt[i].path, path) == 0) {
            if (g_mt[i].err) return g_mt[i].err;
            *mtime = g_mt[i].mtime;
            return 0;
        }
    return ENOENT;
}

static void mt_reset(void) { g_mt_n = 0; }
static void mt_put(const char *path, long age) {
    g_mt[g_mt_n].path = path;
    g_mt[g_mt_n].mtime = g_wall - (time_t)age;
    g_mt[g_mt_n].err = 0;
    g_mt_n++;
}
static void mt_put_err(const char *path, int err) {
    g_mt[g_mt_n].path = path;
    g_mt[g_mt_n].mtime = 0;
    g_mt[g_mt_n].err = err;
    g_mt_n++;
}
static void mt_put_at(const char *path, time_t mtime) {
    g_mt[g_mt_n].path = path;
    g_mt[g_mt_n].mtime = mtime;
    g_mt[g_mt_n].err = 0;
    g_mt_n++;
}

static void guard_begin(void) {
    g_mono = 5000000;
    g_wall = (time_t)1800000000;
    sloth_clock_test_set(pin_mono, pin_wall);
    mt_reset();
    rf_trim_test_set_mtime(fake_mtime);
}

static void guard_end(void) {
    mt_reset();
    rf_trim_test_set_mtime(fake_mtime);   /* the suite's hermetic default */
    sloth_clock_test_set(NULL, NULL);
    rf_trim_reset();
}

#define APRS_LOG "/var/lib/direwolf/aprs.log"
#define ADSB_JSON "/run/readsb/aircraft.json"
#define RTL_LOG "/var/lib/rtl_433/events.jsonl"

/* No SDR, but Dire Wolf on a sound-card TNC wrote aprs.log five
 * minutes ago: --aprs is kept with its qualifiers and says why, while
 * --adsb (no file) and --rtl433 (unwritten for 25 h) are trimmed as
 * before. Seen red with the guard dropped from the --aprs branch
 * (written_recently() call removed: aprs trimmed, its mark set, the
 * kept line absent). */
static void test_fresh_aprs_kept(void) {
    guard_begin();
    mt_put(APRS_LOG, 300);
    mt_put(RTL_LOG, 25L * 3600L);
    rf_flags_t f = beta_site();
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.aprs), APRS_LOG);
    ASSERT_EQ(f.aprs_freq, 144390000u);
    ASSERT_EQ(f.aprs_silent_h, 4);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_APRS, NULL, 0), 0);
    ASSERT(f.adsb == NULL);
    ASSERT(f.rtl433 == NULL);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_ADSB, NULL, 0), 1);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_RTL433, NULL, 0), 1);
    ASSERT_STR(g_log,
        "sloth-rf: --adsb " ADSB_JSON " not started: no SDR on USB "
        "at startup (no known SDR USB ID under /sys/bus/usb/devices); "
        "--no-sdr-trim keeps it\n"
        "sloth-rf: --aprs " APRS_LOG " kept: no SDR on USB but its file was "
        "written 300 s ago (another feed writes it; trimmed when unwritten "
        "for 86400 s)\n"
        "sloth-rf: --rtl433 " RTL_LOG " not started: no SDR on "
        "USB at startup (no known SDR USB ID under /sys/bus/usb/devices); "
        "--no-sdr-trim keeps it\n");
    guard_end();
}

/* Each decoder's window, at its edge: aircraft.json is kept at 600 s
 * and trimmed at 601 (readsb rewrites it every second), the event logs
 * kept at 24 h and trimmed a second later (they are written only on a
 * decode). Seen red with the comparison inverted in written_recently()
 * (a > window: every case flips) and, separately, with the event logs
 * given the ADS-B window (aprs and rtl433 at 24 h trimmed). */
static void test_windows(void) {
    static const struct { long adsb, ev; int kept; } c[] = {
        { 0, 0, 1 },
        { RF_TRIM_FRESH_ADSB_S, RF_TRIM_FRESH_EVENTS_S, 1 },
        { RF_TRIM_FRESH_ADSB_S + 1, RF_TRIM_FRESH_EVENTS_S + 1, 0 },
    };
    ASSERT_EQ(RF_TRIM_FRESH_ADSB_S, 600L);
    ASSERT_EQ(RF_TRIM_FRESH_EVENTS_S, 86400L);
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        guard_begin();
        mt_put(ADSB_JSON, c[i].adsb);
        mt_put(APRS_LOG, c[i].ev);
        mt_put(RTL_LOG, c[i].ev);
        rf_flags_t f = beta_site();
        ASSERT_EQ(apply(&f, 0, 0, RF_SDR_ABSENT), RF_TRIM_GO);
        ASSERT_EQ(f.adsb != NULL, c[i].kept);
        ASSERT_EQ(f.aprs != NULL, c[i].kept);
        ASSERT_EQ(f.rtl433 != NULL, c[i].kept);
        ASSERT_EQ(rf_trim_trimmed(SYS_SRC_ADSB, NULL, 0), !c[i].kept);
        ASSERT_EQ(rf_trim_trimmed(SYS_SRC_APRS, NULL, 0), !c[i].kept);
        ASSERT_EQ(rf_trim_trimmed(SYS_SRC_RTL433, NULL, 0), !c[i].kept);
        guard_end();
    }
    /* A recently written aircraft.json alone, with nothing else given:
     * not NOTHING_LEFT, since the guard left a reader. */
    guard_begin();
    mt_put(ADSB_JSON, 1);
    rf_flags_t g = RF_FLAGS_INIT;
    g.adsb = ADSB_JSON;
    ASSERT_EQ(apply(&g, 0, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(g.adsb), ADSB_JSON);
    ASSERT_STR(g_log, "sloth-rf: --adsb " ADSB_JSON " kept: no SDR on USB but "
                      "its file was written 1 s ago (another feed writes it; "
                      "trimmed when unwritten for 600 s)\n");
    guard_end();
}

#define VDL2_LOG "/var/lib/dumpvdl2/vdl2.json"

/* --vdl2 (#301) is a local decoder's file like --rtl433: with no SDR
 * it is trimmed, named with the reason and marked, unless the file was
 * written inside the event window (dumpvdl2 on a receiver the USB table
 * does not know, or a file another host's decoder writes over a mount).
 * Alone and trimmed with no receiver, nothing is left to read. Seen red
 * with the --vdl2 branch removed from rf_trim_apply() (the file kept,
 * its line and its mark absent, GO where NOTHING_LEFT is due). */
static void test_vdl2_trimmed_as_rtl433(void) {
    guard_begin();
    rf_flags_t f = RF_FLAGS_INIT;
    f.vdl2 = "file://" VDL2_LOG;
    f.victron = "/var/lib/sloth-va/victron.jsonl";
    ASSERT_EQ(apply(&f, 0, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT(f.vdl2 == NULL);
    ASSERT_STR(S(f.victron), "/var/lib/sloth-va/victron.jsonl");
    char spec[64];
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_VDL2, spec, (int)sizeof(spec)), 1);
    ASSERT_STR(spec, "file://" VDL2_LOG);
    ASSERT_STR(g_log,
        "sloth-rf: --vdl2 file://" VDL2_LOG " not started: no SDR on USB at "
        "startup (no known SDR USB ID under /sys/bus/usb/devices); "
        "--no-sdr-trim keeps it\n");
    guard_end();

    guard_begin();
    rf_flags_t g = RF_FLAGS_INIT;
    g.vdl2 = VDL2_LOG;
    ASSERT_EQ(apply(&g, 0, 0, RF_SDR_ABSENT), RF_TRIM_NOTHING_LEFT);
    ASSERT(g.vdl2 == NULL);
    guard_end();

    static const struct { long age; int kept; } c[] = {
        { 300, 1 }, { RF_TRIM_FRESH_EVENTS_S, 1 }, { RF_TRIM_FRESH_EVENTS_S + 1, 0 },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        guard_begin();
        mt_put(VDL2_LOG, c[i].age);
        rf_flags_t h = RF_FLAGS_INIT;
        h.vdl2 = VDL2_LOG;
        (void)apply(&h, 1, 0, RF_SDR_ABSENT);
        ASSERT_EQ(h.vdl2 != NULL, c[i].kept);
        ASSERT_EQ(rf_trim_trimmed(SYS_SRC_VDL2, NULL, 0), !c[i].kept);
        if (i == 0)
            ASSERT_STR(g_log, "sloth-rf: --vdl2 " VDL2_LOG " kept: no SDR on "
                              "USB but its file was written 300 s ago (another "
                              "feed writes it; trimmed when unwritten for "
                              "86400 s)\n");
        guard_end();
    }

    /* An SDR attached, cannot tell, or --no-sdr-trim: kept. */
    static const int keep[] = { RF_SDR_PRESENT, RF_SDR_UNKNOWN };
    for (size_t i = 0; i < 2; i++) {
        guard_begin();
        rf_flags_t k = RF_FLAGS_INIT;
        k.vdl2 = VDL2_LOG;
        ASSERT_EQ(apply(&k, 0, 0, keep[i]), RF_TRIM_GO);
        ASSERT_STR(S(k.vdl2), VDL2_LOG);
        ASSERT_EQ(rf_trim_trimmed(SYS_SRC_VDL2, NULL, 0), 0);
        guard_end();
    }
    guard_begin();
    rf_flags_t n = RF_FLAGS_INIT;
    n.vdl2 = VDL2_LOG;
    ASSERT_EQ(apply(&n, 0, 1, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(n.vdl2), VDL2_LOG);
    ASSERT(strstr(g_log, "--no-sdr-trim") != NULL);
    guard_end();
}

/* An mtime ahead of the clock (a skewed RTC, a file from a host whose
 * clock ran fast) is not proof the feed stopped: kept, and said so.
 * Seen red with the age taken as its absolute value in
 * written_recently() (a far-future file trimmed). */
static void test_future_mtime_kept(void) {
    guard_begin();
    mt_put(RTL_LOG, -(3L * 86400L));
    rf_flags_t f = RF_FLAGS_INIT;
    f.rtl433 = "file://" RTL_LOG;
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.rtl433), "file://" RTL_LOG);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_RTL433, NULL, 0), 0);
    ASSERT_STR(g_log, "sloth-rf: --rtl433 file://" RTL_LOG " kept: no SDR on "
                      "USB but its file's mtime is 259200 s ahead of the clock "
                      "(clock skew; read as another feed writing it)\n");
    guard_end();
}

/* An SDR attached: the guard is never consulted and says nothing,
 * fresh files or not. Seen red with the guard's lookup moved ahead of
 * the RF_SDR_PRESENT return (kept lines in the log). */
static void test_present_ignores_guard(void) {
    guard_begin();
    mt_put(ADSB_JSON, 1);
    mt_put(APRS_LOG, 1);
    rf_flags_t f = beta_site();
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_PRESENT), RF_TRIM_GO);
    ASSERT_STR(g_log, "sloth-rf: SDR attached: Realtek RTL2838 DVB-T (RTL-SDR); "
                      "decoder inputs kept\n");
    ASSERT_STR(S(f.adsb), ADSB_JSON);
    ASSERT_STR(S(f.rtl433), RTL_LOG);
    guard_end();
}

/* W9FJC as measured on 2026-11-18 11:15 MST: no aircraft.json (no
 * readsb), aprs.log last written 343436 s before (four days), the
 * rtl_433 log 212603 s before (its logrotate copytruncate): all three
 * trimmed, as without the guard. Seen red with RF_TRIM_FRESH_EVENTS_S
 * raised to a week (aprs and rtl433 kept). */
static void test_w9fjc_still_trims(void) {
    guard_begin();
    mt_put(APRS_LOG, 343436);
    mt_put(RTL_LOG, 212603);
    rf_flags_t f = RF_FLAGS_INIT;
    f.adsb = ADSB_JSON;
    f.aprs = APRS_LOG;
    f.aprs_freq = 144390000u;
    f.rtl433 = RTL_LOG;
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT(f.adsb == NULL);
    ASSERT(f.aprs == NULL);
    ASSERT(f.rtl433 == NULL);
    ASSERT(strstr(g_log, "kept") == NULL);
    guard_end();
}

/* stat() failing for a reason other than absence - EACCES on a
 * directory the sloth account cannot search, ProtectHome= over a
 * /home path - says nothing about whether the file is fed: kept, with
 * the reason, so the reader reports the real cause instead of the trim
 * calling it "no SDR". ENOENT and ENOTDIR are absence: trimmed. Seen
 * red with written_recently() treating every stat() failure as absent
 * (aprs trimmed, no "could not be checked" line). */
static void test_unstatable_kept(void) {
    guard_begin();
    mt_put_err(APRS_LOG, EACCES);
    mt_put_err(RTL_LOG, ENOTDIR);
    rf_flags_t f = RF_FLAGS_INIT;
    f.aprs = APRS_LOG;
    f.rtl433 = RTL_LOG;
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.aprs), APRS_LOG);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_APRS, NULL, 0), 0);
    ASSERT(f.rtl433 == NULL);
    ASSERT_EQ(rf_trim_trimmed(SYS_SRC_RTL433, NULL, 0), 1);
    char want[256];
    snprintf(want, sizeof(want), "sloth-rf: --aprs " APRS_LOG " kept: no SDR "
             "on USB but its file could not be checked (%s); its reader "
             "reports it\n", strerror(EACCES));
    ASSERT(strncmp(g_log, want, strlen(want)) == 0);
    guard_end();
}

/* An mtime at the far ends of time_t (a corrupt inode, a FAT stamp
 * read wrong) neither overflows the age nor flips its sign: very old
 * is trimmed, very far ahead is kept as skew. Seen red with the age
 * taken as a signed (long)(now - m) on a far-past mtime (UBSan
 * reports the overflow; plain builds wrap it negative and read the
 * file as ahead of the clock: kept). */
static void test_extreme_mtime(void) {
    if (sizeof(time_t) < 8) return;   /* the extremes below are 64-bit */
    guard_begin();
    mt_put_at(APRS_LOG, (time_t)LLONG_MIN);
    mt_put_at(RTL_LOG, (time_t)LLONG_MAX);
    rf_flags_t f = RF_FLAGS_INIT;
    f.aprs = APRS_LOG;
    f.rtl433 = RTL_LOG;
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT(f.aprs == NULL);
    ASSERT_STR(S(f.rtl433), RTL_LOG);
    guard_end();
}

/* The real lookup, stat(), on a file in TMPDIR whose mtime is set with
 * utimes(): a minute old is kept, two days old trimmed, removed
 * trimmed. Nothing is opened by the code under test. */
static void test_real_stat(void) {
    const char *td = getenv("TMPDIR");
    char path[256];
    snprintf(path, sizeof(path), "%s/sloth-rf-trim-XXXXXX", td && td[0] ? td : "/tmp");
    int fd = mkstemp(path);
    ASSERT(fd >= 0);
    if (fd < 0) return;
    close(fd);
    guard_begin();
    rf_trim_test_set_mtime(NULL);
    struct timeval tv[2] = { { (time_t)(g_wall - 60), 0 }, { (time_t)(g_wall - 60), 0 } };
    ASSERT_EQ(utimes(path, tv), 0);
    rf_flags_t f = RF_FLAGS_INIT;
    f.aprs = path;
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT_STR(S(f.aprs), path);
    ASSERT(strstr(g_log, "written 60 s ago") != NULL);

    tv[0].tv_sec = tv[1].tv_sec = (time_t)(g_wall - 2 * 86400);
    ASSERT_EQ(utimes(path, tv), 0);
    f.aprs = path;
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT(f.aprs == NULL);

    unlink(path);
    f.aprs = path;
    ASSERT_EQ(apply(&f, 1, 0, RF_SDR_ABSENT), RF_TRIM_GO);
    ASSERT(f.aprs == NULL);
    guard_end();
}

void run_rf_trim_tests(void) {
    TEST_SUITE("sloth-rf startup trim (no SDR on USB, src/rf_trim.h)");
    /* Hermetic: no test reads the host's decoder files through the
     * guard (this host's own /var/lib/direwolf/aprs.log would decide
     * the beta-site cases otherwise). test_real_stat lifts it. */
    mt_reset();
    rf_trim_test_set_mtime(fake_mtime);
    RUN_TEST(test_detect);
    RUN_TEST(test_present_keeps_all);
    RUN_TEST(test_absent_trims_local);
    RUN_TEST(test_network_adsb_kept);
    RUN_TEST(test_override_keeps_all);
    RUN_TEST(test_unknown_trims_nothing);
    RUN_TEST(test_bad_spec_is_left_to_refuse);
    RUN_TEST(test_nothing_left);
    RUN_TEST(test_rows_and_source_down);
    RUN_TEST(test_fresh_aprs_kept);
    RUN_TEST(test_windows);
    RUN_TEST(test_vdl2_trimmed_as_rtl433);
    RUN_TEST(test_future_mtime_kept);
    RUN_TEST(test_present_ignores_guard);
    RUN_TEST(test_w9fjc_still_trims);
    RUN_TEST(test_unstatable_kept);
    RUN_TEST(test_extreme_mtime);
    RUN_TEST(test_real_stat);
    rf_trim_test_set_mtime(NULL);
}
