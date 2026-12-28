#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>
#include "sloth.h"
#include "sloth_clock.h"
#include "alert_lifecycle.h"
#include "questions_live.h"
#include "tui.h"
#include "wifi_chanhop.h"
#include "chancue.h"       /* --cue (#248): the limits it announces */
#include "cue_live.h"
#include "wifi_snapshot.h"
#include "wifi_baseline.h"
#include "sensors.h"
#include "wifi_merge.h"
#include "history.h"
#include "views/iface.h"
#include "views/conns.h"
#include "views/wifi.h"
#include "views/packets.h"
#include "views/procs.h"
#include "views/stats.h"
#include "views/probe.h"
#include "views/arp.h"
#include "views/mdns.h"
#include "views/nbns.h"
#include "views/dhcp_snoop.h"
#include "views/ssdp.h"
#include "views/beacon.h"
#include "views/deauth.h"
#include "views/http.h"
#include "views/tls.h"
#include "views/quic.h"
#include "views/dns_log.h"
#include "views/ntp.h"
#include "views/icmp.h"
#include "views/bt_packets.h"
#include "views/alerts.h"
#include "views/devices.h"
#include "views/help.h"
#include "views/dashboard.h"
#include "views/pnl.h"
#include "views/eapol.h"
#include "views/seqnum.h"
#include "views/assoc.h"
#include "views/channel.h"
#include "views/osi.h"
#include "views/twins.h"
#include "views/karma.h"
#include "views/rogue_radius.h"
#include "views/research.h"
#include "views/fragattack.h"
#include "views/ble.h"
#include "views/gnss.h"
#include "views/questions.h"
#include "coverage.h"
#include "karma_detect.h"
#include "eap_track.h"
#include "twins.h"
#include "probe_pnl.h"
#include "eapol_log.h"
#include "secure_file.h"
#include "seqnum_track.h"
#include "assoc_track.h"
#include "action_snoop.h"
#include "ctrl_frames.h"
#include "mle.h"
#include "captive_portal.h"
#include "fragattack.h"
#include "query.h"
#include "libver.h"
#include "bandwidth.h"
#include "mdns_snoop.h"
#include "nbns_snoop.h"
#include "dhcp_snoop.h"
#include "ndp_snoop.h"
#include "smb_snoop.h"
#include "kerb_snoop.h"
#include "ldap_snoop.h"
#include "bgp_snoop.h"
#include "ssh_snoop.h"
#include "sys_status.h"
#include "preflight.h"
#include "rdp_snoop.h"
#include "snmp_snoop.h"
#include "mqtt_snoop.h"
#include "ssdp_snoop.h"
#include "onvif_discovery.h"
#include "event_wake.h"
#include "beacon_snoop.h"
#include "deauth_snoop.h"
#include "http_log.h"
#include "cleartext_creds.h"
#include "posture.h"
#include "updater.h"
#include "tls_log.h"
#include "quic_log.h"
#include "dns_log.h"
#include "ntp_log.h"
#include "icmp_log.h"
#include "alerts.h"
#include "tune.h"
#include "devices.h"
#include "top_hosts.h"
#include "beacon_detect.h"
#include "jsonl.h"
#include "persist_health.h"
#include "poll.h"
#include "formatter.h"
#include "evidence_manifest.h"
#include "alert_pcap.h"
#include "data_socket.h"
#include "ownership.h"
#include "ssid_watch.h"
#include "inventory.h"
#include "transit.h"
#include "rf_quality.h"
#include "presence.h"
#include "tui_palette.h"
#include "db.h"
#include "discovery.h"
#include "dns.h"
#include "observe.h"
#include "privdrop.h"
#include "scan.h"
#include "capture/probe.h"     /* self-stubbing without WITH_PCAP */
#include "capture/df_radio.h"  /* --df-iface: the direction-finding radios */
#include "capture/mon_radio.h" /* --monitor-iface, repeated: more sensor radios */
#include "mon_radios.h"
#include "df.h"
#ifdef WITH_PCAP
#  include "evidence_ring.h"   /* raw 802.11 evidence ring (#92) */
#endif
#include "capture/capture.h"   /* likewise — and #57's scope check needs it
                                  in the no-pcap build too */
#include "capture/replay.h"    /* --replay / --ticks (#119) */
#include "capture/bt_monitor.h" /* --bt-monitor (#144 slice 2) */
#include "capture/bt_capture.h" /* --bt-capture (#144 slice 3) */
#include "capture/gps_reader.h" /* --gps (2026-10-27) */
#include "gps.h"                 /* --location (2026-10-27) */
#include "ble_hci.h"
#include "capture_side.h"
#include "daemon_start.h"
#include "gnss_flags.h"
#include "rf_moved.h"
#include "cov_interval_capture.h"
#include "handoff.h"
#include "sweep_run.h"     /* --sweep (#249) */
#include "interference.h"
#include "jsonl_chain.h"
#include "site_db.h"
#include "sys_status.h"
#ifdef PLATFORM_LINUX
#include "platform/linux_nvml.h"
#endif

static sloth_state_t g_state;
/* Written from on_signal(), so the type is the one C99 7.14.1.1 allows a
 * handler to store to: volatile sig_atomic_t. Not a mutex — locking is
 * not async-signal-safe, and a handler interrupting the main thread while
 * it held the lock would deadlock (#95). Only the main thread reads it. */
static volatile sig_atomic_t g_quit = 0;

/* Passive channel-hop scheduler (issue #22). Off unless --hop is passed.
 * Drives platform set_channel from sloth's own observed activity — a
 * kernel-state write confined to sloth's own monitor interface. Not
 * "the only" one, which is what #84 corrected here, and not a counted
 * set either: the nl80211 scan trigger behind --allow-active is
 * another, and opening a capture handle sets promiscuous mode behind no
 * flag at all. See src/platform/linux_wifi.h. */
static chanhop_t g_chanhop;
static int       g_hop_enabled = 0;
static int       g_cue_asked   = 0;   /* --cue (#248) */

static void on_signal(int sig) { (void)sig; g_quit = 1; }

/* SIGUSR1 (#190): write the live posture report on the next tick. Same
 * rule as g_quit: the handler only stores a flag, the main loop does
 * the work. Installed whether or not a report path was given, so the
 * signal's default action (terminate) can never take a sensor down. */
static volatile sig_atomic_t g_report_now = 0;
static void on_report_signal(int sig) { (void)sig; g_report_now = 1; }

/* report.retain_days over the per-session files beside each report
 * path (#190). A failure is announced and the run carries on: the
 * records are the operator's to keep, and a sweep that could not run
 * costs disk, not data. */
static void prune_report_records(const char *md, const char *json) {
    const char *paths[2] = { md, json };
    unsigned days = (unsigned)tune_val(TUNE_REPORT_RETAIN_DAYS);
    for (int k = 0; k < 2; k++) {
        if (!paths[k]) continue;
        char err[SFILE_ERR_MAX];
        int n = posture_prune_records(paths[k], days, sloth_wall(),
                                      err, sizeof(err));
        if (n > 0)
            fprintf(stderr, "sloth: report.retain_days=%u: removed %d "
                            "session record(s) beside %s\n", days, n, paths[k]);
        else if (n < 0)
            fprintf(stderr, "sloth: report.retain_days sweep: %s\n", err);
    }
}

#ifdef WITH_PCAP
/* Advance the channel scheduler once per poll: attribute the packets seen
 * since the last tick to the current channel, then retune the monitor
 * interface if the dwell has elapsed. */
static void chanhop_drive(sloth_state_t *s) {
    static uint64_t last_total = 0;
    /* --cue (#248 review): sensor_health carries the cue_* members
     * whenever --cue is on, with no monitor interface to hop too. */
    cue_live_publish(s);
    if (!g_hop_enabled || s->probe_iface[0] == '\0') return;
    uint64_t now_ms = sloth_mono_ms();
    /* #91: the monitor radio's own frame counter, not s->pkt_total.
     * The general capture counter includes every other interface, so a
     * busy wired management port used to lengthen the dwell of whatever
     * channel the radio happened to be parked on — the RF heuristic was
     * being steered by traffic that never touched the air. */
    uint64_t mon_total = mon_frame_total();
    uint32_t delta = (uint32_t)(mon_total - last_total);
    last_total = mon_total;
    /* With several sensor radios (src/mon_radios.h) that counter is all
     * of theirs; this scheduler is radio 0's and is fed radio 0's. */
    if (mon_radios_active()) delta = mon_hop_radio0_delta();
    /* --cue (#248): this poll's new findings lengthen their channels'
     * dwell before the schedulers tick. No platform call of its own. */
    cue_live_step(s, &g_chanhop, now_ms);
    /* Tick, retune, feed the ack back, publish: src/wifi_chanhop.c, so
     * the loop is testable through the fake platform (#91). */
    chanhop_service(&g_chanhop, s, now_ms, delta);
    /* The other sensor radios' schedulers, each on its own share of the
     * list; a radio lost since the last poll has its share dealt out
     * again. sensor_health carries the result (mon_rK_*). */
    (void)mon_hop_service(&g_chanhop, now_ms);
#ifdef WITH_PCAP
    /* The --df-iface radios follow the sensor radio's confirmed channel
     * (src/capture/df_radio.h): a level is comparable only between
     * radios that heard the same transmission. */
    static int df_followed = 0;
    if (df_radio_open_count() && s->chan_confirmed != df_followed) {
        df_followed = s->chan_confirmed;
        df_radio_follow(chanhop_current_freq(&g_chanhop));
    }
#endif
}
#endif

/* The research corpus (#73), NULL when --with-research was not given
 * or the corpus could not be opened. Passed explicitly to the one
 * consumer that wants it rather than read as a global — see the note on
 * posture_render_md. */
static rq_handle_t *g_research = NULL;

/* One tick of the poll loop. The stages and their order are a phase
 * table (#113) the application supplies (#212): g_poll_wifi in
 * src/poll.c. This only fills in what lives in the app
 * rather than the core library. */
static void poll_data(sloth_state_t *s) {
    poll_ctx_t ctx;
    poll_ctx_init(&ctx);
    ctx.research  = g_research;
    ctx.alert_hot = tui_alert_hot_set;
#ifdef WITH_PCAP
    ctx.chanhop   = chanhop_drive;
#endif
    poll_tick(&g_poll_wifi, s, &ctx);
}

static void handle_filter_input(sloth_state_t *s, int key) {
    if (key == 10 || key == 13) {            /* Enter — commit */
        s->filter_editing = 0;
        return;
    }
    if (key == 27) {                          /* Esc — cancel + clear */
        s->filter[0]      = '\0';
        s->filter_editing = 0;
        return;
    }
    if (key == SLOTH_KEY_BACKSPACE) {
        int n = (int)strlen(s->filter);
        if (n > 0) s->filter[n - 1] = '\0';
        return;
    }
    if (key >= 32 && key <= 126) {
        int n = (int)strlen(s->filter);
        if (n + 1 < (int)sizeof(s->filter)) {
            s->filter[n]     = (char)key;
            s->filter[n + 1] = '\0';
        }
    }
}

/* Dispatch a key to the active view's handler. Extracted so
 * view_claims_key() paths and the fall-through paths share one
 * dispatch site. view_claims_key itself lives in src/view_route.c
 * so unit tests can cover the routing decision without linking main.c. */
static void dispatch_to_view(sloth_state_t *s, int key) {
    /* Generated from include/sloth_views.def (#117); no `default:`, so
     * -Wswitch names any view_t value the expansion misses. */
    switch (s->active_view) {
#define X(id, label, key_, slug) case VIEW_##id: view_##slug##_key(s, key); break;
#include "sloth_views.def"
#undef X
    case VIEW_COUNT: break;
    }
}

static void handle_key(sloth_state_t *s, int key) {
    if (key == 0) return;

    /* While editing the filter, capture all input. */
    if (s->filter_editing) {
        handle_filter_input(s, key);
        return;
    }

    if (key == '/') {
        s->filter[0]      = '\0';
        s->filter_editing = 1;
        return;
    }
    if (key == '\\') {
        s->filter[0]      = '\0';
        s->filter_editing = 0;
        return;
    }

    /* Quit and help toggle are absolute globals — always take effect. */
    if (key == 'q' || key == 'Q') { g_quit = 1; return; }
    if (key == '?') {
        s->active_view = (s->active_view == VIEW_HELP)
                          ? VIEW_IFACE : VIEW_HELP;
        return;
    }

    /* First refusal: if the active view has a documented claim on
     * this key, dispatch to the view and skip the global switch. */
    if (view_claims_key(s->active_view, key)) {
        dispatch_to_view(s, key);
        return;
    }

    /* The view-select keys, from include/sloth_views.def (#117) through
     * the same table the tab bar and help card render. */
    int sel = view_for_key(key);
    if (sel >= 0) {
        s->active_view = (view_t)sel;
        return;
    }

    switch (key) {
    case '\t':
        s->active_view = (view_t)((s->active_view + 1) % VIEW_COUNT);
        return;
    case 'n': case 'N':
        s->dns_enabled = !s->dns_enabled;
        return;
    default:
        break;
    }

    /* Non-global keys: delegate to the active view. */
    dispatch_to_view(s, key);
}

static void print_usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s [-o FILE] [--pcap-dir DIR] [--eapol-dir DIR]\n"
            "       [--collect-handshakes] [--handshake-retention DAYS]\n"
            "       [--data-socket SPEC] [--data-socket-allow-remote]\n"
            "       [--no-discovery] [--out-format FORMAT]\n"
            "       [--refresh-ms N] [--hop] [--cue] [--strict] [--allow-active]\n"
            "       [--bt-monitor] [--bt-capture PATH] [--ble-rotation-hints]\n"
            "       [--gpu]\n"
            "       [--location LAT,LON[,ALT]] [--gps SPEC] [--gps-allow-remote]\n"
            "       [--gps-baud N]\n"
            "       [--user NAME] [--no-privdrop]\n"
            "       [--tune NAME=VALUE ...] [--tune-list]\n"
            "       [--no-preliminary] [--value-period KIND=SECS ...]\n"
            "       [--questions PATH] [--notify-priority N]\n"
            "       [--no-correlate] [--correlate-retain SECS]\n"
            "       [--wps-pin-brute-cycles N] [--wps-lockout-cycles N]\n"
            "       [--wps-pbc-concurrent N]\n"
            "       [--snapshot-out FILE] [--baseline-in FILE] [--site-label TEXT]\n"
            "       [--site-move-km KM]\n"
            "       [--report-interval SECS] [--report-history]\n"
            "       [--my-ssid SSID] [--my-bssid BSSID]\n"
            "       [--ssid-patterns FILE]\n"
            "       [--inventory FILE] [--site TEXT]\n"
            "       [--known-mac MAC] [--known-macs FILE]\n"
            "       [--headless] [--no-color] [--version] [--print-schema]\n"
            "       [--with-research research.db]\n"
            "       [--db FILE] [--db-interval-secs N]\n"
            "       [--db-compact-alerts SRC DST] [--site-epoch DB WHEN=LABEL]\n"
            "       [--db-retain-days N] [--db-max-mb N]\n"
            "       [--replay FILE[,FILE]] [--ticks N]\n"
            "       [--preflight [--json]] [--handoff DIR]\n"
            "       [--interference-report FILE [--from T] [--to T]]\n"
            "       [--jsonl-chain N] [--verify PATH]\n"
            "       [--sweep LABEL --sweep-minutes N [--sweep-dir DIR]\n"
            "        [--sweep-group NAME]]\n"
            "  -o, --out FILE     append JSONL forensic log of all observed\n"
            "                     events to FILE (created 0600 if it doesn't\n"
            "                     exist; an existing FILE must already be\n"
            "                     private and owned by you, never a symlink)\n"
            "  --jsonl-chain N    with -o: a hash chain over the file, one\n"
            "                     chain record (SHA-256 of the block and of\n"
            "                     the previous chain record) after every N\n"
            "                     records, 1..100000; alert records name\n"
            "                     their capture's pcap_sha256. Off by default,\n"
            "                     and the file is then unchanged. JSONL only.\n"
            "                     See docs/wiki/record-integrity.md.\n"
            "  --verify PATH      check a chained JSONL file, or an evidence\n"
            "                     directory's manifests, and exit: the first\n"
            "                     break, the head. Exit 0 intact, 1 a break,\n"
            "                     2 cannot verify.\n"
            "  --pcap-dir DIR     when a critical alert fires with a known\n"
            "                     flow, write the matching packets to a fresh\n"
            "                     pcap file under DIR. CRIT only and once per\n"
            "                     finding per hour by default; --tune\n"
            "                     pcap.min_severity / pcap.key_cooldown_secs\n"
            "                     widen it to a full capture. Files sloth\n"
            "                     wrote there are deleted after 14 days,\n"
            "                     swept hourly; --tune pcap.retain_days=N,\n"
            "                     0 keeps them forever\n"
            "  --eapol-dir DIR    append captured EAPOL PMKIDs / 4-way\n"
            "                     handshakes to DIR/eapol.22000 in hashcat\n"
            "                     mixed format (22000), AND write a\n"
            "                     per-handshake DIR/<bssid>_<sta>.pcap for\n"
            "                     replay with aircrack-ng / Wireshark.\n"
            "                     CRACKABLE MATERIAL: both dirs are created\n"
            "                     0700, files 0600; an existing dir that is\n"
            "                     group/other accessible, not yours, or a\n"
            "                     symlink is refused, never chmod'ed.\n"
            "                     Requires --collect-handshakes; without it\n"
            "                     this flag exits 2 rather than starting a\n"
            "                     run that writes nothing\n"
            "  --collect-handshakes\n"
            "                     opt in to writing crackable material to\n"
            "                     disk. OFF by default. A PMKID or a paired\n"
            "                     M1+M2 supports offline password guessing,\n"
            "                     so exporting one is a separate decision\n"
            "                     from observing one. Detection, alerting,\n"
            "                     the [e] view and the JSONL/DB records are\n"
            "                     unaffected by this flag — it gates the\n"
            "                     .22000 lines and the per-handshake pcaps\n"
            "                     only. sloth never cracks anything itself\n"
            "                     (MISSION 2.2)\n"
            "  --handshake-retention DAYS\n"
            "                     age-out window for the exported crackable\n"
            "                     material above. Default 7. Swept at\n"
            "                     startup and once a day while running:\n"
            "                     artifacts in DIR last written before the\n"
            "                     window are deleted. 0 = keep forever.\n"
            "                     Whole-file granularity by mtime, so\n"
            "                     eapol.22000 goes only once nothing has\n"
            "                     been appended for the whole window (the\n"
            "                     22000 format has no per-line timestamp).\n"
            "                     A failed delete is counted and shown in\n"
            "                     the EAPOL view header, never silent.\n"
            "                     See docs/wiki/retention.md\n"
            "  --data-socket [SPEC]\n"
            "                     stream the same records over a read-only\n"
            "                     socket. SPEC is one of:\n"
            "                       unix:/path/to/socket\n"
            "                       tcp:HOST:PORT  (HOST is a literal IPv4)\n"
            "                     If SPEC is omitted, defaults to\n"
            "                     unix:/run/sloth/sloth.sock; if /run/sloth\n"
            "                     is absent or not owned by root or this\n"
            "                     user, sloth exits 2 with the remedy —\n"
            "                     it never falls back to TCP. Loopback TCP\n"
            "                     must be asked for: tcp:127.0.0.1:8765.\n"
            "                     Read-only: nothing is ever read from the\n"
            "                     socket. The stream carries no authentication\n"
            "                     and no encryption, so a non-loopback bind is\n"
            "                     refused unless --data-socket-allow-remote is\n"
            "                     also given. unix: sockets are created 0600 —\n"
            "                     the kernel checks the peer's credentials, so\n"
            "                     that is the recommended deployment.\n"
            "  --data-socket-allow-remote\n"
            "                     permit --data-socket to bind an address\n"
            "                     outside 127.0.0.0/8 (including the 0.0.0.0\n"
            "                     wildcard). Off by default. Every observation\n"
            "                     sloth makes — SSIDs, MACs, hostnames,\n"
            "                     captured credentials — becomes readable by\n"
            "                     anyone who can reach the port. Prefer a\n"
            "                     tunnel: ssh -L 8765:127.0.0.1:8765 user@host,\n"
            "                     stunnel, or examples/forwarder/. See\n"
            "                     docs/wiki/data-socket-exposure.md.\n"
            "  --out-format FORMAT\n"
            "                     output format for -o FILE and --data-socket.\n"
            "                     One of: jsonl (default), cef, syslog.\n"
            "                     cef    = ArcSight Common Event Format\n"
            "                              (single-line per record, RFC-free\n"
            "                              vendor=sloth-net product=sloth).\n"
            "                     syslog = RFC 5424 (PRI 134 local0.info,\n"
            "                              SD-ID sloth@32473; MSG carries\n"
            "                              the original JSON for fidelity).\n"
            "  --refresh-ms N     dashboard refresh interval, milliseconds.\n"
            "                     Default 250 (~4 Hz). Floor 50ms — sub-50ms\n"
            "                     burns CPU without visible gain on a terminal.\n"
            "                     The loop also wakes early on alert fires,\n"
            "                     so the value is an upper bound, not a fixed\n"
            "                     cadence.\n"
            "  --hop              passive channel-hopping: retune sloth's own\n"
            "                     monitor interface across a 2.4/5 GHz list,\n"
            "                     dwelling longer where activity is seen. Off by\n"
            "                     default. A kernel-state write on sloth's own\n"
            "                     radio; the nl80211 scan trigger, opt-in under\n"
            "                     --allow-active, is another (MISSION.md §2\n"
            "                     lists them all). They are separately gated:\n"
            "                     --strict locks the scan trigger out for the\n"
            "                     run and does NOT refuse --hop (owner ruling,\n"
            "                     2026-09-30). Needs monitor mode +\n"
            "                     CAP_NET_ADMIN (Linux). No frame is transmitted.\n"
            "  --cue              passive cueing (needs --hop; ignored without\n"
            "                     it, refused under --strict). A new EVIL_TWIN,\n"
            "                     KARMA_AP, KARMA_PROBE_FORGE, DEAUTH_FLOOD,\n"
            "                     PMKID_HARVEST or HANDSHAKE_HARVEST finding\n"
            "                     makes the hop scheduler dwell 4x longer on the\n"
            "                     channel it was heard on, for 120 s. At most 4\n"
            "                     cues at once and 8 per 10 min; cues take at\n"
            "                     most 50%% of the radios' time together, and\n"
            "                     every other channel keeps at least half its\n"
            "                     share and is still visited. A cue over a limit is\n"
            "                     refused and counted (SENSOR_SUPPRESSED). Only\n"
            "                     sloth's own receiver is retuned; nothing is\n"
            "                     transmitted and no cue leaves the sensor.\n"
            "                     Off by default. docs/wiki/passive-cueing.md.\n"
            "  --strict           near-no-op: strict observation is already the\n"
            "                     default. What it adds is a LOCK — any later\n"
            "                     attempt to enable active behaviour in this run\n"
            "                     is refused, so --strict --allow-active exits\n"
            "                     non-zero instead of quietly resolving in favour\n"
            "                     of one of them. It also suppresses the mDNS\n"
            "                     advertisement (see --no-discovery) and refuses\n"
            "                     a routable --data-socket (exit 2, even with\n"
            "                     --data-socket-allow-remote; loopback and unix:\n"
            "                     still work). It does NOT refuse --hop, which\n"
            "                     still retunes the monitor interface, and it\n"
            "                     does not change promiscuous mode. It refuses\n"
            "                     --cue (exit 2), which lets a finding change\n"
            "                     the channel plan.\n"
            "                     Worth passing because it puts the operator's\n"
            "                     intent where ps(1) and an audit log can see it.\n"
            "  --tune NAME=VALUE  move one detector threshold. Repeatable.\n"
            "                     An unknown name or an out-of-range value\n"
            "                     exits 2 rather than running with the\n"
            "                     default you thought you had changed. Any\n"
            "                     knob off its default is reported in\n"
            "                     sensor_health (tuned) and the health\n"
            "                     strip, so a detuned sensor and a quiet\n"
            "                     one do not read alike.\n"
            "                     --correlate-retain, --handshake-retention,\n"
            "                     --db-interval-secs, --db-retain-days,\n"
            "                     --db-max-mb and --wps-* are aliases for\n"
            "                     knobs and are validated the same way.\n"
            "  --no-preliminary   no preliminary findings (#245): no\n"
            "                     alert.preliminary or alert_lifecycle\n"
            "                     record. Findings keep their state and\n"
            "                     value period, and still lapse.\n"
            "  --value-period KIND=SECS\n"
            "                     seconds after a finding's last observation\n"
            "                     at which it lapses (1..2592000; default 300\n"
            "                     for every kind). Repeatable. An unknown KIND\n"
            "                     or a standing condition (it never lapses)\n"
            "                     exits 2.\n"
            "  --questions PATH   the operator's site questions (#244), one\n"
            "                     per line: id|priority|question|decision|\n"
            "                     KIND,KIND. Replaces the seven defaults. An\n"
            "                     unknown kind or a duplicate id exits 2\n"
            "                     naming the line.\n"
            "  --notify-priority N\n"
            "                     write one line to stderr (the journal\n"
            "                     under systemd) when a site question of\n"
            "                     priority N or more urgent (1..9; 0 off,\n"
            "                     the default) turns to a finding, gains a\n"
            "                     kind or stops being one. Local only.\n"
            "  --tune-list        print every knob with default, current\n"
            "                     value and unit, then exit.\n"
            "  --allow-active     opt in to the two active behaviours sloth has:\n"
            "                     (1) reverse-DNS resolution — on a cache miss\n"
            "                     sloth may send a PTR query for an address it\n"
            "                     observed; (2) nl80211 scan triggers, a kernel\n"
            "                     scan kicked on each wireless interface so the\n"
            "                     cached AP list stays fresh (passive scan, no\n"
            "                     SSID list, so no probe request is transmitted).\n"
            "                     Both OFF by default — without this flag the\n"
            "                     resolver worker is never started, no TRIGGER_SCAN\n"
            "                     request is ever built, names come only from\n"
            "                     traffic sloth already saw (DNS/mDNS/NBNS/DHCP/\n"
            "                     SNI snooping) and the AP list comes only from\n"
            "                     whatever the kernel already had cached. Prints\n"
            "                     one line on stderr naming what it enabled; it\n"
            "                     is never silent. Does not re-enable per-packet\n"
            "                     lookups on the capture thread, which stay\n"
            "                     passive unconditionally.\n"
            "  --user NAME        account a root run drops to once the capture\n"
            "                     handles are open (default: sloth, when that\n"
            "                     account exists). Every sink (-o, --db,\n"
            "                     --pcap-dir, --eapol-dir, --data-socket) is\n"
            "                     opened AFTER the drop, as NAME, so its paths\n"
            "                     must be owned by NAME. CAP_NET_ADMIN is kept\n"
            "                     only for --hop / --allow-active; nothing else\n"
            "                     is. With no such account a root run keeps\n"
            "                     uid 0 but sheds every capability it does not\n"
            "                     need, and says so. An unknown NAME exits 2.\n"
            "                     no_new_privs is set on every run.\n"
            "  --no-privdrop      keep every privilege for the whole run (dev\n"
            "                     boxes only). Announced on stderr; never the\n"
            "                     default. Conflicts with --user (exit 2).\n"
            "  --no-correlate     disable longitudinal device correlation: the\n"
            "                     [j] seqnum view keeps showing each MAC's own\n"
            "                     counter trail, but no pair of addresses is\n"
            "                     linked across a rotation and no\n"
            "                     seqnum_correlation record is exported or\n"
            "                     stored. Linking addresses over time is a\n"
            "                     different purpose from observing the air, so\n"
            "                     it is switched separately. On by default.\n"
            "  --correlate-retain SECS\n"
            "                     evidence retention for correlation (default\n"
            "                     300). A pair is only reported while BOTH\n"
            "                     addresses have been heard inside this window,\n"
            "                     counted from now — nothing is inferred from\n"
            "                     two trails that were close an hour ago.\n"
            "  --wps-pin-brute-cycles N\n"
            "                     WPS PIN attempts (M1-M3-NACK restart cycles)\n"
            "                     from one station, or from one UUID-E behind\n"
            "                     rotating MACs, within 60 s before\n"
            "                     WPS_PIN_BRUTE fires (default 5, CERT/CC\n"
            "                     VU#723755). A floor: raising it only quiets\n"
            "                     the rule, it cannot invent a finding. The\n"
            "                     60 s window is not tunable — it is the rate\n"
            "                     the threshold is defined over.\n"
            "  --wps-lockout-cycles N\n"
            "                     completed AP-Setup-Locked lock->unlock cycles\n"
            "                     on one BSSID within an hour before\n"
            "                     WPS_LOCKOUT_CYCLING fires (default 2). An AP\n"
            "                     that locks once and stays locked is a posture,\n"
            "                     not an attack, and never fires.\n"
            "  --wps-pbc-concurrent N\n"
            "                     concurrent WPS Push-Button enrollees on one\n"
            "                     BSSID inside the 120 s walk time that\n"
            "                     WPS_PBC_RACE fires ABOVE (default 2, i.e. the\n"
            "                     third concurrent enrollee alerts). The walk\n"
            "                     time is fixed by the WSC protocol, not by\n"
            "                     this flag.\n"
            "  --iface NAME       restrict the data stream to NAME (repeatable).\n"
            "                     Launch-time form of the interface view's [y]\n"
            "                     deselect, for headless deployments: frames\n"
            "                     from every other interface are dropped in the\n"
            "                     capture callback before decode. Purely\n"
            "                     logical — OS interface state is untouched.\n"
            "  --bt-monitor       also listen to the Linux Bluetooth HCI\n"
            "                     monitor channel (libpcap bluetooth-monitor):\n"
            "                     controllers, LE advertising reports and the\n"
            "                     host's own scan/advertise/connect commands.\n"
            "                     Receive-only — the kernel gives that socket\n"
            "                     no transmit path, and sloth sends no HCI or\n"
            "                     MGMT command. Start a PASSIVE scan yourself\n"
            "                     (docs/wiki/ble.md); sensor_health reports\n"
            "                     the scan mode it saw. Needs CAP_NET_RAW at\n"
            "                     startup. Raw bluetoothN devices are refused.\n"
            "  --bt-capture PATH  read a classic pcap file or FIFO you fill\n"
            "                     with ubertooth-btle -q (DLT 256), -c (PPI\n"
            "                     around 251) or ubertooth-rx -q (DLT 255).\n"
            "                     sloth never drives the dongle; it reads the\n"
            "                     path once, off the main thread, after the\n"
            "                     privilege drop. Other link types are\n"
            "                     refused. Counts are a sample of one channel\n"
            "                     (docs/wiki/ubertooth.md lists the allowed\n"
            "                     and forbidden tool flags).\n"
            "  --location LAT,LON[,ALT]\n"
            "                     the sensor's fixed position (WGS84 decimal\n"
            "                     degrees, ALT metres above sea level). Every\n"
            "                     new alert incident is stamped with it in the\n"
            "                     JSONL log, --db and the evidence manifests.\n"
            "                     A fresh --gps fix takes precedence.\n"
            "  --gps SPEC         read the sensor's position from a receiver:\n"
            "                       /dev/ttyXXX          NMEA 0183 (GGA/RMC/GSA)\n"
            "                                            off a serial device,\n"
            "                                            opened read-only before\n"
            "                                            the privilege drop;\n"
            "                                            nothing is written to it\n"
            "                       gpsd://[HOST[:PORT]] gpsd's JSON stream over\n"
            "                                            TCP, default\n"
            "                                            127.0.0.1:2947; sloth\n"
            "                                            sends one ?WATCH line\n"
            "                     A fix older than gps.max_fix_age_s stamps\n"
            "                     nothing (--location then stands in). Refused\n"
            "                     with --replay. gpsd has no Unix data socket.\n"
            "  --gps-allow-remote permit a gpsd:// HOST outside loopback.\n"
            "                     --strict refuses a remote gpsd regardless.\n"
            "  --gps-baud N       serial speed for --gps /dev/... (4800, 9600\n"
            "                     (default), 19200, 38400, 57600, 115200).\n"
            "  --adsb, --aprs, --aprs-freq, --aprs-silent-hours, --rtl433,\n"
            "  --victron          not this daemon's: the SDR decoders are read\n"
            "                     by sloth-rf (see sloth-rf --help). Refused\n"
            "                     here with exit 2; sloth-migrate-rf moves\n"
            "                     them out of /etc/default/sloth.\n"
            "  --ble-rotation-hints\n"
            "                     INTERNAL USE ONLY, off by default: link\n"
            "                     private BLE addresses that may be one\n"
            "                     advertiser rotating (a token carried across\n"
            "                     the change, or timing alone), to de-duplicate\n"
            "                     the [*] view's total over the recent window.\n"
            "                     No detector reads them. Keyed per run,\n"
            "                     bounded, never exported: only three banded\n"
            "                     sensor_health counters. A hint identifies no\n"
            "                     device or person. Ignored, with a notice,\n"
            "                     without --bt-monitor or --bt-capture; silent\n"
            "                     on an HCI scan that filters duplicates.\n"
            "  --gpu              off by default: load libnvidia-ml (NVML) at\n"
            "                     start and add the NVIDIA GPUs' use, memory,\n"
            "                     temperature and power to sys_status, one\n"
            "                     sys_gpu record each, every minute. Read-only\n"
            "                     queries; the one reading not from /proc or\n"
            "                     /sys (owner ruling 2026-12-13). Without the\n"
            "                     driver it says why and runs on without them.\n"
            "  --monitor-only     shorthand: restrict the data stream to the\n"
            "                     monitor-mode Wi-Fi interface sloth discovers\n"
            "                     at startup. Fail-closed: if no monitor\n"
            "                     interface is found, or --iface/--monitor-only\n"
            "                     cannot be enforced on the capture datalink,\n"
            "                     sloth exits non-zero rather than capture an\n"
            "                     unrestricted stream.\n"
            "  --monitor-iface NAME\n"
            "                     open exactly NAME as the 802.11 monitor\n"
            "                     radio instead of the first type-803\n"
            "                     interface discovery finds. If NAME is\n"
            "                     missing or not in monitor mode, no\n"
            "                     monitor capture runs: there is no\n"
            "                     fallback. [m] cannot retarget away from\n"
            "                     it. Not part of the --iface allow-list,\n"
            "                     which does not reach the monitor radio.\n"
            "                     Repeatable: each further NAME (up to 3)\n"
            "                     is another sensor radio whose frames feed\n"
            "                     the same detectors; a frame two radios\n"
            "                     hear is counted once. Under --hop the\n"
            "                     channel list is split between them. One\n"
            "                     that is absent or not in monitor mode is\n"
            "                     left out. Receive-only.\n"
            "  --df-iface NAME[@METRES|@X,Y]\n"
            "                     direction finding: also listen on NAME, a\n"
            "                     second monitor-mode radio (repeatable, up\n"
            "                     to 3). Only the transmitter address and\n"
            "                     signal level of its frames are read, into\n"
            "                     a per-radio table; no frame from it reaches\n"
            "                     a detector, count or alert. @METRES is the\n"
            "                     radio's place along a straight baseline;\n"
            "                     @X,Y its place in two dimensions (metres\n"
            "                     east, metres north), which with three\n"
            "                     radios not on one line adds a compass\n"
            "                     bearing for a transmitter close to them.\n"
            "                     One command line uses one form.\n"
            "                     Under --hop these radios are retuned with\n"
            "                     the sensor radio; without it, park them on\n"
            "                     its channel. Receive-only. Output: the\n"
            "                     wifi_df and df_radio records.\n"
            "  --df-origin METRES|X,Y\n"
            "                     the sensor radio's own place, in the form\n"
            "                     the --df-iface positions use (default 0,\n"
            "                     or 0,0).\n"
            "  --no-discovery     suppress the mDNS advertisement of the data\n"
            "                     socket. By default, when --data-socket is bound\n"
            "                     to a routable (non-loopback) TCP address, sloth\n"
            "                     writes an Avahi service file so the sloth-ios\n"
            "                     client can find it by name. Loopback/unix sockets\n"
            "                     never advertise. sloth transmits nothing itself —\n"
            "                     avahi-daemon does the announcing.\n"
            "  --db FILE          persist entity state to a SQLite database at\n"
            "                     FILE (off by default). Bounded by the fixed\n"
            "                     tables in sloth.h, not by uptime: state is\n"
            "                     upserted per entity with first_seen /\n"
            "                     last_seen rather than appended per tick, so a\n"
            "                     long run costs megabytes where -o costs\n"
            "                     gigabytes. Read it with the sqlite3 CLI --\n"
            "                     sloth exposes no query surface (MISSION 4).\n"
            "                     Independent of -o and --data-socket, which\n"
            "                     remain the wire format and are unchanged.\n"
            "  --db-compact-alerts SRC DST\n"
            "                     offline: copy the database SRC to DST with\n"
            "                     the alerts table folded to one row per key\n"
            "                     (duplicates an older build wrote, #170).\n"
            "                     SRC is only read; DST must not exist. Prints\n"
            "                     the row counts and exits. Swapping DST in\n"
            "                     for SRC is left to the operator. Not\n"
            "                     available on macOS.\n"
            "  --site-epoch DB WHEN=LABEL\n"
            "                     offline: the sensor moved. Start a site\n"
            "                     epoch named LABEL at WHEN (UTC\n"
            "                     YYYY-MM-DDTHH:MM[:SS], or epoch seconds) in\n"
            "                     the database DB, and place its sessions,\n"
            "                     alerts, incidents and devices by time. Run\n"
            "                     it as the account that owns DB. Exits.\n"
            "  --db-interval-secs N\n"
            "                     seconds between database write ticks.\n"
            "                     Default 1. Raise it on slow storage.\n"
            "  --db-retain-days N\n"
            "                     age-out window for observation rows.\n"
            "                     Default 30. Tiered: entities keep 3x\n"
            "                     this, alerts and credential exposures\n"
            "                     keep 12x -- what fired outlives who was\n"
            "                     here, which outlives the individual\n"
            "                     observations.\n"
            "  --db-max-mb N      size target for the database, MiB. A\n"
            "                     pruning trigger, not a hard cap.\n"
            "                     Default 512, 0 = unlimited. On breach\n"
            "                     the oldest observation rows go first;\n"
            "                     entity, alert and credential rows are\n"
            "                     never dropped, so the file may exceed\n"
            "                     the target. See docs/wiki/retention.md.\n"
            "  --headless         draw nothing and never touch the\n"
            "                     terminal: no screen clears, no escape\n"
            "                     sequences, no raw-mode termios change,\n"
            "                     no key handling. For appliance and\n"
            "                     systemd deployments where the output is\n"
            "                     a journal, not a screen. Capture,\n"
            "                     alerting and every sink (-o,\n"
            "                     --data-socket, --db, --report) run\n"
            "                     exactly as normal.\n"
            "  --replay FILE[,FILE]\n"
            "                     read libpcap savefiles instead of opening\n"
            "                     any interface (max 8). Ethernet and Linux\n"
            "                     cooked files feed the IP path, radiotap\n"
            "                     files the 802.11 monitor path, Bluetooth\n"
            "                     Linux monitor files (DLT 254) the BLE host\n"
            "                     source. No host\n"
            "                     state is read: interfaces, sockets, ARP,\n"
            "                     DHCP and Wi-Fi scan come back empty, so\n"
            "                     the output describes the files alone.\n"
            "                     Refused with --iface, --monitor-only,\n"
            "                     --hop, --bt-monitor and --bt-capture,\n"
            "                     which name live capture.\n"
            "  --ticks N          exit 0 after N poll ticks (1..1000000).\n"
            "                     With --replay --headless this is a batch\n"
            "                     run: replay, tick, flush the sinks, exit.\n"
            "  --no-color         suppress colour escape sequences but\n"
            "                     keep drawing. Also honoured via the\n"
            "                     NO_COLOR environment variable.\n"
            "  --version, -V      print the version and exit. The banner\n"
            "                     shows it too, but that needs the TUI\n"
            "                     running — no use on a headless sensor.\n"
            "                     Lines 2-3 name the libpcap and sqlite\n"
            "                     actually loaded.\n"
            "  --print-schema     print the --db schema (the DDL and\n"
            "                     DB_SCHEMA_VERSION, as SQL) and exit.\n"
            "                     Opens nothing; sloth-rf prints the same.\n"
            "  --preflight        check this command line's set-up and exit,\n"
            "                     starting nothing: interfaces and monitor\n"
            "                     mode, regulatory domain, clock and --gps,\n"
            "                     storage and the --db schema (read-only),\n"
            "                     intel pack age, sources, under-voltage,\n"
            "                     temperature, the passive contract, output,\n"
            "                     and the rule statuses it would have. One\n"
            "                     line per item. Exit 0 ready, 1 ready with\n"
            "                     warnings, 2 not ready. Opens no capture,\n"
            "                     retunes nothing, writes no file, binds no\n"
            "                     socket. See docs/wiki/preflight.md.\n"
            "  --json             with --preflight: the same as one JSON\n"
            "                     object on stdout.\n"
            "  --handoff DIR      write a site handoff packet into DIR (new,\n"
            "                     or empty) and exit, starting nothing:\n"
            "                     config, --preflight, designations and\n"
            "                     roster, the --baseline-in file, a site\n"
            "                     snapshot, open and 30 days of closed\n"
            "                     findings and interference from --db (read-\n"
            "                     only), README.txt. Files 0600; no user\n"
            "                     name or cookie sloth.db holds. Exit 0\n"
            "                     written, 2 not. See docs/wiki/handoff.md.\n"
            "  --sweep LABEL      a time-limited sweep of a room or site (needs\n"
            "                     --hop and --sweep-minutes): the preflight\n"
            "                     first (a fail exits 2), then every 2.4 and\n"
            "                     5 GHz channel once for an equal share of the\n"
            "                     time, then a report of every emitter heard\n"
            "                     (APs, clients, BLE) against the label's\n"
            "                     accepted baseline: new, known, missing,\n"
            "                     with what was not swept. Receive-only.\n"
            "                     LABEL is [A-Za-z0-9._-], at most 48. Refuses\n"
            "                     --cue and --replay. See\n"
            "                     docs/wiki/sweep-session.md.\n"
            "  --sweep-minutes N  the sweep's time, 1..1440 minutes.\n"
            "  --sweep-dir DIR    where the label's baseline is read and the\n"
            "                     sweep's inventory and reports are written\n"
            "                     (0600); default the --db file's directory.\n"
            "  --sweep-group NAME the sweep directory is shared with slothweb\n"
            "                     through group NAME (its accept writes the\n"
            "                     baseline): the directory must be 2770 or\n"
            "                     0770 in NAME, the outputs are 0640 in NAME.\n"
            "  --interference-report FILE\n"
            "                     write one Markdown section per RF_DEGRADED,\n"
            "                     RTS_FLOOD or GNSS_JAMMING episode in --db\n"
            "                     (read-only) to FILE (- for stdout) and\n"
            "                     exit: times, channel, retry ratio, control\n"
            "                     frames, radio time on the channel, APs.\n"
            "                     Exit 0 written, 2 not.\n"
            "  --from T, --to T   bound --interference-report: epoch seconds\n"
            "                     or UTC YYYY-MM-DD[THH:MM[:SS]][Z]; --to\n"
            "                     includes the day or minute it names.\n"
            "  --with-research FILE\n"
            "                     load the research corpus for per-alert\n"
            "                     citations in --report. Additive: an\n"
            "                     unreadable corpus warns and continues.\n"
            "  --known-mac MAC    add MAC to the known-device roster\n"
            "                     (repeatable, max 512).\n"
            "  --known-macs FILE  load a roster: one MAC per line, #\n"
            "                     comments. Malformed lines are reported\n"
            "                     with their line number and skipped.\n"
            "                     With a roster AND a --my-ssid/--my-bssid\n"
            "                     designation, a device associated to your\n"
            "                     network that is not on the roster raises\n"
            "                     UNKNOWN_DEVICE. Both are required, so it\n"
            "                     is silent unless you opted into each.\n"
            "  --my-ssid SSID     designate SSID as the operator's own network\n"
            "                     (repeatable, max 16). Purely a label — no\n"
            "                     capture behaviour changes and nothing is\n"
            "                     transmitted. Unlocks MY_NET_RECON: a client\n"
            "                     that remembers a designated SSID but is not\n"
            "                     associated to it is probing your network.\n"
            "  --my-bssid BSSID   designate an AP (aa:bb:cc:dd:ee:ff) as the\n"
            "                     operator's own (repeatable, max 16). Deauth\n"
            "                     and auth floods aimed at a designated BSSID\n"
            "                     escalate WARN -> CRIT, and a designated\n"
            "                     BSSID is never named the impostor half of an\n"
            "                     evil-twin pair.\n"
            "  --ssid-patterns FILE\n"
            "                     watch for Wi-Fi names of your choice (#264):\n"
            "                     up to 8 lines, each a pattern and, after a\n"
            "                     TAB, an optional label. Plain text matches\n"
            "                     a prefix; * is any run and ? one character,\n"
            "                     and then the whole name must match. A\n"
            "                     beaconing match raises SSID_WATCH with the\n"
            "                     name heard and the label. The file must be\n"
            "                     yours or root's, mode 600; an error names\n"
            "                     the line, never its text.\n"
            "  --inventory FILE   load the approved-inventory JSON: which\n"
            "                     BSSIDs are authorised for which SSID (#89).\n"
            "                     The only evil-twin trust input that does not\n"
            "                     come off the air, so it is the only one that\n"
            "                     can clear a pair: a same-OUI clone of a listed\n"
            "                     SSID raises EVIL_TWIN, and a declared\n"
            "                     mixed-vendor deployment stops raising it.\n"
            "                     Unioned with --my-ssid/--my-bssid, never\n"
            "                     intersected. All-or-nothing: a malformed file\n"
            "                     is refused with a reason and sloth exits,\n"
            "                     rather than loading half an anchor. Read once\n"
            "                     at startup, never re-read. Format:\n"
            "                     docs/wiki/inventory.md.\n"
            "  --site TEXT        operator label for where this sensor is,\n"
            "                     part of the evil-twin dedup key. Overrides\n"
            "                     the inventory file's \"site\". Configuration\n"
            "                     only — never derived from the uplink or any\n"
            "                     observed SSID. Distinct from --site-label,\n"
            "                     which names the --snapshot-out report.\n"
            "  --snapshot-out FILE\n"
            "                     on exit, write a passive AP-inventory snapshot\n"
            "                     (BSSID/SSID/security/channel/vendor) for repeat\n"
            "                     site assessments. No pcap — normalised text.\n"
            "                     With --report-interval, also kept live as\n"
            "                     FILE.live.txt (see below).\n"
            "  --baseline-in FILE on exit, diff the current AP inventory against a\n"
            "                     prior --snapshot-out file (new/gone/changed APs).\n"
            "  --site-label TEXT  operator label stamped into --snapshot-out.\n"
            "  --site-move-km KM  with --gps and --db: when the first position\n"
            "                     of a session lies more than KM from the\n"
            "                     last one before it, a new site epoch opens\n"
            "                     and SENSOR_RELOCATED fires (default 1; 0\n"
            "                     turns it off; --tune site.move_m in metres).\n"
            "  --report FILE.md   on exit, write a Markdown posture report to\n"
            "                     FILE.md summarising alerts (by severity and\n"
            "                     MITRE ATT&CK technique), the collection\n"
            "                     coverage (which rules could fire, and why\n"
            "                     not), the quality of each finding, what\n"
            "                     the designated site reveals (by group,\n"
            "                     with each group's rule coverage), the\n"
            "                     site questions' answers, cleartext\n"
            "                     credential exposures, and\n"
            "                     high-risk devices.\n"
            "  --report-json FILE.json\n"
            "                     same rollup as --report, structured for\n"
            "                     machine consumption / SIEM diff; the\n"
            "                     site's exposure is \"exposure\", the\n"
            "                     questions' answers \"questions\", the\n"
            "                     finding quality is \"findings\" and the\n"
            "                     coverage its last member, \"coverage\".\n"
            "  --report-interval SECS\n"
            "                     also write the report every SECS seconds\n"
            "                     while running (0..86400, default 0 = off),\n"
            "                     to FILE.live.md / FILE.live.json beside the\n"
            "                     --report paths, replaced whole by rename and\n"
            "                     marked \"Session end: (running)\". SIGUSR1\n"
            "                     writes it at once, with or without an\n"
            "                     interval. Removed when the session signs\n"
            "                     off; one left by a killed session is kept\n"
            "                     as FILE.<UTC>.unclean.md, never replaced.\n"
            "                     With --snapshot-out, also keeps\n"
            "                     SNAP.live.txt the same way.\n"
            "  --report-history   on exit, also keep this session's report as\n"
            "                     FILE.<UTC session start>.md (and .json), so\n"
            "                     a restart does not replace the last record.\n"
            "                     Never overwritten; deleted after\n"
            "                     --tune report.retain_days (default 90).\n"
            "  --check-manifest FILE\n"
            "                     read a locally-populated release manifest\n"
            "                     (JSON) and show \"update available\" in the\n"
            "                     help view when its \"latest\" > SLOTH_VERSION.\n"
            "                     sloth never fetches from the network itself;\n"
            "                     populate FILE via a systemd timer / cron\n"
            "                     using examples/updater/check-latest.sh.\n"
            "                     See docs/wiki/manifest-format.md.\n",
            argv0);
}

/* A flag that is an alias for one --tune row (#120). The value goes
 * through the registry's own strict parse, so "--db-max-mb 5x" exits 2
 * with the knob named instead of running with atoi()'s 5, and the moved
 * value reaches sensor_health's `tuned` the way --tune's does. */
static int tune_alias(const char *flag, tune_id_t id, const char *value) {
    char terr[160];
    if (tune_set_value(id, value, terr, sizeof(terr)) == 0) return 1;
    fprintf(stderr, "sloth: %s %s (see --tune-list)\n", flag, terr);
    return 0;
}

int main(int argc, char **argv) {
    /* This is the daemon with the capture (#213): the whole rule table,
     * the capture's source rows and the resolver's count go to the
     * services sloth-rf shares, before anything can tick. */
    capture_side_install();
    signal(SIGINT,  on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGUSR1, on_report_signal);

    const char *jsonl_path   = NULL;
    const char *pcap_dir     = NULL;
    const char *eapol_dir    = NULL;
    int         collect_hs   = 0;      /* --collect-handshakes (#87) */
    const char *data_socket  = NULL;
    const char *report_md    = NULL;   /* --report      FILE.md   */
    const char *report_json  = NULL;   /* --report-json FILE.json */
    unsigned    report_interval = 0;   /* --report-interval SECS (#190) */
    int         report_history  = 0;   /* --report-history       (#190) */
    const char *check_manifest = NULL; /* --check-manifest FILE   */
    int         headless       = 0;    /* --headless           (#50) */
    const char *db_path        = NULL; /* --db FILE            (#42) */
    const char *snapshot_out   = NULL; /* --snapshot-out FILE  (#27) */
    const char *baseline_in    = NULL; /* --baseline-in  FILE  (#27) */
    const char *site_label     = NULL; /* --site-label   TEXT  (#27) */
    int         refresh_ms   = 0;        /* 0 = use POLL_MS default */
    int         no_discovery = 0;        /* --no-discovery: suppress mDNS advert (#29) */
    int         allow_active = 0;        /* --allow-active (#84) */
    const char *privdrop_user = NULL;    /* --user NAME    (#140) */
    int         no_privdrop  = 0;        /* --no-privdrop  (#140) */
    int         strict_lock  = 0;        /* --strict       (#84) */
    int         ds_allow_remote = 0;     /* --data-socket-allow-remote (#86) */
    const char *allow_ifaces[MAX_IFACES];/* --iface NAME, repeatable (#35) */
    int         allow_iface_count = 0;
    int         monitor_only = 0;        /* --monitor-only (#35) */
    const char *monitor_iface = NULL;    /* --monitor-iface NAME, the first */
    /* Every --monitor-iface in order: [0] is radio 0 (monitor_iface
     * above), the rest are further sensor radios (src/mon_radios.h). */
    mon_cli_t   mon_cli;
    memset(&mon_cli, 0, sizeof(mon_cli));
    /* --df-iface NAME[@METRES|@X,Y], repeatable: the radios beside the
     * sensor radio (src/df.h). --df-origin is the sensor radio's own
     * place, on the baseline or in two dimensions. */
    df_cli_t    df_cli;
    memset(&df_cli, 0, sizeof(df_cli));
    int         bt_monitor   = 0;        /* --bt-monitor (#144 slice 2) */
    const char *bt_capture   = NULL;     /* --bt-capture PATH (#144 slice 3) */
    int         ble_rotation_hints = 0;  /* --ble-rotation-hints (#156) */
    int         gpu = 0;                 /* --gpu (owner ruling 2026-12-13) */
    /* --location, --gps, --gps-allow-remote, --gps-baud (2026-10-27).
     * The struct and what checks it are shared with sloth-rf (#213):
     * src/gnss_flags.h. The decoder flags are sloth-rf's alone since
     * the cutover (#216) and are refused below (src/rf_moved.h). */
    gnss_flags_t gnss_flags = { NULL, NULL, 0, 0 };
    const char *replay_arg   = NULL;     /* --replay FILE[,FILE] (#119) */
    long        max_ticks    = 0;        /* --ticks N; 0 = run until quit */
    int         preflight    = 0;        /* --preflight (#247) */
    int         preflight_json = 0;      /* --json, with --preflight */
    const char *handoff_dir  = NULL;     /* --handoff DIR (#250) */
    const char *ifr_out      = NULL;     /* --interference-report FILE (#250) */
    const char *verify_path  = NULL;     /* --verify PATH (#251) */
    unsigned    jsonl_chain  = 0;        /* --jsonl-chain N (#251), 0 off */
    const char *ifr_from_arg = NULL;     /* --from T */
    const char *ifr_to_arg   = NULL;     /* --to T */
    const char *inventory_path = NULL;   /* --inventory FILE, for --handoff */
    const char *sweep_label  = NULL;     /* --sweep LABEL (#249) */
    const char *sweep_min_arg = NULL;    /* --sweep-minutes N */
    const char *sweep_dir    = NULL;     /* --sweep-dir DIR */
    const char *sweep_grp_arg = NULL;    /* --sweep-group NAME */
    sweep_group_t sweep_grp;
    memset(&sweep_grp, 0, sizeof(sweep_grp));
    unsigned    sweep_minutes = 0;
    int         sweep_failed  = 0;       /* not started, or a file not written */
    char        sweep_dir_buf[SWEEP_PATH_MAX];
    char        sweep_session[SWEEP_LABEL_MAX + 8];
    time_t      session_start = sloth_wall();
    /* The wall stamp above is evidence (the DB session row, the posture
     * report header). The baseline settle delay below is a duration and
     * must not move when NTP steps the wall clock. */
    uint64_t    session_start_ms = sloth_mono_ms();
    /* NO_COLOR (no-color.org): any non-empty value disables colour.
     * Read before the flags so an explicit --no-color is redundant
     * rather than conflicting. */
    {
        const char *nc = getenv("NO_COLOR");
        if (nc && nc[0]) tui_set_color(0);
    }
    /* Seed the --tune registry here, on the main thread, before any
     * capture thread can be its first reader. Since #120 the capture
     * path reads knobs per frame (deauth, probe, SA Query, queue
     * eviction), and the registry seeds lazily on first read. */
    (void)tune_non_default();
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-o") || !strcmp(argv[i], "--out")) && i + 1 < argc) {
            jsonl_path = argv[++i];
        } else if (!strcmp(argv[i], "--pcap-dir") && i + 1 < argc) {
            pcap_dir = argv[++i];
        } else if (!strcmp(argv[i], "--eapol-dir") && i + 1 < argc) {
            eapol_dir = argv[++i];
        } else if (!strcmp(argv[i], "--collect-handshakes")) {
            collect_hs = 1;
        } else if (!strcmp(argv[i], "--handshake-retention") && i + 1 < argc) {
            /* Whole days 0..EAPOL_MAX_RETENTION_DAYS, 0 = keep forever:
             * the bounds of the handshake.retention_days row. */
            if (!tune_alias("--handshake-retention",
                            TUNE_HANDSHAKE_RETENTION_DAYS, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--data-socket")) {
            /* Optional value. An explicit spec wins if the next token
             * doesn't look like another flag. Bare, it means the unix:
             * socket in /run/sloth (#136) — and when that directory is
             * absent or not ours, a refusal rather than loopback TCP:
             * an operator who named no transport must not get the one
             * every local account can read. */
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                data_socket = argv[++i];
            } else {
                /* The spec is the pure resolver's (never a literal here,
                 * never TCP); the helper checks the directory and prints
                 * the refusal, and is shared with sloth-rf (#213). */
                data_socket = daemon_data_socket_default(
                    DATA_SOCKET_DEFAULT_DIR, data_socket_default_spec(1),
                    "sloth", DATA_SOCKET_TCP_EXAMPLE);
                if (!data_socket) return 2;
            }
        } else if (!strcmp(argv[i], "--refresh-ms") && i + 1 < argc) {
            char *endp = NULL;
            long v = strtol(argv[++i], &endp, 10);
            if (endp == argv[i] || *endp != '\0' || v < 1 || v > 60000) {
                fprintf(stderr,
                        "bad --refresh-ms %s (expected integer ms, 1..60000)\n",
                        argv[i]);
                return 2;
            }
            if (v < 50) v = 50;            /* floor — see usage */
            refresh_ms = (int)v;
        } else if (!strcmp(argv[i], "--report") && i + 1 < argc) {
            report_md = argv[++i];
        } else if (!strcmp(argv[i], "--report-json") && i + 1 < argc) {
            report_json = argv[++i];
        } else if (!strcmp(argv[i], "--report-interval") && i + 1 < argc) {
            /* Strict, like --ticks: "5m" read as 5 would write sixty
             * times as often as the operator asked for. */
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || end == argv[i] || v < 0 || v > 86400) {
                fprintf(stderr, "sloth: --report-interval %s: want 0..86400 "
                                "seconds (0 = off)\n", argv[i]);
                return 2;
            }
            report_interval = (unsigned)v;
        } else if (!strcmp(argv[i], "--report-history")) {
            report_history = 1;
        } else if (!strcmp(argv[i], "--check-manifest") && i + 1 < argc) {
            check_manifest = argv[++i];
        } else if (!strcmp(argv[i], "--iface") && i + 1 < argc) {
            /* A raw HCI device is never a capture source (#144). The
             * allow-list opens nothing itself, but naming one is a
             * request sloth will not serve, so it is refused, not
             * carried as an entry that can never match. */
            if (bt_dev_is_raw_hci(argv[i + 1])) {
                fprintf(stderr, "sloth: --iface %s refused: a raw HCI "
                                "device accepts injected packets; use "
                                "--bt-monitor\n", argv[i + 1]);
                return 2;
            }
            if (allow_iface_count < MAX_IFACES)
                allow_ifaces[allow_iface_count++] = argv[++i];
            else {
                fprintf(stderr, "too many --iface entries (max %d)\n",
                        MAX_IFACES);
                return 2;
            }
        } else if (!strcmp(argv[i], "--monitor-iface") && i + 1 < argc) {
            /* Names the sensor radio; does not scope anything. Kept
             * apart from --iface by the owner's 2026-10-04 ruling that
             * the monitor stream stays outside the allow-list. */
            char why[200];
            if (!mon_cli_add(&mon_cli, argv[++i], why, sizeof(why))) {
                fprintf(stderr, "%s\n", why);
                return 2;
            }
            monitor_iface = mon_cli.name[0];
        } else if (!strcmp(argv[i], "--df-iface") && i + 1 < argc) {
            char why[200];
            if (!df_cli_add(&df_cli, argv[++i], why, sizeof(why))) {
                fprintf(stderr, "%s\n", why);
                return 2;
            }
            if (bt_dev_is_raw_hci(df_cli.name[df_cli.n - 1])) {
                fprintf(stderr, "sloth: --df-iface %s refused: a raw HCI "
                                "device accepts injected packets\n",
                        df_cli.name[df_cli.n - 1]);
                return 2;
            }
        } else if (!strcmp(argv[i], "--df-origin") && i + 1 < argc) {
            char why[200];
            if (!df_cli_origin(&df_cli, argv[++i], why, sizeof(why))) {
                fprintf(stderr, "%s\n", why);
                return 2;
            }
        } else if (!strcmp(argv[i], "--monitor-only")) {
            monitor_only = 1;
        } else if (!strcmp(argv[i], "--bt-monitor")) {
            bt_monitor = 1;
        } else if (!strcmp(argv[i], "--bt-capture") && i + 1 < argc) {
            bt_capture = argv[++i];
        } else if (!strcmp(argv[i], "--ble-rotation-hints")) {
            ble_rotation_hints = 1;
        } else if (!strcmp(argv[i], "--gpu")) {
            gpu = 1;
        } else if (!strcmp(argv[i], "--location") && i + 1 < argc) {
            gnss_flags.location = argv[++i];
        } else if (!strcmp(argv[i], "--gps") && i + 1 < argc) {
            gnss_flags.gps = argv[++i];
        } else if (rf_moved_flag(argv[i])) {
            /* With or without its value: the flag is refused, not
             * parsed, so a truncated command line gets the guidance
             * and not the usage text. */
            char moved[400];
            rf_moved_message(argv[i], moved, sizeof(moved));
            fprintf(stderr, "%s\n", moved);
            return 2;
        } else if (!strcmp(argv[i], "--gps-allow-remote")) {
            gnss_flags.allow_remote = 1;
        } else if (!strcmp(argv[i], "--gps-baud") && i + 1 < argc) {
            if (gnss_flag_baud(argv[++i], &gnss_flags.baud) != 0) return 2;
        } else if (!strcmp(argv[i], "--hop")) {
            g_hop_enabled = 1;
        } else if (!strcmp(argv[i], "--cue")) {
            g_cue_asked = 1;
        } else if (!strcmp(argv[i], "--no-preliminary")) {
            alert_prelim_set_enabled(0);
        } else if (!strcmp(argv[i], "--value-period")) {
            if (daemon_flag_value_period(i + 1 < argc ? argv[i + 1] : NULL) != 0)
                return 2;
            i++;
        } else if (!strcmp(argv[i], "--questions")) {
            if (q_live_flag(i + 1 < argc ? argv[i + 1] : NULL) != 0) return 2;
            i++;
        } else if (!strcmp(argv[i], "--notify-priority")) {
            if (q_live_notify_flag(i + 1 < argc ? argv[i + 1] : NULL) != 0) return 2;
            i++;
        } else if (!strcmp(argv[i], "--tune-list")) {
            tune_print_list(stdout);
            return 0;
        } else if (!strcmp(argv[i], "--tune")) {
            if (daemon_flag_tune(i + 1 < argc ? argv[i + 1] : NULL) != 0)
                return 2;
            i++;
        } else if (!strcmp(argv[i], "--site-move-km")) {
            if (daemon_flag_site_move_km(i + 1 < argc ? argv[i + 1] : NULL) != 0)
                return 2;
            i++;
        } else if (!strcmp(argv[i], "--allow-active")) {
            allow_active = 1;
        } else if (!strcmp(argv[i], "--user") && i + 1 < argc) {
            privdrop_user = argv[++i];
        } else if (!strcmp(argv[i], "--no-privdrop")) {
            no_privdrop = 1;
        } else if (!strcmp(argv[i], "--strict")) {
            strict_lock = 1;
        } else if (!strcmp(argv[i], "--data-socket-allow-remote")) {
            ds_allow_remote = 1;
        } else if (!strcmp(argv[i], "--no-correlate")) {
            seqnum_corr_set_enabled(0);
        } else if (!strcmp(argv[i], "--correlate-retain") && i + 1 < argc) {
            if (!tune_alias("--correlate-retain",
                            TUNE_CORRELATE_RETAIN_SECS, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--wps-pin-brute-cycles") && i + 1 < argc) {
            /* Already registry aliases since #82's reconciliation; #120
             * only swaps their atoi() for the registry's parse, so "5x"
             * is refused rather than read as 5. */
            if (!tune_alias("--wps-pin-brute-cycles",
                            TUNE_WPS_PIN_BRUTE_CYCLES, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--wps-lockout-cycles") && i + 1 < argc) {
            if (!tune_alias("--wps-lockout-cycles",
                            TUNE_WPS_LOCKOUT_CYCLES, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--wps-pbc-concurrent") && i + 1 < argc) {
            if (!tune_alias("--wps-pbc-concurrent",
                            TUNE_WPS_PBC_CONCURRENT, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--no-discovery")) {
            no_discovery = 1;
        } else if (!strcmp(argv[i], "--db") && i + 1 < argc) {
            db_path = argv[++i];
        } else if (!strcmp(argv[i], "--site-epoch") && i + 2 < argc) {
            /* Offline and immediate, like --db-compact-alerts: one file,
             * one epoch, nothing else on the command line applies (#256). */
#ifdef WITH_SQLITE
            const char *spec = argv[i + 2], *eq = strchr(spec, '=');
            char when_s[40], serr[256];
            time_t when = 0;
            if (!eq || eq == spec || (size_t)(eq - spec) >= sizeof(when_s)) {
                fprintf(stderr, "sloth: --site-epoch DB WHEN=LABEL: WHEN is"
                        " UTC (YYYY-MM-DDTHH:MM[:SS]) or epoch seconds\n");
                return 2;
            }
            memcpy(when_s, spec, (size_t)(eq - spec));
            when_s[eq - spec] = '\0';
            if (site_db_parse_time(when_s, &when) != 0) {
                fprintf(stderr, "sloth: --site-epoch: cannot read the time"
                        " '%s'; UTC (YYYY-MM-DDTHH:MM[:SS]) or epoch"
                        " seconds\n", when_s);
                return 2;
            }
            if (db_site_epoch(argv[i + 1], when, eq + 1, serr,
                              sizeof(serr)) != 0) {
                fprintf(stderr, "sloth: --site-epoch: %s; %s is unchanged\n",
                        serr, argv[i + 1]);
                return 1;
            }
            printf("sloth: site epoch '%s' starts at %ld in %s\n", eq + 1,
                   (long)when, argv[i + 1]);
            return 0;
#else
            fprintf(stderr, "sloth: --site-epoch needs a build with"
                    " SQLite (WITH_SQLITE=1)\n");
            return 2;
#endif
        } else if (!strcmp(argv[i], "--db-compact-alerts") && i + 2 < argc) {
            /* Offline and immediate, like --tune-list: it reads one file
             * and writes another, and nothing else on the command line
             * applies to it (#170). */
#ifdef WITH_SQLITE
            return db_compact_alerts(argv[i + 1], argv[i + 2], NULL) == 0
                   ? 0 : 1;
#else
            fprintf(stderr, "sloth: --db-compact-alerts needs a build with"
                    " SQLite (WITH_SQLITE=1)\n");
            return 2;
#endif
        } else if (!strcmp(argv[i], "--db-interval-secs") && i + 1 < argc) {
            /* atoi() before #120: "abc" read as 0, which db_set_* turned
             * into the default without a word. Now a startup error. */
            if (!tune_alias("--db-interval-secs",
                            TUNE_DB_INTERVAL_SECS, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--db-retain-days") && i + 1 < argc) {
            if (!tune_alias("--db-retain-days", TUNE_DB_RETAIN_DAYS, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--db-max-mb") && i + 1 < argc) {
            if (!tune_alias("--db-max-mb", TUNE_DB_MAX_MB, argv[++i]))
                return 2;
        } else if (!strcmp(argv[i], "--with-research") && i + 1 < argc) {
            /* Additive by construction (#73): a corpus that is missing,
             * unreadable or carrying the wrong schema logs a warning
             * and leaves sloth running with no research context. The
             * capture path must never depend on it. */
            g_research = rq_open(argv[++i]);
            if (!g_research) {
                fprintf(stderr, "sloth: research corpus unavailable: %s "
                                "— continuing without it\n", rq_open_error());
                /* Kept for the [f] view's header. "not loaded" alone
                 * sends the operator to check a flag they already
                 * passed; the reason is the actionable half. */
                snprintf(g_state.research_status,
                         sizeof(g_state.research_status), "%s",
                         rq_open_error());
            }
        } else if (!strcmp(argv[i], "--version") ||
                   !strcmp(argv[i], "-V")) {
            /* The version has only ever been visible in the TUI banner,
             * which means checking a deployed binary meant starting the
             * interface — awkward on a headless sensor and impossible
             * in a script. Goes to stdout, not stderr: this is the
             * requested output, not a diagnostic. */
            printf("sloth %s\n", SLOTH_VERSION);
            /* The loaded libraries, not the ones built against (#142):
             * libpcap and sqlite are the two that parse untrusted bytes,
             * and the distro patches them independently of this binary,
             * so matching a sensor against a CVE needs what the dynamic
             * linker found. First line unchanged for scripts that read
             * it alone. */
            printf("pcap: %s\n", libver_pcap());
            printf("sqlite: %s\n", libver_sqlite());
            return 0;
        } else if (!strcmp(argv[i], "--print-schema")) {
            /* The contract artifact's schema.sql (#185 item 4): the DDL
             * as this binary would create it, so the published schema
             * is what the daemon runs and not a copy of it. Opens no
             * device, file or database, and needs no privilege. */
            return db_schema_print(stdout) == 0 ? 0 : 1;
        } else if (!strcmp(argv[i], "--preflight")) {
            preflight = 1;
        } else if (!strcmp(argv[i], "--json")) {
            preflight_json = 1;
        } else if (!strcmp(argv[i], "--handoff") && i + 1 < argc) {
            handoff_dir = argv[++i];
        } else if (!strcmp(argv[i], "--verify") && i + 1 < argc) {
            verify_path = argv[++i];
        } else if (!strcmp(argv[i], "--sweep") && i + 1 < argc) {
            sweep_label = argv[++i];
        } else if (!strcmp(argv[i], "--sweep-minutes") && i + 1 < argc) {
            sweep_min_arg = argv[++i];
        } else if (!strcmp(argv[i], "--sweep-dir") && i + 1 < argc) {
            sweep_dir = argv[++i];
        } else if (!strcmp(argv[i], "--sweep-group") && i + 1 < argc) {
            sweep_grp_arg = argv[++i];
        } else if (!strcmp(argv[i], "--jsonl-chain") && i + 1 < argc) {
            char cerr[96];
            if (jc_parse_block(argv[++i], &jsonl_chain, cerr, sizeof(cerr)) != 0) {
                fprintf(stderr, "sloth: %s\n", cerr);
                return 2;
            }
        } else if (!strcmp(argv[i], "--interference-report") && i + 1 < argc) {
            ifr_out = argv[++i];
        } else if (!strcmp(argv[i], "--from") && i + 1 < argc) {
            ifr_from_arg = argv[++i];
        } else if (!strcmp(argv[i], "--to") && i + 1 < argc) {
            ifr_to_arg = argv[++i];
        } else if (!strcmp(argv[i], "--headless")) {
            headless = 1;
        } else if (!strcmp(argv[i], "--replay") && i + 1 < argc) {
            replay_arg = argv[++i];
        } else if (!strcmp(argv[i], "--ticks") && i + 1 < argc) {
            if (daemon_flag_ticks(argv[++i], &max_ticks) != 0) return 2;
        } else if (!strcmp(argv[i], "--no-color") ||
                   !strcmp(argv[i], "--no-colour")) {
            tui_set_color(0);
        } else if (!strcmp(argv[i], "--known-mac") && i + 1 < argc) {
            if (!ownership_add_known_mac(argv[++i])) return 2;
        } else if (!strcmp(argv[i], "--known-macs") && i + 1 < argc) {
            if (ownership_load_known_macs(argv[++i]) < 0) return 2;
        } else if (!strcmp(argv[i], "--my-ssid") && i + 1 < argc) {
            if (!ownership_add_ssid(argv[++i])) return 2;
        } else if (!strcmp(argv[i], "--my-bssid") && i + 1 < argc) {
            if (!ownership_add_bssid(argv[++i])) return 2;
        } else if (!strcmp(argv[i], "--ssid-patterns") && i + 1 < argc) {
            /* Hard failure, and no text of the file in the message: a
             * pattern says what its owner is looking for (#264). */
            int pat_line = 0;
            ssidpat_err_t pat_err = SSIDPAT_OK;
            const char *pat_path = argv[++i];
            ssidwatch_err_t we = ssid_watch_load(pat_path, &pat_line, &pat_err);
            if (we != SSIDWATCH_OK) {
                if (pat_line > 0)
                    fprintf(stderr, "sloth: --ssid-patterns %s: line %d: %s\n",
                            pat_path, pat_line, ssid_watch_strerror(we, pat_err));
                else
                    fprintf(stderr, "sloth: --ssid-patterns %s: %s\n",
                            pat_path, ssid_watch_strerror(we, pat_err));
                return 2;
            }
        } else if (!strcmp(argv[i], "--inventory") && i + 1 < argc) {
            /* Hard failure, like --known-macs. An operator who believes
             * their APs are approved while the file silently failed to
             * load would read every one of their own radios as a
             * rogue — or miss the one that is (#89 slice 2). */
            char inv_err[INV_ERR_MAX];
            inventory_path = argv[i + 1];
            if (!inventory_load(argv[++i], inv_err, sizeof(inv_err))) {
                fprintf(stderr, "sloth: inventory %s\n", inv_err);
                return 2;
            }
            fprintf(stderr,
                    "sloth: inventory %s: %d networks, %d BSSIDs"
                    " (version %s, hash %s)\n",
                    argv[i], inventory_network_count(),
                    inventory_bssid_count(),
                    inventory_version()[0] ? inventory_version() : "-",
                    inventory_hash());
        } else if (!strcmp(argv[i], "--site") && i + 1 < argc) {
            if (!inventory_set_site(argv[++i])) return 2;
        } else if (!strcmp(argv[i], "--snapshot-out") && i + 1 < argc) {
            snapshot_out = argv[++i];
        } else if (!strcmp(argv[i], "--baseline-in") && i + 1 < argc) {
            baseline_in = argv[++i];
        } else if (!strcmp(argv[i], "--site-label") && i + 1 < argc) {
            site_label = argv[++i];
        } else if (!strcmp(argv[i], "--out-format") && i + 1 < argc) {
            out_format_t fmt;
            if (!formatter_parse_name(argv[++i], &fmt)) {
                fprintf(stderr,
                        "unknown --out-format %s (use jsonl|cef|syslog)\n",
                        argv[i]);
                return 2;
            }
            formatter_set(fmt);
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    /* Observation profile (#84). Resolved after the whole argv is read,
     * not as each flag arrives, so the outcome cannot depend on the
     * order the operator typed them in. That guarantee now comes from
     * observe_resolve_profile() rather than from the order these blocks
     * happen to sit in: the request below records which flags were
     * given and never their sequence, and the resolver returns a final
     * state instead of applying flags one at a time. main() prints and
     * applies, decides nothing. Pinned by tests/test_observe.c, which
     * can reach the policy because it is pure — sloth_test does not
     * link main(). */
    /* Crackable material is opt-in (#87, owner decision 2026-09-30).
     * Resolved here, with the other whole-command-line policy, so the
     * outcome cannot depend on the order the flags were typed in.
     *
     * --eapol-dir without the opt-in is a startup error rather than a
     * run that writes nothing: the operator named a destination for
     * offline-crackable material, and a sloth that starts anyway reads as
     * "the export is happening". Failing loudly at argv time is also the
     * only version an init unit or a script can notice. */
    /* The two #190 flags qualify --report / --report-json. Given alone
     * they would do nothing, and a sensor the operator believes is
     * keeping reports while it keeps none is the failure to refuse. */
    if (preflight_json && !preflight) {
        fprintf(stderr, "sloth: --json qualifies --preflight: there is no "
                        "preflight to print\n");
        return 2;
    }
    /* The offline commands (#250): one at a time, each with what it
     * reads. --from and --to bound the interference report alone. */
    if ((preflight != 0) + (handoff_dir != NULL) + (ifr_out != NULL) +
        (verify_path != NULL) > 1) {
        fprintf(stderr, "sloth: --preflight, --handoff, --verify and "
                        "--interference-report are separate commands: "
                        "give one\n");
        return 2;
    }
    /* --sweep (#249) is a capture run of its own shape: it runs the
     * preflight itself, and every offline command starts nothing. */
    if (sweep_label && (preflight || handoff_dir || ifr_out || verify_path)) {
        fprintf(stderr, "sloth: --sweep runs a capture; --preflight, "
                        "--handoff, --verify and --interference-report are "
                        "separate commands\n");
        return 2;
    }
    if ((sweep_min_arg || sweep_dir || sweep_grp_arg) && !sweep_label) {
        fprintf(stderr, "sloth: --sweep-minutes, --sweep-dir and --sweep-group "
                        "qualify --sweep: there is no sweep\n");
        return 2;
    }
    if (sweep_label) {
        if (!sweep_label_ok(sweep_label)) {
            fprintf(stderr, "sloth: --sweep LABEL: 1 to %d of A-Z a-z 0-9 . _ -, "
                            "not starting with . or -\n", SWEEP_LABEL_MAX);
            return 2;
        }
        if (!sweep_min_arg || sweep_minutes_parse(sweep_min_arg, &sweep_minutes) != 0) {
            fprintf(stderr, "sloth: --sweep needs --sweep-minutes N, 1..%d\n",
                    SWEEP_MINUTES_MAX);
            return 2;
        }
        if (!g_hop_enabled) {
            fprintf(stderr, "sloth: --sweep visits every channel: it needs --hop\n");
            return 2;
        }
        /* Cueing lengthens a channel's dwell on a finding (#248); a
         * sweep's coverage is equal by design, so the two cannot run
         * together. */
        if (g_cue_asked) {
            fprintf(stderr, "sloth: --sweep refuses --cue: a sweep gives every "
                            "channel the same time\n");
            return 2;
        }
        if (replay_arg) {
            fprintf(stderr, "sloth: --sweep listens to the room: --replay has "
                            "no radio\n");
            return 2;
        }
        if (!sweep_dir) {
            if (!db_path) {
                fprintf(stderr, "sloth: --sweep needs --sweep-dir DIR or --db "
                                "FILE (its directory) for the baseline and the "
                                "reports\n");
                return 2;
            }
            const char *sl = strrchr(db_path, '/');
            int dn = sl ? (int)(sl - db_path) : 0;
            snprintf(sweep_dir_buf, sizeof(sweep_dir_buf), "%.*s",
                     sl ? (dn ? dn : 1) : 1, sl ? db_path : ".");
            sweep_dir = sweep_dir_buf;
        }
        char berr[256];
        if (sweep_grp_arg &&
            sweep_group_resolve(sweep_grp_arg, &sweep_grp, berr, sizeof(berr)) != 0) {
            fprintf(stderr, "sloth: %s\n", berr);
            return 2;
        }
        if (sweep_dir_check(sweep_dir, &sweep_grp, berr, sizeof(berr)) != 0) {
            fprintf(stderr, "sloth: %s\n", berr);
            return 2;
        }
        if (strlen(sweep_dir) > SWEEP_PATH_MAX - 96) {
            fprintf(stderr, "sloth: --sweep-dir: path too long\n");
            return 2;
        }
        /* A baseline that is there and cannot be read is a refusal like
         * any other, before the preflight and before anything opens; a
         * sweep against nothing would call the whole room new. */
        if (sweep_baseline_check(sweep_dir, sweep_label, &sweep_grp, berr,
                                 sizeof(berr)) < 0) {
            fprintf(stderr, "sloth: --sweep %s\n", berr);
            return 2;
        }
        snprintf(sweep_session, sizeof(sweep_session), "sweep:%s", sweep_label);
    }
    /* --verify (#251) reads the one path it names and writes nothing. */
    if (verify_path) return jc_verify_main(verify_path, stdout);
    /* The chain is over the -o file's JSONL lines: without -o there is
     * nothing to chain, and a CEF or syslog line is not what --verify
     * reads. Both refused rather than a run that keeps no chain while
     * the operator believes it does. */
    if (jsonl_chain && !jsonl_path) {
        fprintf(stderr, "sloth: --jsonl-chain chains the -o file: name one "
                        "with -o\n");
        return 2;
    }
    if (jsonl_chain && formatter_get() != OUT_FMT_JSONL) {
        fprintf(stderr, "sloth: --jsonl-chain chains JSONL: --out-format "
                        "cef and syslog are not chained\n");
        return 2;
    }
    if ((ifr_from_arg || ifr_to_arg) && !ifr_out) {
        fprintf(stderr, "sloth: --from and --to bound --interference-report: "
                        "there is no report to bound\n");
        return 2;
    }
    if (ifr_out) {
        time_t ifr_from = 0, ifr_to = 0;
        if ((ifr_from_arg && site_db_parse_time(ifr_from_arg, &ifr_from) != 0) ||
            (ifr_to_arg && site_db_parse_time_end(ifr_to_arg, &ifr_to) != 0)) {
            fprintf(stderr, "sloth: --from / --to: a time is epoch seconds or "
                            "UTC YYYY-MM-DD[THH:MM[:SS]][Z]\n");
            return 2;
        }
        if (ifr_from_arg && ifr_to_arg && ifr_to < ifr_from) {
            fprintf(stderr, "sloth: --to is before --from\n");
            return 2;
        }
        if (!db_path) {
            fprintf(stderr, "sloth: --interference-report reads sloth.db: "
                            "name it with --db\n");
            return 2;
        }
        /* Reads sloth.db and writes one file; it opens nothing else and
         * starts nothing, so no capture-side check below concerns it. */
        return interference_main(db_path, ifr_out, ifr_from, ifr_to, stderr);
    }
    if (report_history && !report_md && !report_json) {
        fprintf(stderr, "sloth: --report-history needs --report or "
                        "--report-json: there is no report to write\n");
        return 2;
    }
    /* --report-interval also keeps a live --snapshot-out, so a snapshot
     * alone is something for it to write. */
    if (report_interval && !report_md && !report_json && !snapshot_out) {
        fprintf(stderr, "sloth: --report-interval needs --report, "
                        "--report-json or --snapshot-out: there is no "
                        "report to write\n");
        return 2;
    }
    if (eapol_dir && !collect_hs) {
        fprintf(stderr,
                "sloth: --eapol-dir %s refused: PMKIDs and 4-way handshakes "
                "are offline-crackable material and need the explicit "
                "--collect-handshakes opt-in. Detection, alerting and the "
                "[e] view work without it — only writing to disk is gated.\n",
                eapol_dir);
        return 2;
    }
    eapol_set_collect_enabled(collect_hs);
    if (collect_hs && !eapol_dir)
        fprintf(stderr, "sloth: --collect-handshakes without --eapol-dir: "
                        "no destination, so nothing is exported\n");

    /* --replay (#119): the input is the files, so the flags that scope or
     * steer a live capture have nothing to act on. Refused rather than
     * ignored — an --iface that silently did nothing would read as a
     * replay filtered to that interface. Whole-command-line, like the
     * --eapol-dir check above. */
#ifndef WITH_PCAP
    if (bt_monitor) {
        fprintf(stderr, "sloth: --bt-monitor needs a build with libpcap "
                        "(this one is WITH_PCAP=0)\n");
        return 2;
    }
    if (bt_capture) {
        fprintf(stderr, "sloth: --bt-capture needs a build with libpcap "
                        "(this one is WITH_PCAP=0)\n");
        return 2;
    }
#endif
    /* The receiver's flags: --location and --gps for shape and scope
     * (the receiver is opened just before the privilege drop). Shared
     * with sloth-rf, so the two refuse alike (#213). */
    if (gnss_flags_check(&gnss_flags, strict_lock, replay_arg != NULL) != 0)
        return 2;

    char replay_paths[REPLAY_MAX_FILES][REPLAY_PATH_MAX];
    int  replay_count = 0;
    /* Further sensor radios against the rest of the command line: a
     * replay, a build with no capture, a radio also given to
     * --df-iface. One line, exit 2, before anything opens. */
    {
        const char *dfp[DF_MAX_RADIOS - 1];
        char why[200];
        /* --df-iface positions in one form (src/df.h). */
        if (!df_cli_check(&df_cli, why, sizeof(why))) {
            fprintf(stderr, "%s\n", why);
            return 2;
        }
        for (int k = 0; k < df_cli.n; k++) dfp[k] = df_cli.name[k];
#ifdef WITH_PCAP
        const int have_pcap = 1;
#else
        const int have_pcap = 0;
#endif
        if (!mon_cli_check(&mon_cli, dfp, df_cli.n, replay_arg != NULL,
                           have_pcap, why, sizeof(why))) {
            fprintf(stderr, "%s\n", why);
            return 2;
        }
    }
#ifndef WITH_PCAP
    if (df_cli.n || df_cli.origin_set) {
        fprintf(stderr, "sloth: --df-iface needs a build with libpcap "
                        "(this one is WITH_PCAP=0)\n");
        return 2;
    }
    if (monitor_iface) {
        fprintf(stderr, "sloth: --monitor-iface needs a build with libpcap "
                        "(this one is WITH_PCAP=0)\n");
        return 2;
    }
#endif
    if (replay_arg && (df_cli.n || df_cli.origin_set)) {
        fprintf(stderr, "sloth: --df-iface names live radios; it cannot be "
                        "combined with --replay\n");
        return 2;
    }
    if (replay_arg) {
#ifndef WITH_PCAP
        fprintf(stderr, "sloth: --replay needs a build with libpcap "
                        "(this one is WITH_PCAP=0)\n");
        return 2;
#endif
        replay_count = replay_split_list(replay_arg, replay_paths,
                                         REPLAY_MAX_FILES);
        if (replay_count < 0) {
            fprintf(stderr, "sloth: --replay %s: want FILE[,FILE], at most "
                            "%d files, no empty names\n",
                    replay_arg, REPLAY_MAX_FILES);
            return 2;
        }
        if (allow_iface_count || monitor_only || monitor_iface ||
            g_hop_enabled || bt_monitor || bt_capture) {
            fprintf(stderr, "sloth: --replay reads savefiles, not "
                            "interfaces: --iface, --monitor-only, "
                            "--monitor-iface, --hop, --bt-monitor and "
                            "--bt-capture do not apply\n");
            return 2;
        }
        /* --allow-active would send PTR queries for addresses read out of
         * the savefile - a replay that transmits on the analyst's own
         * network about someone else's capture. A replay stays passive
         * (MISSION section 2), so the combination is refused, not
         * silently narrowed (#119 review). */
        if (allow_active) {
            fprintf(stderr, "sloth: --replay is passive: --allow-active "
                            "would resolve addresses read from the "
                            "savefile; drop one of the two\n");
            return 2;
        }
    }

    /* #156 item 2 (owner ruling 2026-10-23): internal use only, off by
     * default. Ignored with a notice, not refused, without a BLE source:
     * it adds no output of its own beyond three sensor_health bands,
     * so a run that cannot use it loses nothing by going on, and it is
     * also ignored under --replay, which takes neither source flag. By
     * here --replay and WITH_PCAP=0 have refused both source flags.
     * Not under --preflight or --handoff: they start nothing, so no key
     * is drawn and no "on" is announced. */
    const int offline_cmd = preflight || handoff_dir != NULL;
    if (ble_rotation_hints && !offline_cmd) {
        if (!bt_monitor && !bt_capture)
            fprintf(stderr, "sloth: --ble-rotation-hints ignored: it needs "
                            "--bt-monitor or --bt-capture PATH\n");
        else if (ble_hci_rotation_enable(1) != 0)
            fprintf(stderr, "sloth: --ble-rotation-hints: no random key "
                            "could be drawn; hints stay off\n");
        else
            fprintf(stderr, "sloth: BLE address-rotation hints on (internal "
                            "only: banded aggregates in sensor_health, "
                            "nothing per address exported; see "
                            "docs/wiki/ble.md)\n");
    }
    /* --gpu: before the privilege drop, which can take the GPU's
     * device nodes away. Not under --preflight or --handoff, which
     * start nothing. */
    if (gpu && !offline_cmd) {
#ifdef PLATFORM_LINUX
        char why[160];
        const sys_gpu_reader_t *rd = linux_nvml_open(NULL, why, sizeof(why));
        if (rd) {
            sys_status_set_gpu_reader(rd);
            int n = rd->count();
            fprintf(stderr, "sloth: --gpu: NVML loaded, %d GPU%s (read-only "
                            "queries; sys_gpu records each minute)\n",
                    n < 0 ? 0 : n, n == 1 ? "" : "s");
        } else {
            fprintf(stderr, "sloth: --gpu: no GPU figures: %s\n", why);
        }
#else
        fprintf(stderr, "sloth: --gpu ignored: NVML is read on Linux only\n");
#endif
    }

    /* socket_is_remote is only consulted when have_data_socket is set,
     * so the spec parser is never handed a NULL. */
    observe_profile_req_t prof_req = {
        .strict           = strict_lock,
        .allow_active     = allow_active,
        .hop              = g_hop_enabled,
        .cue              = g_cue_asked,
        .have_data_socket = data_socket != NULL,
        .socket_is_remote = data_socket
                                ? data_socket_spec_is_remote(data_socket)
                                : 0,
    };
    observe_profile_t prof;
    observe_resolve_profile(&prof_req, &prof);

    /* Refused before any sink opens, so a refused run binds nothing —
     * the same ordering #85 established for scope. The refusal text is
     * main's job; which refusal applies is not. */
    switch (prof.refusal) {
    case OBSERVE_PROFILE_REFUSE_ACTIVE_UNDER_STRICT:
        fprintf(stderr, "sloth: --allow-active refused: --strict locks "
                        "strict observation for this run\n");
        return prof.exit_code;
    case OBSERVE_PROFILE_REFUSE_ROUTABLE_SOCKET_UNDER_STRICT:
        daemon_strict_socket_refusal(data_socket);
        return prof.exit_code;
    case OBSERVE_PROFILE_REFUSE_CUE_UNDER_STRICT:
        fprintf(stderr, "sloth: --cue refused: --strict locks the run's "
                        "behaviour, and --cue lets a finding change the "
                        "channel plan; drop one of the two\n");
        return prof.exit_code;
    case OBSERVE_PROFILE_OK:
        break;
    }

    if (prof.strict_locked) {
        observe_lock_strict();       /* scan trigger + discovery (slice 3) */
        dns_resolver_lock_strict();  /* resolver                (slice 2) */
    }
    if (prof.active_allowed)   observe_set_active_allowed(1);
    if (prof.resolver_enabled) dns_resolver_set_enabled(1);
    /* --preflight and --handoff start nothing, so they announce no
     * opt-in as enabled; the preflight's passive line names the sending
     * opt-ins instead. */
    if (prof.active_allowed && !offline_cmd) {
        /* Never silent. A passive tool that quietly becomes active is
         * the failure mode #84 exists to prevent, so the opt-in names
         * exactly what it turned on — one line, on stderr, before any
         * of it can happen. */
        fprintf(stderr, "sloth: --allow-active enabled active reverse-DNS "
                        "resolution (PTR queries for observed addresses) and "
                        "nl80211 scan triggers on wireless interfaces; "
                        "everything else stays passive\n");
    }
    /* --notify-priority (#244): local lines only, announced like the
     * other opt-ins; not under --preflight or --handoff. */
    if (!offline_cmd) q_live_notify_announce(stderr);
    g_hop_enabled = prof.hop_enabled;
    /* --cue (#248, owner rulings 2026-11-23). Off by default; announced
     * with what it enables, the kinds and the limits before anything can
     * be cued. Without --hop there is no scheduler to steer, so it is
     * ignored with a notice, as --monitor-iface radios are left where
     * they were parked without --hop. Not announced under --preflight
     * or --handoff, which start nothing. */
    if (g_cue_asked && !offline_cmd) {
#ifdef WITH_PCAP
        if (!prof.cue_enabled) {
            fprintf(stderr, "sloth: --cue ignored: it lengthens the --hop "
                            "scheduler's dwell, and --hop is not on\n");
        } else {
            cue_live_enable(1);
            fprintf(stderr, "sloth: --cue enabled passive cueing: a new "
                            "EVIL_TWIN, KARMA_AP, KARMA_PROBE_FORGE, "
                            "DEAUTH_FLOOD, PMKID_HARVEST or HANDSHAKE_HARVEST "
                            "finding holds sloth's own monitor radio %dx "
                            "longer on the channel it was heard on for %u s; "
                            "at most %d cues at once and %d per %u min, cues "
                            "at most 50%% of the radios' time together, every "
                            "other channel at least half its share; "
                            "receive-only, nothing "
                            "transmitted, no cue leaves this sensor\n",
                    CHANHOP_CUE_MULT, CUE_DURATION_MS / 1000u, CUE_MAX_ACTIVE,
                    CUE_RATE_MAX, CUE_RATE_WINDOW_MS / 60000u);
        }
#else
        fprintf(stderr, "sloth: --cue ignored: this build has no libpcap "
                        "(WITH_PCAP=0), so nothing hops\n");
#endif
    }

    static chanhop_t sweep_plan;            /* the whole list, before the deal */
    if (g_hop_enabled) {
        if (sweep_label) {
            /* 6 GHz in the plan when a named sensor radio can tune it
             * (owner ruling 2026-11-25; its wiphy's bands, read-only).
             * A discovered radio 0 is asked once it is open, below. */
            int six = 0;
            for (int k = 0; k < mon_cli.n && k < MON_RADIO_MAX; k++)
                six |= sweep_iface_six(mon_cli.name[k]);
            chanhop_init_sweep(&g_chanhop, sweep_minutes, six);
            chanhop_sweep_quantum(&g_chanhop, refresh_ms > 0 ? (uint32_t)refresh_ms
                                                             : POLL_MS);
        } else {
            chanhop_init_default(&g_chanhop);
        }
        sweep_plan = g_chanhop;
    }
    /* The per-interval coverage record reads radio 0's dwell from this
     * scheduler (#242 item 2); without --hop the radio is not retuned. */
    cov_iv_capture_set_hop0(g_hop_enabled ? &g_chanhop : NULL);

    /* Privilege plan (#140, owner ruling 2026-10-15: "only use root
     * when necessary"). Decided here, before anything opens, so a
     * --user that names no account exits 2 having opened nothing.
     * Applied below, between the capture opens (which need the
     * privilege) and the sinks (which must be created as the account
     * the run will live as). */
    privdrop_req_t  pd_req;
    privdrop_plan_t pd_plan;
    {
        int pd_rc = daemon_privdrop_plan(&privdrop_user, no_privdrop,
                                         g_hop_enabled, prof.active_allowed,
                                         &pd_req, &pd_plan);
        if (pd_rc != 0) return pd_rc;
    }

    /* --preflight (#247): every whole-command-line check above has run,
     * so a refused combination has exited 2 already; nothing has been
     * opened, no thread exists and no sink is created. The preflight
     * reads what the run would use, prints one page and exits.
     * --handoff (#250) carries the same preflight in its packet. */
    if (preflight || handoff_dir || sweep_label) {
        static pf_config_t pf;
        memset(&pf, 0, sizeof(pf));
        for (int i = 0; i < allow_iface_count && i < PF_MAX_IFACE; i++)
            pf.iface[pf.n_iface++] = allow_ifaces[i];
        /* Bounded by the source arrays too, not only by pf's: the CLI
         * holds fewer names than PF_MAX_NAMED. The count is clamped
         * before the loop, not in its condition: cppcheck (2.13 in CI,
         * 2.17 here) reads an `i < PF_MAX_NAMED` term in the condition
         * as index 15 into the smaller array whatever else bounds it
         * (arrayIndexOutOfBounds, #260). */
        const int mon_cap = (int)(sizeof(mon_cli.name) / sizeof(mon_cli.name[0]));
        const int df_cap  = (int)(sizeof(df_cli.name) / sizeof(df_cli.name[0]));
        int n_mon = mon_cli.n < mon_cap ? mon_cli.n : mon_cap;
        int n_df  = df_cli.n < df_cap ? df_cli.n : df_cap;
        if (n_mon > PF_MAX_NAMED) n_mon = PF_MAX_NAMED;
        if (n_df > PF_MAX_NAMED) n_df = PF_MAX_NAMED;
        for (int i = 0; i < n_mon; i++)
            pf.mon[pf.n_mon++] = mon_cli.name[i];
        for (int i = 0; i < n_df; i++)
            pf.df[pf.n_df++] = df_cli.name[i];
        pf.monitor_only = monitor_only;
        pf.hop          = g_hop_enabled;
        pf.allow_active = prof.active_allowed;
        pf.strict       = strict_lock;
        if (g_hop_enabled)
            for (int i = 0; i < g_chanhop.count && pf.n_hop < PF_MAX_HOP; i++)
                pf.hop_mhz[pf.n_hop++] = g_chanhop.slots[i].freq_mhz;
        pf.bt_monitor   = bt_monitor;
        pf.bt_capture   = bt_capture;
        pf.gps          = gnss_flags.gps;
        pf.gps_allow_remote = gnss_flags.allow_remote;
        pf.location     = gnss_flags.location;
        for (int i = 0; i < replay_count && i < PF_MAX_REPLAY; i++)
            pf.replay[pf.n_replay++] = replay_paths[i];
        pf.baseline_in  = baseline_in;
        pf.db           = db_path;
        pf.jsonl        = jsonl_path;
        pf.pcap_dir     = pcap_dir;
        pf.eapol_dir    = eapol_dir;
        pf.report_md    = report_md;
        pf.report_json  = report_json;
        pf.snapshot_out = snapshot_out;
        pf.data_socket  = data_socket;
        pf.data_socket_remote = data_socket && ds_allow_remote &&
                                data_socket_spec_is_remote(data_socket) == 1;
        pf.db_max_mb    = db_max_mb();
        pf.notify_priority = q_live_notify_priority();
        pf.pcap_retain_days  = (int)tune_val(TUNE_PCAP_RETAIN_DAYS);
        pf.eapol_retain_days = (int)tune_val(TUNE_HANDSHAKE_RETENTION_DAYS);
        if (ownership_any())             pf.config |= COV_N_OWN_NET;
        if (ownership_known_count() > 0) pf.config |= COV_N_ROSTER;
#ifdef WITH_PCAP
        pf.have_pcap = 1;
#endif
#ifdef WITH_WIFI
        pf.have_wifi = 1;
#endif
#ifdef WITH_SQLITE
        pf.have_sqlite = 1;
#endif
        if (handoff_dir) {
            handoff_cfg_t hc;
            memset(&hc, 0, sizeof(hc));
            hc.out_dir      = handoff_dir;
            hc.argc         = argc;
            hc.argv         = argv;
            hc.db           = db_path;
            hc.baseline_in  = baseline_in;
            hc.snapshot_out = snapshot_out;
            hc.inventory    = inventory_path;
            hc.site_label   = site_label;
            hc.location     = gnss_flags.location;
            hc.df           = &df_cli;
            hc.pf           = &pf;
            hc.now          = sloth_wall();
            return handoff_write(&hc, stderr);
        }
        if (preflight) return preflight_main(&pf, preflight_json, stdout);
        /* --sweep (#249): the same checks in process, before anything
         * opens; the page goes to stderr and a fail stops the sweep
         * before its session starts. */
        static pf_facts_t pff;
        static pf_result_t pfr;
        memset(&pff, 0, sizeof(pff));
        memset(&pfr, 0, sizeof(pfr));
        preflight_gather(&pf, preflight_default_ops(), &pff);
        pf_run_checks(&pf, &pff, &pfr);
        pf_print_text(&pfr, stderr);
        if (pf_exit_code(&pfr) == 2) {
            fprintf(stderr, "sloth: --sweep %s not started: the preflight "
                            "failed\n", sweep_label);
            return 2;
        }
        fprintf(stderr, "sloth: --sweep %s: %u min over %d channels of 2.4 and "
                        "5 GHz%s, %u ms each, one pass, then a report against the "
                        "label's baseline in %s; receive-only, nothing "
                        "transmitted\n", sweep_label, sweep_minutes,
                g_chanhop.count,
                g_chanhop.count &&
                g_chanhop.slots[g_chanhop.count - 1].band == WIFI_BAND_6GHZ
                    ? " and 6 GHz" : " (no sensor radio named can tune 6 GHz)",
                chanhop_sweep_dwell_ms(&g_chanhop), sweep_dir);
    }

    memset(&g_state, 0, sizeof(g_state));
    g_state.poll_ms     = refresh_ms > 0 ? refresh_ms : POLL_MS;
    g_state.active_view = VIEW_DASH;

    /* Capture scope is an authorisation boundary (#35, #85). The policy
     * is built and checked before any sink is opened and before the
     * data-stream worker exists:
     *   1. seed the explicit --iface entries;
     *   2. open (not run) the data-stream handle, fixing pkt_linktype;
     *   3. open (not run) the monitor radio; resolve --monitor-only;
     *   4. refuse to start if the request cannot be enforced;
     *   5. capture_run() / probe_run() — below, once the sinks are open,
     *      where capture_start() / probe_start() used to sit.
     * The allow-list is complete before the capture thread is created
     * and never written afterwards; capture_run() pins it to (ifindex,
     * name) pairs and thread creation publishes those to on_packet().
     * poll_data() revalidates the pins each tick (#85 slice 2). Refusing
     * here leaves no JSONL, DB session, socket or mDNS record behind. */
    for (int i = 0; i < allow_iface_count; i++)
        iface_allow_add(&g_state, allow_ifaces[i]);

    if (replay_count > 0) replay_platform_install();
    g_platform.init();
#ifdef WITH_PCAP
    /* --replay (#119) takes the place of steps 2-3: every file is opened
     * and routed here, before any sink, so a missing or undecodable file
     * is a refusal that leaves nothing behind — the same ordering #85
     * gave scope. The files are read further down, where the workers
     * would start. "replay" stands in for the interface names, and is
     * what sensor_health reports as the source. */
    replay_src_t replay_srcs[REPLAY_MAX_FILES];
    if (replay_count > 0) {
        for (int i = 0; i < replay_count; i++) {
            char rerr[512 + REPLAY_PATH_MAX];
            if (replay_check(replay_paths[i], &replay_srcs[i], rerr,
                             (int)sizeof(rerr)) != 0) {
                fprintf(stderr, "sloth: --replay %s\n", rerr);
                g_platform.cleanup();
                return 1;
            }
            if (replay_srcs[i].route == REPLAY_ROUTE_MONITOR) {
                snprintf(g_state.probe_iface, sizeof(g_state.probe_iface),
                         "replay");
            } else if (replay_srcs[i].route == REPLAY_ROUTE_BT) {
                snprintf(g_state.bt_iface, sizeof(g_state.bt_iface),
                         "replay");
            } else if (!g_state.pkt_iface[0]) {
                snprintf(g_state.pkt_iface, sizeof(g_state.pkt_iface),
                         "replay");
                g_state.pkt_linktype = replay_srcs[i].dlt;
            }
        }
    } else {
        capture_open(&g_state);
        probe_set_monitor_pin(monitor_iface);
        probe_open(&g_state);
        /* MISSION section 2: say what was opened. A pinned radio that is
         * missing or not in monitor mode is not replaced by discovery;
         * the run continues without 802.11, as it does when discovery
         * finds nothing, and sensor_health carries probe_err. */
        if (monitor_iface) {
            if (g_state.probe_iface[0])
                fprintf(stderr, "sloth: --monitor-iface: 802.11 monitor "
                                "capture opened on %s (receive-only; "
                                "discovery skipped)\n", g_state.probe_iface);
            else
                fprintf(stderr, "sloth: --monitor-iface: %s; no monitor "
                                "capture, no fallback to another radio\n",
                        g_state.probe_err);
        }
        /* A sweep's radio 0 found by discovery was not asked about 6 GHz
         * when the plan was made: ask now, and add the band if it can. */
        if (sweep_label && g_hop_enabled && mon_cli.n == 0 &&
            g_state.probe_iface[0] && sweep_iface_six(g_state.probe_iface)) {
            chanhop_init_sweep(&g_chanhop, sweep_minutes, 1);
            chanhop_sweep_quantum(&g_chanhop, refresh_ms > 0 ? (uint32_t)refresh_ms
                                                             : POLL_MS);
            sweep_plan = g_chanhop;
            fprintf(stderr, "sloth: --sweep %s: %s can tune 6 GHz: the plan is "
                            "%d channels, %u ms each\n", sweep_label,
                    g_state.probe_iface, g_chanhop.count,
                    chanhop_sweep_dwell_ms(&g_chanhop));
        }
        /* Further --monitor-iface radios (src/mon_radios.h): sensor
         * radios like the first, opened here for the reason it is. Each
         * is announced; one that is absent or not in monitor mode is
         * left out and the run continues. With no radio 0 there is no
         * 802.11 path for them to feed (its health and its place in
         * every record are radio 0's), so none is opened. */
        if (mon_cli.n > 1 && !g_state.probe_iface[0]) {
            fprintf(stderr, "sloth: --monitor-iface: the first radio is not "
                            "open, so no further sensor radio was opened\n");
        } else if (mon_cli.n > 1) {
            mon_radios_reset();
            mon_radios_add(g_state.probe_iface);
            mon_radios_set_state(0, MON_RADIO_OPEN, "");
            if (sweep_label) mon_radios_set_six(0, sweep_iface_six(g_state.probe_iface));
            for (int k = 1; k < mon_cli.n; k++) {
                char why[96];
                int idx = mon_radios_add(mon_cli.name[k]);
                if (idx < 0) continue;      /* the CLI refused a repeat */
                if (sweep_label) mon_radios_set_six(idx, sweep_iface_six(mon_cli.name[k]));
                if (mon_radio_open(idx, mon_cli.name[k], why, sizeof(why))) {
                    fprintf(stderr, "sloth: --monitor-iface: sensor radio %d "
                                    "opened on %s beside %s (receive-only; a "
                                    "frame both hear is counted once)\n",
                            idx, mon_cli.name[k], g_state.probe_iface);
                } else {
                    mon_radios_set_state(idx, MON_RADIO_NAMED, why);
                    fprintf(stderr, "sloth: --monitor-iface: %s; that radio "
                                    "is not used\n", why);
                }
            }
            if (g_hop_enabled) {
                int sharing = mon_hop_setup(&g_chanhop);
                fprintf(stderr, "sloth: --hop: the channel list is split "
                                "between %d sensor radio%s, each on its own "
                                "channels\n", sharing, sharing == 1 ? "" : "s");
            } else {
                fprintf(stderr, "sloth: --monitor-iface without --hop: "
                                "nothing retunes the sensor radios; each "
                                "listens where it was parked\n");
            }
        }
        /* --df-iface (src/df.h): opened here for the reason the sensor
         * radio is, the capability the drop below gives up. Announced
         * radio by radio (MISSION section 2); one that cannot be opened
         * is left out and the run continues, and with no sensor radio
         * there is nothing to compare against, so none is opened. */
        if (df_cli.n && !g_state.probe_iface[0]) {
            fprintf(stderr, "sloth: --df-iface: no sensor radio is open, so "
                            "no direction-finding radio was opened\n");
        } else if (df_cli.n) {
            df_pos_form_t form = df_cli_form(&df_cli);
            df_reset();
            /* The sensor radio is radio 0; with any position given and
             * no --df-origin it sits at 0 m, or at 0,0. */
            if (form == DF_POS_XY)
                df_radio_add_xy(g_state.probe_iface, df_cli.origin.a, df_cli.origin.b);
            else
                df_radio_add(g_state.probe_iface, form == DF_POS_LINE, df_cli.origin.a);
            for (int k = 0; k < df_cli.n; k++) {
                const char *n = df_cli.name[k];
                const df_pos_t *p = &df_cli.pos[k];
                char why[96];
                if (!strcmp(n, g_state.probe_iface)) {
                    fprintf(stderr, "sloth: --df-iface %s is the sensor radio; "
                                    "left out\n", n);
                    continue;
                }
                int idx = p->form == DF_POS_XY ? df_radio_add_xy(n, p->a, p->b)
                                               : df_radio_add(n, p->form == DF_POS_LINE, p->a);
                if (idx < 0) {
                    fprintf(stderr, "sloth: --df-iface %s given twice; left "
                                    "out\n", n);
                    continue;
                }
                if (df_radio_open(idx, n, why, sizeof(why)))
                    fprintf(stderr, "sloth: --df-iface: %s opened beside %s "
                                    "(receive-only; signal levels only, no "
                                    "frame from it reaches a detector)\n",
                            n, g_state.probe_iface);
                else
                    fprintf(stderr, "sloth: --df-iface: %s; that radio is "
                                    "not used\n", why);
            }
            if (!g_hop_enabled && df_radio_open_count())
                fprintf(stderr, "sloth: --df-iface without --hop: nothing "
                                "retunes these radios; park them on the "
                                "sensor radio's channel\n");
            if (form == DF_POS_XY && !df_array_has_bearing())
                fprintf(stderr, "sloth: --df-iface: X,Y positions need three "
                                "radios that are not on one line; no bearing "
                                "will be given\n");
        }
        /* #144 slice 2: beside the IP handle and for the same reason —
         * binding the monitor channel needs CAP_NET_RAW, which the drop
         * below gives up. Opt-in, and a failure is announced and the run
         * continues, the decision already taken for an IP capture that
         * could not be opened; sensor_health carries bt_err. */
        if (bt_monitor) {
            if (bt_monitor_open(&g_state) == 0)
                fprintf(stderr, "sloth: Bluetooth HCI monitor open (%s, "
                                "receive-only; start a passive scan "
                                "yourself — see docs/wiki/ble.md)\n",
                        g_state.bt_iface);
            else
                fprintf(stderr, "sloth: --bt-monitor: %s\n", g_state.bt_err);
        }
        /* #144 slice 3. Checked here with stat() only - the open is the
         * worker's, after the drop, so a FIFO with no writer yet cannot
         * hold startup and is opened exactly once. A path that does not
         * exist or is not a file or FIFO is a mistyped flag, refused. */
        if (bt_capture) {
            char berr[BT_CAPTURE_PATH_MAX + 64];
            if (bt_capture_configure(bt_capture, berr, sizeof(berr)) != 0) {
                fprintf(stderr, "sloth: --bt-capture %s\n", berr);
                probe_stop();
                capture_stop();
                bt_monitor_stop();
                g_platform.cleanup();
                return 2;
            }
            fprintf(stderr, "sloth: --bt-capture reading %s off the main "
                            "thread (receive-only: run ubertooth-btle or "
                            "ubertooth-rx yourself - see "
                            "docs/wiki/ubertooth.md)\n", bt_capture);
        }
    }
    /* First-launch UX (#25): when a monitor interface is present, open on
     * the RF-aware dashboard rather than the interface list. */
    if (g_state.probe_iface[0])
        g_state.active_view = VIEW_DASH;
#endif
    /* probe_iface is set synchronously by probe_open(). */
    if (monitor_only && g_state.probe_iface[0])
        iface_allow_add(&g_state, g_state.probe_iface);
    /* Reported in sensor_health beside the IP stream's link type. */
    g_state.monitor_only = monitor_only && g_state.probe_iface[0];
    {
        /* #57 tests the datalink end state, not the routes to it (an
         * older libpcap refusing SLL2, the open_live fallback, ...).
         * #85: a scope that cannot be enforced is a refusal, not a
         * warning — the old fallback captured everything. A sensor that
         * lost the boot race exits non-zero and Restart= re-resolves. */
        capture_scope_t v = capture_scope_verdict(
            allow_iface_count, monitor_only, g_state.probe_iface,
            g_state.iface_allowed_count, capture_is_open(),
            g_state.pkt_linktype);
        if (capture_scope_refuses(v)) {
            if (v == CAPTURE_SCOPE_REFUSE_DATALINK)
                fprintf(stderr, "sloth: %s (datalink is %d)\n",
                        capture_scope_reason(v), g_state.pkt_linktype);
            else
                fprintf(stderr, "sloth: %s\n", capture_scope_reason(v));
#ifdef WITH_PCAP
            probe_stop();
            capture_stop();
            bt_monitor_stop();
            bt_capture_stop();
#endif
            dns_cleanup();
            g_platform.cleanup();
            return 1;
        }
        if (v == CAPTURE_SCOPE_NO_CAPTURE && replay_count == 0)
            fprintf(stderr, "sloth: %s\n", capture_scope_reason(v));
    }

    /* --gps: the receiver, before the drop (src/gnss_flags.h says why
     * a serial device has to be opened on this side of it). */
    if (gnss_flags_open(&gnss_flags) != 0) {
#ifdef WITH_PCAP
        probe_stop();
        capture_stop();
        bt_monitor_stop();
        bt_capture_stop();
#endif
        g_platform.cleanup();
        return 2;
    }

    /* #140: drop here — every handle that needs CAP_NET_RAW is open,
     * the scope is sealed, and no thread exists yet (capset and
     * no_new_privs are per-thread, so a worker started earlier would
     * keep root's set). That is also why dns_init(), which starts the
     * --allow-active resolver worker, moved below this point. Every
     * sink after it is opened as the account the run lives as, so
     * secure_file's ownership check holds against that account. A
     * failed step fails closed: half-dropped is not a state to run in. */
    if (daemon_privdrop_apply(&pd_req, &pd_plan, privdrop_user) != 0) {
#ifdef WITH_PCAP
        probe_stop();
        capture_stop();
        bt_monitor_stop();
        bt_capture_stop();
#endif
        gps_reader_stop();
        g_platform.cleanup();
        return 2;
    }
    dns_init();

    /* The run's manifest session (#92 slice 3): every hashed manifest
     * this process writes under --pcap-dir / --eapol-dir is named for
     * this moment. Nothing is created until a file is committed. */
    evidence_manifest_session_begin(sloth_wall());

    /* Export directories first: a refused one is a startup error, and
     * failing here — before the DB records a session — leaves nothing
     * half-begun. Both hold capture material (#87): created 0700, and
     * an existing permissive, foreign-owned or symlinked directory is
     * refused rather than chmod'ed or silently written into. */
    if (pcap_dir && alert_pcap_set_dir(pcap_dir) != 0) {
        fprintf(stderr, "sloth: --pcap-dir %s\n", alert_pcap_error());
        return 1;
    }
    if (eapol_dir && eapol_set_output_dir(eapol_dir) != 0) {
        fprintf(stderr, "sloth: --eapol-dir %s\n", eapol_export_error());
        return 1;
    }
    /* Both pinned before either sweeps (#166): eapol_sweep() expires
     * every *.pcap and manifest in its directory on the handshake window,
     * so one directory for both would delete alert pcaps on that window
     * whatever pcap.retain_days says — 0 included. Compared by dev/ino of
     * the pinned descriptors, so a second spelling of the path is caught
     * too, and refused before anything is swept. */
    if (alert_pcap_shares_eapol_dir()) {
        fprintf(stderr,
                "sloth: --pcap-dir %s and --eapol-dir %s are the same "
                "directory: the handshake sweep would expire alert pcaps on "
                "its own window. Give each its own directory.\n",
                pcap_dir, eapol_dir);
        return 2;
    }
    if (pcap_dir) {
        /* The first bounded step of the startup pass (#166); the poll
         * loop finishes it. Started here, not left to the first tick, so
         * a sensor restarted more often than hourly still ages files out,
         * and said here so the window being applied is on record. */
        alert_pcap_maintain();
        if (alert_pcap_retain_days() > 0)
            fprintf(stderr,
                    "sloth: --pcap-dir %s — alert pcaps kept %d day(s), "
                    "swept hourly\n", pcap_dir, alert_pcap_retain_days());
        else
            fprintf(stderr,
                    "sloth: --pcap-dir %s — retention disabled "
                    "(pcap.retain_days=0): alert pcaps are kept until you "
                    "delete them\n", pcap_dir);
    }
    if (eapol_dir) {
        /* Sweep once here, then daily from the poll loop. At startup
         * because a sensor that is restarted more often than once a day
         * would otherwise never age anything out. */
        int swept = eapol_sweep(sloth_wall());
        if (eapol_retention_days() > 0)
            fprintf(stderr,
                    "sloth: handshake export %s — CRACKABLE MATERIAL, "
                    "retention %d day(s), %d artifact(s) swept at startup\n",
                    eapol_dir, eapol_retention_days(), swept > 0 ? swept : 0);
        else
            fprintf(stderr,
                    "sloth: handshake export %s — CRACKABLE MATERIAL, "
                    "retention disabled (--handshake-retention 0): artifacts "
                    "are kept until you delete them\n", eapol_dir);
    }
    jsonl_chain_set(jsonl_chain);
    if (jsonl_path && daemon_open_jsonl(jsonl_path) != 0) return 1;
    /* sys_status reports the filesystem its output lands on: the
     * database's, else the JSONL file's. */
    sys_status_set_disk_path(db_path ? db_path : jsonl_path, db_path ? "db" : "jsonl");
    if (db_path && daemon_open_db(db_path, sweep_label ? sweep_session : site_label, site_label,
                                  session_start) != 0)
        return 1;
    if (data_socket) {
        if (daemon_open_data_socket(data_socket, ds_allow_remote,
                                    DATA_SOCKET_DEFAULT_SPEC) != 0)
            return 1;
        /* #29: advertise the socket over mDNS so the sloth-ios client can
         * discover it by name — but only when it's bound to a routable
         * address (loopback/unix publish nothing) and the operator hasn't
         * opted out. sloth writes an Avahi service file; avahi-daemon does
         * the announcing. An opt-in network-using service under MISSION
         * §2 rule 1; --strict refuses the routable socket before here. */
        if (!no_discovery)
            discovery_publish(data_socket, NULL);
    }

    /* Say out loud whether addresses are being linked over time, and for
     * how long the evidence is kept (#94). An operator who has to read
     * the source to find out that a capability is on cannot answer for
     * it, and this is the one capability in sloth whose output can be
     * mistaken for an identification. */
    if (seqnum_corr_enabled())
        fprintf(stderr, "sloth: device correlation ON (seqnum trails across "
                        "MAC rotations, evidence retained %ds; hypothesis "
                        "only — not identification)\n",
                seqnum_corr_retain_secs());
    else
        fprintf(stderr, "sloth: device correlation OFF (--no-correlate)\n");

#ifdef WITH_PCAP
    /* Raw 802.11 evidence ring (#92), allocated before the monitor
     * worker exists so no frame can arrive to an uninitialised ring.
     *
     * Only with a monitor radio present: nothing but on_probe_frame()
     * feeds the ring, so on a run with no radiotap interface the arena
     * would be up to 32 MiB of permanently empty memory. A radio that
     * arrives later via an [m] retarget brings the ring up there —
     * probe_set_iface() makes the same call, which is idempotent.
     *
     * Zero-config, per the owner's 2026-09-30 ruling: ~1 % of MemTotal
     * clamped to [2 MiB, 32 MiB], no flag. An unreadable /proc/meminfo
     * — including every non-Linux build, where the path simply does not
     * exist — yields the floor rather than nothing. A failed allocation
     * is reported and the run continues: the ring is supporting
     * evidence, and losing it must not cost the operator detection. */
    if (g_state.probe_iface[0] && evidence_ring_init_default() != 0)
        fprintf(stderr, "sloth: evidence ring unavailable; 802.11 alerts "
                        "will carry no supporting frames\n");
    /* #85: both workers start here, after the scope policy was sealed
     * and every sink is open; nothing above this point can have decoded
     * a packet. */
    /* --replay (#119) decodes here instead, for the same reason: every
     * sink is open and the evidence ring exists. Synchronously, on this
     * thread and before the first tick, so tick 1 sees every file in
     * full and a run is a function of its inputs, not of how the decode
     * raced the poll loop. A file that fails part-way is fatal: a report
     * on a truncated replay would not say it was one. */
    for (int i = 0; i < replay_count; i++) {
        char rerr[512 + REPLAY_PATH_MAX];
        long nf = replay_run(&g_state, &replay_srcs[i], rerr, (int)sizeof(rerr));
        if (nf < 0) {
            fprintf(stderr, "sloth: --replay %s\n", rerr);
            return 1;
        }
        fprintf(stderr, "sloth: replayed %ld frame(s) from %s (%s path)\n",
                nf, replay_srcs[i].path,
                replay_srcs[i].route == REPLAY_ROUTE_MONITOR ? "802.11"
                : replay_srcs[i].route == REPLAY_ROUTE_BT    ? "Bluetooth"
                                                             : "IP");
    }
    capture_run();
    /* #85: an allow-listed name that did not resolve is failed closed,
     * which is right, but the only reports of it were the Interfaces
     * view's health strip and sensor_health's scope fields — so a
     * headless sensor, or an interactive one left on the dashboard,
     * collected no IP traffic and said nothing about why. Warn rather
     * than refuse: not pinning a name already suspends that interface's
     * collection, and continuing on a degraded scope is the decision
     * already taken for a capture that could not be opened at all
     * (cda85c5). Must run after capture_run() — the pins do not exist
     * until it has made them. The claim is scoped to the IP capture
     * stream because the 802.11 monitor radio is outside the --iface
     * allow-list (owner ruling 2026-10-04, bc316f5). */
    {
        char unpinned[MAX_IFACES * 17 + 1];
        int nun = capture_scope_unpinned(&g_state, unpinned,
                                         (int)sizeof(unpinned));
        switch (capture_scope_notice(capture_is_open(),
                                     g_state.iface_allowed_count, nun)) {
        case CAPTURE_SCOPE_NOTICE_ALL:
            fprintf(stderr, "sloth: none of the requested interfaces could "
                            "be resolved (%s): the IP capture stream will "
                            "admit nothing\n", unpinned);
            break;
        case CAPTURE_SCOPE_NOTICE_SOME:
            fprintf(stderr, "sloth: requested interfaces not resolved (%s): "
                            "frames arriving on them are refused for the "
                            "rest of this run; restart to re-pin\n", unpinned);
            break;
        case CAPTURE_SCOPE_NOTICE_NONE:
            break;
        }
    }
    probe_run();
    mon_radio_run();
    df_radio_run();
    bt_monitor_run();
    bt_capture_run();   /* after the drop: opens as the run's account */
#endif
    gps_reader_run();   /* after the drop: gpsd is dialled from here */
    event_wake_init();
    updater_init(check_manifest);
    if (headless) {
        /* A headless run produces nothing an operator can see unless a
         * sink is configured. Warn rather than fail — a bare --headless
         * is a legitimate way to exercise the capture path — but say so,
         * because silently doing nothing observable is the worse
         * outcome. */
        if (!jsonl_path && !data_socket && !db_path && !report_md && !report_json)
            fprintf(stderr, "sloth: --headless with no -o, --data-socket, "
                            "--db or --report: this run produces no output\n");
        fprintf(stderr, "sloth: headless — terminal untouched\n");
    } else {
        tui_init();
    }

    /* Live posture report (#190). Inert with no report path; with one
     * and interval 0 it writes only on SIGUSR1. */
    posture_live_t live_report;
    posture_live_init(&live_report, report_md, report_json, report_interval,
                      session_start, g_research);
    if (snapshot_out)
        posture_live_snapshot(&live_report, snapshot_out, site_label);
    /* Per-session files past report.retain_days (#190). Only on a run
     * using the flags that create them, so a one-shot --report user's
     * directory is never swept. */
    int report_prune = report_interval || report_history;
    if (report_prune) prune_report_records(report_md, report_json);

    /* --sweep (#249): the clock starts with the loop. */
    static sweep_run_t sweep;
    if (sweep_label) {
        char serr[256];
        if (sweep_run_begin(&sweep, sweep_label, sweep_minutes, sweep_dir,
                            &sweep_grp, &sweep_plan, sloth_mono_ms(), sloth_wall(),
                            serr, sizeof(serr)) != 0) {
            fprintf(stderr, "sloth: --sweep %s\n", serr);
            g_quit = 1;
            sweep_label = NULL;
            sweep_failed = 1;
        } else {
            fprintf(stderr, "sloth: --sweep %s: baseline %s\n", sweep_label,
                    sweep.base ? sweep.baseline : "none accepted yet: every "
                                                  "emitter will be new");
        }
    }

    int  first_poll = 1;
    long ticks_done = 0;
    while (!g_quit) {
        poll_data(&g_state);
        if (sweep_label && sweep_run_tick(&sweep, &g_state, &g_chanhop,
                                          sloth_mono_ms()))
            break;
        if (first_poll) {
            first_poll = 0;
            /* #25: with a monitor radio present, hide the noise interfaces
             * (loopback, docker, VPN, wired) so the operator's focus is
             * the radio world. Wi-Fi netdevs — the monitor radio AND any
             * managed station with its joined SSID — stay visible.
             * Un-hideable via [1]. Runs once, after the first poll
             * populates the interface list. */
            if (g_state.probe_iface[0])
                iface_hide_non_monitor(&g_state);
        }
        /* #23: once the RF picture has had time to settle, freeze it as the
         * session baseline so drift (new/gone/changed APs) can be reported. */
        if (g_state.probe_iface[0] && !wifi_baseline_ready() &&
            sloth_mono_ms() - session_start_ms >= 30000u)
            wifi_baseline_capture(&g_state);
        data_socket_tick();
        /* Daily retention sweep over the handshake export (#87). A time
         * comparison on every poll until the window rolls over; a no-op
         * entirely when nothing is being collected. */
        eapol_maintain(sloth_wall());
        /* Hourly age sweep over --pcap-dir (#166), one bounded step per
         * tick so a directory of millions of files cannot stall the loop.
         * A no-op without --pcap-dir or with pcap.retain_days=0. */
        alert_pcap_maintain();
        /* Version check-in — cheap-when-idle; only re-reads the
         * manifest on mtime change or after UPDATER_CHECK_INTERVAL_S. */
        updater_tick(sloth_wall());
        updater_snapshot(&g_state);
        /* Live posture report (#190): due by interval, or asked for by
         * SIGUSR1. On the main thread after poll_data, where the views
         * read the same state. A failed write is counted and announced
         * once (sfile_fail) and the loop carries on: an export problem
         * never stops capture. The flag is cleared before the write, so
         * a signal arriving during it asks for one more. */
        {
            int now_req = g_report_now != 0;
            if (now_req) g_report_now = 0;
            (void)posture_live_tick(&live_report, &g_state, now_req);
        }
        /* --ticks (#119): the last tick still emits and draws; only the
         * wait after it is skipped, since nothing follows to wait for. */
        int last_tick = max_ticks > 0 && ++ticks_done >= max_ticks;
        if (headless) {
            if (last_tick) break;
            /* No draw, no key read, no termios. Just wait out the poll
             * interval — honouring the wake fd so an alert still shortens
             * the cycle exactly as it does interactively. */
            daemon_wait(g_state.poll_ms, event_wake_fd());
            event_wake_drain();
        } else {
            tui_draw(&g_state);
            if (last_tick) break;
            int ch = tui_poll_key(g_state.poll_ms, event_wake_fd());
            event_wake_drain();
            handle_key(&g_state, ch);
        }
    }

    if (!headless) tui_cleanup();
    gps_reader_stop();
#ifdef WITH_PCAP
    df_radio_stop();
    mon_radio_stop();   /* before the ring goes: these threads write it too */
    probe_stop();
    capture_stop();
    bt_monitor_stop();
    bt_capture_stop();
    /* After probe_stop() joins the monitor thread — the only writer — so
     * the arena cannot be freed from under a frame in flight. */
    evidence_ring_shutdown();
#endif

    /* Posture reports (roadmap #16 phase 5): rollup of alerts by
     * ATT&CK technique, cleartext exposures, and high-risk devices.
     * Written here at shutdown so the artifact represents a signed-off
     * session record; the mid-run copies are the separate live files
     * (#190, posture_live_tick() above). */
    /* Reports name exposed credentials and high-risk devices: written
     * 0600, and an existing report must already be private — it is
     * validated before truncation, so a refused one is left as it was
     * (#87). A failed write is reported, not announced as written. */
    if (report_md) {
        char err[SFILE_ERR_MAX];
        FILE *fp = sfile_fopen(AT_FDCWD, report_md, SFILE_TRUNC,
                               err, sizeof(err));
        if (fp) {
            posture_render_md(fp, &g_state, session_start, g_research);
            if (sfile_fclose(fp, report_md, err, sizeof(err)) == 0) {
                fprintf(stderr, "sloth: posture report -> %s\n", report_md);
                /* Signed off: the live file is superseded (#190). Kept
                 * when this write failed, as the session's only word. */
                posture_live_retire(&live_report, 0);
            } else {
                fprintf(stderr, "sloth: --report %s\n", err);
            }
        } else {
            fprintf(stderr, "sloth: could not open --report %s "
                            "(report skipped)\n", err);
        }
    }
    if (report_json) {
        char err[SFILE_ERR_MAX];
        FILE *fp = sfile_fopen(AT_FDCWD, report_json, SFILE_TRUNC,
                               err, sizeof(err));
        if (fp) {
            posture_render_json(fp, &g_state, session_start);
            if (sfile_fclose(fp, report_json, err, sizeof(err)) == 0) {
                fprintf(stderr, "sloth: posture-json -> %s\n", report_json);
                posture_live_retire(&live_report, 1);
            } else {
                fprintf(stderr, "sloth: --report-json %s\n", err);
            }
        } else {
            fprintf(stderr, "sloth: could not open --report-json %s "
                            "(report skipped)\n", err);
        }
    }
    /* --report-history (#190): the write above replaces the file the
     * previous session left, so on a service every restart lost a
     * record. This keeps one more copy per session under a name built
     * from the session start, created O_EXCL so no later run can
     * replace it. Independent of the write above: a refused report.md
     * does not cost the session its record. */
    if (report_history) {
        const char *paths[2] = { report_md, report_json };
        for (int k = 0; k < 2; k++) {
            if (!paths[k]) continue;
            char name[POSTURE_PATH_MAX], err[SFILE_ERR_MAX];
            if (posture_session_record(paths[k], k, &g_state, session_start,
                                       g_research, name, sizeof(name),
                                       err, sizeof(err)) == 0) {
                fprintf(stderr, "sloth: session record -> %s\n", name);
                posture_live_retire(&live_report, k);
            } else
                fprintf(stderr, "sloth: --report-history %s "
                                "(record skipped)\n", err);
        }
    }
    /* Again on the way out: a sensor that runs for months between
     * restarts would otherwise only age records out at its next start.
     * This session's own record was just written (mtime now), so it is
     * never inside a window of a day or more. */
    if (report_prune) prune_report_records(report_md, report_json);

    /* Site snapshot export/import (#27) — passive AP inventory, no pcap. */
    if (baseline_in) {
        int d = wifi_snapshot_diff(&g_state, baseline_in, stderr);
        if (d < 0)
            fprintf(stderr, "sloth: could not read baseline %s\n", baseline_in);
        else
            fprintf(stderr, "sloth: %d change(s) vs baseline %s\n", d, baseline_in);
    }
    /* The snapshot is an AP target list: written 0600, an existing file
     * validated before truncation, and a refusal reported with the
     * reason rather than announced as written (#87). The reason already
     * carries the path, so it is not printed twice. */
    if (snapshot_out) {
        if (wifi_snapshot_write(&g_state, snapshot_out, site_label,
                                (long)sloth_wall()) == 0) {
            fprintf(stderr, "sloth: site snapshot -> %s (%d APs)\n",
                    snapshot_out, g_state.beacon_count);
            /* Superseded, as the live report is by its signed-off one. */
            posture_live_retire_snapshot(&live_report);
        } else
            fprintf(stderr, "sloth: could not write snapshot %s\n",
                    wifi_snapshot_error());
    }

    /* --sweep (#249): the inventory, the reports and the record, before
     * the JSONL sink closes. */
    if (sweep_label &&
        sweep_run_finish(&sweep, &g_state, !sweep.done,
                         bt_monitor || bt_capture != NULL, sloth_wall(),
                         stderr) != 0)
        sweep_failed = 1;

    dns_cleanup();
    g_platform.cleanup();
    jsonl_close();
    db_session_end(sloth_wall());
    db_close();
    discovery_unpublish();
    data_socket_cleanup();
    /* A sweep is a command with files for a result: one that did not
     * start or did not write them says so in its status, not only on
     * stderr. */
    return sweep_failed ? 1 : 0;
}
