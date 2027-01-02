#ifdef WITH_PCAP

#include <stdio.h>
#include <stdlib.h>   /* malloc/free for the #92 dispatch seam */
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include <pcap.h>

#include "sloth.h"
#include "capture/probe.h"
#include "capture/capture.h"   /* capture_classify_exit / stats accounting (#91) */
#include "sensor_health.h"      /* probe-client eviction tally (#91) */
#include "evidence_ring.h"     /* bounded raw-frame evidence ring (#92) */
#include "dot11_frame.h"         /* one decode per frame (#122) */
#include "capture/frame_edge.h"  /* the pcap-edge gate (#141) */
#include "dot11_ie.h"            /* dot11_ie_ssid (#127) */
#include "radiotap.h"
#include "df.h"                  /* radio 0 of the direction-finding table */
#include "mon_radios.h"          /* several sensor radios: de-duplication */
#include "radio_noise.h"
#include "capture/probe_internal.h"
#include "rf_quality.h"
#include "rf_distance.h"
#include "drone.h"
#include "beacon_snoop.h"
#include "deauth_snoop.h"
#include "flood_window.h"
#include "sloth_clock.h"
#include "probe_pnl.h"
#include "karma_detect.h"         /* directed probe-response forgery (#187 S2) */
#include "probe_latency.h"        /* probe-response latency, observation only (#187 S3) */
#include "eapol_log.h"
#include "cov_interval_capture.h"   /* frame classes (#242 item 2) */
#include "fragattack.h"
#include "pm_forge.h"
#include "queue_evict.h"
#include "iso_port_steal.h"
#include "seqnum_track.h"
#include "assoc_track.h"
#include "auth_track.h"
#include "action_snoop.h"
#include "worker_thread.h"        /* signal-blocked worker creation (#95) */
#include "ctrl_frames.h"
#include "mle.h"
#include "ble_hci.h"              /* raw HCI device refusal (#144 slice 2) */

#ifdef PLATFORM_LINUX
#  include <dirent.h>
#  include <limits.h>      /* PATH_MAX for the sysfs seam */
#  include <sys/stat.h>
#endif

/* ── Internal client table ───────────────────────────────── */

static probe_client_t  g_clients[MAX_PROBE_CLIENTS];
static int             g_count   = 0;
static pthread_mutex_t g_mu      = PTHREAD_MUTEX_INITIALIZER;

/* ── Raw 802.11 frame ring (monitor packets band) ────────── */

static mon_frame_t     g_frames[MAX_MON_FRAMES];
static int             g_frame_head;
static int             g_frame_count;
static uint64_t        g_frame_total;   /* cumulative frames ever seen (#28 sensor) */
static uint64_t        g_bad_clock_total; /* capture ts <= 0 (#92) */
static uint64_t        g_radiotap_rejects; /* radiotap_parse() refused (#123) */
/* Per-stream freshness (#91), under g_frame_mu like the frame tally. */
static time_t          g_last_frame_ts;   /* the frame's own clock */
static time_t          g_last_frame_wall; /* host clock at arrival, 0 = never */
static pthread_mutex_t g_frame_mu = PTHREAD_MUTEX_INITIALIZER;
/* Frames by coverage class (#242 item 2), lifetime, under g_frame_mu
 * with the tally they partition: mon_frame_record() takes the lock
 * already, so the count costs an increment and no lock of its own.
 * Radio 0's newest frequency beside them, for a radio that is not
 * retuned (the coverage record's channel for it). */
static uint64_t        g_frame_class[COV_FC_N];
static int             g_radio0_freq;

uint64_t mon_bad_clock_total(void) {
    pthread_mutex_lock(&g_frame_mu);
    uint64_t t = g_bad_clock_total;
    pthread_mutex_unlock(&g_frame_mu);
    return t;
}

uint64_t mon_radiotap_reject_total(void) {
    pthread_mutex_lock(&g_frame_mu);
    uint64_t t = g_radiotap_rejects;
    pthread_mutex_unlock(&g_frame_mu);
    return t;
}

void mon_frame_class_totals(uint64_t out[COV_FC_N]) {
    if (!out) return;
    pthread_mutex_lock(&g_frame_mu);
    memcpy(out, g_frame_class, sizeof(g_frame_class));
    pthread_mutex_unlock(&g_frame_mu);
}

int mon_radio0_freq_mhz(void) {
    pthread_mutex_lock(&g_frame_mu);
    int f = g_radio0_freq;
    pthread_mutex_unlock(&g_frame_mu);
    return f;
}

void mon_radio0_freq_reset(void) {
    pthread_mutex_lock(&g_frame_mu);
    g_radio0_freq = 0;
    pthread_mutex_unlock(&g_frame_mu);
}

uint64_t mon_frame_total(void) {
    pthread_mutex_lock(&g_frame_mu);
    uint64_t t = g_frame_total;
    pthread_mutex_unlock(&g_frame_mu);
    return t;
}

/* Human subtype label for a frame's (type, subtype). */
static const char *frame_label(uint8_t type, uint8_t sub) {
    if (type == 0) {   /* management */
        switch (sub) {
        case 0:  return "AssocReq";  case 1:  return "AssocRsp";
        case 2:  return "ReassoReq"; case 3:  return "ReassoRsp";
        case 4:  return "ProbeReq";  case 5:  return "ProbeRsp";
        case 8:  return "Beacon";    case 10: return "Disassoc";
        case 11: return "Auth";      case 12: return "Deauth";
        case 13: return "Action";    default: return "Mgmt";
        }
    }
    if (type == 1) {   /* control */
        switch (sub) {
        case 9:  return "BlockAck";  case 11: return "RTS";
        case 12: return "CTS";       case 13: return "ACK";
        default: return "Ctrl";
        }
    }
    if (type == 2) return (sub & 0x08) ? "QoSData" : "Data";
    return "Ext";
}

/* Record one captured 802.11 frame (called under no lock from the pcap
 * thread). a1/a2 may be NULL for short frames. */
static void mon_frame_record(uint8_t type, uint8_t sub,
                             const uint8_t *a1, const uint8_t *a2,
                             uint16_t len, int8_t signal, time_t ts,
                             int cov_class) {
    pthread_mutex_lock(&g_frame_mu);
    if (cov_class >= 0 && cov_class < COV_FC_N) g_frame_class[cov_class]++;
    mon_frame_t *f = &g_frames[g_frame_head];
    f->ts         = ts;
    f->signal_dbm = signal;
    f->len        = len;
    f->type       = type;
    f->subtype    = sub;
    if (a1) memcpy(f->addr1, a1, 6); else memset(f->addr1, 0, 6);
    if (a2) memcpy(f->addr2, a2, 6); else memset(f->addr2, 0, 6);
    snprintf(f->label, sizeof(f->label), "%s", frame_label(type, sub));
    g_frame_head = (g_frame_head + 1) % MAX_MON_FRAMES;
    if (g_frame_count < MAX_MON_FRAMES) g_frame_count++;
    g_frame_total++;
    pthread_mutex_unlock(&g_frame_mu);
}

void mon_frame_snapshot(sloth_state_t *s) {
    pthread_mutex_lock(&g_frame_mu);
    int n = g_frame_count;
    for (int i = 0; i < n; i++) {   /* newest first */
        int idx = (g_frame_head - 1 - i + MAX_MON_FRAMES) % MAX_MON_FRAMES;
        s->mon_frames[i] = g_frames[idx];
    }
    s->mon_frame_count = n;
    pthread_mutex_unlock(&g_frame_mu);
}

/* ── Thread state ────────────────────────────────────────── */

static capture_run_flag_t g_running = CAPTURE_RUN_FLAG_INIT;   /* #95 */
static pthread_t     g_thread;
static pcap_t       *g_ph      = NULL;
static sloth_state_t *g_state   = NULL;

/* ── Monitor interface discovery ─────────────────────────── */

/* --monitor-iface NAME: the operator's declaration of which radio is
 * the sensor. Without it, find_monitor_iface() takes the first type-803
 * netdev in readdir order, which is not a stable order and on a host
 * with a second radio in monitor mode (a bench attacker beside the
 * sensor) may be the wrong one. File-static, not a sloth_state_t field:
 * that struct sits within a few hundred bytes of the test stack limit,
 * and nothing but this file reads it.
 *
 * This is NOT the --iface allow-list. The owner ruled on 2026-10-04
 * that the monitor stream stays outside --iface; this flag names the
 * radio, it does not scope the IP stream, and an absent pin keeps the
 * discovery behaviour unchanged. */
static char g_pin_iface[16];

/* Test seam: where the netdev type files are read from. A test points
 * it at a temp tree so the selection logic runs with no radio. */
static const char *g_sysfs_net = "/sys/class/net";

void probe_set_monitor_pin(const char *name) {
    snprintf(g_pin_iface, sizeof(g_pin_iface), "%s", name ? name : "");
}

const char *probe_monitor_pin(void) { return g_pin_iface; }

void probe_test_set_sysfs_net(const char *root) {
    g_sysfs_net = root ? root : "/sys/class/net";
}

#ifdef PLATFORM_LINUX
/* ARPHRD_* of a netdev from <root>/<name>/type: the type, -1 when the
 * netdev does not exist, -2 when it exists but the type is unreadable. */
int probe_iface_type(const char *name) {
    char path[PATH_MAX];
    /* %.15s: kernel names are under IFNAMSIZ, and every caller has
     * already bounded the name. The precision restates that guard at
     * the call site: at -O0 gcc cannot propagate a guard from the
     * caller, and -Wformat-truncation fails the build — which is how
     * the #95 capture-path target found the same pattern here before. */
    int n = snprintf(path, sizeof(path), "%s/%.15s", g_sysfs_net, name);
    if (n < 0 || (size_t)n >= sizeof(path)) return -1;
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    snprintf(path, sizeof(path), "%s/%.15s/type", g_sysfs_net, name);
    FILE *f = fopen(path, "r");
    if (!f) return -2;
    int type = 0;
    int ok = fscanf(f, "%d", &type) == 1;
    fclose(f);
    return ok ? type : -2;
}

static int find_monitor_iface(char *buf, int sz) {
    DIR *d = opendir(g_sysfs_net);
    if (!d) return 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        /* Linux iface names are IFNAMSIZ-1 = 15 chars max. Anything
         * longer can't be a real interface and would also bust the
         * snprintf buffers below. */
        size_t nlen = strlen(e->d_name);
        if (nlen >= 16) continue;
        if (probe_iface_type(e->d_name) == 803) { /* ARPHRD_IEEE80211_RADIOTAP */
            snprintf(buf, sz, "%s", e->d_name);
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
}
#else
int probe_iface_type(const char *name) { (void)name; return -1; }
static int find_monitor_iface(char *buf, int sz) { (void)buf; (void)sz; return 0; }
#endif

/* The radio probe_open() will open: the pin when one is set, and then
 * only the pin — a pinned radio that is missing or not in monitor mode
 * is an error, never a reason to go and find another, because the one
 * found could be exactly the radio the operator pinned against. With
 * no pin, discovery as before. 1 with buf set, or 0 with err set. */
static int select_monitor_iface(char *buf, int sz, char *err, size_t errsz) {
    if (g_pin_iface[0]) {
        int type = probe_iface_type(g_pin_iface);
        if (type == -1) {
            snprintf(err, errsz, "monitor iface %.15s not found", g_pin_iface);
            return 0;
        }
        if (type == -2) {
            snprintf(err, errsz, "monitor iface %.15s: type unreadable",
                     g_pin_iface);
            return 0;
        }
        if (type != 803) {
            snprintf(err, errsz,
                     "monitor iface %.15s is not in monitor mode (type %d)",
                     g_pin_iface, type);
            return 0;
        }
        snprintf(buf, sz, "%s", g_pin_iface);
        return 1;
    }
    if (!find_monitor_iface(buf, sz)) {
        snprintf(err, errsz, "no monitor-mode iface found (need type 803)");
        return 0;
    }
    return 1;
}

/* Radiotap decoding lives in src/radiotap.c so it can be unit-tested —
 * this file is compiled only under WITH_PCAP and is not in the test
 * build, so a parser living here had no coverage. See radiotap.h. */

/* ── Client table update (caller holds g_mu) ─────────────── */

/* Append an observation to a client's RSSI ring (#53). The ring is what
 * lets presence_classify() tell a device that drove past from one that
 * is sitting in the building — dwell alone cannot, because channel
 * hopping makes a resident heard once look brief. Mirrors
 * beacon_snoop's rssi_ring_push; the projection fields that one derives
 * are AP-only and not needed here. */
static void client_rssi_push(probe_client_t *c, int8_t signal, time_t now,
                             wifi_band_t band) {
    rssi_ring_t *r = &c->rssi_ring;
    r->dbm[r->head] = signal;
    r->ts [r->head] = now;
    r->head = (r->head + 1) % RSSI_WIN_SAMPLES;
    if (r->count < RSSI_WIN_SAMPLES) r->count++;
    /* The distance data point. A probe request carries no TPC Report,
     * Country element or anything else naming its power, so P_tx is
     * always the assumed client default. The band is the radiotap
     * frequency's (#149): a 6 GHz channel number read alone is a
     * 2.4 or 5 GHz one, or nothing. */
    rf_ctx_t ctx;
    rf_ctx_assumed(&ctx, c->channel, band, RF_PTX_STA_ASSUMED);
    rf_track_observe(&c->dist, signal, now, &ctx);
}

static void record_probe(const uint8_t *mac, const char *ssid,
                         int8_t signal, int channel, wifi_band_t band) {
    time_t   now    = sloth_wall();
    uint64_t now_ms = sloth_mono_ms();

    /* find existing entry */
    for (int i = 0; i < g_count; i++) {
        if (memcmp(g_clients[i].mac, mac, 6) == 0) {
            g_clients[i].signal_dbm  = signal;
            g_clients[i].channel     = channel;
            g_clients[i].last_seen   = now;
            g_clients[i].frame_count++;
            client_rssi_push(&g_clients[i], signal, now, band);
            probe_flood_note(&g_clients[i], now_ms, now);
            if (ssid[0])   /* prefer named probe over wildcard */
                snprintf(g_clients[i].ssid, sizeof(g_clients[i].ssid),
                         "%s", ssid);
            return;
        }
    }

    /* New entry. Append while there is room; evict the least recently
     * seen only when there is not.
     *
     * The fullness test is on the count BEFORE the append, which is the
     * fix for a boundary defect (#91): it used to read
     * `if (g_count == MAX_PROBE_CLIENTS)` after `g_count++`, so the
     * arrival that filled the last slot also ran the eviction scan over
     * the slot it had just allocated. In a fresh table that slot is
     * zeroed, so last_seen 0 made it the oldest and the scan chose it
     * back — invisible. After an ageing pass it is not: probe_snapshot()
     * compacts with `g_clients[i] = g_clients[--g_count]`, which leaves
     * the vacated index holding a copy of a live entry, so the scan
     * could prefer an older LIVE slot, overwrite that one, and leave
     * the stale copy inside g_count — an aged-out client resurrected as
     * current, with someone else's row destroyed to do it.
     *
     * Counting belongs here and not inside the scan for the same
     * reason: an append is not an eviction, and a tally that said
     * otherwise would report loss on a table that was merely filling. */
    int full = (g_count == MAX_PROBE_CLIENTS);
    int slot;
    if (!full) {
        slot = g_count++;
    } else {
        slot = 0;
        time_t oldest_ts = g_clients[0].last_seen;
        for (int i = 1; i < g_count; i++) {
            if (g_clients[i].last_seen < oldest_ts) {
                oldest_ts = g_clients[i].last_seen;
                slot = i;
            }
        }
        sh_evict_note(SH_EVICT_PROBE_CLIENT);
    }

    /* Full reset: the slot may be a recycled eviction, and a stale RSSI
     * ring would attribute the previous device's trajectory to this
     * one — a wrong presence verdict rather than a missing one. */
    memset(&g_clients[slot], 0, sizeof(g_clients[slot]));
    memcpy(g_clients[slot].mac, mac, 6);
    snprintf(g_clients[slot].ssid, sizeof(g_clients[slot].ssid), "%s", ssid);
    g_clients[slot].signal_dbm  = signal;
    g_clients[slot].channel     = channel;
    g_clients[slot].first_seen  = now;
    g_clients[slot].last_seen   = now;
    g_clients[slot].frame_count = 1;
    client_rssi_push(&g_clients[slot], signal, now, band);
    probe_flood_note(&g_clients[slot], now_ms, now);
}

/* ── pcap callback ───────────────────────────────────────── */

/* Which sensor radio a frame came from rides in pcap's `user` pointer:
 * 0 (NULL) is the radio this file opens, 1.. are mon_radio.c's. */
static void on_radio_frame(int radio, const struct pcap_pkthdr *hdr,
                           const u_char *data) {

    /* ── The pcap-edge gate (#141) ──────────────────────────────
     *
     * Before anything reads `data`: caplen bounded by our snaplen and
     * checked against the wire length, the timestamp's microseconds in
     * range. This callback used to cast hdr->caplen to int unchecked and
     * read hdr->len separately for the FCS strip — safe only because
     * libpcap caps a record and the kernel does not lie, which is an
     * assumption about the producer rather than a check (CWE-1284).
     * Everything below reads the view, never hdr. */
    frame_view_t fv;
    if (!frame_view_init(&fv, data, hdr->caplen, hdr->len,
                         (long)hdr->ts.tv_sec, (long)hdr->ts.tv_usec,
                         DLT_IEEE802_11_RADIO)) {
        sh_parse_fault_note(SH_PF_FRAME_EDGE);
        return;
    }

    /* ── One radiotap gate (#123) ────────────────────────────────
     *
     * radiotap_parse()'s verdict is the gate, the same one capture.c's
     * DLT_IEEE802_11_RADIO arm applies. This callback used to read
     * it_len itself, check only `it_len < caplen`, and discard the
     * parser's return — so an it_len below the 8-octet fixed header
     * (which the parser rejects) was accepted here, and the "802.11
     * frame" began inside the radiotap present bitmap. Two monitor
     * entry points, two definitions of a valid header.
     *
     * A refusal is counted, not just dropped: a radio delivering frames
     * that all fail here looks exactly like a quiet one otherwise. The
     * tally reaches the operator through probe_health_poll().
     *
     * Since #141 the gate is frame_view_radiotap(), which capture.c's
     * DLT_IEEE802_11_RADIO arm calls too — one function, not two copies
     * of the same rule. It also takes the FCS trailer off (#122) and
     * applies the 802.11 minimum, both decided below. */
    radiotap_info_t       rt;
    const uint8_t        *dot11     = NULL;
    int                   dot11_len = 0;
    const frame_rt_verdict_t rtv = frame_view_radiotap(&fv, &rt,
                                                       &dot11, &dot11_len);
    if (rtv == FRAME_RT_BAD) {
        pthread_mutex_lock(&g_frame_mu);
        if (g_radiotap_rejects < UINT64_MAX) g_radiotap_rejects++;
        pthread_mutex_unlock(&g_frame_mu);
        /* Also into the sensor-wide parse-fault tally (#126), which is
         * what reaches a JSONL consumer; the per-stream count above
         * stays the iface view's figure. */
        sh_parse_fault_note(SH_PF_RADIOTAP_BAD);
        return;
    }
    int8_t signal  = rt.signal_dbm;
    int    channel = rt.channel;
    /* Band from the radio's own frequency, never from a channel number
     * alone (#149: 5 GHz and 6 GHz channel numbers overlap). */
    const wifi_band_t band = radiotap_freq_to_band(rt.freq_mhz);

    /* ── One clock for this frame (#92) ──────────────────────────
     *
     * Every observer below is stamped from the frame's own capture
     * timestamp, not from the wall clock. Nine sites used to read the wall
     * clock while eapol_observe_dot11() alone took hdr->ts, so one frame
     * could be stamped two different seconds depending on scheduling,
     * and a correlation window built from those stamps was not
     * reproducible from the capture it came from. For an evidence tool
     * that is the difference between a record and an anecdote.
     *
     * No fallback, deliberately. Substituting the wall clock for a
     * timestamp that looks wrong would reintroduce exactly the
     * non-reproducibility this removes — and "looks wrong" is not
     * decidable: a capture replayed from another host legitimately
     * carries clocks far from this one's. A frame is stamped with what
     * the capture says, always.
     *
     * What IS tracked is how often that value is unusable: ts <= 0 is
     * the epoch or before it, which no live kernel produces. The count
     * is published so an operator can tell "quiet" from "this capture's
     * clock is broken", the same distinction the #91 health fields
     * exist to make. Nothing is substituted on the strength of it. */
    const time_t fts = fv.ts_sec;
    if (fts <= 0) {
        pthread_mutex_lock(&g_frame_mu);
        if (g_bad_clock_total < UINT64_MAX) g_bad_clock_total++;
        pthread_mutex_unlock(&g_frame_mu);
    }

    /* 802.11 frame starts after radiotap. When radiotap says the FCS
     * is present, its four octets are a trailer and not frame (#122):
     * every parser below used to see them as four extra body bytes,
     * which an IE walker reads as one more element. frame_view_radiotap()
     * has already taken it off, against the original length, so a
     * capture cut by snaplen strips only what it holds.
     *
     * Minimum framing to read the Frame Control + addr1 (RA): FC(2) +
     * duration(2) + addr1(6) = FRAME_DOT11_MIN. Control frames like
     * ACK/CTS are exactly this size. */
    if (rtv != FRAME_RT_OK) {
        /* Counted (#126): a radio delivering only runts reads as a quiet
         * one otherwise. */
        sh_parse_fault_note(SH_PF_DOT11_RUNT);
        return;
    }

    /* ── One decode for this frame (#122, #130) ─────────────────
     *
     * Type, subtype, flags, header length, body offset and the address
     * roles are read once here, and every observer below takes this
     * view rather than the bytes. Until #130 each observer re-decoded
     * the frame from (dot11, len), through the dot11_data wrappers or
     * with its own Frame Control arithmetic — three styles, and the
     * Protected decision made per file. Their (dot11, len) entry points
     * remain as wrappers for the tests and fuzz harnesses; this
     * callback calls none of them. tests/test_dot11_frame.c counts
     * dot11_frame_decode() calls per dispatched frame and holds it at
     * one. */
    const dot11_rt_hints_t hints = { rt.fcs_present, rt.datapad, rt.bad_fcs };
    dot11_frame_t fr;
    const int     full = dot11_frame_decode(dot11, dot11_len, &hints, &fr);
    const uint8_t type = fr.type;
    const uint8_t sub  = fr.subtype;

    /* The noise floor this radio reports, if its driver does
     * (radio_noise.h). Ahead of the de-duplication below: it is this
     * radio's figure whichever radio's copy is delivered. --replay comes
     * this way too and feeds radio 0. */
    radio_noise_frame(RADIO_NOISE_SENSOR, radio, &rt, sloth_mono_ms());

    /* Direction finding (df.h): with a --df-iface radio beside this one,
     * the level this radio heard the transmitter at is radio 0's
     * reading. A frame that failed its FCS names nobody reliably. The
     * host's clock, as the other radios' notes (df_radio.c). */
    if (radio == 0 && df_active() && !rt.bad_fcs) {
        uint8_t df_ta[6];
        if (df_frame_ta(dot11, dot11_len, df_ta))
            df_note(0, df_ta, signal, channel, sloth_wall());
    }

    /* Several sensor radios (mon_radios.h): a frame another radio has
     * already delivered stops here, counted against this radio, before
     * any counter, ring, parser or detector below can see it twice.
     * After the direction-finding note on purpose: the level radio 0
     * heard a transmitter at is radio 0's reading whichever radio's
     * copy was delivered, and the other SENSOR radios are not in that
     * table at all - under --hop they sit on other channels, where a
     * level is not comparable with radio 0's. With one radio this call
     * returns 1 and touches nothing. */
    if (!mon_radio_frame(radio, dot11, dot11_len,
                         fts > 0 ? (int64_t)fts * 1000000 + (int64_t)fv.ts_usec : 0,
                         rt.freq_mhz))
        return;

    /* Per-channel RF quality (roadmap B3). The retry bit is Frame
     * Control byte 1 bit 3; the FCS-failed flag came from radiotap.
     * Counted for every frame type including control frames, because
     * channel health is about the air, not about what the frame said —
     * and a frame that failed its FCS is still evidence the channel is
     * struggling even though its contents are untrustworthy. */
    rf_quality_observe(channel, band, fr.retry ? 1 : 0, rt.bad_fcs, fts);

    /* Probe-response latency (#187 S3). Shown every frame, ahead of the
     * FCS gate, because it numbers dwells from the radio frequency of
     * all of them; it pairs only good-FCS Probe Request / Response.
     * TSFT when radiotap carries it, the pcap stamp otherwise. */
    /* Radio 0's frames only: the module numbers dwells from the order
     * frequencies change in and times a pair on one radio's TSFT, and
     * neither means anything across radios on different channels with
     * unrelated clocks. A pair another radio heard is not measured. */
    if (radio == 0) {
        const plat_clock_t pclk = { rt.freq_mhz, rt.has_tsft, rt.tsft_us,
                                    (long)fv.ts_sec, (long)fv.ts_usec };
        probe_latency_observe(&fr, &pclk);
    }

    /* Log every frame for the monitor packets band, before the per-type
     * dispatch. The view hands out addr2 only where the frame has one —
     * ACK/CTS carry addr1 only, so it is NULL there whatever follows. */
    /* Its coverage class (#242) rides the same lock as the tally: one
     * class per recorded frame, so the classes sum to the frames. A
     * frame radiotap marked FCS-failed is counted as that, not by a
     * type its damaged octets may misstate. */
    mon_frame_record(type, sub, fr.a1, fr.a2,
                     (uint16_t)dot11_len, signal, fts,
                     cov_frame_class(&fr, rt.bad_fcs));

    /* Freshness for this stream (#91). Recorded here, with the frame
     * tally, so it counts exactly the frames that cleared the framing
     * guards — a runt the callback refused is not evidence the radio is
     * delivering anything usable.
     *
     * Two clocks on purpose: fts is the frame's own capture timestamp,
     * sloth_wall() is when it reached us. Age has to come from the
     * second, because an offline replay carries timestamps far from now
     * and deriving staleness from the first would call a healthy stream
     * dead. sloth_wall() rather than a libc read keeps it injectable and
     * keeps this callback free of the wall-clock read #92 removed. */
    /* Radio 0's alone: `monitor` in sensor_health is that radio's
     * health, and another radio still delivering must not make a dead
     * radio 0 read as fresh. The others' state is in mon_radios. */
    if (radio == 0) {
        pthread_mutex_lock(&g_frame_mu);
        g_last_frame_ts   = fts;
        g_last_frame_wall = sloth_wall();
        if (rt.freq_mhz > 0) g_radio0_freq = rt.freq_mhz;
        pthread_mutex_unlock(&g_frame_mu);
    }

    /* Retain the whole frame for evidence (#92). `data`, not `dot11`:
     * the radiotap header is part of the record — it carries the
     * frequency, the FCS verdict and the signal an analyst needs to
     * judge the frame, and the general packet ring's min(caplen, 64)
     * often holds little else.
     *
     * Placed with mon_frame_record() and therefore BEHIND the framing
     * guards above, not in front of them. A frame too short to parse
     * cannot be cited by any alert, and admitting runts would let an
     * attacker flush the whole evidence ring with 10-byte garbage —
     * cheap for them, and it would evict the frames that actually
     * triggered something.
     *
     * The event ID is kept: it is how a detector cites this frame. 0
     * means nothing was retained (ring down, or an empty frame), and a
     * citation of 0 is never stored.
     *
     * Stamped on the frame view so the observers that take `fr` read it
     * from there (pm_forge, queue_evict, action_snoop's BTM and SA Query
     * paths, the assoc-request flood window); the ones that take bare
     * fields get it as an argument below — deauth_record() through
     * df.event_id, beacon_record_ev(), auth_observe_ev() and
     * queue_evict_note_session_change_ev(). */
    /* The radio that brought it rides along (#246): a finding's
     * corroboration is the count of radios its cited frames came from. */
    const uint64_t ev = evidence_ring_note_radio(
                             fv.data, (uint32_t)fv.caplen, fv.origlen,
                             fts, (long)fv.ts_usec,
                             (uint16_t)(rt.freq_mhz > 0 && rt.freq_mhz <= 0xFFFF
                                        ? rt.freq_mhz : 0),
                             signal, radio);
    fr.event_id = ev;
    fr.band     = (int)band;

    /* A frame radiotap marked FCS-failed is retained as evidence above
     * (mon_frame_record, the freshness clock, the evidence ring,
     * rf_quality) but its content is not trustworthy enough to feed a
     * content parser — a bit error can turn a real SSID into a handful
     * of near-random octets that beacon_parse_frame() would record as a
     * seen name (#178). #123 deferred this decision on purpose; this is
     * it, resolved. */
    if (fr.bad_fcs) {
        sh_parse_fault_note(SH_PF_FCS_FAILED);
        return;
    }

    if (type == 1) {
        /* Control frames (#64). Dispatched *above* the 24-byte guard
         * below: a CTS or ACK is 14 bytes and an RTS is 20, so every
         * control frame there is would be dropped by a check written
         * for management headers. Parsing lives in ctrl_frames.c
         * because this file is absent from TEST_SRCS. */
        ctrl_observe_frame(&fr, channel, fts);
        return;
    }

    /* The detailed per-type parsers below assume a full management header. */
    if (dot11_len < 24) return;

    /* Data frames (type 2). eapol_observe_dot11 rejects anything that
     * is not an EAPOL-Key frame internally, so the cost of
     * unconditional dispatch is just the LLC SNAP check inside.
     *
     * frag_observe (#75) needs the *encrypted* ones too — the whole
     * FragAttacks family is about frames on a protected network — so it
     * runs on every data frame, before any payload check. */
    if (type == 2) {
        /* DATAPAD (#123). The data-frame observers below take a bare
         * (dot11, len) frame and place the body at the MAC header's
         * end, as the clause lays it out. A driver that sets
         * RT_F_DATAPAD has inserted up to 3 alignment octets there, so
         * every one of them read LLC/SNAP early — a 26-octet QoS header
         * put the pad where "AA AA 03" should be — and an EAPOL
         * handshake on such a driver was silently missed.
         *
         * The pad is taken out here, once, rather than taught to each
         * observer: what they receive is then the frame that was on the
         * air, which is also what the EAPOL collector writes verbatim
         * into a DLT_IEEE802_11 handshake pcap, where pad octets would
         * be misread by every tool that opens the file. The evidence
         * ring above keeps the capture as delivered, pad included.
         *
         * Static, not automatic: this callback runs under g_dispatch_mu
         * (one frame at a time, whichever radio's thread brought it),
         * and a 64 KiB stack buffer per frame buys nothing.
         *
         * dot11_frame_depad() moves the view onto the copy rather than
         * decoding the copy again (#130): the header is unchanged by
         * dropping pad that follows it, so only the pointers move. With
         * no pad, or no readable header, `fr` is left as decoded. */
        static uint8_t depad[65536];
        dot11_frame_depad(&fr, depad, sizeof depad, &fr);
        /* Capture time, not processing time: the handshake pcap's
         * record headers carry it (#92). */
        eapol_observe_frame(&fr, signal, channel, fts, (long)fv.ts_usec);
        frag_observe_frame(&fr, fts);
        pm_forge_observe_frame(&fr, fts, (long)fv.ts_usec);
        /* #107 shape B. Only counts against a (BSSID, STA) some session
         * change already opened a window for, so the common case —
         * every data frame on the air — costs one direction test. */
        queue_evict_observe_downlink_frame(&fr, fts, (long)fv.ts_usec);
        /* Client-isolation port stealing (#277): a ToDS frame to a
         * second, related BSSID inside the overlap window of the last
         * one this STA sent. */
        iso_observe_frame(&fr, channel, fts, (long)fv.ts_usec, signal);
        return;
    }
    if (type != 0) return;  /* management frames only beyond this point */

    /* Per-BSSID Multi-Link advertisement (#104 slice 6): Beacons and
     * Probe Responses both, before either branch can return. */
    if (sub == 8 || sub == 5) mle_bss_observe_frame(&fr, fts);

    if (sub == 8) {
        /* Beacon frame — passive AP discovery */
        char    ssid[33]; uint8_t bssid[6]; int channel; char enc[10]; uint16_t bms;
        beacon_rsn_t rsn;
        if (beacon_parse_frame(&fr, signal, ssid, bssid, &channel,
                               enc, &bms, &rsn)) {
            /* Beacon protection (#300) judges only whole frames, in
             * the order they were on the air: with two radios the
             * order they arrive here is not that order. */
            rsn.cap_us  = (int64_t)fv.ts_sec * 1000000 + (int64_t)fv.ts_usec;
            rsn.snapped = (uint32_t)fv.caplen < fv.origlen;
            beacon_record_ev(bssid, ssid, signal, channel, enc, bms, &rsn, ev);
            /* Drone Remote ID in a Vendor Specific element (#265). The
             * header and fixed fields fit: beacon_parse_frame() said so. */
            (void)drone_note_beacon_ies(bssid, fr.p + fr.hdr_len + 12,
                                        fr.len - fr.hdr_len - 12, signal, fts);
            /* A CSA in a beacon is broadcast to every associated client
             * at once (#63). addr2 is passed separately from addr3 even
             * though a beacon's are normally identical — a forged one
             * is where they differ, and that is the whole signal. */
            /* An AP's own Multi-Link Element (#67) — the AP-side MLD.
             * The client side arrives via assoc_request_parse. */
            int have_mld = 0;
            sloth_mld_t mld;
            if (rsn.mle_body && rsn.mle_len > 0) {
                if (mle_parse(rsn.mle_body, rsn.mle_len, &mld)) {
                    mle_observe(&mld, fts);
                    have_mld = 1;
                }
            }
            /* The same identity, bound to the BSSID that sent it, for
             * the FragAttacks rules' "is this the AP?" (#180). A beacon
             * without an MLE is recorded too - it says the BSS is not an
             * AP MLD - but only when it could have shown one: a capture
             * cut short by its snaplen may have lost the MLE off the
             * tail, and a Basic MLE mle_parse() refused is still one.
             * Neither is evidence of absence, and recording either as
             * "not an MLD" would bar the sibling fallback on exactly
             * the AP it exists for. */
            if (have_mld)
                frag_note_beacon(bssid, mld.mld_mac, fts);
            else if (!rsn.mle_body && (uint32_t)fv.caplen >= fv.origlen)
                frag_note_beacon(bssid, NULL, fts);
            if (rsn.csa_present)
                csa_observe(fr.bssid, fr.sa,
                            rsn.csa_new_channel, rsn.csa_new_op_class,
                            rsn.csa_switch_mode, rsn.csa_switch_count,
                            CSA_SRC_BEACON, channel, fts);
        }
        return;
    }

    /* Probe-response (5), Association-response (1), Reassoc-response (3)
     * — all carry the real SSID even when the AP's beacon hides it.
     * Assoc/reassoc responses additionally carry a status code that
     * tells us whether the STA actually joined; if so, feed the
     * association tracker. */
    if (sub == 1 || sub == 3 || sub == 5) {
        /* AP -> STA: DA (= STA) is addr1, BSSID is addr3 (§9.3.3.1). */
        const uint8_t *sta_p   = fr.da;
        const uint8_t *bssid_p = fr.bssid;
        /* Status code lives in the assoc/reassoc-resp fixed body:
         *   caps(2) + status(2) + aid(2). probe-resp doesn't have one. */
        int status_ok = 1;
        int fixed = (sub == 5) ? 12 : 6;
        /* The body is where the view says it starts — 24 or 28 octets
         * in, datapad-rounded when radiotap says so — and the only
         * length floor is the fixed part itself. A stale
         * `dot11_len < 36` guard sat here until #122 and dropped every
         * 30–35-octet (re)association response, which is a legal frame:
         * header + 6 fixed octets + a 2-octet Supported Rates element
         * is 34. A Protected body (ciphertext) is refused outright. */
        const uint8_t *body; int blen;
        if (!full || !dot11_frame_body(&fr, &body, &blen) || blen < fixed)
            return;
        if (sub == 1 || sub == 3) {
            uint16_t status = (uint16_t)(body[2] | ((uint16_t)body[3] << 8));
            status_ok = (status == 0);
        }
        /* The walk ends at the SSID, normally the first element, so
         * only a stop before it is reachable — and counted (#126). An
         * oversize SSID is clamped to 32 here and has no counter on
         * this path; beacons carry the per-BSSID one. */
        char ssid[33];
        dot11_ie_ssid(body + fixed, blen - fixed, ssid, NULL);
        if (ssid[0]) beacon_reveal_hidden_ssid(bssid_p, ssid);
        /* After the reveal, so a hidden AP's answer for its own name
         * reads as its own name (#187 S2). */
        if (sub == 5) karma_observe_frame(&fr, ssid);
        /* The WSC element (#82). A probe response carries the full one —
         * the vendor strings and UUID-E many beacons omit — and until
         * this line only its SSID was read. Parsing lives in
         * beacon_snoop.c for the testability reason given above. The
         * capability field is fixed-body octets 10..11 (§9.3.3.10);
         * Privacy is bit 4. */
        if (sub == 5)
            beacon_note_probe_resp_ies(bssid_p, body + fixed, blen - fixed,
                                       (body[10] & 0x10) ? 1 : 0, fts);
        if (status_ok && (sub == 1 || sub == 3)) {
            int src = (sub == 1) ? ASSOC_SRC_ASSOC : ASSOC_SRC_REASSOC;
            assoc_observe(bssid_p, sta_p, ssid[0] ? ssid : NULL,
                          src, signal, channel, band);
            /* frag_note_association (#75 slice 2): the fragment cache
             * should be cleared at exactly this event. Fed from the
             * same status-0 evidence as assoc_observe, not its result —
             * a station demoted by a later EAPOL-ranked entry still
             * really did (re)associate at this moment. */
            frag_note_association(bssid_p, sta_p, fts);
            /* #107 shape B: a granted (re)association is the moment an
             * AP may hand over frames it buffered under the *previous*
             * security context. Fed from the same status-0 evidence as
             * assoc_observe, for the same reason frag_note_association
             * is. */
            queue_evict_note_session_change_ev(
                bssid_p, sta_p,
                (sub == 3) ? QUEUE_EVICT_SRC_REASSOC
                           : QUEUE_EVICT_SRC_ASSOC,
                fts, (long)fv.ts_usec, ev);
        }
        return;
    }

    if (sub == 10 || sub == 12) {
        /* Disassoc (10) or Deauth (12) */
        deauth_frame_t df;
        if (deauth_parse_frame(&fr, &df)) {
            /* Stamped here, not inside the parser: deauth_parse()
             * memsets its output, so a stamp before the call is erased
             * and one after the record is too late. */
            df.event_id = ev;
            deauth_record(&df);
        }
        /* Drop the association for this (BSSID, STA) — either side
         * could be initiating, so try both directions. */
        if (fr.a1 && fr.a2 && fr.a3) {
            const uint8_t *a1 = fr.a1;
            const uint8_t *a2 = fr.a2;
            assoc_forget(a1, a2);
            assoc_forget(a2, a1);
            /* #107 shape B, the other route to the same buffer: an AP
             * whose key store has already dropped the station can
             * still transmit what it queued for it. addr3 is the BSSID
             * for a management frame in either direction (§9.3.3.1),
             * so the station is whichever of addr1/addr2 is not it —
             * which attributes the event correctly whether the AP or
             * the station sent the frame. A broadcast deauth lands on
             * ff:ff:ff:ff:ff:ff and queue_evict rejects it. */
            const uint8_t *bss_p = fr.a3;
            queue_evict_note_session_change_ev(
                bss_p, memcmp(a1, bss_p, 6) == 0 ? a2 : a1,
                QUEUE_EVICT_SRC_DISCONNECT, fts, (long)fv.ts_usec, ev);
        }
        return;
    }

    if (sub == 11) {
        /* Authentication frame (open / shared-key / SAE / OWE / FILS).
         * We don't decode the algorithm here — the flood signal is the
         * per-AP rate. addr3 (dot11+16) is the BSSID being authenticated
         * to; a burst there means an association-table exhaustion DoS. */
        auth_observe_ev(fr.bssid, fts, ev);
        return;
    }

    if (sub == 0 || sub == 2) {
        /* Association / reassociation request — #60. The client's side
         * of the exchange: what it asked for, versus what assoc_observe
         * records the AP granting. Parsing lives in assoc_track.c for
         * the same testability reason as the Action dispatch below. */
        assoc_req_t req;
        if (assoc_request_parse_frame(&fr, &req))
            assoc_request_observe(&req, signal, channel);
        return;
    }

    if (sub == 13) {
        /* Action frame (802.11k/v/r) — #59. The whole management
         * surface behind this subtype was previously labelled and
         * dropped. Parsing lives in action_snoop.c rather than here:
         * this file is compiled only under WITH_PCAP and is absent from
         * TEST_SRCS, so logic placed here cannot be tested. */
        action_observe_frame(&fr, fts);
        return;
    }

    if (sub != 4) return;  /* only probe requests beyond this point */

    /* Source Address (addr2 in a management frame). */
    const uint8_t *sa = fr.sa;
    /* Sequence Number: feed the seqnum tracker so we can correlate
     * randomised probe MACs back to the same physical radio across MAC
     * changes. -1 means the frame did not reach Sequence Control. */
    if (fr.seq_num >= 0)
        seqnum_track_observe(sa, (uint16_t)fr.seq_num);

    /* Parse SSID information element (tag 0).
     *
     * A probe request is a management frame, so +HTC/Order puts an HT
     * Control field ahead of the body and the IEs start at 28. A fixed
     * 24 walked into HT Control — and the SSIDs this walk extracts are
     * the client's preferred-network list, which is what the KARMA
     * correlation is built on. */
    const uint8_t *ie_start; int ie_total;
    if (!full || !dot11_frame_body(&fr, &ie_start, &ie_total)) return;
    /* The fingerprint and PHY walks below cover the same list and
     * count their own stops; the tally counts walks (#126). */
    char ssid[33];
    dot11_ie_ssid(ie_start, ie_total, ssid, NULL);

    pthread_mutex_lock(&g_mu);
    record_probe(sa, ssid, signal, channel, band);
    pthread_mutex_unlock(&g_mu);
    /* The directed probe a forged answer pairs with (#187 S2). */
    karma_observe_frame(&fr, ssid);

    /* OS fingerprint from vendor-specific IEs (strong-signal only). */
    const char *fp  = probe_pnl_fingerprint_ies(ie_start, ie_total);
    /* PHY tier from HT / VHT / HE / EHT IEs. */
    const char *phy = probe_pnl_phy_ies(ie_start, ie_total);

    /* Feed the PNL aggregator — outside the probe-list mutex since
     * probe_pnl_observe takes its own lock. Wildcard probes are dropped
     * inside observe() since they leak no preferred-network info. */
    probe_pnl_observe(sa, ssid, fp, phy);
}

/* One frame at a time (several sensor radios, mon_radios.h). The path
 * above was written for one thread: the frame ring's neighbours, the
 * depad buffer, and every observer's assumption that frames arrive in
 * sequence. Each radio has its own reader thread, so the whole callback
 * runs under this lock - taken first, before any module's own lock, and
 * by nothing but the capture callbacks. Uncontended with one radio. */
static pthread_mutex_t g_dispatch_mu = PTHREAD_MUTEX_INITIALIZER;

void probe_radio_frame(u_char *user, const struct pcap_pkthdr *hdr,
                       const u_char *data) {
    pthread_mutex_lock(&g_dispatch_mu);
    on_radio_frame((int)(intptr_t)user, hdr, data);
    pthread_mutex_unlock(&g_dispatch_mu);
}

static void on_probe_frame(u_char *user, const struct pcap_pkthdr *hdr,
                           const u_char *data) {
    probe_radio_frame(user, hdr, data);
}

/* ── Capture thread ──────────────────────────────────────── */

/* Why the monitor worker left its loop (#91 slice 2). Same publication
 * pattern as the data-stream worker in capture.c — see the note there.
 * This is the stream where confusing "quiet channel" with "dead thread"
 * costs most: on a hopping radio an empty dwell is normal. */
static int  g_exit_reason = CAPTURE_EXIT_NONE;
static char g_exit_detail[80];

static void *probe_thread(void *arg) {
    (void)arg;
    int r = 0;
    while (capture_run_flag_get(&g_running)) {
        r = pcap_dispatch(g_ph, 32, on_probe_frame, NULL);
        if (r < 0) break;
    }
    const char *err = (r < 0 && g_ph) ? pcap_geterr(g_ph) : "";
    /* The run-flag mutex is a leaf: read it before taking g_mu. */
    int stop_requested = !capture_run_flag_get(&g_running);
    /* Published under the client-table mutex, as in capture.c: a torn
     * read of the error string is worse than no string at all. */
    pthread_mutex_lock(&g_mu);
    snprintf(g_exit_detail, sizeof(g_exit_detail), "%s", err ? err : "");
    g_exit_reason = (int)capture_classify_exit(r, stop_requested, g_exit_detail);
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

void probe_health_poll(capture_health_t *h) {
    if (!h) return;
    h->open = g_ph != NULL;
    pthread_mutex_lock(&g_mu);
    h->exit_reason = g_exit_reason;
    snprintf(h->exit_detail, sizeof(h->exit_detail), "%s", g_exit_detail);
    int reason = g_exit_reason;
    pthread_mutex_unlock(&g_mu);
    h->running = capture_run_flag_get(&g_running) && reason == CAPTURE_EXIT_NONE;
    pthread_mutex_lock(&g_frame_mu);
    time_t fts = g_last_frame_ts, fwall = g_last_frame_wall;
    pthread_mutex_unlock(&g_frame_mu);
    h->last_frame_ts = fts;
    h->stale_secs    = fwall ? (int)(sloth_wall() - fwall) : -1;
    h->parse_rejects = mon_radiotap_reject_total();
    /* Set BEFORE the early return below: a radio whose handle has gone
     * still has a last-frame time worth reporting, and returning first
     * would leave the caller's struct carrying whatever it held. */
    if (!g_ph) return;
    struct pcap_stat ps;
    memset(&ps, 0, sizeof(ps));
    if (pcap_stats(g_ph, &ps) == 0)
        capture_stats_accumulate(h, (uint32_t)ps.ps_recv, (uint32_t)ps.ps_drop,
                                 (uint32_t)ps.ps_ifdrop);
}

/* ── Monitor dispatch test seam (#92) ─────────────────────────
 *
 * The 802.11 path had no test entry point. on_probe_frame() is static,
 * src/capture/probe.c is absent from TEST_SRCS, and every monitor test
 * in the suite seeds sloth_state_t instead — so radiotap parsing, the
 * frame-type dispatch and the per-type observers, all of which consume
 * attacker-controlled bytes off the air, were reachable only through a
 * real radio.
 *
 * This is the monitor twin of capture_test_dispatch() (#95) and works
 * the same way: an in-memory libpcap savefile through fmemopen() and
 * pcap_fopen_offline(), so there is no device and no .pcap fixture, and
 * the frames stay hand-built byte arrays. The savefile builder itself
 * is shared, not copied.
 *
 * ts_secs is deliberately a parameter. Nine call sites in this callback
 * read the wall clock while one takes the frame's own capture timestamp,
 * which is #92's open defect; a seam that could not set per-frame
 * timestamps could not be used to pin the fix. This slice does NOT fix
 * that split — it builds the thing needed to test any fix for it.
 *
 * orig_lens is a parameter for the same reason one slice later: the
 * evidence ring records caplen and len separately, so a seam that could
 * only produce len == caplen could not tell a callback reading hdr->len
 * from one reading hdr->caplen. capture_test_savefile() already took
 * the array; only this wrapper was passing NULL.
 *
 * DLT is fixed to DLT_IEEE802_11_RADIO because that is the only link
 * type probe_open() accepts.
 *
 * Single-threaded and synchronous: no worker exists, so frames are
 * decoded on the calling thread and `s` is fully populated on return.
 * Returns the number of frames libpcap handed to the callback, or -1 if
 * the savefile could not be opened. */
/* Test-only: forget that this stream ever delivered a frame.
 *
 * The freshness statics are process-lifetime by design — a counter that
 * clears has no lifetime meaning, the same reasoning sh_evict_reset()
 * and mon_frame_total() carry — so the "never delivered" state (-1) is
 * unobservable once any earlier case has dispatched a frame. It is
 * worth asserting anyway: -1 and 0 are different claims, and a stream
 * that never started must not read as fresh.
 *
 * Deliberately NOT folded into probe_clear(). That is the operator's
 * [c] keypress, and clearing freshness on a keypress would make a live
 * radio report that it had never delivered anything. */
void probe_test_reset_freshness(void) {
    pthread_mutex_lock(&g_frame_mu);
    g_last_frame_ts   = 0;
    g_last_frame_wall = 0;
    g_radio0_freq     = 0;
    pthread_mutex_unlock(&g_frame_mu);
}

int probe_test_dispatch(sloth_state_t *s,
                        const uint8_t *const *frames, const int *lens,
                        const int *orig_lens,
                        const uint32_t *ts_secs, int n) {
    if (!s) return -1;
    size_t total = 0;
    uint8_t *img = capture_test_savefile(DLT_IEEE802_11_RADIO, frames, lens,
                                         orig_lens, ts_secs, n, &total);
    if (!img) return -1;

    FILE *fp = fmemopen(img, total, "rb");
    if (!fp) { free(img); return -1; }
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pc = pcap_fopen_offline(fp, errbuf);
    if (!pc) { fclose(fp); free(img); return -1; }

    /* on_probe_frame() reads g_state; g_ph is swapped too so anything
     * reached from the callback that consults the handle sees this one. */
    pcap_t        *saved_ph    = g_ph;
    sloth_state_t *saved_state = g_state;
    g_ph    = pc;
    g_state = s;
    int got = pcap_dispatch(pc, n > 0 ? n : -1, on_probe_frame, NULL);
    g_ph    = saved_ph;
    g_state = saved_state;

    pcap_close(pc);          /* closes the FILE* it took ownership of */
    free(img);
    return got;
}

/* The same seam for a frame "from" sensor radio `radio` (several
 * sensor radios, mon_radios.h). Unlike probe_test_dispatch() it swaps
 * no file-level pointer, so two threads may each drive a radio at once:
 * that is the test of the dispatch lock. ts_usecs is optional (NULL:
 * the builder's own, frame i at i ms). */
int probe_test_dispatch_radio(int radio,
                              const uint8_t *const *frames, const int *lens,
                              const uint32_t *ts_secs, const uint32_t *ts_usecs,
                              int n) {
    size_t total = 0;
    uint8_t *img = capture_test_savefile(DLT_IEEE802_11_RADIO, frames, lens,
                                         NULL, ts_secs, n, &total);
    if (!img) return -1;
    /* The builder writes whole seconds; the microseconds field is the
     * second 32-bit word of each 16-octet record header. */
    if (ts_usecs) {
        size_t off = 24;
        for (int i = 0; i < n && off + 16 <= total; i++) {
            /* Little-endian, as pcap_fmt_rec_hdr() writes it. */
            for (int b = 0; b < 4; b++)
                img[off + 4 + (size_t)b] = (uint8_t)(ts_usecs[i] >> (8 * b));
            off += 16 + (size_t)lens[i];
        }
    }
    FILE *fp = fmemopen(img, total, "rb");
    if (!fp) { free(img); return -1; }
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pc = pcap_fopen_offline(fp, errbuf);
    if (!pc) { fclose(fp); free(img); return -1; }
    int got = pcap_dispatch(pc, n > 0 ? n : -1, probe_radio_frame,
                            (u_char *)(intptr_t)radio);
    pcap_close(pc);
    free(img);
    return got;
}

/* ── Public API ──────────────────────────────────────────── */

void probe_open(sloth_state_t *s) {
    g_state = s;
    s->probe_err[0] = '\0';

    char iface[16] = "";
    if (!select_monitor_iface(iface, sizeof(iface),
                              s->probe_err, sizeof(s->probe_err)))
        return;

    /* find_monitor_iface() walks netdevs, which a Bluetooth controller
     * is not, and main() refuses one as a pin; checked anyway so no open
     * path is without it (#144). */
    if (bt_dev_is_raw_hci(iface)) {
        snprintf(s->probe_err, sizeof(s->probe_err),
                 "%.15s refused: raw HCI device", iface);
        return;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    g_ph = pcap_open_live(iface, 65535, 1, 100, errbuf);
    if (!g_ph) {
        snprintf(s->probe_err, sizeof(s->probe_err), "pcap(%s): %.50s", iface, errbuf);
        return;
    }

    int dlt = pcap_datalink(g_ph);
    if (dlt != DLT_IEEE802_11_RADIO) {
        pcap_close(g_ph);
        g_ph = NULL;
        snprintf(s->probe_err, sizeof(s->probe_err),
                 "%s: DLT %d not radiotap", iface, dlt);
        return;
    }

    snprintf(s->probe_iface, sizeof(s->probe_iface), "%s", iface);
}

void probe_run(void) {
    if (!g_ph || capture_run_flag_get(&g_running)) return;
    /* A restart clears the previous run's verdict (#91 slice 2). */
    pthread_mutex_lock(&g_mu);
    g_exit_reason    = CAPTURE_EXIT_NONE;
    g_exit_detail[0] = '\0';
    pthread_mutex_unlock(&g_mu);
    capture_run_flag_set(&g_running, 1);
    if (worker_thread_create(&g_thread, probe_thread, NULL) != 0)
        capture_run_flag_set(&g_running, 0);
}

void probe_start(sloth_state_t *s) {
    probe_open(s);
    probe_run();
}

void probe_stop(void) {
    /* Clear-then-break, as in capture_stop(). */
    if (capture_run_flag_take(&g_running)) {
        if (g_ph) pcap_breakloop(g_ph);
        pthread_join(g_thread, NULL);
    }
    if (g_ph) { pcap_close(g_ph); g_ph = NULL; }
}

void probe_snapshot(sloth_state_t *s) {
    time_t   now    = sloth_wall();
    uint64_t now_ms = sloth_mono_ms();
    pthread_mutex_lock(&g_mu);

    /* age out stale entries in-place */
    int i = 0;
    while (i < g_count) {
        if (now - g_clients[i].last_seen > PROBE_AGE_SECS) {
            g_clients[i] = g_clients[--g_count];
        } else {
            i++;
        }
    }

    /* Flood status decays with time, not with the next frame (#88). */
    for (i = 0; i < g_count; i++) probe_flood_refresh(&g_clients[i], now_ms);

    /* sort by last_seen descending (insertion sort — table is small) */
    for (int a = 1; a < g_count; a++) {
        probe_client_t tmp = g_clients[a];
        int b = a - 1;
        while (b >= 0 && g_clients[b].last_seen < tmp.last_seen) {
            g_clients[b + 1] = g_clients[b];
            b--;
        }
        g_clients[b + 1] = tmp;
    }

    /* copy to state */
    int n = g_count < MAX_PROBE_CLIENTS ? g_count : MAX_PROBE_CLIENTS;
    memcpy(s->probe_clients, g_clients, (size_t)n * sizeof(probe_client_t));
    s->probe_count = n;
    if (s->probe_sel >= n) s->probe_sel = n > 0 ? n - 1 : 0;

    pthread_mutex_unlock(&g_mu);
}

void probe_clear(void) {
    pthread_mutex_lock(&g_mu);
    g_count = 0;
    pthread_mutex_unlock(&g_mu);
}

void probe_set_iface(sloth_state_t *s, const char *iface) {
    if (!iface || iface[0] == '\0') return;

    /* already scanning on this exact interface */
    if (capture_run_flag_get(&g_running) && strcmp(s->probe_iface, iface) == 0)
        return;

    /* A raw HCI device accepts injected packets; no path opens one
     * (#144 slice 2). Before anything is stopped, like the allow-list
     * refusal below. */
    if (bt_dev_is_raw_hci(iface)) {
        snprintf(s->probe_err, sizeof(s->probe_err),
                 "%.15s refused: raw HCI device", iface);
        return;
    }

    /* A pinned radio (--monitor-iface) is an operator declaration of
     * which radio is the sensor, so [m] cannot move it elsewhere — the
     * same shape as the allow-list refusal below, and before anything
     * is stopped for the same reason. */
    if (g_pin_iface[0] && strcmp(iface, g_pin_iface) != 0) {
        snprintf(s->probe_err, sizeof(s->probe_err),
                 "%.15s refused: --monitor-iface pins %.15s",
                 iface, g_pin_iface);
        return;
    }

    /* The launch-time allow-list is an authorization boundary, so an
     * interactive [m] retarget has to clear it too (#85). Enforced here
     * rather than in view_iface_key() because the monitor stream has no
     * per-frame scope check of its own: a second caller of this function
     * would otherwise reopen the hole silently.
     *
     * Refusing before probe_stop() is the point — an operator who lands
     * on an out-of-scope row must not lose the capture that is already
     * running. iface_is_allowed() returns 1 on an empty list, so an
     * unrestricted run is unaffected.
     *
     * Interactive retarget only, and that asymmetry is deliberate
     * rather than unfinished: the owner ruled on 2026-10-04 that the
     * monitor stream stays OUTSIDE the --iface allow-list, so
     * probe_open() goes on opening whatever find_monitor_iface()
     * discovers at startup. Narrowing that would silence 802.11
     * collection for a plain `--iface eth0` run.
     *
     * So an allow-list does not mean "no out-of-scope frame is ever
     * collected" — it scopes the IP capture stream, and this one
     * keystroke. docs/wiki/jsonl-schema.md says so under
     * scope_not_enforced. What this check still buys is that an
     * operator cannot move the radio somewhere they did not declare;
     * sloth's own startup discovery is a different question, and the
     * owner answered it the other way. */
    if (!iface_is_allowed(s, iface)) {
        /* %.15s, not %s: the name comes in as a const char * that the
         * compiler cannot bound, and kernel iface names are under 16
         * bytes anyway (IFNAMSIZ). Bounding it here keeps the suffix
         * that names the flag inside probe_err rather than letting a
         * long argument push it out. */
        snprintf(s->probe_err, sizeof(s->probe_err),
                 "%.15s not in --iface allow-list", iface);
        return;
    }

    /* Open the new handle BEFORE stopping the old one (#140). A run
     * that dropped privileges after startup no longer holds CAP_NET_RAW,
     * so this open fails there by design; stopping first would turn a
     * refused retarget into a lost radio. Same reasoning as the
     * allow-list refusal above: a retarget that cannot happen must leave
     * the running capture alone. */
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *nh = pcap_open_live(iface, 65535, 1, 100, errbuf);
    if (!nh) {
        snprintf(s->probe_err, sizeof(s->probe_err), "pcap(%s): %.50s", iface, errbuf);
        return;
    }

    int dlt = pcap_datalink(nh);
    if (dlt != DLT_IEEE802_11_RADIO) {
        pcap_close(nh);
        snprintf(s->probe_err, sizeof(s->probe_err),
                 "%s: DLT %d not radiotap (not in monitor mode?)", iface, dlt);
        return;
    }

    probe_stop();   /* also closes a handle opened but never run */

    s->probe_err[0] = '\0';
    g_state = s;
    g_ph = nh;
    snprintf(s->probe_iface, sizeof(s->probe_iface), "%s", iface);
    /* A radio can also arrive here, not just at startup discovery: a run
     * that began with no radiotap interface skips main()'s evidence-ring
     * init, and without this the ring would stay dead for the rest of
     * the session while frames flowed — silent evidence loss, which is
     * the defect class #92 exists to remove. Idempotent, so a retarget
     * of an already-running radio keeps the records it has already
     * collected. A failed allocation leaves evidence_ring_note() a
     * no-op; it is not reported here because s->probe_err is the
     * retarget's own refusal channel and overloading it would make a
     * successful retarget look refused. */
    (void)evidence_ring_init_default();
    /* Same reset as probe_run(): [m] retargets the radio, and the new
     * worker must not inherit the old one's exit reason (#91 slice 2). */
    pthread_mutex_lock(&g_mu);
    g_exit_reason    = CAPTURE_EXIT_NONE;
    g_exit_detail[0] = '\0';
    pthread_mutex_unlock(&g_mu);
    /* A failed create must clear the flag, or probe_stop() would join a
     * pthread_t that was never initialised — same guard as probe_run(). */
    capture_run_flag_set(&g_running, 1);
    if (worker_thread_create(&g_thread, probe_thread, NULL) != 0)
        capture_run_flag_set(&g_running, 0);
}

#endif /* WITH_PCAP */
