#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include "runner.h"
#include "intel_pack.h"
#include "sloth.h"
#include "attack_hw.h"
#include "jsonl.h"
#include "sensor_health.h"
#include "dns.h"
#include <sqlite3.h>
#include "libver.h"
#include "capture/capture.h"
#include "alert_pcap.h"
#include "tls_log.h"
#include "dns_log.h"
#include "ntp_log.h"
#include "icmp_log.h"
#include "sloth_clock.h"
#include "wifi_chanhop.h"
#include "fake_platform.h"
#include "jsonl_ptr_fixture.h"
#include "tmp_dir.h"
#include "db.h"

/* Each test opens a fresh temp file, exercises the emitter, then reads
 * the file back and asserts on the recorded line(s). */

static char tmp_path[TEST_TMP_MAX];

static void open_fresh(void) {
    /* Build a unique path; close immediately so jsonl_open can append. */
    int fd = mkstemp(test_tmp_tpl(tmp_path, sizeof(tmp_path), "sloth_jsonl_XXXXXX"));
    if (fd >= 0) close(fd);
    jsonl_close();
    /* Drop any previous content. jsonl_open recreates the file 0600; a
     * fopen("w") here would recreate it umask-dependent and have it
     * refused (#87). */
    unlink(tmp_path);
    ASSERT(jsonl_open(tmp_path));
}

static char *slurp(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;
    /* 16 KiB: the full-coverage snapshot stream passed 4 KiB once the
     * sensor_health record joined it (#91 slice 3), and a short read
     * silently turns a `contains()` assertion into a truncation test. */
    static char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static int contains(const char *hay, const char *needle) {
    return strstr(hay, needle) != NULL;
}

static int count_lines(const char *body) {
    int n = 0;
    for (const char *p = body; *p; p++) if (*p == '\n') n++;
    return n;
}

/* Lines in the file itself, not in slurp()'s 16 KiB window. A
 * sensor_health record is ~3.3 KB, so count_lines(slurp()) tops out at
 * about five: enough to see that a change-only test failed, not how
 * badly, and any `<= N` bound with N >= 5 would pass vacuously. */
static int count_file_lines(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    int n = 0, c;
    while ((c = fgetc(fp)) != EOF) if (c == '\n') n++;
    fclose(fp);
    return n;
}

/* ── open / close ────────────────────────────────────────── */

static void test_open_close(void) {
    open_fresh();
    ASSERT(jsonl_is_open());
    jsonl_close();
    ASSERT(!jsonl_is_open());
}

static void test_emit_without_open_is_noop(void) {
    jsonl_close();
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    snprintf(e.src, sizeof(e.src), "1.2.3.4");
    snprintf(e.qname, sizeof(e.qname), "example.com");
    jsonl_emit_dns(&e);  /* must not crash */
    ASSERT(1);
}

static void test_open_invalid_path_fails(void) {
    jsonl_close();
    ASSERT(!jsonl_open("/this/should/not/exist/nopath/out.jsonl"));
    ASSERT(!jsonl_is_open());
}

/* ── per-type emit ───────────────────────────────────────── */

static void test_emit_dns_writes_fields(void) {
    open_fresh();
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000000;
    snprintf(e.src,    sizeof(e.src),    "192.168.1.5");
    snprintf(e.qname,  sizeof(e.qname),  "example.com");
    snprintf(e.qtype,  sizeof(e.qtype),  "A");
    snprintf(e.answer, sizeof(e.answer), "93.184.216.34");
    e.is_resp = 1;
    jsonl_emit_dns(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"type\":\"dns\""));
    ASSERT(contains(body, "\"src\":\"192.168.1.5\""));
    ASSERT(contains(body, "\"qname\":\"example.com\""));
    ASSERT(contains(body, "\"qtype\":\"A\""));
    ASSERT(contains(body, "\"answer\":\"93.184.216.34\""));
    ASSERT(contains(body, "\"ts\":1700000000"));
    ASSERT(contains(body, "\"is_resp\":1"));
}

/* #165: a PTR record carries its target in answer, whole up to 63
 * bytes. The line is pinned byte for byte, from
 * include/jsonl_ptr_fixture.h, because sloth-mesh's tests/test_ptr.c ::
 * test_sloth_ptr_record_lands_in_passive_ptr feeds the same line to
 * slothweb. Seen red (the name cut to 45
 * bytes) with answer put back to 46 bytes in sloth.h. */
static void test_emit_dns_ptr_answer(void) {
    open_fresh();
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1792627200;
    snprintf(e.src,    sizeof(e.src),    "192.0.2.53");
    snprintf(e.qname,  sizeof(e.qname),  "25.113.0.203.in-addr.arpa");
    snprintf(e.qtype,  sizeof(e.qtype),  "PTR");
    snprintf(e.answer, sizeof(e.answer), "%s", SLOTH_PTR_NAME);
    e.is_resp = 1;
    jsonl_emit_dns(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_STR(body, SLOTH_PTR_LINE "\n");
}

static void test_emit_tls_writes_ja3(void) {
    open_fresh();
    tls_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000001;
    snprintf(e.src, sizeof(e.src), "10.0.0.5");
    snprintf(e.dst, sizeof(e.dst), "93.184.216.34");
    snprintf(e.host, sizeof(e.host), "example.com");
    snprintf(e.tls_ver, sizeof(e.tls_ver), "TLS 1.3");
    snprintf(e.ja3, sizeof(e.ja3), "deadbeefcafef00d00112233445566ff");
    jsonl_emit_tls(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(contains(body, "\"type\":\"tls\""));
    ASSERT(contains(body, "\"ja3\":\"deadbeefcafef00d00112233445566ff\""));
    ASSERT(contains(body, "\"host\":\"example.com\""));
    ASSERT(contains(body, "\"ver\":\"TLS 1.3\""));
}

static void test_emit_ntp_writes_numeric_fields(void) {
    open_fresh();
    ntp_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000002;
    e.version = 4; e.stratum = 1;
    snprintf(e.src,  sizeof(e.src),  "10.0.0.1");
    snprintf(e.dst,  sizeof(e.dst),  "192.168.1.5");
    snprintf(e.mode, sizeof(e.mode), "server");
    snprintf(e.ref,  sizeof(e.ref),  "GPS");
    jsonl_emit_ntp(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(contains(body, "\"type\":\"ntp\""));
    ASSERT(contains(body, "\"version\":4"));
    ASSERT(contains(body, "\"stratum\":1"));
    ASSERT(contains(body, "\"mode\":\"server\""));
    ASSERT(contains(body, "\"ref\":\"GPS\""));
}

static void test_emit_icmp_writes_seq(void) {
    open_fresh();
    icmp_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000003;
    e.type = 8; e.code = 0; e.seq = 42; e.is_v6 = 0;
    snprintf(e.src, sizeof(e.src), "192.168.1.5");
    snprintf(e.dst, sizeof(e.dst), "8.8.8.8");
    snprintf(e.desc, sizeof(e.desc), "Echo Req");
    jsonl_emit_icmp(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(contains(body, "\"type\":\"icmp\""));
    ASSERT(contains(body, "\"seq\":42"));
    ASSERT(contains(body, "\"desc\":\"Echo Req\""));
    ASSERT(contains(body, "\"v6\":0"));
}

/* Kills the `is_v6 ? 1 : 0` const-1 mutation in jsonl_emit_icmp:
 * with is_v6=1 set, the JSON must emit `"v6":1`, not `"v6":2`. */
static void test_emit_icmp_v6_true_writes_one(void) {
    open_fresh();
    icmp_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000003;
    e.type = 129; e.code = 0; e.seq = 7; e.is_v6 = 1;
    snprintf(e.src, sizeof(e.src), "2001:db8::1");
    snprintf(e.dst, sizeof(e.dst), "2001:db8::2");
    snprintf(e.desc, sizeof(e.desc), "Echo Reply v6");
    jsonl_emit_icmp(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(contains(body, "\"v6\":1"));
    /* Mutation 1->2 would render "v6":2; explicitly assert that
     * pattern does NOT appear, so the test fails on the mutation. */
    ASSERT(!contains(body, "\"v6\":2"));
}

/* Connections snapshot: mixes TCP (with state/rtt/retx) and UDP (without)
 * in one state, asserts both record shapes appear.
 *
 * Touches conn_rebuild_idx so bw_lookup can find a bw entry — we don't
 * pre-populate s->conn_bw here, so rx_bytes/tx_bytes fall back to 0 —
 * the same output a WITH_PCAP=0 build documents for every row. */
static void test_emit_connections_tcp_and_udp(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));

    snprintf(s.conns[0].local_addr,  sizeof(s.conns[0].local_addr),  "10.0.0.5");
    snprintf(s.conns[0].remote_addr, sizeof(s.conns[0].remote_addr), "93.184.216.34");
    s.conns[0].local_port  = 49152;
    s.conns[0].remote_port = 443;
    s.conns[0].proto       = PROTO_TCP;
    s.conns[0].state       = 1;       /* ESTABLISHED */
    s.conns[0].rtt_us      = 12400;   /* → 12.4 ms */
    s.conns[0].retrans     = 3;

    snprintf(s.conns[1].local_addr,  sizeof(s.conns[1].local_addr),  "10.0.0.5");
    snprintf(s.conns[1].remote_addr, sizeof(s.conns[1].remote_addr), "1.1.1.1");
    s.conns[1].local_port  = 53000;
    s.conns[1].remote_port = 53;
    s.conns[1].proto       = PROTO_UDP;

    s.conn_count = 2;

    jsonl_emit_connections(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    /* TCP record: has state/rtt_ms/retx */
    ASSERT(contains(body, "\"type\":\"connections\""));
    ASSERT(contains(body, "\"src\":\"10.0.0.5:49152\""));
    ASSERT(contains(body, "\"dst\":\"93.184.216.34:443\""));
    ASSERT(contains(body, "\"proto\":\"tcp\""));
    ASSERT(contains(body, "\"state\":\"ESTABLISHED\""));
    ASSERT(contains(body, "\"rtt_ms\":12.4"));
    ASSERT(contains(body, "\"retx\":3"));
    /* UDP record: no state/rtt_ms/retx */
    ASSERT(contains(body, "\"src\":\"10.0.0.5:53000\""));
    ASSERT(contains(body, "\"dst\":\"1.1.1.1:53\""));
    ASSERT(contains(body, "\"proto\":\"udp\""));
    /* rx_bytes/tx_bytes always present, zero when no bw entry */
    ASSERT(contains(body, "\"rx_bytes\":0"));
    ASSERT(contains(body, "\"tx_bytes\":0"));
}

/* IPv6 endpoints render bracketed: [addr]:port. */
static void test_emit_connections_v6_brackets_address(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    snprintf(s.conns[0].local_addr,  sizeof(s.conns[0].local_addr),  "fe80::1");
    snprintf(s.conns[0].remote_addr, sizeof(s.conns[0].remote_addr), "2606:4700:4700::1111");
    s.conns[0].local_port  = 54321;
    s.conns[0].remote_port = 443;
    s.conns[0].proto       = PROTO_TCP;
    s.conns[0].state       = 1;
    s.conn_count = 1;

    jsonl_emit_connections(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"src\":\"[fe80::1]:54321\""));
    ASSERT(contains(body, "\"dst\":\"[2606:4700:4700::1111]:443\""));
}

/* Twin episode emitter — exercise all flag fields and the BSSID
 * lowercasing/colon formatting. */
static void test_emit_twin_episode_full_fields(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    twin_episode_t *e = &s.twin_episodes[s.twin_episode_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->ssid, sizeof(e->ssid), "Cafe-Net");
    uint8_t real[6] = {0xaa,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    memcpy(e->real_bssid, real, 6);
    memcpy(e->twin_bssid, twin, 6);
    snprintf(e->enc, sizeof(e->enc), "WPA2");
    e->real_rssi          = -70;
    e->twin_rssi          = -45;
    e->rssi_swing_dbm     = 25;
    e->attack_in_progress = 1;
    e->attacker_oui       = 1;
    e->hash_mismatch      = 1;
    e->late_arrival       = 1;
    e->attributed         = 1;
    e->confidence         = 60;
    e->last_seen          = 1700000000;

    jsonl_emit_twin_episodes(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"type\":\"twin_episode\""));
    ASSERT(contains(body, "\"ssid\":\"Cafe-Net\""));
    ASSERT(contains(body, "\"real_bssid\":\"aa:bb:cc:01:02:03\""));
    ASSERT(contains(body, "\"twin_bssid\":\"11:22:33:44:55:66\""));
    ASSERT(contains(body, "\"enc\":\"WPA2\""));
    ASSERT(contains(body, "\"real_rssi\":-70"));
    ASSERT(contains(body, "\"twin_rssi\":-45"));
    ASSERT(contains(body, "\"rssi_swing_dbm\":25"));
    ASSERT(contains(body, "\"attack_in_progress\":1"));
    ASSERT(contains(body, "\"attacker_oui\":1"));
    ASSERT(contains(body, "\"hash_mismatch\":1"));
    ASSERT(contains(body, "\"late_arrival\":1"));
    ASSERT(contains(body, "\"attributed\":1"));
    ASSERT(contains(body, "\"confidence\":60"));
}

/* #89: an unattributed pair says so, and it does not claim certainty.
 * A consumer that reads `twin_bssid` as an accusation must be able to
 * tell that sloth only sorted the pair. */
static void test_emit_twin_episode_unattributed_is_explicit(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    twin_episode_t *e = &s.twin_episodes[s.twin_episode_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->ssid, sizeof(e->ssid), "Cafe-Net");
    uint8_t lo[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    uint8_t hi[6] = {0xaa,0xbb,0xcc,0x01,0x02,0x03};
    memcpy(e->real_bssid, lo, 6);
    memcpy(e->twin_bssid, hi, 6);
    snprintf(e->enc, sizeof(e->enc), "WPA2");
    e->attributed = 0;
    e->confidence = 20;
    e->last_seen  = 1700000000;

    jsonl_emit_twin_episodes(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"attributed\":0"));
    ASSERT(contains(body, "\"confidence\":20"));
}

/* No episodes → no output. */
static void test_emit_twin_episode_empty_no_output(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    jsonl_emit_twin_episodes(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(!contains(body, "twin_episode"));
}

/* Beacon record carries the IE-ordering fingerprint (#77) — additive
 * fields beside vendor_ies_hash. 0xb6770ade == 3061254878. */
static void test_emit_beacon_ie_order_fields(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    snprintf(b->ssid, sizeof(b->ssid), "Lab");
    b->fp.ie_order_hash  = 0xb6770adeu;
    b->fp.ie_order_count = 8;

    jsonl_emit_beacons(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"type\":\"beacon\""));
    ASSERT(contains(body, "\"ie_order_hash\":3061254878"));
    ASSERT(contains(body, "\"ie_order_count\":8"));
}

/* Beacon record carries the TBTT-jitter observable (#77) — the derived
 * stddev in µs plus the sample and reset counts, so a consumer can tell
 * "no jitter" from "not enough beacons to say". Accumulator: 2 samples
 * of ±1500 µs about a zero mean -> stddev 1500. */
static void test_emit_beacon_tbtt_jitter_fields(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    snprintf(b->ssid, sizeof(b->ssid), "Lab");
    b->tbtt.samples  = 2;
    b->tbtt.sum_us   = 0;
    b->tbtt.sumsq_us = 2ull * 1500ull * 1500ull;
    b->tbtt.resets   = 3;

    jsonl_emit_beacons(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"tbtt_jitter_us\":1500"));
    ASSERT(contains(body, "\"tbtt_jitter_samples\":2"));
    ASSERT(contains(body, "\"tbtt_jitter_resets\":3"));
}

/* A BSSID heard once has a baseline but no residual. The stddev field
 * must read 0 with a sample count of 0 beside it — the pair is what
 * keeps 0 from being read as "this AP is perfectly scheduled". */
static void test_emit_beacon_tbtt_jitter_absent_is_zero(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    snprintf(b->ssid, sizeof(b->ssid), "Lab");
    b->tbtt.have_last = 1;
    b->tbtt.last_tsf  = 12345678ull;

    jsonl_emit_beacons(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"tbtt_jitter_us\":0"));
    ASSERT(contains(body, "\"tbtt_jitter_samples\":0"));
}

/* Hostile-AP worst case: every attacker-controlled string field filled
 * to capacity with a byte json_escape expands 6x (\u0001). The record
 * used to overrun LINEBUF — snprintf's would-be length pushed `off`
 * past the buffer, (size_t)(LINEBUF - off) wrapped, and the next write
 * landed out of bounds. It must now come out whole: the closing "]}"
 * of neighbors[] proves nothing was truncated. */
static void fill_ctl(char *dst, size_t sz) {
    memset(dst, 0x01, sz - 1);
    dst[sz - 1] = '\0';
}

/* slurp() caps at 4 KiB; worst-case records are larger. */
static const char *slurp_big(const char *path, size_t *n_out) {
    static char body[32768];
    FILE *fp = fopen(path, "r");
    size_t n = fp ? fread(body, 1, sizeof(body) - 1, fp) : 0;
    if (fp) fclose(fp);
    body[n] = '\0';
    ASSERT(n > 0 && n < sizeof(body) - 1);
    *n_out = n;
    return body;
}

static void test_emit_beacon_worst_case_escaping_fits(void) {
    open_fresh();
    static sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    fill_ctl(b->ssid, sizeof(b->ssid));
    fill_ctl(b->enc, sizeof(b->enc));
    fill_ctl(b->pairwise, sizeof(b->pairwise));
    fill_ctl(b->group, sizeof(b->group));
    fill_ctl(b->akm, sizeof(b->akm));
    fill_ctl(b->vendor, sizeof(b->vendor));
    fill_ctl(b->wps_manufacturer, sizeof(b->wps_manufacturer));
    fill_ctl(b->wps_model_name, sizeof(b->wps_model_name));
    fill_ctl(b->wps_model_number, sizeof(b->wps_model_number));
    fill_ctl(b->wps_serial, sizeof(b->wps_serial));
    fill_ctl(b->phy, sizeof(b->phy));
    for (int k = 0; k < MAX_AP_SSID_HISTORY; k++)
        fill_ctl(b->ssid_history[k], sizeof(b->ssid_history[k]));
    b->ssid_history_n = MAX_AP_SSID_HISTORY;
    b->has_qbss = 1;
    b->fuzz_ie_overruns = 1;
    for (int k = 0; k < MAX_AP_NEIGHBORS; k++) {
        memset(b->neighbors[k].bssid, 0xff, 6);
        b->neighbors[k].channel  = -2147483647 - 1;
        b->neighbors[k].phy_type = -2147483647 - 1;
    }
    b->neighbor_count = MAX_AP_NEIGHBORS;
    b->bp_state     = BP_STATE_PROTECTED;
    b->bp_capable   = 1;
    b->mme_mic_len  = 16;
    b->mme_key_id   = 7;
    b->mme_bipn_max = 281474976710655ull;
    b->bp.since     = 4102444800;
    b->bp.lost_ts   = 4102444801;

    jsonl_emit_beacons(&s);
    jsonl_close();

    size_t n = 0;
    const char *body = slurp_big(tmp_path, &n);
    ASSERT(contains(body, "\"type\":\"beacon\""));
    ASSERT(contains(body, "\"wps_serial\":\"\\u0001"));
#define BP_END "\"lost_ts\":4102444801}}\n"
    ASSERT(n >= sizeof(BP_END) && strcmp(body + n - (sizeof(BP_END) - 1), BP_END) == 0);
#undef BP_END
}

/* Same exposure on the PNL record: any client's probe requests fill
 * ssids[] with up to MAX_PNL_SSIDS_PER_CLI attacker-chosen SSIDs. */
static void test_emit_pnl_worst_case_escaping_fits(void) {
    open_fresh();
    static sloth_state_t s; memset(&s, 0, sizeof(s));
    pnl_client_t *c = &s.pnl_clients[s.pnl_count++];
    c->mac[0] = 0x02;
    fill_ctl(c->os_fp, sizeof(c->os_fp));
    fill_ctl(c->phy, sizeof(c->phy));
    for (int k = 0; k < MAX_PNL_SSIDS_PER_CLI; k++)
        fill_ctl(c->ssids[k], sizeof(c->ssids[k]));
    c->ssid_count = MAX_PNL_SSIDS_PER_CLI;

    jsonl_emit_pnl_clients(&s);
    jsonl_close();

    size_t n = 0;
    const char *body = slurp_big(tmp_path, &n);
    ASSERT(contains(body, "\"type\":\"pnl_client\""));
    ASSERT(n >= 3 && strcmp(body + n - 3, "]}\n") == 0);
}

/* TCP entry with rtt_us == 0 should omit rtt_ms entirely (not emit "0.0"). */
static void test_emit_connections_omits_zero_rtt(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    snprintf(s.conns[0].local_addr,  sizeof(s.conns[0].local_addr),  "10.0.0.5");
    snprintf(s.conns[0].remote_addr, sizeof(s.conns[0].remote_addr), "10.0.0.1");
    s.conns[0].local_port  = 22;
    s.conns[0].remote_port = 33333;
    s.conns[0].proto       = PROTO_TCP;
    s.conns[0].state       = 1;
    s.conns[0].rtt_us      = 0;
    s.conn_count = 1;

    jsonl_emit_connections(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(!contains(body, "rtt_ms"));
}

static void test_emit_alert_writes_count(void) {
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen = 1700000004;
    a.sev = ALERT_SEV_CRIT;
    a.type = ALERT_TYPE_THREAT_DOMAIN;
    a.count = 7;
    snprintf(a.title,  sizeof(a.title),  "THREAT_DOMAIN");
    snprintf(a.detail, sizeof(a.detail), "saw malware.testing.com");
    snprintf(a.key,    sizeof(a.key),    "threat-d:malware.testing.com");
    jsonl_emit_alert(&a);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(contains(body, "\"type\":\"alert\""));
    ASSERT(contains(body, "\"title\":\"THREAT_DOMAIN\""));
    ASSERT(contains(body, "\"count\":7"));
    ASSERT(contains(body, "\"detail\":\"saw malware.testing.com\""));
    /* No confidence reported by this rule -> the key is absent, not 0.
     * A literal 0 would read as "certainly false" (#89). */
    ASSERT(!contains(body, "confidence"));
}

/* #89: severity and confidence travel as separate fields, on both the
 * legacy `alert` record and the #98 lifecycle event, so a consumer can
 * weight a CRIT by how sure sloth is without a second lookup. */
static void test_emit_alert_carries_confidence_when_reported(void) {
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen  = 1700000004;
    a.sev        = ALERT_SEV_CRIT;
    a.type       = ALERT_TYPE_EVIL_TWIN;
    a.count      = 1;
    a.confidence = 35;
    a.event_seq  = 1;
    snprintf(a.title,       sizeof(a.title),       "EVIL_TWIN");
    snprintf(a.detail,      sizeof(a.detail),      "suspected impersonation");
    snprintf(a.key,         sizeof(a.key),         "twin-fp:a:b::WPA2/WPA2");
    snprintf(a.incident_id, sizeof(a.incident_id), "deadbeefdeadbeef");
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"type\":\"alert\""));
    ASSERT(contains(body, "\"type\":\"alert.create\""));
    /* Once on each record, and the severity is still its own field. */
    ASSERT(contains(body, "\"sev\":2"));
    ASSERT(contains(body, "\"confidence\":35"));
}

/* #89 slice 2: an alert that consulted the approved inventory carries
 * its content hash, on both the legacy record and the lifecycle event,
 * so a finding in an archive is traceable to the exact file that
 * produced it. Omitted when the rule consulted no inventory — stamping
 * every record would claim the anchor backed findings it never
 * touched. Additive per docs/wiki/jsonl-schema.md. */
static void test_emit_alert_carries_inventory_hash(void) {
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen  = 1700000004;
    a.sev        = ALERT_SEV_CRIT;
    a.type       = ALERT_TYPE_EVIL_TWIN;
    a.count      = 1;
    a.confidence = 70;
    a.event_seq  = 1;
    snprintf(a.title,       sizeof(a.title),       "EVIL_TWIN");
    snprintf(a.detail,      sizeof(a.detail),      "suspected impersonation");
    snprintf(a.key,         sizeof(a.key),         "twin-fp:a:b:hq-3f:WPA2/WPA2");
    snprintf(a.incident_id, sizeof(a.incident_id), "deadbeefdeadbeef");
    snprintf(a.inventory,   sizeof(a.inventory),   "0123456789abcdef");
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"type\":\"alert\""));
    ASSERT(contains(body, "\"type\":\"alert.create\""));
    ASSERT(contains(body, "\"inventory\":\"0123456789abcdef\""));
}

static void test_emit_alert_omits_inventory_when_unconsulted(void) {
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen = 1700000004;
    a.sev       = ALERT_SEV_WARN;
    a.type      = ALERT_TYPE_ARP_SPOOF;
    a.count     = 1;
    a.event_seq = 1;
    snprintf(a.title,       sizeof(a.title),       "ARP_SPOOF");
    snprintf(a.detail,      sizeof(a.detail),      "10.0.0.1 moved");
    snprintf(a.key,         sizeof(a.key),         "arp:10.0.0.1");
    snprintf(a.incident_id, sizeof(a.incident_id), "deadbeefdeadbeef");
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(!contains(body, "inventory"));
    /* Nor the intel pack (#231): this rule read no table. Seen red with
     * jsonl_intel_pack() called unconditionally in both emitters. */
    ASSERT(!contains(body, "intel_pack"));
}

/* #231: an alert whose rule consulted an intel-pack table names the
 * snapshot, version and hash together, on the legacy record and on the
 * lifecycle event. */
static void test_emit_alert_carries_intel_pack(void) {
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen  = 1700000004;
    a.sev        = ALERT_SEV_WARN;
    a.type       = ALERT_TYPE_SURV_DNS;
    a.count      = 1;
    a.event_seq  = 1;
    a.intel_pack = 1;
    snprintf(a.title,       sizeof(a.title),       "SURV_DNS");
    snprintf(a.detail,      sizeof(a.detail),      "10.0.0.5 asked for x.evidence.com");
    snprintf(a.key,         sizeof(a.key),         "surv-dns:axon:10.0.0.5");
    snprintf(a.incident_id, sizeof(a.incident_id), "deadbeefdeadbeef");
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    char want[160];
    snprintf(want, sizeof(want), "\"intel_pack\":{\"version\":\"%s\",\"hash\":\"%s\"}",
             intel_pack_version(), intel_pack_hash());
    const char *first = strstr(body, want);
    ASSERT(first != NULL);
    if (first) ASSERT(strstr(first + 1, want) != NULL);   /* both records */
}

/* #90: tool-signature provenance as first-class fields. A KARMA_AP
 * finding shaped by a signature row names which row (`signature_id`),
 * which revision of it (`signature_version`), whether anyone ever
 * validated it against a capture (`validated`), and where its values
 * came from (`signature_evidence`) — on the legacy record AND the
 * lifecycle event, so neither family of consumer has to read the other.
 * `validated` is a JSON boolean, never a 0/1 int. */
static int count_occ(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = strstr(hay, needle); p; p = strstr(p + 1, needle))
        n++;
    return n;
}

static void fill_karma_alert(alert_t *a) {
    memset(a, 0, sizeof(*a));
    a->last_seen = 1700000004;
    a->sev       = ALERT_SEV_WARN;
    a->type      = ALERT_TYPE_KARMA_AP;
    a->count     = 1;
    a->confidence = 30;
    a->event_seq = 1;
    snprintf(a->title,       sizeof(a->title),       "KARMA_AP");
    snprintf(a->detail,      sizeof(a->detail),      "KARMA BSSID 24:6f:28:33:44:55");
    snprintf(a->key,         sizeof(a->key),         "karma:24:6f:28:33:44:55");
    snprintf(a->incident_id, sizeof(a->incident_id), "deadbeefdeadbeef");
}

static void test_emit_alert_carries_unverified_signature(void) {
    open_fresh();
    alert_t a; fill_karma_alert(&a);
    snprintf(a.sig_id,       sizeof(a.sig_id),       "esp32-marauder-01");
    snprintf(a.sig_version,  sizeof(a.sig_version),  "research-2026-09-04");
    snprintf(a.sig_evidence, sizeof(a.sig_evidence), "UNVERIFIED - no capture");
    a.sig_validated = 0;
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT_EQ(count_lines(body), 2);
    ASSERT_EQ(count_occ(body, "\"signature_id\":\"esp32-marauder-01\""), 2);
    ASSERT_EQ(count_occ(body,
              "\"signature_version\":\"research-2026-09-04\""), 2);
    ASSERT_EQ(count_occ(body, "\"validated\":false"), 2);
    ASSERT_EQ(count_occ(body,
              "\"signature_evidence\":\"UNVERIFIED - no capture\""), 2);
    /* A bool, not the schema's usual 0/1 — the issue asks for it by
     * type, and a consumer testing truthiness must get false. */
    ASSERT(!contains(body, "\"validated\":0"));
}

static void test_emit_alert_carries_validated_signature(void) {
    open_fresh();
    alert_t a; fill_karma_alert(&a);
    snprintf(a.sig_id,       sizeof(a.sig_id),       "test-verified-01");
    snprintf(a.sig_version,  sizeof(a.sig_version),  "capture-fw1.2");
    snprintf(a.sig_evidence, sizeof(a.sig_evidence), "rig capture");
    a.sig_validated = 1;
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT_EQ(count_occ(body, "\"validated\":true"), 2);
    ASSERT(!contains(body, "\"validated\":false"));
}

/* No signature matched: all four fields absent, not empty. An empty
 * `signature_id` beside `validated:false` would read as "an unverified
 * signature matched", which is a claim nothing made. */
static void test_emit_alert_omits_signature_when_no_tool_matched(void) {
    open_fresh();
    alert_t a; fill_karma_alert(&a);
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT_EQ(count_lines(body), 2);
    ASSERT(!contains(body, "signature_id"));
    ASSERT(!contains(body, "signature_version"));
    ASSERT(!contains(body, "validated"));
    ASSERT(!contains(body, "signature_evidence"));
}

/* #151: the attack-hardware verdict, on both record families when
 * there is one, absent (not empty) when there is none. */
static void test_emit_alert_carries_hw_verdict(void) {
    open_fresh();
    alert_t a; fill_karma_alert(&a);
    a.hw_tier    = HW_TIER_SUSPECTED;
    a.hw_device  = SLOTH_TOOL_PINEAPPLE_MK7;
    a.hw_signals = HW_SIG_PAIR | HW_SIG_OUI;
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT_EQ(count_occ(body,
              "\"hw_verdict\":\"suspected-pineapple-mk7\""), 2);
    ASSERT_EQ(count_occ(body, "\"hw_signals\":\"pair+oui\""), 2);

    open_fresh();
    fill_karma_alert(&a);
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(!contains(body, "hw_verdict"));
    ASSERT(!contains(body, "hw_signals"));
}

/* #92: per-export outcome rides the lifecycle event, alongside
 * match_ip/match_port — omitted until export has something to say,
 * so a rule with no match_ip (most of them) never grows a pcap_path
 * key it can't fill. */
static void test_emit_alert_event_carries_pcap_path(void) {
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen = 1700000004;
    a.sev       = ALERT_SEV_CRIT;
    a.type      = ALERT_TYPE_THREAT_IP;
    a.count     = 1;
    a.event_seq = 1;
    snprintf(a.title,       sizeof(a.title),       "THREAT_IP");
    snprintf(a.detail,      sizeof(a.detail),      "saw 203.0.113.7");
    snprintf(a.key,         sizeof(a.key),         "threat-ip:203.0.113.7");
    snprintf(a.incident_id, sizeof(a.incident_id), "deadbeefdeadbeef");
    snprintf(a.match_ip,    sizeof(a.match_ip),    "203.0.113.7");
    a.match_port = 443;
    snprintf(a.pcap_path, sizeof(a.pcap_path),
             "/var/lib/sloth/pcaps/alert_20260101_000000_THREAT_IP.pcap");
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body,
        "\"pcap_path\":\"/var/lib/sloth/pcaps/alert_20260101_000000_THREAT_IP.pcap\""));
    ASSERT(!contains(body, "pcap_write_failures"));
}

static void test_emit_alert_event_carries_pcap_write_failures(void) {
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen = 1700000004;
    a.sev       = ALERT_SEV_CRIT;
    a.type      = ALERT_TYPE_THREAT_IP;
    a.count     = 1;
    a.event_seq = 1;
    snprintf(a.title,       sizeof(a.title),       "THREAT_IP");
    snprintf(a.detail,      sizeof(a.detail),      "saw 203.0.113.7");
    snprintf(a.key,         sizeof(a.key),         "threat-ip:203.0.113.7");
    snprintf(a.incident_id, sizeof(a.incident_id), "deadbeefdeadbeef");
    snprintf(a.match_ip,    sizeof(a.match_ip),    "203.0.113.7");
    a.match_port = 443;
    a.pcap_write_failures = 2;   /* export still retrying, no path yet */
    jsonl_emit_alert_event(&a, "alert.update", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"pcap_write_failures\":2"));
    ASSERT(!contains(body, "pcap_path"));
}

/* #92: evidence-ring citations as first-class fields, on both record
 * families, same convention as the #90 signature provenance above —
 * additive, omitted when the detector cited nothing. DEAUTH_FLOOD is
 * the one rule that populates evidence_ids today, because a deauth has
 * no IP to export pcap evidence against. */
static void fill_deauth_alert(alert_t *a) {
    memset(a, 0, sizeof(*a));
    a->last_seen = 1700000004;
    a->sev       = ALERT_SEV_WARN;
    a->type      = ALERT_TYPE_DEAUTH_FLOOD;
    a->count     = 1;
    a->event_seq = 1;
    snprintf(a->title,       sizeof(a->title),       "DEAUTH_FLOOD");
    snprintf(a->detail,      sizeof(a->detail),      "victim=aa:bb bssid=cc:dd");
    snprintf(a->key,         sizeof(a->key),         "deauth:aa:bb@cc:dd");
    snprintf(a->incident_id, sizeof(a->incident_id), "deadbeefdeadbeef");
}

static void test_emit_alert_carries_evidence_ids(void) {
    open_fresh();
    alert_t a; fill_deauth_alert(&a);
    a.evidence_ids[0] = 101;
    a.evidence_ids[1] = 102;
    a.evidence_ids[2] = 103;
    a.evidence_id_count = 3;
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT_EQ(count_lines(body), 2);
    ASSERT_EQ(count_occ(body, "\"evidence_count\":3"), 2);
    ASSERT_EQ(count_occ(body, "\"evidence_id_0\":101"), 2);
    ASSERT_EQ(count_occ(body, "\"evidence_id_1\":102"), 2);
    ASSERT_EQ(count_occ(body, "\"evidence_id_2\":103"), 2);
    /* Only the cited count is emitted, not the whole fixed-size array. */
    ASSERT(!contains(body, "evidence_id_3"));
}

/* No frames cited: both fields absent, not a zero count beside empty
 * ids — same "half a claim is worse than none" reasoning as the #90
 * signature-omission test above. */
static void test_emit_alert_omits_evidence_when_none_cited(void) {
    open_fresh();
    alert_t a; fill_deauth_alert(&a);
    jsonl_emit_alert(&a);
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT_EQ(count_lines(body), 2);
    ASSERT(!contains(body, "evidence_count"));
    ASSERT(!contains(body, "evidence_id_0"));
}

/* The emitter clamps to ALERT_EVIDENCE_IDS even if evidence_id_count
 * somehow claims more than the array actually holds — defensive, since
 * the only production writer (stamp_evidence in src/alerts/engine.c) already
 * clamps ev_n before this point, but the emitter must not trust that a
 * second caller always will. Without the clamp this reads 12 untouched
 * array slots past evidence_id_count, which are zero-initialised by
 * `alert_t a; fill_deauth_alert(&a)`'s memset and so would emit eight
 * `evidence_id_N:0` lines rather than crash — a mutation that removed
 * the clamp would still need this assertion to catch it. */
static void test_emit_alert_evidence_clamped_to_array_size(void) {
    open_fresh();
    alert_t a; fill_deauth_alert(&a);
    a.evidence_ids[0] = 201;
    a.evidence_id_count = 20; /* only ALERT_EVIDENCE_IDS (8) slots exist */
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"evidence_id_0\":201"));
    ASSERT(!contains(body, "evidence_id_8"));
}

static void test_emit_alert_event_omits_pcap_fields_without_match_ip(void) {
    /* Most rules have no single flow. pcap export never runs for them
     * (dump_new_alert_pcaps skips a bare match_ip), so neither field
     * should appear even if somehow left non-empty on the struct. */
    open_fresh();
    alert_t a; memset(&a, 0, sizeof(a));
    a.last_seen = 1700000004;
    a.sev       = ALERT_SEV_WARN;
    a.type      = ALERT_TYPE_ARP_SPOOF;
    a.count     = 1;
    a.event_seq = 1;
    snprintf(a.title,       sizeof(a.title),       "ARP_SPOOF");
    snprintf(a.detail,      sizeof(a.detail),      "10.0.0.1 moved");
    snprintf(a.key,         sizeof(a.key),         "arp:10.0.0.1");
    snprintf(a.incident_id, sizeof(a.incident_id), "deadbeefdeadbeef");
    snprintf(a.pcap_path, sizeof(a.pcap_path), "should-not-appear.pcap");
    a.pcap_write_failures = 5;
    jsonl_emit_alert_event(&a, "alert.create", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(!contains(body, "pcap_path"));
    ASSERT(!contains(body, "pcap_write_failures"));
}

/* #92 slice 1: an alert with no match_ip but cited evidence-ring frames
 * is exported by the evidence exporter, so its outcome must reach the
 * stream through the same two keys. Before slice 1 both were gated on
 * match_ip alone, which was right only while nothing else exported. */
static void test_emit_alert_event_carries_pcap_fields_for_evidence(void) {
    open_fresh();
    alert_t a; fill_deauth_alert(&a);
    a.evidence_ids[0] = 301;
    a.evidence_id_count = 1;
    snprintf(a.pcap_path, sizeof(a.pcap_path),
             "/var/lib/sloth/eapol/deadbeefdeadbeef-301-DEAUTH_FLOOD.pcap");
    a.pcap_write_failures = 1;
    jsonl_emit_alert_event(&a, "alert.update", a.last_seen, -1, NULL);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"pcap_path\":\"/var/lib/sloth/eapol/"
                          "deadbeefdeadbeef-301-DEAUTH_FLOOD.pcap\""));
    ASSERT(contains(body, "\"pcap_write_failures\":1"));
    /* Still no flow fields: the evidence path does not invent one. */
    ASSERT(!contains(body, "match_ip"));
}

/* ── escaping ────────────────────────────────────────────── */

static void test_json_escapes_quotes_and_backslash(void) {
    open_fresh();
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000005;
    snprintf(e.qname, sizeof(e.qname), "weird \"\\\\name");
    jsonl_emit_dns(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    /* Resulting JSON should contain \" and \\ escapes. */
    ASSERT(contains(body, "\\\""));
    ASSERT(contains(body, "\\\\"));
}

static void test_json_escapes_newline_in_field(void) {
    open_fresh();
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000006;
    snprintf(e.qname, sizeof(e.qname), "ab\ncd");
    jsonl_emit_dns(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(contains(body, "\\n"));
}

/* Aggregate state-snapshot emitter — drives one entry into every
 * table the iOS client needs and asserts every record type lands.
 * Single test rather than 21 individual ones because the emitter
 * bodies are mechanical; this gives broad coverage with a single
 * point of failure when the umbrella is wired up. */
static void test_emit_state_snapshots_covers_all_view_types(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));

    /* iface */
    snprintf(s.ifaces[0].name, sizeof(s.ifaces[0].name), "eth0");
    s.ifaces[0].rx_bytes = 12345; s.ifaces[0].mtu = 1500;
    s.iface_count = 1;

    /* arp */
    snprintf(s.arp_entries[0].ip, sizeof(s.arp_entries[0].ip), "10.0.0.1");
    snprintf(s.arp_entries[0].iface, sizeof(s.arp_entries[0].iface), "eth0");
    s.arp_entries[0].mac[0] = 0xaa;
    s.arp_count = 1;

    /* dhcp_lease */
    snprintf(s.dhcp_leases[0].ip, sizeof(s.dhcp_leases[0].ip), "10.0.0.50");
    snprintf(s.dhcp_leases[0].hostname, sizeof(s.dhcp_leases[0].hostname), "laptop");
    s.dhcp_count = 1;

    /* wifi_ap (simple) */
    snprintf(s.aps[0].ssid,  sizeof(s.aps[0].ssid),  "Home");
    snprintf(s.aps[0].bssid, sizeof(s.aps[0].bssid), "aa:bb:cc:dd:ee:ff");
    s.ap_count = 1;

    /* wifi_sta */
    snprintf(s.wifi_stas[0].mac, sizeof(s.wifi_stas[0].mac), "11:22:33:44:55:66");
    s.wifi_sta_count = 1;

    /* top_host */
    snprintf(s.top_hosts[0].ip,       sizeof(s.top_hosts[0].ip),       "1.1.1.1");
    snprintf(s.top_hosts[0].hostname, sizeof(s.top_hosts[0].hostname), "one.one.one.one");
    s.top_host_count = 1;

    /* device */
    s.devices[0].mac[0] = 0xde;
    snprintf(s.devices[0].vendor, sizeof(s.devices[0].vendor), "Apple");
    s.device_count = 1;

    /* beacon */
    snprintf(s.beacon_aps[0].ssid, sizeof(s.beacon_aps[0].ssid), "Cafe");
    snprintf(s.beacon_aps[0].enc,  sizeof(s.beacon_aps[0].enc),  "WPA2");
    s.beacon_aps[0].bssid[0] = 0xab;
    s.beacon_count = 1;

    /* deauth */
    s.deauth_events[0].bssid[0] = 0xcc;
    s.deauth_events[0].flood = 1;
    s.deauth_events[0].protected_count = 1;   /* PMF: reason undecoded (#88) */
    s.deauth_count = 1;

    /* probe_client */
    snprintf(s.probe_clients[0].ssid, sizeof(s.probe_clients[0].ssid), "MyNet");
    s.probe_count = 1;

    /* pnl_client */
    snprintf(s.pnl_clients[0].ssids[0], sizeof(s.pnl_clients[0].ssids[0]), "MyNet");
    s.pnl_clients[0].ssid_count = 1;
    s.pnl_count = 1;

    /* seqnum_client */
    s.seqnum_clients[0].mac[0] = 0xde;
    s.seqnum_clients[0].hist[0] = 0x123;
    s.seqnum_clients[0].hist_n = 1;
    s.seqnum_count = 1;

    /* seqnum_correlation */
    s.seqnum_correlations[0].mac_a[0] = 0xaa;
    s.seqnum_correlations[0].mac_b[0] = 0xbb;
    s.seqnum_correlations[0].gap      = 3;
    s.seqnum_correlation_count = 1;

    /* channel_summary */
    s.channels[0].channel  = 36;
    s.channels[0].ap_count = 4;
    s.channel_count = 1;
    /* Not CH_SRC_HE_6GHZ here on purpose — the collision case (#91) has
     * its own dedicated test below, using a channel number the plain
     * 36 above would otherwise also satisfy by accident. */

    /* assoc */
    s.assocs[0].bssid[0] = 0xa1;
    snprintf(s.assocs[0].ssid, sizeof(s.assocs[0].ssid), "Office");
    s.assoc_count = 1;

    /* eapol */
    s.eapol_events[0].bssid[0] = 0xe1;
    s.eapol_events[0].has_pmkid = 1;
    s.eapol_count = 1;

    /* mdns_service */
    snprintf(s.mdns_services[0].service,  sizeof(s.mdns_services[0].service),  "_ipp._tcp");
    snprintf(s.mdns_services[0].instance, sizeof(s.mdns_services[0].instance), "Printer");
    s.mdns_count = 1;

    /* nbns_name */
    snprintf(s.nbns_names[0].name, sizeof(s.nbns_names[0].name), "DESKTOP");
    s.nbns_count = 1;

    /* ssdp_device */
    snprintf(s.ssdp_devices[0].usn,  sizeof(s.ssdp_devices[0].usn),  "uuid:xyz");
    snprintf(s.ssdp_devices[0].type, sizeof(s.ssdp_devices[0].type), "urn:roku");
    s.ssdp_count = 1;

    /* scan_entry */
    snprintf(s.scan_entries[0].ip, sizeof(s.scan_entries[0].ip), "10.0.0.99");
    s.scan_entries[0].port_count = 3;
    s.scan_entries[0].ports[0]   = 22;
    s.scan_count = 1;

    /* packet */
    s.packets[0].ts_sec = 1700000000;
    snprintf(s.packets[0].src, sizeof(s.packets[0].src), "10.0.0.5");
    snprintf(s.packets[0].dst, sizeof(s.packets[0].dst), "8.8.8.8");
    s.pkt_count = 1; s.pkt_head = 1; s.pkt_total = 1;  /* mirror the capture write path */

    /* process — driven by procs_aggregate over s->conns. Seed one
     * conn with a non-zero pid so the aggregator produces a row. */
    snprintf(s.conns[0].local_addr,  sizeof(s.conns[0].local_addr),  "10.0.0.5");
    snprintf(s.conns[0].remote_addr, sizeof(s.conns[0].remote_addr), "1.1.1.1");
    s.conns[0].local_port  = 50000;
    s.conns[0].remote_port = 443;
    s.conns[0].proto       = PROTO_TCP;
    s.conns[0].pid         = 1234;
    snprintf(s.conns[0].proc, sizeof(s.conns[0].proc), "firefox");
    s.conn_count = 1;

    jsonl_emit_state_snapshots(&s);
    jsonl_close();

    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    /* Every record type must appear at least once. */
    ASSERT(contains(body, "\"type\":\"iface\""));
    ASSERT(contains(body, "\"name\":\"eth0\""));
    ASSERT(contains(body, "\"type\":\"arp\""));
    ASSERT(contains(body, "\"iface\":\"eth0\""));
    ASSERT(contains(body, "\"type\":\"dhcp_lease\""));
    ASSERT(contains(body, "\"hostname\":\"laptop\""));
    ASSERT(contains(body, "\"type\":\"wifi_ap\""));
    ASSERT(contains(body, "\"ssid\":\"Home\""));
    ASSERT(contains(body, "\"type\":\"wifi_sta\""));
    ASSERT(contains(body, "\"type\":\"top_host\""));
    ASSERT(contains(body, "\"hostname\":\"one.one.one.one\""));
    ASSERT(contains(body, "\"type\":\"device\""));
    ASSERT(contains(body, "\"vendor\":\"Apple\""));
    ASSERT(contains(body, "\"type\":\"beacon\""));
    ASSERT(contains(body, "\"ssid\":\"Cafe\""));
    ASSERT(contains(body, "\"type\":\"deauth\""));
    ASSERT(contains(body, "\"flood\":1"));
    ASSERT(contains(body, "\"reason_valid\":0"));
    ASSERT(contains(body, "\"protected\":1"));
    ASSERT(contains(body, "\"type\":\"probe_client\""));
    ASSERT(contains(body, "\"burst_frames\":0"));
    ASSERT(contains(body, "\"type\":\"pnl_client\""));
    ASSERT(contains(body, "\"ssids\":[\"MyNet\"]"));
    ASSERT(contains(body, "\"type\":\"seqnum_client\""));
    ASSERT(contains(body, "\"hist\":[291]"));   /* 0x123 == 291 */
    ASSERT(contains(body, "\"type\":\"seqnum_correlation\""));
    ASSERT(contains(body, "\"gap\":3"));
    ASSERT(contains(body, "\"type\":\"channel_summary\""));
    ASSERT(contains(body, "\"channel\":36"));
    ASSERT(contains(body, "\"band\":\"5 GHz\""));
    ASSERT(contains(body, "\"type\":\"assoc\""));
    ASSERT(contains(body, "\"ssid\":\"Office\""));
    ASSERT(contains(body, "\"type\":\"eapol\""));
    ASSERT(contains(body, "\"has_pmkid\":1"));
    ASSERT(contains(body, "\"type\":\"mdns_service\""));
    ASSERT(contains(body, "\"service\":\"_ipp._tcp\""));
    ASSERT(contains(body, "\"type\":\"nbns_name\""));
    ASSERT(contains(body, "\"name\":\"DESKTOP\""));
    ASSERT(contains(body, "\"type\":\"ssdp_device\""));
    ASSERT(contains(body, "\"usn\":\"uuid:xyz\""));
    ASSERT(contains(body, "\"type\":\"scan_entry\""));
    ASSERT(contains(body, "\"ports\":[22"));
    ASSERT(contains(body, "\"type\":\"packet\""));
    ASSERT(contains(body, "\"src\":\"10.0.0.5\""));
    ASSERT(contains(body, "\"type\":\"process\""));
    ASSERT(contains(body, "\"proc\":\"firefox\""));
    ASSERT(contains(body, "\"pid\":1234"));
}

/* Empty state → no snapshot records emitted (every table count = 0). */
static void test_emit_state_snapshots_empty_writes_nothing(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    jsonl_emit_state_snapshots(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    /* Sanity: no record types from the umbrella appear. */
    ASSERT(!contains(body, "\"type\":\"iface\""));
    ASSERT(!contains(body, "\"type\":\"beacon\""));
    ASSERT(!contains(body, "\"type\":\"device\""));
}

/* ── sensor_health record — issue #91 slice 3 ──────────────
 *
 * The additive record that carries what slices 1 and 2 collect. A
 * singleton, not a per-entity snapshot: a sensor with empty tables is
 * exactly the case a consumer cannot currently read, so the record has
 * to exist when nothing else does. */

static void seed_health(sloth_state_t *s) {
    memset(s, 0, sizeof(*s));
    snprintf(s->pkt_iface,   sizeof(s->pkt_iface),   "any");
    snprintf(s->probe_iface, sizeof(s->probe_iface), "alfa0");
    s->cap_health.open = 1; s->cap_health.running = 1;
    s->cap_health.exit_reason = CAPTURE_EXIT_NONE;
    s->mon_health.open = 1; s->mon_health.running = 1;
    s->mon_health.exit_reason = CAPTURE_EXIT_NONE;
}

static void test_emit_sensor_health_on_empty_state(void) {
    /* The "healthy with no detections vs. not observing" case: nothing
     * in any table, and the stream must still say what the sensor is
     * doing. */
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"type\":\"sensor_health\""));
    ASSERT(contains(body, "\"capture_open\":0"));
    ASSERT(contains(body, "\"monitor_open\":0"));
    ASSERT(contains(body, "\"capture_exit\":\"none\""));
}

/* What the IP stream is, for a consumer telling IP heard off the air
 * from the host's own (slothweb's capture scope): its link type while
 * open, -1 while not, and --monitor-only. Raw facts. Discrete and set
 * at open, so a second identical tick writes nothing. Seen to fail with
 * the open test dropped (the closed capture reported its stale DLT) and
 * with cap_linktype left out of the signature (the radiotap reopen
 * wrote no line). */
static void test_emit_sensor_health_reports_the_ip_stream_link_type(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.pkt_linktype = 1;
    jsonl_emit_sensor_health(&s);
    jsonl_emit_sensor_health(&s);                 /* unchanged: suppressed */
    s.pkt_linktype = 127;                          /* reopened on a radio: */
    jsonl_emit_sensor_health(&s);                 /* the DLT alone is news */
    s.monitor_only = 1;
    jsonl_emit_sensor_health(&s);
    s.cap_health.open = 0;
    s.cap_health.running = 0;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    /* Four records of ~3.3 KB: past slurp()'s 16 KiB window, so the
     * file's own lines are counted and the whole of it read. */
    ASSERT_EQ(count_file_lines(tmp_path), 4);
    size_t n;
    const char *body = slurp_big(tmp_path, &n);
    ASSERT(contains(body, "\"capture_iface\":\"any\",\"capture_linktype\":1,"
                          "\"monitor_only\":0,"));
    ASSERT(contains(body, "\"capture_linktype\":127,\"monitor_only\":0,"));
    ASSERT(contains(body, "\"capture_linktype\":127,\"monitor_only\":1,"));
    ASSERT(contains(body, "\"capture_linktype\":-1,\"monitor_only\":1,"));
}

static void test_emit_sensor_health_reports_pcap_dir_headroom(void) {
    /* #96. With no --pcap-dir configured both fields must be -1, which
       is "not measured" and not "zero left" — reporting 0 free would
       read as a full filesystem on every sensor that exports no pcaps
       at all, which is most of them. */
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_pcap_set_dir(NULL);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"pcap_dir_free_mb\":-1"));
    ASSERT(contains(body, "\"pcap_dir_free_inodes\":-1"));
}

static void test_emit_sensor_health_measures_a_configured_pcap_dir(void) {
    /* With a directory configured the figures become real. Asserted as
       "present and not -1" rather than against a number, because the
       number belongs to whatever host runs the suite — pinning it would
       make this pass or fail by accident. */
    char dir[TEST_TMP_MAX];
    test_tmp_path(dir, sizeof(dir), "sloth_cap_XXXXXX");
    ASSERT(mkdtemp(dir) != NULL);
    ASSERT_EQ(alert_pcap_set_dir(dir), 0);
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"pcap_dir_free_mb\":"));
    ASSERT(!contains(body, "\"pcap_dir_free_mb\":-1"));
    /* The inode figure is -1 on a filesystem with no fixed inode table,
       so it is checked for presence only — asserting it is non-negative
       would fail on btrfs for a correct build. */
    ASSERT(contains(body, "\"pcap_dir_free_inodes\":"));
    alert_pcap_set_dir(NULL);
    ASSERT_EQ(rmdir(dir), 0);
}

/* #166: the --pcap-dir age sweep's counters. Present only with a
 * --pcap-dir, so a run without one writes exactly what it wrote before
 * (the replay golden has none). */
static time_t sweep_fixed_wall(void) { return 1800000000; }

static void test_emit_sensor_health_omits_sweep_without_pcap_dir(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    alert_pcap_set_dir(NULL);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"pcap_dir_free_mb\":-1"));   /* the record ran */
    ASSERT(!contains(body, "\"pcap_retain_days\""));
    ASSERT(!contains(body, "\"pcap_swept\""));
    ASSERT(!contains(body, "\"pcap_sweep_errors\""));
}

/* A sweep clearing a backlog moves its count on every step. The record
 * says so on the first removal (a band crossing) and not again while
 * the count stays in its decade. */
static void test_sensor_health_sweep_count_does_not_churn(void) {
    sloth_clock_test_set(NULL, sweep_fixed_wall);
    char dir[TEST_TMP_MAX];
    test_tmp_path(dir, sizeof(dir), "sloth_swh_XXXXXX");
    ASSERT(mkdtemp(dir) != NULL);
    ASSERT_EQ(alert_pcap_set_dir(dir), 0);
    for (int i = 0; i < 5; i++) {
        char p[128];
        snprintf(p, sizeof(p), "%s/alert_20261001_00000%d_X.pcap", dir, i);
        int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0600);
        ASSERT(fd >= 0);
        if (fd >= 0) close(fd);
        struct timespec ts[2];
        ts[0].tv_sec = ts[1].tv_sec = sweep_fixed_wall() - 30 * 86400;
        ts[0].tv_nsec = ts[1].tv_nsec = 0;
        ASSERT_EQ(utimensat(AT_FDCWD, p, ts, 0), 0);
    }
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    jsonl_emit_sensor_health(&s);                 /* line 1 */
    unsigned long long last = 0;
    for (int i = 0; i < 100 && alert_pcap_swept() < 5; i++) {
        alert_pcap_sweep_step(1);                 /* one entry per step */
        if (alert_pcap_swept() != last) {
            last = alert_pcap_swept();
            jsonl_emit_sensor_health(&s);         /* 0 -> 1 only is news */
        }
    }
    jsonl_close();
    ASSERT_EQ((long long)alert_pcap_swept(), 5);
    ASSERT_EQ(count_file_lines(tmp_path), 2);
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (body) {
        ASSERT(contains(body, "\"pcap_retain_days\":14"));
        ASSERT(contains(body, "\"pcap_swept\":0"));
        ASSERT(contains(body, "\"pcap_sweep_errors\":0"));
        ASSERT_EQ(count_occ(body, "\"pcap_swept\":"), 2);
    }
    alert_pcap_set_dir(NULL);
    rmdir(dir);
    sloth_clock_test_set(NULL, NULL);
}

static void test_emit_sensor_health_channel_fields(void) {
    /* Slice 1's requested-vs-confirmed pair reaching a consumer: the
     * record must carry the CONFIRMED (old) channel and a failure count,
     * which is the issue's stated regression criterion. */
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested       = 11;
    s.chan_confirmed       = 6;
    s.chan_retune_failures = 4;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"monitor_iface\":\"alfa0\""));
    ASSERT(contains(body, "\"chan_requested\":11"));
    ASSERT(contains(body, "\"chan_confirmed\":6"));
    ASSERT(contains(body, "\"chan_retune_failures\":4"));
    ASSERT(contains(body, "\"chan_confirmed_ok\":0"));
}

static void test_emit_sensor_health_confirmed_channel_is_ok(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested = 11;
    s.chan_confirmed = 11;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"chan_confirmed_ok\":1"));
}

/* #91 close-out: the reason travels with the count. */
static time_t retune_fixed_wall(void) { return 1700000000; }

static void test_emit_sensor_health_retune_reason(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested         = 11;
    s.chan_confirmed         = 6;
    s.chan_retune_failures   = 2;
    s.chan_retune_last_errno = EBUSY;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    char want[64];
    snprintf(want, sizeof(want), "\"chan_retune_last_errno\":%d", EBUSY);
    ASSERT(contains(body, want));
    ASSERT(contains(body, "\"chan_retune_reason\":\"EBUSY\""));
    sloth_clock_test_set(NULL, NULL);
}

static void test_emit_sensor_health_retune_reason_none(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"chan_retune_last_errno\":0"));
    ASSERT(contains(body, "\"chan_retune_reason\":\"none\""));
    sloth_clock_test_set(NULL, NULL);
}

/* A radio refusing every retune fails once per retry. The count climbs
 * on every one of them; the record must not. */
static void test_sensor_health_persistent_retune_failure_does_not_churn(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested         = 1;
    s.chan_confirmed         = 0;
    s.chan_retune_last_errno = EPERM;
    for (int i = 1; i <= 20; i++) {
        s.chan_retune_failures = i;
        s.chan_requested = (i % 2) ? 1 : 6;   /* the rotation moves on too */
        jsonl_emit_sensor_health(&s);
    }
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    /* One line: the first failure. Neither the climbing count nor the
     * rotation's moving request is news while the cause is unchanged. */
    ASSERT_EQ(count_file_lines(tmp_path), 1);
    sloth_clock_test_set(NULL, NULL);
}

/* Healthy hopping moves the requested and confirmed channel every
 * dwell - every poll at the default 250 ms. That is the hopper working,
 * not a transition. */
static void test_sensor_health_healthy_hopping_does_not_re_emit(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    static const int rot[] = { 1, 6, 11 };
    for (int i = 0; i < 30; i++) {
        s.chan_requested = rot[i % 3];
        s.chan_confirmed = rot[i % 3];
        jsonl_emit_sensor_health(&s);
    }
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_file_lines(tmp_path), 1);
    sloth_clock_test_set(NULL, NULL);
}

static void test_sensor_health_retune_count_alone_does_not_re_emit(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested         = 1;
    s.chan_confirmed         = 0;
    s.chan_retune_last_errno = EPERM;
    for (int i = 1; i <= 20; i++) {
        s.chan_retune_failures = i;
        jsonl_emit_sensor_health(&s);
    }
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_file_lines(tmp_path), 1);
    sloth_clock_test_set(NULL, NULL);
}

static void test_sensor_health_first_failure_and_new_reason_re_emit(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested = 1; s.chan_confirmed = 1;
    jsonl_emit_sensor_health(&s);                 /* healthy */
    s.chan_retune_failures   = 1;                 /* first failure, but the */
    s.chan_retune_last_errno = EBUSY;             /* radio already recovered */
    jsonl_emit_sensor_health(&s);
    s.chan_retune_failures   = 2;
    s.chan_retune_last_errno = EINVAL;            /* a different cause */
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_file_lines(tmp_path), 3);
    ASSERT(contains(body, "\"chan_retune_reason\":\"EINVAL\""));
    sloth_clock_test_set(NULL, NULL);
}

/* #91 review: the persistent case the pure-state tests above miss. A
 * --hop list holding one channel the regdomain or driver will not take
 * (EINVAL) is normal, and each rotation then goes ack, refusal, ack -
 * so requested/confirmed agreement flips twice a rotation. Signing over
 * that bit emitted 97 lines in 60 s here. Driven through the real
 * hopper and the fake platform rather than hand-set fields, because the
 * flip only exists in the interleaving chanhop_service() produces. */
static time_t g_hop_wall;
static time_t hop_wall(void) { return g_hop_wall; }

static void test_sensor_health_one_refused_hop_channel_does_not_churn(void) {
    g_hop_wall = 1700000000;
    sloth_clock_test_set(NULL, hop_wall);
    open_fresh();
    fake_net_reset();
    sloth_state_t s; seed_health(&s);
    chanhop_t h;
    static const int chans[] = { 1, 6, 11 };
    ASSERT_EQ(chanhop_init(&h, chans, 3), 3);
    g_fake_net.refuse_freq_mhz = 2462;           /* channel 11 */
    g_fake_net.refuse_rc       = -EINVAL;
    int flips = 0, last_ok = -1;
    /* 60 s at the default 250 ms poll; the wall clock follows so the
     * run is real time, but stays inside one 300 s heartbeat. */
    for (uint64_t t = 0; t < 60000; t += 250) {
        g_hop_wall = 1700000000 + (time_t)(t / 1000);
        chanhop_service(&h, &s, t, 2);
        int ok = s.chan_requested == s.chan_confirmed;
        if (last_ok >= 0 && ok != last_ok) flips++;
        last_ok = ok;
        jsonl_emit_sensor_health(&s);
    }
    jsonl_close();
    /* The scenario really is the churning one: many refusals, and the
     * agreement bit flipping on every one of them. */
    ASSERT(s.chan_retune_failures >= 40);
    ASSERT(flips >= 80);
    ASSERT_EQ(s.chan_retune_last_errno, EINVAL);
    ASSERT_EQ((long long)s.chan_refused_mask, 1LL << 2);
    /* Two lines: the first acknowledgement, and the first refusal of
     * channel 11 (new slot, new reason). Every later refusal of the
     * same channel for the same reason is not news. */
    ASSERT_EQ(count_file_lines(tmp_path), 2);
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"chan_retune_reason\":\"EINVAL\""));
    ASSERT(contains(body, "\"chan_confirmed_ok\":"));
    fake_net_reset();
    sloth_clock_test_set(NULL, NULL);
}

/* #91 second review: two persistent refusals with DIFFERENT reasons -
 * EINVAL from the regdomain on channel 11, EBUSY from the driver on
 * every other channel - alternate the last errno twice a rotation.
 * Signing over the last errno emitted 161 lines in 60 s here; the
 * signature now carries the set of reasons ever seen, so the run
 * reports each reason once. */
static void test_sensor_health_two_refusal_reasons_do_not_churn(void) {
    g_hop_wall = 1700000000;
    sloth_clock_test_set(NULL, hop_wall);
    open_fresh();
    fake_net_reset();
    sloth_state_t s; seed_health(&s);
    chanhop_t h;
    static const int chans[] = { 1, 6, 11 };
    ASSERT_EQ(chanhop_init(&h, chans, 3), 3);
    g_fake_net.set_channel_rc  = -EBUSY;
    g_fake_net.refuse_freq_mhz = 2462;           /* channel 11 */
    g_fake_net.refuse_rc       = -EINVAL;
    int errno_flips = 0, last_errno = 0;
    for (uint64_t t = 0; t < 60000; t += 250) {
        g_hop_wall = 1700000000 + (time_t)(t / 1000);
        chanhop_service(&h, &s, t, 2);
        if (last_errno && s.chan_retune_last_errno != last_errno) errno_flips++;
        last_errno = s.chan_retune_last_errno;
        jsonl_emit_sensor_health(&s);
    }
    jsonl_close();
    /* The scenario really is the alternating one. */
    ASSERT(s.chan_retune_failures >= 40);
    ASSERT(errno_flips >= 20);
    ASSERT_EQ((long long)s.chan_retune_reason_mask,
              (long long)((1u << chanhop_retune_reason_bit(EBUSY)) |
                          (1u << chanhop_retune_reason_bit(EINVAL))));
    /* One line per new fact: the first refusal (EBUSY, slot 0), the
     * second slot refusing, the third slot refusing with the new reason
     * EINVAL - at most the three slots, never one per rotation. */
    ASSERT(count_file_lines(tmp_path) <= 4);
    fake_net_reset();
    sloth_clock_test_set(NULL, NULL);
}

/* The other side of the bound: a SECOND channel starting to refuse is
 * news even when the reason is the same, and the line goes out at once. */
static void test_sensor_health_new_refusing_channel_re_emits(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested = 1; s.chan_confirmed = 1;
    s.chan_retune_failures = 1; s.chan_retune_last_errno = EINVAL;
    s.chan_refused_mask = 1u << 2;
    jsonl_emit_sensor_health(&s);
    s.chan_retune_failures = 2;
    jsonl_emit_sensor_health(&s);                 /* same slot: quiet */
    s.chan_refused_mask |= 1u << 1;
    s.chan_retune_failures = 3;
    jsonl_emit_sensor_health(&s);                 /* new slot: news */
    jsonl_close();
    ASSERT_EQ(count_file_lines(tmp_path), 2);
    sloth_clock_test_set(NULL, NULL);
}

/* A radio that has refused everything since start (EBUSY: something
 * else holds it) and then gets its first acknowledgement is news - the
 * difference between "never got anywhere" and "is hopping" - even
 * though the failure flag, reason and refused slots did not move. */
static void test_sensor_health_first_ever_ack_re_emits(void) {
    sloth_clock_test_set(NULL, retune_fixed_wall);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.chan_requested = 1; s.chan_confirmed = 0;
    s.chan_retune_failures = 3; s.chan_retune_last_errno = EBUSY;
    s.chan_refused_mask = 1u << 0;
    jsonl_emit_sensor_health(&s);
    s.chan_requested = 6; s.chan_confirmed = 6;   /* first ack */
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    ASSERT_EQ(count_file_lines(tmp_path), 2);
    sloth_clock_test_set(NULL, NULL);
}

/* #91: channel 37 is a valid number in both 5 GHz and 6 GHz, so a
 * consumer reading only `channel` cannot tell which band the row is
 * about. `band` is additive and must agree with the [m] Channel view's
 * own ap_band_label() call, which is what makes this worth exporting
 * rather than leaving the TUI as the only correct reader. */
static void test_emit_channel_summary_band_distinguishes_6ghz_collision(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.channels[0].channel        = 37;
    s.channels[0].channel_source = CH_SRC_HE_6GHZ;
    s.channel_count = 1;
    jsonl_emit_channels(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"channel\":37"));
    ASSERT(contains(body, "\"band\":\"6 GHz\""));
}

static void test_emit_channel_summary_same_number_without_source_is_5ghz(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.channels[0].channel        = 37;
    s.channels[0].channel_source = CH_SRC_DS_PARAM;
    s.channel_count = 1;
    jsonl_emit_channels(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"channel\":37"));
    ASSERT(contains(body, "\"band\":\"5 GHz\""));
}

static void test_emit_sensor_health_worker_exit_and_drops(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.mon_health.running     = 0;
    s.mon_health.exit_reason = CAPTURE_EXIT_IFACE_GONE;
    snprintf(s.mon_health.exit_detail, sizeof(s.mon_health.exit_detail),
             "The interface went down");
    s.cap_health.stats_valid = 1;
    s.cap_health.ps_recv  = 100000; s.cap_health.d_recv  = 900;
    s.cap_health.ps_drop  = 42;     s.cap_health.d_drop  = 7;
    s.cap_health.ps_ifdrop = 3;     s.cap_health.d_ifdrop = 1;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"monitor_running\":0"));
    ASSERT(contains(body, "\"monitor_exit\":\"iface_gone\""));
    ASSERT(contains(body, "\"monitor_exit_detail\":\"The interface went down\""));
    ASSERT(contains(body, "\"capture_recv\":100000"));
    ASSERT(contains(body, "\"capture_drop\":42"));
    ASSERT(contains(body, "\"capture_ifdrop\":3"));
    ASSERT(contains(body, "\"capture_recv_delta\":900"));
    ASSERT(contains(body, "\"capture_drop_delta\":7"));
    ASSERT(contains(body, "\"capture_ifdrop_delta\":1"));
}

static void test_emit_sensor_health_eviction_tally(void) {
    open_fresh();
    sh_evict_reset();
    sh_evict_note(SH_EVICT_ALERT);
    sh_evict_note(SH_EVICT_PNL_SSID);
    sh_evict_note(SH_EVICT_PNL_SSID);
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"evictions\":3"));
    ASSERT(contains(body, "\"evict_alert\":1"));
    ASSERT(contains(body, "\"evict_pnl_ssid\":2"));
    ASSERT(contains(body, "\"evict_device\":0"));
    /* #91 wave 6: the beacon/seqnum/assoc kinds ride the same loop. */
    ASSERT(contains(body, "\"evict_beacon_ap\":0"));
    ASSERT(contains(body, "\"evict_seqnum_client\":0"));
    ASSERT(contains(body, "\"evict_assoc_pair\":0"));
    ASSERT(contains(body, "\"evict_assoc_req\":0"));
    ASSERT(contains(body, "\"evict_wps_session\":0"));
    /* #91 wave 7: hop activity rides the same record. Zeroes here mean
       --hop is off, which is a fact the consumer needs stated. */
    ASSERT(contains(body, "\"hop_channels\":0"));
    ASSERT(contains(body, "\"hop_visits\":0"));
    ASSERT(contains(body, "\"hop_silent_channels\":0"));
    ASSERT(contains(body, "\"hop_dwell_planned_ms\":0"));
    ASSERT(contains(body, "\"hop_dwells_completed\":0"));
    /* #91: the six flow rings ride the same loop, so the breakout is
       complete and `evictions` stays its exact sum. */
    ASSERT(contains(body, "\"evict_probe_client\":0"));
    ASSERT(contains(body, "\"evict_dns_log\":0"));
    ASSERT(contains(body, "\"evict_tls_log\":0"));
    ASSERT(contains(body, "\"evict_quic_log\":0"));
    ASSERT(contains(body, "\"evict_http_log\":0"));
    ASSERT(contains(body, "\"evict_ntp_log\":0"));
    ASSERT(contains(body, "\"evict_icmp_log\":0"));
    /* #91 2026-10-13: the per-channel RF-quality table and the #71
       request/response pairing table ride the same loop. Appended after
       the flow rings, so no earlier field moved. */
    ASSERT(contains(body, "\"evict_rf_channel\":0"));
    ASSERT(contains(body, "\"evict_http_flow\":0"));
    sh_evict_reset();
}

/* #91: `evictions` is published as the sum of the per-table breakout,
 * so the flow rings have to be inside it — that part of the contract is
 * additive and must not quietly become a subset. */
static void test_emit_sensor_health_total_includes_flow_rings(void) {
    open_fresh();
    sh_evict_reset();
    sh_evict_note(SH_EVICT_ALERT);
    for (int i = 0; i < 6; i++) sh_evict_note(SH_EVICT_TLS_LOG);
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"evictions\":7"));
    ASSERT(contains(body, "\"evict_tls_log\":6"));
    ASSERT(contains(body, "\"evict_alert\":1"));
    sh_evict_reset();
}

/* …but the change-only signature must NOT move with them. A flow ring
 * rolls over continuously on a busy segment, so signing over it would
 * emit this record every tick forever and bury the transitions it
 * exists to surface — the same reason `ps_recv` and `stale_secs` are
 * kept out of that signature. One ring eviction after an identical
 * record must therefore be suppressed; one table eviction must not. */
static void test_sensor_health_flow_ring_churn_does_not_re_emit(void) {
    open_fresh();
    sh_evict_reset();
    sloth_state_t s; seed_health(&s);

    jsonl_emit_sensor_health(&s);          /* first record: always news */
    for (int i = 0; i < 2000; i++) sh_evict_note(SH_EVICT_DNS_LOG);
    jsonl_emit_sensor_health(&s);          /* ring churn only: suppressed */
    jsonl_close();
    char *churn = slurp(tmp_path);
    ASSERT(churn != NULL);
    if (churn) ASSERT_EQ(count_lines(churn), 1);

    open_fresh();
    sh_evict_reset();
    jsonl_emit_sensor_health(&s);
    sh_evict_note(SH_EVICT_DEVICE);        /* a real lost observation */
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *loss = slurp(tmp_path);
    ASSERT(loss != NULL);
    if (loss) ASSERT_EQ(count_lines(loss), 2);
    sh_evict_reset();
}

/* #126: the parse-fault tally reaches the record — a total plus one
 * `parse_fault_<name>` per kind, appended after `socket_clients` so no
 * earlier field moved, and `evictions` untouched by it. */
static void test_emit_sensor_health_parse_faults(void) {
    open_fresh();
    sh_evict_reset();
    sh_parse_fault_reset();
    sh_parse_fault_note(SH_PF_IE_OVERRUN);
    sh_parse_fault_note(SH_PF_IE_OVERRUN);
    sh_parse_fault_note(SH_PF_RADIOTAP_BAD);
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"parse_faults\":3"));
    ASSERT(contains(body, "\"parse_fault_ie_overrun\":2"));
    ASSERT(contains(body, "\"parse_fault_radiotap_bad\":1"));
    ASSERT(contains(body, "\"parse_fault_dot11_runt\":0"));
    ASSERT(contains(body, "\"parse_fault_tls_malformed\":0"));
    ASSERT(contains(body, "\"evictions\":0"));
    /* Every kind is emitted, measured or not — an absent field reads
       as a schema mismatch, a 0 is documented as "not measured" for
       the reserved kinds. */
    for (int k = 0; k < SH_PF_KIND_COUNT; k++) {
        char key[64];
        snprintf(key, sizeof(key), "\"parse_fault_%s\":",
                 sh_parse_fault_name((sh_parse_fault_t)k));
        ASSERT(contains(body, key));
    }
    /* Appended: after the last field that existed before #126, in enum
       order, and the record still closes after them. */
    const char *sock = strstr(body, "\"socket_clients\":");
    const char *pf   = strstr(body, "\"parse_faults\":");
    const char *first = strstr(body, "\"parse_fault_radiotap_bad\":");
    const char *last  = strstr(body, "\"parse_fault_tls_malformed\":");
    ASSERT(sock && pf && first && last);
    if (sock && pf && first && last) {
        ASSERT(sock < pf);
        ASSERT(pf < first);
        ASSERT(first < last);
    }
    sh_parse_fault_reset();
}

/* #142: the loaded parser libraries ride every sensor_health line, as
 * one `libs` string, appended after the last #126 field so nothing
 * earlier moved. The value is compared against libver_format() rather
 * than a literal: which libpcap and sqlite this host loads is host
 * state, and the test must not depend on it. */
static void test_emit_sensor_health_carries_loaded_libs(void) {
    open_fresh();
    sh_evict_reset();
    sh_parse_fault_reset();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    char want[256], lbuf[192];
    libver_format(lbuf, sizeof(lbuf));
    snprintf(want, sizeof(want), "\"libs\":\"%s\"", lbuf);
    ASSERT(contains(body, want));
    ASSERT(contains(body, "\"libs\":\"pcap: "));
    ASSERT(contains(body, "; sqlite: "));
    const char *last = strstr(body, "\"parse_fault_tls_malformed\":");
    const char *libs = strstr(body, "\"libs\":");
    ASSERT(last && libs);
    if (last && libs) ASSERT(last < libs);
    /* libs was the last field until #144 slice 2 appended the
     * Bluetooth block after it; the value still ends at its closing
     * quote, and the appended block starts right there. */
    const char *close = libs ? strstr(libs, "\",\"btmon_iface\":") : NULL;
    ASSERT(close != NULL);
    /* The record's last field is now the Bluetooth block's last one. */
    const char *tail = strstr(body, "\"ble_index_records\":");
    ASSERT(tail != NULL);
    /* One line: the record closes, after the members that stay last
     * (the intel_pack object's own '}' is not the record's). */
    const char *end = tail ? strchr(tail, '\n') : NULL;
    ASSERT(end != NULL);
    if (end) ASSERT_EQ(end[-1], '}');
}

/* #185 item 3 / ADR 0007: the record stream's own contract version,
 * `jsonl_version`, on every sensor_health line. Compared against the
 * macro rather than a literal — a literal here would have to be edited
 * on every bump, and the thing worth pinning is that the emitter reports
 * the macro the build was compiled with, not what some test remembers.
 * The macro's own shape is pinned separately below.
 *
 * Appended LAST, after the blocks that are present only under a flag, so
 * every earlier field keeps its name and position. That is checked in
 * both shapes: the minimal record, and one carrying the --adsb and
 * --aprs blocks, which are the fields it now has to follow.
 *
 * Not in the change-only signature, for `libs`' reason: it is a
 * compile-time constant, so it could never be the change worth a line.
 * That is deliberately NOT asserted — no input can move a constant, so
 * a "does not churn" test would pass whatever the signature contained,
 * which is the kind of green agents/AGENTS.md says to refuse. */
static void test_emit_sensor_health_reports_the_jsonl_contract_version(void) {
    open_fresh();
    sh_evict_reset();
    sh_parse_fault_reset();
    sloth_state_t s; seed_health(&s);
    char want[64], tail[80];
    snprintf(want, sizeof(want), "\"jsonl_version\":\"%s\"", SLOTH_JSONL_VERSION);
    /* The `}` follows the value's closing quote with nothing between,
     * and the line ends there: the field is last, not merely present. */
    snprintf(tail, sizeof(tail), "%s}\n", want);

    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, want));
    ASSERT(contains(body, tail));
    /* JSONL 2.6.0 (#231): the intel-pack snapshot, a constant like the
     * version, ahead of the daemon / db_max_mb / jsonl_version tail. */
    {
        char ip[160];
        snprintf(ip, sizeof(ip),
                 "\"intel_pack\":{\"version\":\"%s\",\"hash\":\"%s\"},\"daemon\":\"wifi\"",
                 intel_pack_version(), intel_pack_hash());
        ASSERT(contains(body, ip));
    }

    /* Same with the optional trailing block present: the receiver's,
     * the one flag-gated block this daemon still writes. Until JSONL
     * 2.0.0 this half configured the ADS-B and APRS decoders; their
     * blocks are sloth-rf's now, and configuring them here adds nothing
     * (tests/test_rf_jsonl.c holds that). */
    open_fresh();
    s.adsb.configured = 1;
    s.aprs.configured = 1;
    s.gps.configured = 1;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"gps_state\":"));
    ASSERT(!contains(body, "\"aprs_err\":"));
    ASSERT(!contains(body, "\"adsb_state\":"));
    ASSERT(contains(body, tail));
    const char *gps = strstr(body, "\"gps_state\":");
    const char *ver = strstr(body, "\"jsonl_version\":");
    ASSERT(gps && ver);
    if (gps && ver) ASSERT(gps < ver);
}

/* JSONL 1.7.0: --db's size ceiling, db.max_mb, on every sensor_health
 * line, before jsonl_version (which stays last): -1 with no database
 * open, else the knob, 0 for unlimited. slothweb draws it as the limit
 * on sloth.db's size. Seen red with the member written as db_max_mb()
 * unconditionally (0, "unlimited", with no database open), and with it
 * left out of `sig` (a moved ceiling wrote no line: the second emit
 * below came back empty). */
static void test_emit_sensor_health_reports_db_max_mb(void) {
    open_fresh();
    sh_evict_reset();
    sh_parse_fault_reset();
    sloth_state_t s; seed_health(&s);
    db_close();
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    char want[96];
    snprintf(want, sizeof(want), "\"db_max_mb\":-1,\"jsonl_version\":\"%s\"}\n",
             SLOTH_JSONL_VERSION);
    ASSERT(contains(body, want));
#ifdef WITH_SQLITE
    char dbp[TEST_TMP_MAX] = "";   /* test_tmp_tpl() fills an EMPTY buffer */
    int fd = mkstemp(test_tmp_tpl(dbp, sizeof(dbp), "sloth_jsonl_db_XXXXXX"));
    if (fd >= 0) close(fd);
    unlink(dbp);
    /* Say why when the open is refused: CI's plain test job refused it
     * on fe60b02e and printed nothing a reader could use, which is what
     * db_error() exists for (#209). The same shape as the jsonl_open()
     * print ec8a9d06 added in tests/test_twin_field.c. */
    int opened = db_open(dbp);
    if (opened != 1) fprintf(stderr, "    db_open(%s): %s\n", dbp,
                             db_error()[0] ? db_error() : "?");
    ASSERT_EQ(opened, 1);
    int was = db_max_mb();
    db_set_max_mb(1024);
    open_fresh();
    jsonl_emit_sensor_health(&s);
    /* A moved ceiling is a change worth a line. */
    db_set_max_mb(0);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (body) {
        ASSERT(contains(body, "\"db_max_mb\":1024,"));
        ASSERT(contains(body, "\"db_max_mb\":0,"));
    }
    db_set_max_mb(was);
    db_close();
    unlink(dbp);
#endif
}

/* The macro's form IS the bump rule, so it is pinned rather than
 * trusted: three numeric components and nothing after them, and MAJOR
 * 2. MINOR and PATCH are free to move — that is a slice's call under
 * agents/dark-factory.md §4.1 — while MAJOR is a non-additive break and
 * therefore a stop-and-ask (§4.3). This assertion is what that
 * stop-and-ask has to come through.
 *
 * It came through once: 1 -> 2 on 2026-11-15 (#216), with the owner's
 * sign-off recorded in ADR 0010, when the decoders' records left
 * sloth-wifi's stream for sloth-rf's. The next MAJOR needs its own. */
static void test_jsonl_contract_version_is_a_major_2_semver(void) {
    int maj = -1, min = -1, pat = -1;
    char rest[8] = "x";
    int n = sscanf(SLOTH_JSONL_VERSION, "%d.%d.%d%7s", &maj, &min, &pat, rest);
    ASSERT_EQ(n, 3);                 /* exactly three components, no tail */
    ASSERT_EQ(maj, 2);
    ASSERT_GE(min, 0);
    ASSERT_GE(pat, 0);
}

/* …and, like the flow rings, the tally must NOT move the change-only
 * signature. Under mdk4 mode m or a beacon flood it climbs on every
 * frame; signing over it would emit this record every tick forever
 * (AGENTS.md, "Change-only emission must bucket its continuous
 * values"). A burst of parse faults after an identical record is
 * suppressed; the same burst with a real table loss beside it is not,
 * which proves the second emit was reachable at all. */
static void test_sensor_health_parse_faults_do_not_re_emit(void) {
    open_fresh();
    sh_evict_reset();
    sh_parse_fault_reset();
    sloth_state_t s; seed_health(&s);

    jsonl_emit_sensor_health(&s);          /* first record: always news */
    for (int k = 0; k < SH_PF_KIND_COUNT; k++)
        for (int i = 0; i < 500; i++)
            sh_parse_fault_note((sh_parse_fault_t)k);
    jsonl_emit_sensor_health(&s);          /* parse faults only: suppressed */
    jsonl_close();
    char *quiet = slurp(tmp_path);
    ASSERT(quiet != NULL);
    if (quiet) ASSERT_EQ(count_lines(quiet), 1);

    open_fresh();
    sh_parse_fault_reset();
    jsonl_emit_sensor_health(&s);
    for (int i = 0; i < 500; i++) sh_parse_fault_note(SH_PF_IE_OVERRUN);
    sh_evict_note(SH_EVICT_DEVICE);        /* a real lost observation */
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *loss = slurp(tmp_path);
    ASSERT(loss != NULL);
    if (loss) {
        ASSERT_EQ(count_lines(loss), 2);
        /* The line that does go out carries the running count. */
        ASSERT(contains(loss, "\"parse_fault_ie_overrun\":500"));
    }
    sh_evict_reset();
    sh_parse_fault_reset();
}

/* #121: process memory rides the record — appended after the parse-fault
 * breakout so no earlier field moved, in a fixed order, and closing the
 * object. The issue's acceptance shape: present, and rss_kb > 0 on the
 * test binary (a sign, never a value — CI hosts differ). */
static const char *const k_mem_keys[] = {
    "\"rss_kb\":", "\"rss_hwm_kb\":", "\"sqlite_mem_kb\":",
    "\"sqlite_mem_hwm_kb\":", "\"malloc_kb\":", "\"fd_count\":",
    "\"resolver_calls\":",
};
#define N_MEM_KEYS ((int)(sizeof(k_mem_keys) / sizeof(k_mem_keys[0])))

static long long field_ll(const char *body, const char *key) {
    const char *p = strstr(body, key);
    if (!p) return -999;
    return strtoll(p + strlen(key), NULL, 10);
}

static void test_emit_sensor_health_memory_fields(void) {
    open_fresh();
    dns_resolver_stats_reset();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    const char *prev = strstr(body, "\"parse_fault_tls_malformed\":");
    ASSERT(prev != NULL);
    for (int i = 0; i < N_MEM_KEYS; i++) {
        const char *at = strstr(body, k_mem_keys[i]);
        if (!at) fprintf(stderr, "    sensor_health lacks %s\n", k_mem_keys[i]);
        ASSERT(at != NULL);
        if (at && prev) ASSERT(prev < at);
        if (at) prev = at;
    }
    /* The memory block is appended as a unit: the only field that may
     * follow resolver_calls is `libs` (#142, appended after #121), and
     * libs is followed only by the #144 Bluetooth block. Asserting "resolver_calls is
     * last" broke the moment a later slice appended its own field,
     * which is exactly what append-only is supposed to allow. */
    if (prev) {
        const char *libs = strstr(prev, "\"libs\":");
        ASSERT(libs != NULL);
        const char *comma = strchr(prev, ',');
        ASSERT(comma != NULL && libs != NULL && comma + 1 == libs);
        /* libs is a string (its value can itself contain commas), so
         * "last" means: the octet after its closing quote is '}'. */
        const char *q = libs ? libs + strlen("\"libs\":\"") : NULL;
        while (q && *q && *q != '"') q += (*q == '\\' && q[1]) ? 2 : 1;
        ASSERT(q != NULL && *q == '"');
        /* Followed by the #144 Bluetooth block, appended after it. */
        if (q && *q == '"')
            ASSERT(strncmp(q + 1, ",\"btmon_iface\":", 15) == 0);
    }
    ASSERT_GT(field_ll(body, "\"rss_kb\":"), 0LL);
    ASSERT_GE(field_ll(body, "\"rss_hwm_kb\":"), field_ll(body, "\"rss_kb\":"));
    ASSERT_GE(field_ll(body, "\"sqlite_mem_kb\":"), 0LL);
    ASSERT_GE(field_ll(body, "\"fd_count\":"), 1LL);    /* the -o file itself */
    ASSERT_EQ(field_ll(body, "\"resolver_calls\":"), 0LL);
}

/* …and NOT in the change-only signature. Every one of them moves on a
 * healthy sensor: signing over any would emit this record once a second
 * (AGENTS.md, "Change-only emission must bucket its continuous values").
 * Between two emits the test moves fd_count and sqlite_mem_kb by
 * sentinels it plants and checks that they did move — so the suppression
 * is not passing because nothing changed — then expects one line. The
 * same movement beside a real table loss gives two, which proves the
 * second emit was reachable. */
static void test_sensor_health_memory_does_not_re_emit(void) {
    open_fresh();
    sh_evict_reset();
    sloth_state_t s; seed_health(&s);

    sh_mem_t m0, m1;
    sh_mem_sample(&m0);
    jsonl_emit_sensor_health(&s);          /* first record: always news */
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    void *sq = sqlite3_malloc(4 << 20);
    char *heap = malloc(16u << 20);
    ASSERT(fd >= 0 && sq != NULL && heap != NULL);
    if (heap) memset(heap, 0x5a, 16u << 20);      /* move rss too */
    sh_mem_sample(&m1);
    ASSERT_NE(m1.fd_count, m0.fd_count);
    /* A sqlite that keeps no memory statistics (macOS's system library)
     * reports 0 before and after; fd_count and rss still moved. */
    if (sqlite3_memory_used() > 0)
        ASSERT_NE(m1.sqlite_mem_kb, m0.sqlite_mem_kb);
    jsonl_emit_sensor_health(&s);          /* memory moved only: suppressed */
    jsonl_close();
    char *quiet = slurp(tmp_path);
    ASSERT(quiet != NULL);
    if (quiet) ASSERT_EQ(count_lines(quiet), 1);

    open_fresh();
    jsonl_emit_sensor_health(&s);
    sh_evict_note(SH_EVICT_DEVICE);        /* a real lost observation */
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *loss = slurp(tmp_path);
    ASSERT(loss != NULL);
    if (loss) ASSERT_EQ(count_lines(loss), 2);

    free(heap);
    sqlite3_free(sq);
    if (fd >= 0) close(fd);
    sh_evict_reset();
}

/* #91 2026-10-13: the same split, asserted for the two kinds added on
 * that date. Classifying either as a flow ring would drop it out of
 * sh_evict_total_tables() and therefore out of the signature — it would
 * still appear in its `evict_*` field, but a consumer relying on the
 * change feed would never be told. That is the failure this asserts
 * against, and it is the half the field asserts above cannot see. */
static void test_sensor_health_new_table_kinds_move_the_signature(void) {
    const sh_evict_t kinds[] = { SH_EVICT_RF_CHANNEL, SH_EVICT_HTTP_FLOW };
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        open_fresh();
        sh_evict_reset();
        sloth_state_t s; seed_health(&s);
        jsonl_emit_sensor_health(&s);      /* first record: always news */
        sh_evict_note(kinds[i]);
        jsonl_emit_sensor_health(&s);
        jsonl_close();
        char *body = slurp(tmp_path);
        ASSERT(body != NULL);
        if (body) ASSERT_EQ(count_lines(body), 2);
    }
    sh_evict_reset();
}

/* ── storage-error visibility (#92) ─────────────────────────
 *
 * A write failure was already counted per sink (stderr, or a view
 * header for EAPOL) but never reached a machine-readable consumer —
 * a SOC piping the JSONL/socket stream had no way to know sloth
 * silently failed to write evidence to disk. sensor_health is already
 * the sensor's self-report, so the three sinks' existing counters ride
 * it rather than a new record type (additive, MISSION §4.3). */

/* eapol export failures reaching sensor_health are covered by
 * test_export_failure_reaches_sensor_health in test_eapol_log.c —
 * that file already has the machinery (drive_pmkid(), perm_setup())
 * to force a real failure through eapol_log.c's own export path
 * rather than through s->eapol_export_failures, which jsonl.c
 * deliberately does NOT read (see the comment in
 * jsonl_emit_sensor_health(): that field is a per-tick copy synced
 * later in the poll loop by eapol_snapshot(), so reading it here
 * would report last tick's count instead of this one's). */

static void test_emit_sensor_health_reports_pcap_export_failures(void) {
    char dir[TEST_TMP_MAX];
    test_tmp_path(dir, sizeof(dir), "sloth_sh_pcap_XXXXXX");
    char *d = mkdtemp(dir);
    ASSERT(d != NULL);
    if (!d) return;
    ASSERT_EQ(alert_pcap_set_dir(dir), 0);

    sloth_state_t ps; memset(&ps, 0, sizeof(ps));
    packet_info_t *p = &ps.packets[ps.pkt_head];
    snprintf(p->src, sizeof(p->src), "192.168.1.5");
    snprintf(p->dst, sizeof(p->dst), "203.0.113.7");
    p->src_port = 1; p->dst_port = 2;
    p->len = 64; p->raw_len = 32;
    ps.pkt_head = 1; ps.pkt_count = 1;

    alert_t a; memset(&a, 0, sizeof(a));
    snprintf(a.match_ip, sizeof(a.match_ip), "203.0.113.7");

    struct rlimit old, lim;
    getrlimit(RLIMIT_FSIZE, &old);
    lim = old; lim.rlim_cur = 8;
    void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);
    setrlimit(RLIMIT_FSIZE, &lim);
    int n = alert_pcap_dump(&ps, &a, NULL, 0);
    setrlimit(RLIMIT_FSIZE, &old);
    signal(SIGXFSZ, prev);
    ASSERT_EQ(n, -1);
    ASSERT_EQ(alert_pcap_failures(), 1);

    open_fresh();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"storage_pcap_failures\":1"));

    alert_pcap_set_dir(NULL);   /* reset the global counter (#87 idiom) */
    rmdir(dir);
}

static void test_emit_sensor_health_reports_jsonl_write_failures(void) {
    open_fresh();   /* fresh sink: jsonl's own failure counter resets to 0 */

    struct rlimit old, lim;
    getrlimit(RLIMIT_FSIZE, &old);
    lim = old; lim.rlim_cur = 4;
    void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);
    setrlimit(RLIMIT_FSIZE, &lim);
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    snprintf(e.src, sizeof(e.src), "1.2.3.4");
    snprintf(e.qname, sizeof(e.qname), "example.com");
    jsonl_emit_dns(&e);
    setrlimit(RLIMIT_FSIZE, &old);
    signal(SIGXFSZ, prev);
    ASSERT_EQ(jsonl_write_failures(), 1);

    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"storage_jsonl_failures\":1"));
}

/* ── capture scope on sensor_health (#85 slice 2) ─────────── */

static void test_emit_sensor_health_scope_unrequested(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"scope\":\"none\""));
    ASSERT(contains(body, "\"scope_not_enforced\":0"));
    ASSERT(contains(body, "\"scope_requested\":0"));
}

static void test_emit_sensor_health_scope_degraded(void) {
    /* A replugged --iface adapter: fail-closed drops its traffic, and
       this is the machine-readable half of never letting that be
       silent. */
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.scope_health.state      = CAPTURE_SCOPE_STATE_DEGRADED;
    s.scope_health.requested  = 2;
    s.scope_health.enforced   = 1;
    s.scope_health.generation = 1;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"scope\":\"degraded\""));
    ASSERT(contains(body, "\"scope_not_enforced\":1"));
    ASSERT(contains(body, "\"scope_requested\":2"));
    ASSERT(contains(body, "\"scope_enforced\":1"));
    ASSERT(contains(body, "\"scope_generation\":1"));
    /* Additive: the fields that were already there are still there. */
    ASSERT(contains(body, "\"storage_eapol_failures\":0"));
}

static void test_emit_sensor_health_scope_no_capture(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.scope_health.state     = CAPTURE_SCOPE_STATE_NO_CAPTURE;
    s.scope_health.requested = 1;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"scope\":\"no_capture\""));
    ASSERT(contains(body, "\"scope_not_enforced\":1"));
}

static void test_emit_sensor_health_scope_dropped(void) {
    /* scope_dropped (#85 wave 8) reads the capture module's own
       out-of-scope counter, not a sloth_state_t field — same shape as
       storage_pcap_failures/storage_jsonl_failures a few lines up. */
    capture_out_of_scope_dropped_reset();
    sloth_state_t rs; seed_health(&rs);
    rs.iface_allowed_count = 1;   /* restricted, so an unattributable
                                     frame below is an authorization
                                     drop, not an ordinary pass-through */
    ASSERT_EQ(capture_frame_in_scope(&rs, NULL, 0, NULL, 0, NULL), 0);
    ASSERT_EQ(capture_frame_in_scope(&rs, NULL, 0, NULL, 0, NULL), 0);
    open_fresh();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"scope_dropped\":2"));
    capture_out_of_scope_dropped_reset();
}

static void test_sensor_health_scope_failure_emits_immediately(void) {
    /* Enforced -> degraded is a transition, not heartbeat news. And a
       second pin failing moves generation even if a consumer could not
       tell from the state word alone. */
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.scope_health.state     = CAPTURE_SCOPE_STATE_ENFORCED;
    s.scope_health.requested = 2;
    s.scope_health.enforced  = 2;
    jsonl_emit_sensor_health(&s);
    jsonl_emit_sensor_health(&s);
    s.scope_health.state      = CAPTURE_SCOPE_STATE_DEGRADED;
    s.scope_health.enforced   = 1;
    s.scope_health.generation = 1;
    jsonl_emit_sensor_health(&s);
    s.scope_health.enforced   = 0;
    s.scope_health.generation = 2;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_lines(body), 3);
    ASSERT(contains(body, "\"scope\":\"enforced\""));
    ASSERT(contains(body, "\"scope_generation\":2"));
}

static void test_sensor_health_unchanged_is_suppressed(void) {
    /* One line per second forever would drown the stream. The record is
     * change-only on the same cache as the entity snapshots. */
    open_fresh();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_lines(body), 1);
}

/* The suppression test above cannot see a TIME-VARYING field, and that
 * blind spot let a real defect through on 2026-10-08.
 *
 * It emits three times from one unmodified struct, so every signature
 * field is byte-identical by construction. But #91's `stale_secs` is
 * recomputed from the wall clock on every poll, so in production it
 * ticks up each tick with no new frames. Putting the raw seconds in the
 * change-only signature therefore made this record emit once a second
 * forever — a firehose that buries the transitions the record exists to
 * surface — and the existing test stayed green throughout.
 *
 * So: advance the field the way a poll would, and assert suppression
 * still holds. This guards a class, not an instance. Any future field
 * sampled from a clock — an age, an uptime, a seconds-since — repeats
 * the mistake silently, and this is what notices. */
static void test_sensor_health_suppressed_while_only_age_advances(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.cap_health.stale_secs = 0;
    s.mon_health.stale_secs = 0;
    jsonl_emit_sensor_health(&s);

    /* Five ticks of real time with nothing else changing. A poll would
       raise stale_secs on each one. */
    for (int i = 1; i <= 5; i++) {
        s.cap_health.stale_secs = i;
        s.mon_health.stale_secs = i;
        jsonl_emit_sensor_health(&s);
    }
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    /* Still one line: a rising age is not news until it crosses. */
    ASSERT_EQ(count_lines(body), 1);
}

/* ...and the other direction, because suppression must not hide the
 * transition it is suppressing noise around: going stale IS news. */
static void test_sensor_health_emits_when_a_stream_goes_stale(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.cap_health.stale_secs = 0;
    s.mon_health.stale_secs = 0;
    jsonl_emit_sensor_health(&s);
    /* Past the staleness threshold: the bucketed state changes. */
    s.cap_health.stale_secs = 600;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_lines(body), 2);
}

static void test_sensor_health_degradation_emits_immediately(void) {
    /* Suppression must never hide a transition. A worker dying, a drop
     * counter moving, or a retune failing is the whole signal. */
    open_fresh();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_sensor_health(&s);
    s.mon_health.running     = 0;
    s.mon_health.exit_reason = CAPTURE_EXIT_ERROR;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_lines(body), 2);
    ASSERT(contains(body, "\"monitor_exit\":\"error\""));
}

static void test_sensor_health_traffic_alone_does_not_re_emit(void) {
    /* ps_recv climbs on every tick of a live sensor. Signing over it
     * would defeat the suppression entirely, so only faults and the
     * cumulative drop counters are in the signature. */
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.cap_health.stats_valid = 1;
    s.cap_health.ps_recv = 1000; s.cap_health.d_recv = 1000;
    jsonl_emit_sensor_health(&s);
    s.cap_health.ps_recv = 2000; s.cap_health.d_recv = 1000;
    jsonl_emit_sensor_health(&s);
    s.cap_health.ps_recv = 3000; s.cap_health.d_recv = 1000;
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_lines(body), 1);
}

static void test_sensor_health_new_drop_re_emits(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    s.cap_health.stats_valid = 1;
    s.cap_health.ps_recv = 1000;
    jsonl_emit_sensor_health(&s);
    s.cap_health.ps_recv = 2000;
    s.cap_health.ps_drop = 1;        /* first drop ever seen */
    jsonl_emit_sensor_health(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT_EQ(count_lines(body), 2);
}

static void test_sensor_health_null_state_is_safe(void) {
    open_fresh();
    jsonl_emit_sensor_health(NULL);
    jsonl_close();
    ASSERT(1);
}

static void test_state_snapshots_include_sensor_health(void) {
    open_fresh();
    sloth_state_t s; seed_health(&s);
    jsonl_emit_state_snapshots(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(contains(body, "\"type\":\"sensor_health\""));
}

/* ── packet once-only emission (issue #20 regression) ─────── */

static void push_pkt(sloth_state_t *s, const char *src) {
    /* Mirror the capture write path so the emitter sees a realistic ring. */
    packet_info_t p; memset(&p, 0, sizeof(p));
    p.ts_sec = 1700000000; p.proto = 6; p.len = 64;
    snprintf(p.src, sizeof(p.src), "%s", src);
    snprintf(p.dst, sizeof(p.dst), "8.8.8.8");
    s->packets[s->pkt_head] = p;
    s->pkt_head = (s->pkt_head + 1) % MAX_PACKETS;
    if (s->pkt_count < MAX_PACKETS) s->pkt_count++;
    s->pkt_total++;
}

static int line_count(const char *b) {
    int n = 0;
    for (; b && *b; b++) if (*b == '\n') n++;
    return n;
}

static void test_emit_packets_once_only(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    push_pkt(&s, "10.0.0.1");
    push_pkt(&s, "10.0.0.2");
    push_pkt(&s, "10.0.0.3");

    /* first emit ships all three new records */
    open_fresh();
    jsonl_emit_packets(&s);
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 3);

    /* re-emitting with nothing new must ship zero — the whole point of #20 */
    open_fresh();
    jsonl_emit_packets(&s);
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 0);

    /* two more arrive → only the two new records ship, not all five */
    push_pkt(&s, "10.0.0.4");
    push_pkt(&s, "10.0.0.5");
    open_fresh();
    jsonl_emit_packets(&s);
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 2);
}

/* ── change-only snapshot emission (issue #42) ───────────────── */

static void seed_one_pnl(sloth_state_t *s) {
    memset(s, 0, sizeof(*s));
    s->pnl_clients[0].mac[0] = 0x02;   /* identity for the dedup key */
    s->pnl_clients[0].mac[5] = 0x11;
    snprintf(s->pnl_clients[0].ssids[0], sizeof(s->pnl_clients[0].ssids[0]), "HomeNet");
    s->pnl_clients[0].ssid_count  = 1;
    s->pnl_clients[0].probe_count = 3;
    s->pnl_clients[0].last_seen   = 1700000000;
    s->pnl_count = 1;
}

/* An unchanged row emitted twice in a row ships exactly once. */
static void test_dedup_suppresses_unchanged_pnl(void) {
    sloth_state_t s; seed_one_pnl(&s);
    open_fresh();                    /* jsonl_open resets the change cache */
    jsonl_emit_pnl_clients(&s);
    jsonl_emit_pnl_clients(&s);      /* nothing changed → suppressed */
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 1);
}

/* A changed observation field re-emits the row. */
static void test_dedup_emits_on_change_pnl(void) {
    sloth_state_t s; seed_one_pnl(&s);
    open_fresh();
    jsonl_emit_pnl_clients(&s);
    s.pnl_clients[0].probe_count = 4;   /* novel observation */
    jsonl_emit_pnl_clients(&s);
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 2);
}

/* A new SSID appended to the PNL is a change and re-emits. */
static void test_dedup_emits_on_new_ssid_pnl(void) {
    sloth_state_t s; seed_one_pnl(&s);
    open_fresh();
    jsonl_emit_pnl_clients(&s);
    snprintf(s.pnl_clients[0].ssids[1], sizeof(s.pnl_clients[0].ssids[1]), "Cafe");
    s.pnl_clients[0].ssid_count = 2;
    jsonl_emit_pnl_clients(&s);
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 2);
}

/* Two distinct MACs are tracked independently — one changing doesn't
 * suppress or duplicate the other. */
static void test_dedup_distinct_macs_independent(void) {
    sloth_state_t s; seed_one_pnl(&s);
    s.pnl_clients[1] = s.pnl_clients[0];
    s.pnl_clients[1].mac[5] = 0x22;     /* different identity */
    s.pnl_count = 2;
    open_fresh();
    jsonl_emit_pnl_clients(&s);          /* both new → 2 lines */
    jsonl_emit_pnl_clients(&s);          /* both unchanged → 0 lines */
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 2);
}

/* jsonl_dedup_reset forces a full baseline re-emit (the mechanism a fresh
 * sink / rotation relies on). */
static void test_dedup_reset_reemits_baseline(void) {
    sloth_state_t s; seed_one_pnl(&s);
    open_fresh();
    jsonl_emit_pnl_clients(&s);
    jsonl_dedup_reset();
    jsonl_emit_pnl_clients(&s);          /* unchanged, but cache cleared */
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 2);
}

/* seqnum_client dedups on the same principle: identical frame_count/hist
 * suppresses, an advanced frame_count re-emits. */
static void test_dedup_seqnum_suppress_then_change(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    s.seqnum_clients[0].mac[0]      = 0xde;
    s.seqnum_clients[0].frame_count = 10;
    s.seqnum_clients[0].hist[0]     = 0x100;
    s.seqnum_clients[0].hist_n      = 1;
    s.seqnum_count = 1;

    open_fresh();
    jsonl_emit_seqnum_clients(&s);       /* new → 1 */
    jsonl_emit_seqnum_clients(&s);       /* unchanged → suppressed */
    s.seqnum_clients[0].frame_count = 11;
    s.seqnum_clients[0].hist[1]     = 0x105;
    s.seqnum_clients[0].hist_n      = 2;
    jsonl_emit_seqnum_clients(&s);       /* advanced → 1 more */
    jsonl_close();
    ASSERT(line_count(slurp(tmp_path)) == 2);
}

/* A seqnum_correlation row must carry the evidence, not just the verdict
 * (#94). Every field below is additive: the pre-#94 names keep their
 * meaning and their values, so a consumer coded against the old shape
 * still reads it, and DB_SCHEMA_VERSION does not move. */
static void test_seqnum_correlation_emits_evidence_fields(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    seqnum_correlation_t *c = &s.seqnum_correlations[s.seqnum_correlation_count++];
    memset(c, 0, sizeof(*c));
    c->mac_a[0] = 0xa0; c->mac_b[0] = 0x02;
    c->mac_b_random = 1;
    c->gap          = 3;
    c->dt_ms        = 2000;
    c->a_count      = 40;
    c->b_count      = 12;
    c->fwd_gap      = 3;
    c->confidence   = 74;
    c->window_start = 1700000000;
    c->window_end   = 1700000006;
    c->a_hist_n     = 8;
    c->b_hist_n     = 6;
    c->a_is_earlier = 1;

    open_fresh();
    jsonl_emit_seqnum_correlations(&s);
    jsonl_close();
    const char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    /* Pre-#94 fields, unchanged. */
    ASSERT(contains(body, "\"gap\":3"));
    ASSERT(contains(body, "\"dt_ms\":2000"));
    ASSERT(contains(body, "\"a_count\":40"));
    /* Additive. */
    ASSERT(contains(body, "\"fwd_gap\":3"));
    ASSERT(contains(body, "\"confidence\":74"));
    ASSERT(contains(body, "\"window_start\":1700000000"));
    ASSERT(contains(body, "\"window_end\":1700000006"));
    ASSERT(contains(body, "\"a_hist_n\":8"));
    ASSERT(contains(body, "\"b_hist_n\":6"));
    ASSERT(contains(body, "\"a_is_earlier\":1"));
}

/* ── per-record() integration (a parallel write through the log API) ── */

static void test_dns_log_record_writes_jsonl(void) {
    open_fresh();
    dns_log_clear();

    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000007;
    snprintf(e.src,    sizeof(e.src),    "10.0.0.10");
    snprintf(e.qname,  sizeof(e.qname),  "tracker.example.com");
    snprintf(e.qtype,  sizeof(e.qtype),  "A");
    dns_log_record(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(contains(body, "\"qname\":\"tracker.example.com\""));
}

/* ── Suite ───────────────────────────────────────────────── */


static void test_btm_steer_record(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    btm_steer_t *b = &s.btm_steers[s.btm_steer_count++];
    static const uint8_t AP[6]  = {0xaa,0xbb,0xcc,0xdd,0xee,0x30};
    static const uint8_t STA[6] = {0x12,0x34,0x56,0x78,0x9a,0xbc};
    static const uint8_t CD[6]  = {0xaa,0xbb,0xcc,0xdd,0xee,0x31};
    memcpy(b->bssid, AP, 6);
    memcpy(b->sta,   STA, 6);
    memcpy(b->candidates[0], CD, 6);
    b->candidate_count      = 1;
    b->req_count            = 7;
    b->imminent_count       = 4;
    b->last_disassoc_timer  = 10;
    b->first_seen = b->last_seen = 1700000000;
    jsonl_emit_btm_steers(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(strstr(body, "\"type\":\"btm_request\"") != NULL);
    ASSERT(strstr(body, "\"bssid\":\"aa:bb:cc:dd:ee:30\"") != NULL);
    ASSERT(strstr(body, "\"sta_mac\":\"12:34:56:78:9a:bc\"") != NULL);
    ASSERT(strstr(body, "\"req_count\":7") != NULL);
    /* The forcing subset is the field a consumer keys on — without it
     * an ordinary steering record and an attack look identical. */
    ASSERT(strstr(body, "\"imminent_count\":4") != NULL);
    ASSERT(strstr(body, "\"candidate_0\":\"aa:bb:cc:dd:ee:31\"") != NULL);
    unlink(tmp_path);
}

static void test_btm_steer_empty_emits_nothing(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    jsonl_emit_btm_steers(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(strstr(body, "btm_request") == NULL);
    unlink(tmp_path);
}

static int count_occurrences(const char *hay, const char *needle) {
    int n = 0;
    size_t len = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += len) n++;
    return n;
}

/* #255: `start_obj()` writes `ts` once, as this line's emit time.
 * `jsonl_emit_csa_events()` used to also write the frame's own time
 * under the same key — a duplicate most parsers resolve
 * last-value-wins, but slothweb's decoder flags and drops the whole
 * record, so every wifi_csa_event line was lost. The frame's own time
 * now has its own field, `event_ts`; `ts` stays the emit time and is
 * written exactly once. */
static void test_csa_event_record(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    sloth_csa_event_t *e = &s.csa_events[s.csa_count++];
    static const uint8_t BSSID[6] = {0xaa,0xbb,0xcc,0xdd,0xee,0x40};
    static const uint8_t TA[6]    = {0xaa,0xbb,0xcc,0xdd,0xee,0x41};
    memcpy(e->bssid, BSSID, 6);
    memcpy(e->ta,    TA,    6);
    e->new_channel  = 9;
    e->new_op_class = 0;
    e->switch_mode  = 1;
    e->switch_count = 1;
    e->source       = CSA_SRC_BEACON;
    e->from_channel = 0;
    e->ts           = 1700000002;
    jsonl_emit_csa_events(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(strstr(body, "\"type\":\"wifi_csa_event\"") != NULL);
    ASSERT(strstr(body, "\"bssid\":\"aa:bb:cc:dd:ee:40\"") != NULL);
    ASSERT(strstr(body, "\"ta\":\"aa:bb:cc:dd:ee:41\"") != NULL);
    ASSERT(strstr(body, "\"new_channel\":9") != NULL);
    ASSERT(strstr(body, "\"event_ts\":1700000002") != NULL);
    /* A regression that reintroduces the old duplicate kv_int(...,
     * "ts", ...) call would make this 2 — this literal excludes
     * "event_ts" (no leading quote right before "ts" there). */
    ASSERT_EQ(count_occurrences(body, "\"ts\":"), 1);
    unlink(tmp_path);
}

static void test_csa_event_empty_emits_nothing(void) {
    open_fresh();
    sloth_state_t s; memset(&s, 0, sizeof(s));
    jsonl_emit_csa_events(&s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    ASSERT(strstr(body, "wifi_csa_event") == NULL);
    unlink(tmp_path);
}

/* ── file permissions, #87 ───────────────────────────────── */

/* The JSONL stream carries cleartext-credential alerts, probe PNLs and
 * device MACs. Created private whatever the umask; an existing file
 * that is not private, or a symlink, is refused and left untouched. */

static void j87_path(char *out, size_t sz) {
    snprintf(out, sz, "%s/sloth_test_jsonl87_%d.jsonl", test_tmpdir(), (int)getpid());
}

static int j87_mode(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    return (int)(st.st_mode & 07777);
}

static long j87_size(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    return (long)st.st_size;
}

static void j87_emit(void) {
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000000;
    snprintf(e.src,   sizeof(e.src),   "192.168.1.5");
    snprintf(e.qname, sizeof(e.qname), "example.com");
    snprintf(e.qtype, sizeof(e.qtype), "A");
    jsonl_emit_dns(&e);
}

static void test_open_creates_private_under_permissive_umask(void) {
    char p[96]; j87_path(p, sizeof(p));
    unlink(p);
    jsonl_close();
    mode_t old = umask(022);
    ASSERT(jsonl_open(p));
    umask(old);
    ASSERT_EQ(j87_mode(p), 0600);
    jsonl_close();
    unlink(p);
}

static void test_open_refuses_permissive_existing_file(void) {
    char p[96]; j87_path(p, sizeof(p));
    unlink(p);
    jsonl_close();
    FILE *f = fopen(p, "w");
    if (f) { fputs("prior\n", f); fclose(f); }
    chmod(p, 0644);
    ASSERT(!jsonl_open(p));
    ASSERT(!jsonl_is_open());
    ASSERT(strstr(jsonl_error(), "0644") != NULL);
    ASSERT_EQ(j87_mode(p), 0644);                   /* not chmod'ed */
    ASSERT_EQ(j87_size(p), 6);                      /* not truncated */
    unlink(p);
}

static void test_open_refuses_symlink(void) {
    char p[96], victim[112];
    j87_path(p, sizeof(p));
    snprintf(victim, sizeof(victim), "%s.victim", p);
    unlink(p);
    jsonl_close();
    int fd = open(victim, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) close(fd);
    ASSERT_EQ(symlink(victim, p), 0);
    ASSERT(!jsonl_open(p));
    ASSERT(strstr(jsonl_error(), "symbolic link") != NULL);
    j87_emit();
    ASSERT_EQ(j87_size(victim), 0);
    unlink(p);
    unlink(victim);
}

/* A record that cannot be written is counted — RLIMIT_FSIZE stands in
 * for a full disk. */
static void test_write_failure_counted(void) {
    char p[96]; j87_path(p, sizeof(p));
    unlink(p);
    jsonl_close();
    ASSERT(jsonl_open(p));
    ASSERT_EQ(jsonl_write_failures(), 0);

    struct rlimit old, lim;
    getrlimit(RLIMIT_FSIZE, &old);
    lim = old;
    lim.rlim_cur = 8;
    void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);
    setrlimit(RLIMIT_FSIZE, &lim);
    j87_emit();
    setrlimit(RLIMIT_FSIZE, &old);
    signal(SIGXFSZ, prev);

    ASSERT_GE(jsonl_write_failures(), 1);
    jsonl_close();
    unlink(p);
}

/* #138: an RFC 3629 validator written out here, independent of the
 * decoder json_escape uses, so the check is not the code checking
 * itself. 1 when every octet of s is part of a well-formed sequence. */
static int test_is_valid_utf8(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned char c = *p;
        int n; unsigned lo = 0x80, hi = 0xbf;
        if (c < 0x80) { p++; continue; }
        else if (c >= 0xc2 && c <= 0xdf) n = 1;
        else if (c == 0xe0) { n = 2; lo = 0xa0; }
        else if (c == 0xed) { n = 2; hi = 0x9f; }
        else if (c >= 0xe1 && c <= 0xef) n = 2;
        else if (c == 0xf0) { n = 3; lo = 0x90; }
        else if (c == 0xf4) { n = 3; hi = 0x8f; }
        else if (c >= 0xf1 && c <= 0xf3) n = 3;
        else return 0;
        if (p[1] < lo || p[1] > hi) return 0;
        for (int i = 2; i <= n; i++)
            if (p[i] < 0x80 || p[i] > 0xbf) return 0;
        p += n + 1;
    }
    return 1;
}

/* #138: json_escape's output is always valid UTF-8. An invalid octet is
 * U+FFFD; DEL and C1 (U+009B is CSI) leave as \u escapes. Mutation-
 * proved: passing every octet >= 0x7f through unchanged (the pre-#138
 * behaviour) reddens all three assertions. */
static void test_json_escape_output_is_valid_utf8(void) {
    open_fresh();
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000007;
    snprintf(e.qname, sizeof(e.qname), "%s", "\xff\xc2\x9b\x7f");
    jsonl_emit_dns(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"\\ufffd\\u009b\\u007f\""));
    ASSERT(test_is_valid_utf8(body));
    ASSERT(strchr(body, 0x7f) == NULL);
}

/* Valid UTF-8 is not touched (it parsed before and parses to the same
 * value), and U+2028 / U+2029 are escaped because a JavaScript consumer
 * reads them as line ends. */
static void test_json_escape_keeps_text_escapes_line_separators(void) {
    open_fresh();
    dns_log_entry_t e; memset(&e, 0, sizeof(e));
    e.ts = 1700000008;
    snprintf(e.qname, sizeof(e.qname), "%s", "caf\xc3\xa9\xe2\x80\xa8x\xe2\x80\xa9");
    jsonl_emit_dns(&e);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"caf\xc3\xa9\\u2028x\\u2029\""));
    ASSERT(test_is_valid_utf8(body));
}

/* #106 round 2: the device record's additive camera fields, and an
 * IP-only camera record's empty MAC. Seen to fail with jsonl.c's
 * zero-MAC branch removed (the record reads "mac":"00:00:00:00:00:00"). */
TEST_STATE(g_cam_js);
static void test_emit_device_camera_fields(void) {
    open_fresh();
    sloth_state_t *s = &g_cam_js;
    memset(s, 0, sizeof(*s));
    device_t *d = &s->devices[s->device_count++];
    snprintf(d->ip, sizeof(d->ip), "10.0.0.65");
    d->sources         = DEV_SRC_CAMERA;
    d->device_class    = DEV_CLASS_CAMERA;
    d->cam_signal_mask = CAM_SIG_WS_DISCOVERY | CAM_SIG_RTSP_UNAUTH;
    snprintf(d->camera_model, sizeof(d->camera_model), "HIKVISION DS-2CD2042WD-I");
    device_t *a = &s->devices[s->device_count++];
    a->mac[0] = 0x9e; a->mac[5] = 0x55;
    a->is_ap = 1;
    a->setup_mode = 1;
    a->device_class = DEV_CLASS_CAMERA;
    a->cam_signal_mask = CAM_SIG_SETUP_SSID;
    snprintf(a->camera_vendor, sizeof(a->camera_vendor), "Hikvision");
    jsonl_emit_devices(s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"mac\":\"\",\"ip\":\"10.0.0.65\""));
    ASSERT(!contains(body, "\"mac\":\"00:00:00:00:00:00\""));
    ASSERT(contains(body, "\"device_class\":\"camera\",\"camera_vendor\":\"\","
                          "\"camera_model\":\"HIKVISION DS-2CD2042WD-I\","
                          "\"setup_mode\":0,\"cam_signals\":33"));
    ASSERT(contains(body, "\"mac\":\"9e:00:00:00:00:55\""));
    ASSERT(contains(body, "\"camera_vendor\":\"Hikvision\",\"camera_model\":\"\","
                          "\"setup_mode\":1,\"cam_signals\":2"));
    ASSERT_EQ(count_lines(body), 2);
}

/* #155: the classifier's fields, additive after cam_signals. */
TEST_STATE(g_cls_js);
static void test_emit_device_classifier_fields(void) {
    open_fresh();
    sloth_state_t *s = &g_cls_js;
    memset(s, 0, sizeof(*s));
    device_t *d = &s->devices[s->device_count++];
    d->mac[0] = 0x50; d->mac[1] = 0xc7; d->mac[2] = 0xbf; d->mac[5] = 0x39;
    snprintf(d->ip, sizeof(d->ip), "192.168.1.1");
    d->device_class = DEV_CLASS_NOT_CAMERA;
    d->cam_evidence = CAM_EV_MIXED_OUI;
    d->cam_vetoes   = CAM_VETO_DHCP_SERVER | CAM_VETO_DNS_RESPONDER;
    d->cam_score    = 1;
    snprintf(d->camera_vendor, sizeof(d->camera_vendor), "TP-Link");
    snprintf(d->dhcp_prl, sizeof(d->dhcp_prl), "1,3,6,15");
    snprintf(d->dhcp_vci, sizeof(d->dhcp_vci), "udhcp 1.31.1");
    device_t *c = &s->devices[s->device_count++];
    c->mac[0] = 0xf4; c->mac[5] = 0xf1;
    c->cam_evidence = CAM_EV_MIXED_OUI | CAM_EV_RTSP_SDP;
    c->cam_vetoes   = CAM_VETO_SENDS_RA;
    c->cam_score    = 3;
    c->cam_conflict = 1;
    jsonl_emit_devices(s);
    jsonl_close();
    char *body = slurp(tmp_path);
    ASSERT(body != NULL);
    if (!body) return;
    ASSERT(contains(body, "\"device_class\":\"not-camera\",\"camera_vendor\":"
                          "\"TP-Link\""));
    ASSERT(contains(body, "\"cam_signals\":0,\"cam_score\":1,"
                          "\"cam_evidence\":\"mixed_oui\","
                          "\"cam_vetoes\":\"dhcp_server,dns_responder\","
                          "\"cam_conflict\":0,\"dhcp_prl\":\"1,3,6,15\","
                          "\"dhcp_vci\":\"udhcp 1.31.1\""));
    ASSERT(contains(body, "\"device_class\":\"\""));
    ASSERT(contains(body, "\"cam_score\":3,\"cam_evidence\":"
                          "\"mixed_oui,rtsp_sdp\",\"cam_vetoes\":\"sends_ra\","
                          "\"cam_conflict\":1,\"dhcp_prl\":\"\",\"dhcp_vci\":\"\""));
    ASSERT(test_is_valid_utf8(body));
    ASSERT_EQ(count_lines(body), 2);
}

void run_jsonl_tests(void) {
    TEST_SUITE("jsonl open/close");
    RUN_TEST(test_open_close);
    RUN_TEST(test_emit_without_open_is_noop);
    RUN_TEST(test_open_invalid_path_fails);
    RUN_TEST(test_open_creates_private_under_permissive_umask);
    RUN_TEST(test_open_refuses_permissive_existing_file);
    RUN_TEST(test_open_refuses_symlink);
    RUN_TEST(test_write_failure_counted);

    TEST_SUITE("jsonl emit");
    RUN_TEST(test_emit_dns_writes_fields);
    RUN_TEST(test_emit_dns_ptr_answer);
    RUN_TEST(test_emit_tls_writes_ja3);
    RUN_TEST(test_emit_ntp_writes_numeric_fields);
    RUN_TEST(test_emit_icmp_writes_seq);
    RUN_TEST(test_emit_icmp_v6_true_writes_one);
    RUN_TEST(test_emit_alert_writes_count);
    RUN_TEST(test_emit_alert_carries_confidence_when_reported);
    RUN_TEST(test_emit_alert_carries_inventory_hash);
    RUN_TEST(test_emit_alert_omits_inventory_when_unconsulted);
    RUN_TEST(test_emit_alert_carries_intel_pack);
    RUN_TEST(test_emit_alert_carries_unverified_signature);
    RUN_TEST(test_emit_alert_carries_validated_signature);
    RUN_TEST(test_emit_alert_omits_signature_when_no_tool_matched);
    RUN_TEST(test_emit_alert_carries_hw_verdict);
    RUN_TEST(test_emit_alert_carries_evidence_ids);
    RUN_TEST(test_emit_alert_omits_evidence_when_none_cited);
    RUN_TEST(test_emit_alert_evidence_clamped_to_array_size);
    RUN_TEST(test_emit_alert_event_carries_pcap_path);
    RUN_TEST(test_emit_alert_event_carries_pcap_fields_for_evidence);
    RUN_TEST(test_emit_alert_event_carries_pcap_write_failures);
    RUN_TEST(test_emit_alert_event_omits_pcap_fields_without_match_ip);
    RUN_TEST(test_emit_connections_tcp_and_udp);
    RUN_TEST(test_emit_connections_v6_brackets_address);
    RUN_TEST(test_emit_connections_omits_zero_rtt);
    RUN_TEST(test_emit_twin_episode_full_fields);
    RUN_TEST(test_emit_twin_episode_unattributed_is_explicit);
    RUN_TEST(test_emit_twin_episode_empty_no_output);
    RUN_TEST(test_emit_beacon_ie_order_fields);
    RUN_TEST(test_emit_device_camera_fields);
    RUN_TEST(test_emit_device_classifier_fields);
    RUN_TEST(test_emit_beacon_tbtt_jitter_fields);
    RUN_TEST(test_emit_beacon_tbtt_jitter_absent_is_zero);
    RUN_TEST(test_emit_beacon_worst_case_escaping_fits);
    RUN_TEST(test_emit_pnl_worst_case_escaping_fits);
    RUN_TEST(test_emit_state_snapshots_covers_all_view_types);
    RUN_TEST(test_emit_state_snapshots_empty_writes_nothing);

    TEST_SUITE("jsonl channel_summary band field (#91)");
    RUN_TEST(test_emit_channel_summary_band_distinguishes_6ghz_collision);
    RUN_TEST(test_emit_channel_summary_same_number_without_source_is_5ghz);

    TEST_SUITE("jsonl sensor_health record (#91 slice 3)");
    RUN_TEST(test_emit_sensor_health_on_empty_state);
    RUN_TEST(test_emit_sensor_health_reports_the_ip_stream_link_type);
    RUN_TEST(test_emit_sensor_health_reports_pcap_dir_headroom);
    RUN_TEST(test_emit_sensor_health_measures_a_configured_pcap_dir);
    RUN_TEST(test_emit_sensor_health_omits_sweep_without_pcap_dir);
    RUN_TEST(test_sensor_health_sweep_count_does_not_churn);
    RUN_TEST(test_emit_sensor_health_channel_fields);
    RUN_TEST(test_emit_sensor_health_confirmed_channel_is_ok);
    RUN_TEST(test_emit_sensor_health_retune_reason);
    RUN_TEST(test_emit_sensor_health_retune_reason_none);
    RUN_TEST(test_sensor_health_persistent_retune_failure_does_not_churn);
    RUN_TEST(test_sensor_health_retune_count_alone_does_not_re_emit);
    RUN_TEST(test_sensor_health_healthy_hopping_does_not_re_emit);
    RUN_TEST(test_sensor_health_one_refused_hop_channel_does_not_churn);
    RUN_TEST(test_sensor_health_two_refusal_reasons_do_not_churn);
    RUN_TEST(test_sensor_health_new_refusing_channel_re_emits);
    RUN_TEST(test_sensor_health_first_ever_ack_re_emits);
    RUN_TEST(test_sensor_health_first_failure_and_new_reason_re_emit);
    RUN_TEST(test_emit_sensor_health_worker_exit_and_drops);
    RUN_TEST(test_emit_sensor_health_eviction_tally);
    RUN_TEST(test_emit_sensor_health_total_includes_flow_rings);
    RUN_TEST(test_sensor_health_flow_ring_churn_does_not_re_emit);
    RUN_TEST(test_emit_sensor_health_parse_faults);
    RUN_TEST(test_emit_sensor_health_carries_loaded_libs);
    RUN_TEST(test_emit_sensor_health_reports_the_jsonl_contract_version);
    RUN_TEST(test_emit_sensor_health_reports_db_max_mb);
    RUN_TEST(test_jsonl_contract_version_is_a_major_2_semver);
    RUN_TEST(test_sensor_health_parse_faults_do_not_re_emit);
    RUN_TEST(test_emit_sensor_health_memory_fields);
    RUN_TEST(test_sensor_health_memory_does_not_re_emit);
    RUN_TEST(test_sensor_health_new_table_kinds_move_the_signature);
    RUN_TEST(test_emit_sensor_health_reports_pcap_export_failures);
    RUN_TEST(test_emit_sensor_health_reports_jsonl_write_failures);
    RUN_TEST(test_emit_sensor_health_scope_unrequested);
    RUN_TEST(test_emit_sensor_health_scope_degraded);
    RUN_TEST(test_emit_sensor_health_scope_no_capture);
    RUN_TEST(test_emit_sensor_health_scope_dropped);
    RUN_TEST(test_sensor_health_scope_failure_emits_immediately);
    RUN_TEST(test_sensor_health_unchanged_is_suppressed);
    RUN_TEST(test_sensor_health_suppressed_while_only_age_advances);
    RUN_TEST(test_sensor_health_emits_when_a_stream_goes_stale);
    RUN_TEST(test_sensor_health_degradation_emits_immediately);
    RUN_TEST(test_sensor_health_traffic_alone_does_not_re_emit);
    RUN_TEST(test_sensor_health_new_drop_re_emits);
    RUN_TEST(test_sensor_health_null_state_is_safe);
    RUN_TEST(test_state_snapshots_include_sensor_health);

    RUN_TEST(test_emit_packets_once_only);
    RUN_TEST(test_dedup_suppresses_unchanged_pnl);
    RUN_TEST(test_dedup_emits_on_change_pnl);
    RUN_TEST(test_dedup_emits_on_new_ssid_pnl);
    RUN_TEST(test_dedup_distinct_macs_independent);
    RUN_TEST(test_dedup_reset_reemits_baseline);
    RUN_TEST(test_dedup_seqnum_suppress_then_change);
    RUN_TEST(test_seqnum_correlation_emits_evidence_fields);

    TEST_SUITE("jsonl escaping");
    RUN_TEST(test_json_escapes_quotes_and_backslash);
    RUN_TEST(test_json_escapes_newline_in_field);

    TEST_SUITE("jsonl record-hook");
    RUN_TEST(test_dns_log_record_writes_jsonl);
    RUN_TEST(test_btm_steer_record);
    RUN_TEST(test_btm_steer_empty_emits_nothing);
    RUN_TEST(test_csa_event_record);
    RUN_TEST(test_csa_event_empty_emits_nothing);
    RUN_TEST(test_json_escape_output_is_valid_utf8);
    RUN_TEST(test_json_escape_keeps_text_escapes_line_separators);

    /* The suite's shared sink file, which the tests above reopen. */
    jsonl_close();
    unlink(tmp_path);
}
