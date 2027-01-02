/* BCN_PROT_FORGED, BCN_PROT_REPLAY and BCN_PROT_DOWNGRADE (#300): what
 * src/bcn_prot.c found in the beacons of a BSS that protects them (IEEE
 * 802.11-2020, §9.4.2.90; Vanhoef, Adhikari and Poepper, ACM WiSec
 * 2020). The judgement is made per frame there, under the beacon
 * table's lock; these rules only read it from the snapshot. */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "bcn_prot.h"
#include "ownership.h"
#include "tune.h"
#include "rules.h"
#include "engine_internal.h"
#include "sloth_compat.h"

/* A loss is graded CRIT when an attack on the same BSSID was seen this
 * close to it. */
#define BP_ESCALATE_WIN_S 300

static int recent(const bp_event_t *e, time_t now, int win) {
    return e->n && now - e->ts <= win && e->ts - now <= win;
}

/* " - carries channel switch to 13, EDCA" into out, "" for none. */
static void payload_text(const bp_event_t *e, char *out, size_t sz) {
    static const char *const names[BP_PL_COUNT] = {
        "channel switch", "quiet", "transmit power", "EDCA", "channel width"
    };
    size_t n = 0;
    out[0] = '\0';
    for (int c = 0; c < BP_PL_COUNT; c++) {
        if (!(e->payload & (1u << c)) || n >= sz) continue;
        int w = snprintf(out + n, sz - n, "%s%s", n ? ", " : " - carries ",
                         names[c]);
        if (w < 0) return;
        n += (size_t)w;
        if (c == BP_PL_CSA && e->csa_channel && n < sz) {
            w = snprintf(out + n, sz - n, " to %u", (unsigned)e->csa_channel);
            if (w < 0) return;
            n += (size_t)w;
        }
    }
}

void rule_bcn_prot_forged(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->beacon_count; i++) {
        const beacon_ap_t *a = &s->beacon_aps[i];
        const bp_event_t  *e = &a->bp.forged;
        if (!recent(e, now, BP_EVENT_WIN_S)) continue;
        int  mine = ownership_is_my_bssid(a->bssid);
        char bss[20], nb[24], pl[96];
        mac_to_str(a->bssid, bss, sizeof(bss));
        const char *frames = count_bucket(nb, e->n);
        const char *why    = bcn_prot_why(e->why);
        payload_text(e, pl, sizeof(pl));
        char key[ALERT_KEY_LEN], detail[ALERT_DETAIL_LEN];
        snprintf(key, sizeof(key), "bpforge:%.17s", bss);
        snprintf(detail, sizeof(detail),
                 "%.17s \"%.20s\" protects its beacons, %s forged beside"
                 " them: %s%s%s",
                 bss, a->ssid[0] ? a->ssid : "<hidden>", frames, why, pl,
                 mine ? " - YOUR network" : "");
        fire_ev(ALERT_TYPE_BCN_PROT_FORGED,
                (mine || e->payload) ? ALERT_SEV_CRIT : ALERT_SEV_WARN,
                e->ev, e->ev_n, "BCN_PROT_FORGED", detail, key, NULL, 0, now);
    }
}

void rule_bcn_prot_replay(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->beacon_count; i++) {
        const beacon_ap_t *a = &s->beacon_aps[i];
        const bp_event_t  *e = &a->bp.replay;
        if (!recent(e, now, BP_EVENT_WIN_S)) continue;
        int  mine = ownership_is_my_bssid(a->bssid);
        char bss[20], nb[24], pl[96];
        mac_to_str(a->bssid, bss, sizeof(bss));
        const char *frames = count_bucket(nb, e->n);
        payload_text(e, pl, sizeof(pl));
        char key[ALERT_KEY_LEN], detail[ALERT_DETAIL_LEN];
        snprintf(key, sizeof(key), "bpreplay:%.17s", bss);
        snprintf(detail, sizeof(detail),
                 "%.17s \"%.20s\" protects its beacons, %s with a packet"
                 " number it had passed (Key ID %u)%s%s",
                 bss, a->ssid[0] ? a->ssid : "<hidden>", frames,
                 (unsigned)e->key_id, pl, mine ? " - YOUR network" : "");
        fire_ev(ALERT_TYPE_BCN_PROT_REPLAY,
                mine ? ALERT_SEV_CRIT : ALERT_SEV_WARN,
                e->ev, e->ev_n, "BCN_PROT_REPLAY", detail, key, NULL, 0, now);
    }
}

void rule_bcn_prot_downgrade(const sloth_state_t *s, time_t now) {
    for (int i = 0; i < s->beacon_count; i++) {
        const beacon_ap_t *a = &s->beacon_aps[i];
        if (!a->bp.lost_ts) continue;
        if (a->bp.last_good - a->bp.since < tune_val(TUNE_BP_MIN_HOLD_S))
            continue;
        int forged = recent(&a->bp.forged, a->bp.lost_ts, BP_ESCALATE_WIN_S);
        int flood  = 0;
        for (int v = 0; v < s->deauth_victim_count; v++) {
            const deauth_victim_t *d = &s->deauth_victims[v];
            if (!d->flood_last || memcmp(d->bssid, a->bssid, 6) != 0) continue;
            time_t apart = d->flood_last - a->bp.lost_ts;
            if (apart >= -BP_ESCALATE_WIN_S && apart <= BP_ESCALATE_WIN_S)
                flood = 1;
        }
        int  mine = ownership_is_my_bssid(a->bssid);
        char bss[20];
        mac_to_str(a->bssid, bss, sizeof(bss));
        char key[ALERT_KEY_LEN], detail[ALERT_DETAIL_LEN];
        snprintf(key, sizeof(key), "bpdown:%.17s", bss);
        snprintf(detail, sizeof(detail),
                 "%.17s \"%.20s\" protected its beacons and no longer"
                 " does%s%s%s",
                 bss, a->ssid[0] ? a->ssid : "<hidden>",
                 forged ? " - after forged beacons" : "",
                 flood ? " - with a deauth flood" : "",
                 mine ? " - YOUR network" : "");
        fire(ALERT_TYPE_BCN_PROT_DOWNGRADE,
             (forged || flood) ? ALERT_SEV_CRIT : ALERT_SEV_WARN,
             "BCN_PROT_DOWNGRADE", detail, key, NULL, 0, now);
    }
}
