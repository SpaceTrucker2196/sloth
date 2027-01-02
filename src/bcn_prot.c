#include <string.h>
#include "bcn_prot.h"
#include "sloth_clock.h"
#include "tune.h"
#include "sloth_compat.h"

static uint32_t fnv32(uint32_t h, const uint8_t *p, int n) {
    for (int i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}

uint64_t bcn_prot_body_hash(const uint8_t *body, int len) {
    uint64_t h = 14695981039346656037ull;
    for (int i = 0; i < len; i++) { h ^= body[i]; h *= 1099511628211ull; }
    return h;
}

/* The elements the WiSec 2020 forgeries use (§3): channel switch, quiet,
 * transmit power, EDCA, and the operating channel width. */
static int payload_class(const uint8_t *ie, int tln) {
    static const uint8_t wmm_param[5] = { 0x00, 0x50, 0xf2, 0x02, 0x01 };
    switch (ie[0]) {
    case 37: case 60: case 194: case 196:       return BP_PL_CSA;
    case 40: case 198:                          return BP_PL_QUIET;
    /* Power Constraint, TPC Report, Transmit Power Envelope, and
     * Cisco's DTPC element. */
    case 32: case 35: case 195: case 150:       return BP_PL_POWER;
    case 12:                                    return BP_PL_EDCA;
    case 61: case 192:                          return BP_PL_OPER;
    case 221:
        return tln >= 5 && memcmp(ie + 2, wmm_param, 5) == 0 ? BP_PL_EDCA : -1;
    case 255:
        if (tln < 1) return -1;
        if (ie[2] == 38) return BP_PL_EDCA;                /* MU EDCA */
        /* HE and EHT Operation */
        return ie[2] == 36 || ie[2] == 106 ? BP_PL_OPER : -1;
    default: return -1;
    }
}

/* Octet of a channel switch or quiet element that counts down to the
 * event, so an honest AP changes it in every beacon; -1 for none. */
static int countdown_at(const uint8_t *ie, int tln) {
    int at = ie[0] == 37 ? 4 : ie[0] == 60 ? 5 : ie[0] == 40 ? 2
           : ie[0] == 198 ? 3 : -1;
    return at < 2 + tln ? at : -1;
}

void bcn_prot_note_element(beacon_rsn_t *rsn, const uint8_t *ie, int tln) {
    int c = payload_class(ie, tln);
    if (c < 0) return;
    uint32_t h  = rsn->bp_pl[c] ? rsn->bp_pl[c] : 2166136261u;
    int      at = countdown_at(ie, tln);
    if (at < 0) {
        h = fnv32(h, ie, 2 + tln);
    } else {
        h = fnv32(h, ie, at);
        h = fnv32(h, ie + at + 1, 2 + tln - at - 1);
    }
    rsn->bp_pl[c] = h ? h : 1u;
}

bp_view_t bcn_prot_view(const beacon_ap_t *ap) {
    if (ap->bp_state == BP_STATE_PROTECTED)
        return ap->bp.lost_ts ? BP_V_LOST : BP_V_PROTECTED;
    if (ap->bp_consec_mme > 0) return BP_V_LEARNING;
    return ap->bp_capable ? BP_V_CAPABLE : BP_V_OFF;
}

const char *bcn_prot_view_name(bp_view_t v) {
    switch (v) {
    case BP_V_CAPABLE:   return "capable";
    case BP_V_LEARNING:  return "learning";
    case BP_V_LOST:      return "lost";
    case BP_V_PROTECTED: return "protected";
    case BP_V_OFF:       break;
    }
    return "off";
}

const char *bcn_prot_why(int why) {
    switch (why) {
    case BP_WHY_NO_MME:   return "no MIC element";
    case BP_WHY_NOT_LAST: return "MIC element not last";
    case BP_WHY_MIC_LEN:  return "another MIC length";
    case BP_WHY_KEY_ID:   return "another Key ID";
    case BP_WHY_SAME_PN:  return "packet number used twice";
    case BP_WHY_STALE_PN: return "old packet number";
    default:              return "";
    }
}

static uint8_t payload_of(const bcn_prot_t *b, const beacon_rsn_t *rsn) {
    unsigned p = 0;
    for (int c = 0; c < BP_PL_COUNT; c++) {
        if (rsn->bp_pl[c] && rsn->bp_pl[c] != b->base[c]) p |= 1u << c;
    }
    return (uint8_t)p;
}

static void ev_add(bp_event_t *e, uint64_t id) {
    if (!id) return;
    if (e->ev_n < BP_EVENT_EV) e->ev[e->ev_n++] = id;
    else                       e->ev[BP_EVENT_EV - 1] = id;
}

/* The slot for a frame captured at `us`: one whose frames it is within
 * BP_CONFIRM_US of, else a free one. So a beacon delivered late confirms
 * what came before it on the air and not what came after. With none
 * free, a flood the AP was not heard in, the newest slot grows. */
static bp_event_t *slot_for(bp_event_t *q, int64_t us) {
    bp_event_t *free_slot = NULL, *newest = &q[0];
    for (int i = 0; i < BP_PEND_N; i++) {
        bp_event_t *e = &q[i];
        if (!e->n) { if (!free_slot) free_slot = e; continue; }
        if (us - e->us <= BP_CONFIRM_US && e->us_last - us <= BP_CONFIRM_US)
            return e;
        if (e->us_last > newest->us_last) newest = e;
    }
    return free_slot ? free_slot : newest;
}

static void pend(bp_event_t *q, const beacon_ap_t *ap,
                 const beacon_rsn_t *rsn, int why, int64_t us, uint64_t id) {
    bp_event_t *e = slot_for(q, us);
    if (!e->n || us < e->us)      e->us      = us;
    if (!e->n || us > e->us_last) e->us_last = us;
    if (e->n < 0xffffffffu) e->n++;
    e->why      = (uint8_t)why;
    uint8_t pl  = payload_of(&ap->bp, rsn);
    e->payload |= pl;
    if ((pl & (1u << BP_PL_CSA)) && rsn->csa_present)
        e->csa_channel = (uint8_t)rsn->csa_new_channel;
    e->key_id   = rsn->mme_key_id;
    e->bipn     = rsn->mme_bipn;
    e->bipn_max = ap->mme_bipn_max;
    ev_add(e, id);
}

static uint32_t add_sat(uint32_t a, uint32_t b) {
    return a > 0xffffffffu - b ? 0xffffffffu : a + b;
}

/* The AP's own beacon, captured at `us`, settles the frames captured
 * more than BP_CONFIRM_US before it. `id` is that beacon, cited beside
 * the odd ones so the two can be compared. */
static void confirm(bp_event_t *dst, bp_event_t *q, int64_t us,
                    uint64_t id, time_t now) {
    bp_event_t got = { 0 };
    for (int i = 0; i < BP_PEND_N; i++) {
        bp_event_t *e = &q[i];
        if (!e->n || us - e->us_last <= BP_CONFIRM_US) continue;
        bp_event_t sum = e->us_last >= got.us_last ? *e : got;
        const bp_event_t *o = e->us_last >= got.us_last ? &got : e;
        sum.n       = add_sat(e->n, got.n);
        sum.payload = (uint8_t)(e->payload | got.payload);
        if (!sum.csa_channel) sum.csa_channel = o->csa_channel;
        for (int k = 0; k < o->ev_n; k++) ev_add(&sum, o->ev[k]);
        got = sum;
        memset(e, 0, sizeof(*e));
    }
    if (!got.n) return;
    if (dst->n && now - dst->ts <= BP_EVENT_WIN_S) {
        got.n       = add_sat(got.n, dst->n);
        got.payload = (uint8_t)(got.payload | dst->payload);
        if (!got.csa_channel) got.csa_channel = dst->csa_channel;
    }
    got.ts = now;
    ev_add(&got, id);
    *dst = got;
}

static void heard_push(bcn_prot_t *b, const beacon_rsn_t *rsn, int64_t us) {
    bp_heard_t *h = &b->heard[b->heard_head];
    h->bipn = rsn->mme_bipn; h->body_hash = rsn->body_hash; h->us = us;
    b->heard_head = (uint8_t)((b->heard_head + 1) % BP_HEARD_N);
    if (b->heard_n < BP_HEARD_N) b->heard_n++;
}

/* The beacon is the AP's: move the stream to it. */
static void follow(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                   int64_t us, time_t now) {
    bcn_prot_t *b = &ap->bp;
    ap->mme_key_id   = rsn->mme_key_id;
    ap->mme_bipn_max = rsn->mme_bipn;
    ap->mme_mic_len  = rsn->mme_mic_len;
    memcpy(b->base, rsn->bp_pl, sizeof(b->base));
    heard_push(b, rsn, us);
    b->last_good = now;
    b->lost_ts   = 0;
    b->lost_n    = 0;
    b->alt_n     = 0;
}

/* A beacon with a whole MME that does not continue the stream. When
 * enough of them follow one another with no beacon of the old stream
 * between, the AP restarted or changed its key: follow them. */
static void other_stream(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                         int64_t us, time_t now) {
    bcn_prot_t *b = &ap->bp;
    int goes_on = b->alt_n && rsn->mme_key_id == b->alt_key &&
                  rsn->mme_mic_len == b->alt_mic &&
                  rsn->mme_bipn > b->alt_bipn;
    b->alt_n    = (uint16_t)(goes_on ? b->alt_n + 1 : 1);
    if (!goes_on) b->alt_us = us;
    b->alt_key  = rsn->mme_key_id;
    b->alt_mic  = rsn->mme_mic_len;
    b->alt_bipn = rsn->mme_bipn;
    if (b->alt_n < (uint16_t)tune_val(TUNE_BP_CONSEC_MME)) return;
    memset(b->pend_forged, 0, sizeof(b->pend_forged));
    memset(b->pend_replay, 0, sizeof(b->pend_replay));
    b->heard_n = b->heard_head = 0;
    b->stream_us = b->alt_us;
    follow(ap, rsn, us, now);
}

/* A BIPN at or below the highest, under the stream's own Key ID. */
static void judge_old_bipn(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                           int64_t us, uint64_t id, time_t now) {
    bcn_prot_t *b = &ap->bp;
    int64_t first_newer = INT64_MAX;
    for (int i = 0; i < b->heard_n; i++) {
        const bp_heard_t *h = &b->heard[i];
        if (h->bipn == rsn->mme_bipn) {
            if (h->body_hash != rsn->body_hash) {
                if (rsn->mme_bipn != ap->mme_bipn_max) break;
                /* One number, two bodies: a forgery, or an AP that
                 * restarted and is back at the number. */
                pend(b->pend_forged, ap, rsn, BP_WHY_SAME_PN, us, id);
                other_stream(ap, rsn, us, now);
                return;
            }
            /* The same frame: another radio's copy (#21), or a replay. */
            if (us - h->us <= BP_SLACK_US) return;
            break;
        }
        if (h->bipn > rsn->mme_bipn && h->us < first_newer)
            first_newer = h->us;
    }
    if (first_newer != INT64_MAX && us - first_newer <= BP_SLACK_US) return;
    pend(b->pend_replay, ap, rsn, BP_WHY_STALE_PN, us, id);
    other_stream(ap, rsn, us, now);
}

static void judge(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                  uint64_t id, time_t now) {
    bcn_prot_t *b = &ap->bp;
    const int64_t us = rsn->cap_us > 0 ? rsn->cap_us
                                       : (int64_t)sloth_mono_ms() * 1000;
    const int goes_on = rsn->mme_valid && rsn->mme_is_last &&
                        rsn->mme_mic_len == ap->mme_mic_len &&
                        rsn->mme_key_id  == ap->mme_key_id &&
                        rsn->mme_bipn > ap->mme_bipn_max;
    if (us < b->stream_us - BP_STEP_US) {
        memset(b->pend_forged, 0, sizeof(b->pend_forged));
        memset(b->pend_replay, 0, sizeof(b->pend_replay));
        b->heard_n = b->heard_head = 0;
        b->alt_n     = 0;
        b->stream_us = us;
    }
    /* From before the stream began, delivered late by a second radio:
     * the AP's own, under its old key or numbers. */
    if (us - b->stream_us <= (goes_on ? -1 : BP_SLACK_US)) return;

    if (!rsn->mme_present || !rsn->mme_is_last || !rsn->mme_valid) {
        /* Four octets after the MME are an FCS a second radio's driver
         * left on without saying so, not an element. */
        if (rsn->mme_present && rsn->mme_tail == 4) return;
        int why = !rsn->mme_present ? BP_WHY_NO_MME
                : !rsn->mme_is_last ? BP_WHY_NOT_LAST : BP_WHY_MIC_LEN;
        pend(b->pend_forged, ap, rsn, why, us, id);
        if (!rsn->mme_present && !rsn->bp_ext_cap84) {
            if (b->lost_n < 0xffffu) b->lost_n++;
            if (!b->lost_ts && now - b->last_good >= BP_LOST_S &&
                b->lost_n >= (uint16_t)tune_val(TUNE_BP_CONSEC_MME))
                b->lost_ts = now;
        }
        return;
    }
    if (rsn->mme_mic_len != ap->mme_mic_len ||
        rsn->mme_key_id  != ap->mme_key_id) {
        pend(b->pend_forged, ap, rsn,
             rsn->mme_mic_len != ap->mme_mic_len ? BP_WHY_MIC_LEN
                                                 : BP_WHY_KEY_ID, us, id);
        other_stream(ap, rsn, us, now);
        return;
    }
    if (!goes_on) {
        judge_old_bipn(ap, rsn, us, id, now);
        return;
    }
    confirm(&b->forged, b->pend_forged, us, id, now);
    confirm(&b->replay, b->pend_replay, us, id, now);
    follow(ap, rsn, us, now);
}

void bcn_prot_merge(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                    uint64_t event_id, time_t now) {
    /* A cut or malformed beacon may have lost its MME, which is the
     * element at the end: it says nothing either way. */
    if (rsn->snapped || rsn->ies_cut) return;

    ap->bp_capable = (uint8_t)(rsn->bp_ext_cap84 != 0);
    if (ap->bp_state == BP_STATE_PROTECTED) {
        judge(ap, rsn, event_id, now);
        return;
    }
    if (rsn->mme_valid) {
        ap->mme_key_id   = rsn->mme_key_id;
        ap->mme_bipn_max = rsn->mme_bipn;
        ap->mme_mic_len  = rsn->mme_mic_len;
    }
    if (!(rsn->bp_ext_cap84 && rsn->mme_present && rsn->mme_is_last &&
          rsn->mme_valid)) {
        ap->bp_consec_mme = 0;
        return;
    }
    if (ap->bp_consec_mme < 0xffffu) ap->bp_consec_mme++;
    if (ap->bp_consec_mme < (uint16_t)tune_val(TUNE_BP_CONSEC_MME)) return;
    ap->bp_state = BP_STATE_PROTECTED;
    memset(&ap->bp, 0, sizeof(ap->bp));
    ap->bp.since = now;
    ap->bp.stream_us = rsn->cap_us > 0 ? rsn->cap_us
                                       : (int64_t)sloth_mono_ms() * 1000;
    follow(ap, rsn, ap->bp.stream_us, now);
}
