#include <string.h>
#include "bcn_prot.h"
#include "sloth_clock.h"
#include "tune.h"
#include "sloth_compat.h"

static uint32_t fnv32(uint32_t h, const uint8_t *p, int n) {
    for (int i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}

uint64_t bcn_prot_body_hash(const uint8_t *ies, int len) {
    uint64_t h = 14695981039346656037ull;
    for (int i = 0; i < len; i++) { h ^= ies[i]; h *= 1099511628211ull; }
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

void bcn_prot_note_element(beacon_rsn_t *rsn, const uint8_t *ie, int tln) {
    int c = payload_class(ie, tln);
    if (c < 0) return;
    uint32_t h = fnv32(rsn->bp_pl[c] ? rsn->bp_pl[c] : 2166136261u,
                       ie, 2 + tln);
    rsn->bp_pl[c] = h ? h : 1u;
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
        if (!rsn->bp_pl[c] || rsn->bp_pl[c] == b->base[c]) continue;
        /* A countdown changes an honest announcement in every beacon;
         * only one the AP is not making counts. */
        if ((c == BP_PL_CSA || c == BP_PL_QUIET) && b->base[c]) continue;
        p |= 1u << c;
    }
    return (uint8_t)p;
}

static void ev_add(bp_event_t *e, uint64_t id) {
    if (!id) return;
    if (e->ev_n < BP_EVENT_EV) e->ev[e->ev_n++] = id;
    else                       e->ev[BP_EVENT_EV - 1] = id;
}

static void pend(bp_event_t *e, const beacon_ap_t *ap,
                 const beacon_rsn_t *rsn, int why, int64_t us, uint64_t id) {
    if (!e->n) e->us = us;   /* the first frame's: a flood must not move
                              * the moment the AP has to outlive */
    if (e->n < 0xffffffffu) e->n++;
    e->why      = (uint8_t)why;
    e->payload |= payload_of(&ap->bp, rsn);
    if ((e->payload & (1u << BP_PL_CSA)) && rsn->csa_present)
        e->csa_channel = (uint8_t)rsn->csa_new_channel;
    e->key_id   = rsn->mme_key_id;
    e->bipn     = rsn->mme_bipn;
    e->bipn_max = ap->mme_bipn_max;
    ev_add(e, id);
}

/* `id` is the AP's own beacon that settled it, cited beside the odd
 * ones so the two can be compared. */
static void commit(bp_event_t *dst, bp_event_t *src, uint64_t id, time_t now) {
    uint32_t before  = dst->n && now - dst->ts <= BP_EVENT_WIN_S ? dst->n : 0;
    uint8_t  payload = before ? dst->payload : 0;
    *dst = *src;
    dst->n       = src->n > 0xffffffffu - before ? 0xffffffffu
                                                 : src->n + before;
    dst->payload = (uint8_t)(src->payload | payload);
    dst->ts      = now;
    ev_add(dst, id);
    memset(src, 0, sizeof(*src));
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
    b->alt_key  = rsn->mme_key_id;
    b->alt_mic  = rsn->mme_mic_len;
    b->alt_bipn = rsn->mme_bipn;
    if (b->alt_n < (uint16_t)tune_val(TUNE_BP_CONSEC_MME)) return;
    memset(&b->pend_forged, 0, sizeof(b->pend_forged));
    memset(&b->pend_replay, 0, sizeof(b->pend_replay));
    b->heard_n = b->heard_head = 0;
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
                /* One number, two bodies: no AP does that, so there is
                 * nothing to wait for. */
                pend(&b->pend_forged, ap, rsn, BP_WHY_SAME_PN, us, id);
                commit(&b->forged, &b->pend_forged, 0, now);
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
    pend(&b->pend_replay, ap, rsn, BP_WHY_STALE_PN, us, id);
    other_stream(ap, rsn, us, now);
}

static void judge(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                  uint64_t id, time_t now) {
    bcn_prot_t *b = &ap->bp;
    const int64_t us = rsn->cap_us > 0 ? rsn->cap_us
                                       : (int64_t)sloth_mono_ms() * 1000;

    if (!rsn->mme_present || !rsn->mme_is_last || !rsn->mme_valid) {
        /* Four octets after the MME are an FCS a second radio's driver
         * left on without saying so, not an element. */
        if (rsn->mme_present && rsn->mme_tail == 4) return;
        int why = !rsn->mme_present ? BP_WHY_NO_MME
                : !rsn->mme_is_last ? BP_WHY_NOT_LAST : BP_WHY_MIC_LEN;
        pend(&b->pend_forged, ap, rsn, why, us, id);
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
        pend(&b->pend_forged, ap, rsn,
             rsn->mme_mic_len != ap->mme_mic_len ? BP_WHY_MIC_LEN
                                                 : BP_WHY_KEY_ID, us, id);
        other_stream(ap, rsn, us, now);
        return;
    }
    if (rsn->mme_bipn <= ap->mme_bipn_max) {
        judge_old_bipn(ap, rsn, us, id, now);
        return;
    }
    if (b->pend_forged.n && us - b->pend_forged.us > BP_CONFIRM_US)
        commit(&b->forged, &b->pend_forged, id, now);
    if (b->pend_replay.n && us - b->pend_replay.us > BP_CONFIRM_US)
        commit(&b->replay, &b->pend_replay, id, now);
    follow(ap, rsn, us, now);
}

void bcn_prot_merge(beacon_ap_t *ap, const beacon_rsn_t *rsn,
                    uint64_t event_id, time_t now) {
    /* A cut or malformed beacon may have lost its MME, which is the
     * element at the end: it says nothing either way. */
    if (rsn->snapped || rsn->ie_overruns) return;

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
    follow(ap, rsn, rsn->cap_us > 0 ? rsn->cap_us
                                    : (int64_t)sloth_mono_ms() * 1000, now);
}
