#include <string.h>
#include "probe_feature.h"
#include "bytes.h"
#include "siphash.h"

/* Per-burst probe-request feature record (#229 slice A1). The contract,
 * the mask list and its sources are in include/probe_feature.h. Nothing
 * calls this file. */

/* WSC 2.0 section 12 attribute types whose value is the state of a
 * registration in progress (the same table src/eap_parse.h cites). */
#define PFEAT_WSC_ASSOC_STATE   0x1002
#define PFEAT_WSC_CONFIG_ERROR  0x1009
#define PFEAT_WSC_DEV_PWD_ID    0x1012

/* ── Element extractor ──────────────────────────────────────────── */

static uint64_t fnv1a64(const uint8_t *p, int n) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (int i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

/* A second copy of a single-instance element is a malformed list. */
static int elem_put(pfeat_elem_t *e, const uint8_t *body, int len) {
    if (e->present) return -1;
    e->present = 1;
    e->len     = (uint8_t)len;
    int n = len < PFEAT_ELEM_MAX ? len : PFEAT_ELEM_MAX;
    if (n > 0) memcpy(e->b, body, (size_t)n);
    return 0;
}

/* Zero the value octets of the three state attributes in a copy of a
 * WPS element's attribute list. -1 when the attributes do not tile it. */
static int wps_mask(uint8_t *m, int len) {
    tlv_it_t it;
    uint16_t type;
    int alen;
    const uint8_t *abody;
    int st;
    tlv_init16(&it, m, len, 1);
    while ((st = tlv_next(&it, &type, &alen, &abody)) == TLV_OK) {
        if (type == PFEAT_WSC_ASSOC_STATE ||
            type == PFEAT_WSC_CONFIG_ERROR ||
            type == PFEAT_WSC_DEV_PWD_ID) {
            if (alen > 0) memset(m + (abody - m), 0, (size_t)alen);
        }
    }
    return st == TLV_END ? 0 : -1;
}

static int vendor_put(pfeat_ie_t *out, const uint8_t *body, int len) {
    static const uint8_t ms_oui[3] = { 0x00, 0x50, 0xf2 };
    if (len < 3) return -1;
    /* memset and memcpy, not assignment: the record is compared with
     * memcmp(), so its padding must be zero too. */
    pfeat_vendor_t v;
    memset(&v, 0, sizeof(v));
    memcpy(v.oui, body, 3);
    const uint8_t *vb = body + 3;
    int vlen = len - 3;
    if (vlen > 0) {
        v.has_type = 1;
        v.type     = vb[0];
        vb++;
        vlen--;
    }
    /* The masked copy: an element body is at most 255 octets. */
    uint8_t m[255] = { 0 };
    if (vlen > 0) memcpy(m, vb, (size_t)vlen);
    if (v.has_type && v.type == 0x04 && memcmp(v.oui, ms_oui, 3) == 0) {
        v.wps = 1;
        if (wps_mask(m, vlen) != 0) return -1;
    }
    v.len  = (uint8_t)vlen;
    v.hash = fnv1a64(m, vlen);
    int n = vlen < PFEAT_VENDOR_BODY ? vlen : PFEAT_VENDOR_BODY;
    if (n > 0) memcpy(v.body, m, (size_t)n);
    if (out->n_vendor < PFEAT_VENDOR_MAX)
        memcpy(&out->vendor[out->n_vendor++], &v, sizeof(v));
    else
        out->vendor_trunc = 1;
    return 0;
}

static int extract(const uint8_t *ies, int ielen, const uint8_t key[16],
                   pfeat_ie_t *out, pfeat_ssid_t *ssid) {
    if (ielen < 0 || (!ies && ielen > 0)) return -1;
    if (ssid && !key) return -1;

    int seen_ssid = 0, seen_ds = 0;
    tlv_it_t it;
    uint16_t tag;
    int len, st;
    const uint8_t *body;
    tlv_init(&it, ies, ielen);
    while ((st = tlv_next(&it, &tag, &len, &body)) == TLV_OK) {
        uint16_t rec = tag;
        int rc = 0;
        switch (tag) {
        case 0:                                   /* SSID */
            if (seen_ssid || len > 32) return -1;
            seen_ssid = 1;
            if (ssid) {
                ssid->present = 1;
                if (len == 0) ssid->wildcard = 1;
                else          ssid->digest = siphash24(key, body, (size_t)len);
            }
            break;
        case 1:                                   /* Supported Rates */
            if (len < 1 || len > 8) return -1;
            rc = elem_put(&out->rates, body, len);
            break;
        case 3:                                   /* DSSS Parameter Set */
            if (seen_ds || len != 1) return -1;
            seen_ds = 1;                          /* masked: not stored */
            break;
        case 45:                                  /* HT Capabilities */
            if (len != 26) return -1;
            rc = elem_put(&out->ht, body, len);
            break;
        case 50:                                  /* Extended Supported Rates */
            if (len < 1) return -1;
            rc = elem_put(&out->xrates, body, len);
            break;
        case 127:                                 /* Extended Capabilities */
            if (len < 1) return -1;
            rc = elem_put(&out->extcap, body, len);
            break;
        case 191:                                 /* VHT Capabilities */
            if (len != 12) return -1;
            rc = elem_put(&out->vht, body, len);
            break;
        case 221:                                 /* Vendor Specific */
            rc = vendor_put(out, body, len);
            break;
        case 255:                                 /* Element ID Extension */
            if (len < 1) return -1;
            rec = (uint16_t)(PFEAT_TAG_EXT | body[0]);
            if (body[0] == 35)       rc = elem_put(&out->he,  body + 1, len - 1);
            else if (body[0] == 108) rc = elem_put(&out->eht, body + 1, len - 1);
            break;
        default:
            break;
        }
        if (rc != 0) return -1;
        if (out->n_tags < PFEAT_TAGS_MAX) out->tags[out->n_tags++] = rec;
        else                              out->tags_trunc = 1;
    }
    return st == TLV_END ? 0 : -1;
}

int pfeat_ie_extract(const uint8_t *ies, int ielen, const uint8_t key[16],
                     pfeat_ie_t *out, pfeat_ssid_t *ssid) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (ssid) memset(ssid, 0, sizeof(*ssid));
    if (extract(ies, ielen, key, out, ssid) == 0) return 0;
    /* A rejected list leaves nothing behind, not a half-filled record. */
    memset(out, 0, sizeof(*out));
    if (ssid) memset(ssid, 0, sizeof(*ssid));
    return -1;
}

/* ── Burst aggregator ───────────────────────────────────────────── */

void pfeat_agg_init(pfeat_agg_t *a, const uint8_t key[16],
                    pfeat_emit_fn emit, void *ctx) {
    if (!a) return;
    memset(a, 0, sizeof(*a));
    if (!key) return;                 /* no key, no digests: stay off */
    memcpy(a->key, key, 16);
    a->emit = emit;
    a->ctx  = ctx;
    a->on   = 1;
}

static void close_slot(pfeat_agg_t *a, int i) {
    a->n_bursts++;
    if (a->emit) a->emit(&a->open[i], a->ctx);
    a->used[i] = 0;
}

/* The window [first, first + PFEAT_BURST_US) holds `t`. Capture
 * timestamps can step back; a time before the burst began makes the
 * unsigned difference wrap to a huge value, which is outside the
 * window, as it should be. */
static int in_window(const pfeat_burst_t *b, uint64_t t) {
    return t - b->first_us < PFEAT_BURST_US;
}

static int find_slot(const pfeat_agg_t *a, const uint8_t mac[6], uint8_t band) {
    for (int i = 0; i < PFEAT_OPEN_MAX; i++)
        if (a->used[i] && a->open[i].band == band &&
            memcmp(a->open[i].mac, mac, 6) == 0)
            return i;
    return -1;
}

/* A free slot, or the oldest burst's after closing it early. A flood
 * of addresses therefore costs open bursts their tails, each marked,
 * and never memory. */
static int take_slot(pfeat_agg_t *a) {
    int oldest = 0;
    for (int i = 0; i < PFEAT_OPEN_MAX; i++) {
        if (!a->used[i]) return i;
        if (a->open[i].first_us < a->open[oldest].first_us) oldest = i;
    }
    a->open[oldest].partial |= PFEAT_PART_EVICTED;
    a->n_evicted++;
    close_slot(a, oldest);
    return oldest;
}

int pfeat_agg_observe(pfeat_agg_t *a, const pfeat_frame_t *f) {
    if (!a) return PFEAT_BAD_ARG;
    if (!a->on) return PFEAT_OFF;
    if (!f || (f->ta[0] & 0x01) ||
        f->band < PFEAT_BAND_2G4 || f->band > PFEAT_BAND_6G ||
        f->ifidx >= PFEAT_IF_MAX || f->seq > 0x0fff) {
        a->n_bad_arg++;
        return PFEAT_BAD_ARG;
    }

    pfeat_ie_t   ie;
    pfeat_ssid_t ss;
    if (pfeat_ie_extract(f->ies, f->ielen, a->key, &ie, &ss) != 0) {
        a->n_rejected++;
        return PFEAT_BAD_IE;
    }

    int i = find_slot(a, f->ta, f->band);
    if (i >= 0 && !in_window(&a->open[i], f->ts_us)) {
        close_slot(a, i);
        i = -1;
    }

    pfeat_burst_t *b;
    if (i < 0) {
        i = take_slot(a);
        b = &a->open[i];
        memset(b, 0, sizeof(*b));
        a->used[i] = 1;
        memcpy(b->mac, f->ta, 6);
        b->addr_local = (f->ta[0] & 0x02) ? 1 : 0;
        b->band       = f->band;
        b->first_us   = f->ts_us;
        b->last_us    = f->ts_us;
        b->seq_first  = f->seq;
        memcpy(&b->ie, &ie, sizeof(ie));
        /* A frame stamped before the retune wraps and is not marked. */
        if (a->hop_seen[f->ifidx] &&
            f->ts_us - a->hop_us[f->ifidx] < PFEAT_BURST_US)
            b->partial |= PFEAT_PART_HOP_HEAD;
    } else {
        b = &a->open[i];
        if (memcmp(&b->ie, &ie, sizeof(ie)) != 0) b->ie_varied = 1;
    }

    if (b->n_frames < PFEAT_FRAMES_MAX) {
        pfeat_frame_obs_t *o = &b->frame[b->n_frames++];
        o->dt_us   = (uint32_t)(f->ts_us - b->first_us);
        o->seq     = f->seq;
        o->channel = f->channel;
        o->ifidx   = f->ifidx;
        o->rssi    = f->rssi;
    }
    if (b->frames_total < UINT16_MAX) b->frames_total++;
    if (f->ts_us > b->last_us) b->last_us = f->ts_us;
    b->seq_last = f->seq;
    b->if_mask |= (uint8_t)(1u << f->ifidx);

    if (ss.present && ss.wildcard) {
        if (b->wildcard < UINT16_MAX) b->wildcard++;
    } else if (ss.present) {
        int k;
        for (k = 0; k < b->n_ssid; k++)
            if (b->ssid[k] == ss.digest) break;
        if (k == b->n_ssid) {
            if (b->n_ssid < PFEAT_SSID_MAX) b->ssid[b->n_ssid++] = ss.digest;
            else                            b->ssid_trunc = 1;
        }
    }
    a->n_frames++;
    return PFEAT_OK;
}

void pfeat_agg_hop(pfeat_agg_t *a, uint8_t ifidx, uint64_t now_us) {
    if (!a || !a->on || ifidx >= PFEAT_IF_MAX) return;
    a->hop_seen[ifidx] = 1;
    a->hop_us[ifidx]   = now_us;
    for (int i = 0; i < PFEAT_OPEN_MAX; i++) {
        if (!a->used[i]) continue;
        pfeat_burst_t *b = &a->open[i];
        if ((b->if_mask & (1u << ifidx)) && in_window(b, now_us))
            b->partial |= PFEAT_PART_HOP_TAIL;
    }
}

int pfeat_agg_flush(pfeat_agg_t *a, uint64_t now_us) {
    if (!a || !a->on) return 0;
    int n = 0;
    for (int i = 0; i < PFEAT_OPEN_MAX; i++) {
        if (!a->used[i]) continue;
        const pfeat_burst_t *b = &a->open[i];
        /* Here the wrap would close a burst that has not begun by
         * `now_us`, so the order is tested first. */
        if (now_us >= b->first_us && now_us - b->first_us >= PFEAT_BURST_US) {
            close_slot(a, i);
            n++;
        }
    }
    return n;
}

int pfeat_agg_open_count(const pfeat_agg_t *a) {
    if (!a || !a->on) return 0;
    int n = 0;
    for (int i = 0; i < PFEAT_OPEN_MAX; i++)
        if (a->used[i]) n++;
    return n;
}

/* ── Pair features ──────────────────────────────────────────────── */

static uint32_t bits_differ(const uint8_t *x, const uint8_t *y, int n) {
    uint32_t c = 0;
    for (int i = 0; i < n; i++) {
        uint8_t d = (uint8_t)(x[i] ^ y[i]);
        while (d) { c += d & 1u; d >>= 1; }
    }
    return c;
}

static int imin(int x, int y) { return x < y ? x : y; }
static int iabs(int x)        { return x < 0 ? -x : x; }

/* One capability element against its counterpart. An element only one
 * side has differs in every bit of its length; one both have differs
 * in the bits of the common kept octets plus every bit of the length
 * difference. */
static void elem_dist(const pfeat_elem_t *x, const pfeat_elem_t *y,
                      pfeat_pair_t *o) {
    if (!x->present && !y->present) return;
    if (x->present != y->present) {
        o->ie_presence++;
        o->ie_bits_cap += 8u * (x->present ? x->len : y->len);
        return;
    }
    int common = imin(x->len, y->len);
    if (common > PFEAT_ELEM_MAX) o->ie_lower_bound = 1;
    o->ie_bits_cap += bits_differ(x->b, y->b, imin(common, PFEAT_ELEM_MAX));
    o->ie_bits_cap += 8u * (uint32_t)iabs(x->len - y->len);
}

static int vendor_same_kind(const pfeat_vendor_t *x, const pfeat_vendor_t *y) {
    return memcmp(x->oui, y->oui, 3) == 0 && x->has_type == y->has_type &&
           x->type == y->type;
}

/* Vendor elements pair up in order by (OUI, type). A matched pair
 * differs in the bits of its kept prefix plus the length difference,
 * and by at least one bit when only the whole-body hash tells them
 * apart; one left without a partner differs in all of it, its four
 * header octets included. */
static void vendor_dist(const pfeat_ie_t *x, const pfeat_ie_t *y,
                        pfeat_pair_t *o) {
    uint8_t taken[PFEAT_VENDOR_MAX];
    memset(taken, 0, sizeof(taken));
    for (int i = 0; i < x->n_vendor; i++) {
        const pfeat_vendor_t *vx = &x->vendor[i];
        int j;
        for (j = 0; j < y->n_vendor; j++)
            if (!taken[j] && vendor_same_kind(vx, &y->vendor[j])) break;
        if (j == y->n_vendor) {
            o->ie_presence++;
            o->ie_bits_vendor += 8u * ((uint32_t)vx->len + 4u);
            continue;
        }
        taken[j] = 1;
        const pfeat_vendor_t *vy = &y->vendor[j];
        int common = imin(vx->len, vy->len);
        uint32_t d = bits_differ(vx->body, vy->body,
                                 imin(common, PFEAT_VENDOR_BODY));
        d += 8u * (uint32_t)iabs(vx->len - vy->len);
        if (vx->hash != vy->hash) {
            if (common > PFEAT_VENDOR_BODY) o->ie_lower_bound = 1;
            if (d == 0) d = 1;
        }
        o->ie_bits_vendor += d;
    }
    for (int j = 0; j < y->n_vendor; j++) {
        if (taken[j]) continue;
        o->ie_presence++;
        o->ie_bits_vendor += 8u * ((uint32_t)y->vendor[j].len + 4u);
    }
}

static void ie_dist(const pfeat_burst_t *a, const pfeat_burst_t *b,
                    pfeat_pair_t *o) {
    const pfeat_ie_t *x = &a->ie, *y = &b->ie;
    o->ie_valid = 1;
    if (x->n_tags != y->n_tags ||
        memcmp(x->tags, y->tags, sizeof(x->tags[0]) * x->n_tags) != 0)
        o->ie_tags_differ = 1;
    if (x->tags_trunc || y->tags_trunc || x->vendor_trunc || y->vendor_trunc ||
        a->ie_varied || b->ie_varied)
        o->ie_lower_bound = 1;
    elem_dist(&x->rates,  &y->rates,  o);
    elem_dist(&x->xrates, &y->xrates, o);
    elem_dist(&x->ht,     &y->ht,     o);
    elem_dist(&x->vht,    &y->vht,    o);
    elem_dist(&x->he,     &y->he,     o);
    elem_dist(&x->eht,    &y->eht,    o);
    elem_dist(&x->extcap, &y->extcap, o);
    vendor_dist(x, y, o);
    o->ie_bits = o->ie_bits_cap + o->ie_bits_vendor;
}

static void timing_dist(const pfeat_burst_t *a, const pfeat_burst_t *b,
                        pfeat_pair_t *o) {
    if (a->partial || b->partial || a->n_frames < 2 || b->n_frames < 2) return;
    int gaps = imin(a->n_frames, b->n_frames) - 1;
    uint64_t sum = 0;
    for (int i = 0; i < gaps; i++) {
        int64_t ga = (int64_t)a->frame[i + 1].dt_us - (int64_t)a->frame[i].dt_us;
        int64_t gb = (int64_t)b->frame[i + 1].dt_us - (int64_t)b->frame[i].dt_us;
        int64_t d  = ga - gb;
        sum += (uint64_t)(d < 0 ? -d : d);
    }
    int fd = iabs((int)a->frames_total - (int)b->frames_total);
    o->timing_valid  = 1;
    o->timing_us     = (uint32_t)(sum / (uint64_t)gaps);
    o->frames_differ = (uint8_t)(fd > 255 ? 255 : fd);
}

static void ssid_overlap(const pfeat_burst_t *a, const pfeat_burst_t *b,
                         pfeat_pair_t *o) {
    if (a->ssid_trunc || b->ssid_trunc) return;
    if (a->n_ssid == 0 && b->n_ssid == 0) return;
    int common = 0;
    for (int i = 0; i < a->n_ssid; i++)
        for (int j = 0; j < b->n_ssid; j++)
            if (a->ssid[i] == b->ssid[j]) { common++; break; }
    o->ssid_valid  = 1;
    o->ssid_common = (uint8_t)common;
    o->ssid_union  = (uint8_t)(a->n_ssid + b->n_ssid - common);
}

void pfeat_pair(const pfeat_burst_t *a, const pfeat_burst_t *b,
                pfeat_pair_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!a || !b) return;

    if (a->band == b->band && a->band != PFEAT_BAND_NONE) ie_dist(a, b, out);
    timing_dist(a, b, out);
    ssid_overlap(a, b, out);

    const pfeat_burst_t *early = a->first_us <= b->first_us ? a : b;
    const pfeat_burst_t *late  = early == a ? b : a;
    if (early->last_us < late->first_us) {
        out->seam_valid  = 1;
        out->seam_gap_us = late->first_us - early->last_us;
        out->seq_delta   = (uint16_t)(((unsigned)late->seq_first + 4096u -
                                       (unsigned)early->seq_last) & 0x0fffu);
    }
}

/* ── Cannot-link rules ──────────────────────────────────────────── */

int pfeat_span_add(pfeat_span_t *s, const pfeat_burst_t *b) {
    if (!s || !b) return -1;
    if (!s->set) {
        s->set = 1;
        memcpy(s->mac, b->mac, 6);
        s->first_us = b->first_us;
        s->last_us  = b->last_us;
        return 0;
    }
    if (memcmp(s->mac, b->mac, 6) != 0) return -1;
    if (b->first_us < s->first_us) s->first_us = b->first_us;
    if (b->last_us  > s->last_us)  s->last_us  = b->last_us;
    return 0;
}

/* `old` stopped before `new` started, with a silence the seam allows. */
static int seam_between(const pfeat_span_t *old, const pfeat_span_t *new_) {
    return old->last_us < new_->first_us &&
           new_->first_us - old->last_us <= PFEAT_SEAM_MAX_US;
}

static unsigned phy_set(const pfeat_ie_t *ie) {
    return (ie->ht.present  ? 1u : 0u) | (ie->vht.present ? 2u : 0u) |
           (ie->he.present  ? 4u : 0u) | (ie->eht.present ? 8u : 0u);
}

void pfeat_cannot_link(const pfeat_span_t *sa, const pfeat_burst_t *a,
                       const pfeat_span_t *sb, const pfeat_burst_t *b,
                       pfeat_rules_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!sa || !sb || !a || !b || !sa->set || !sb->set ||
        memcmp(sa->mac, a->mac, 6) != 0 || memcmp(sb->mac, b->mac, 6) != 0) {
        out->invalid     = 1;
        out->interleaved = 1;
        out->capability  = 1;
        out->no_seam     = 1;
        return;
    }
    if (memcmp(sa->mac, sb->mac, 6) == 0) {
        out->same_address = 1;
        return;
    }
    if (sa->first_us <= sb->last_us && sb->first_us <= sa->last_us)
        out->interleaved = 1;
    if (!seam_between(sa, sb) && !seam_between(sb, sa))
        out->no_seam = 1;
    if (a->band == b->band && a->band != PFEAT_BAND_NONE &&
        !a->ie_varied && !b->ie_varied) {
        out->capability_checked = 1;
        if (phy_set(&a->ie) != phy_set(&b->ie)) out->capability = 1;
    }
}
