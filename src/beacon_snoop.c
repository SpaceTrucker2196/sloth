#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>
#include <pthread.h>
#include "sloth.h"
#include "sloth_clock.h"
#include "beacon_snoop.h"
#include "dot11_frame.h"
#include "sensor_health.h"
#include "bytes.h"
#include "dot11_ie.h"
#include "rsn_ie.h"
#include "wifi_oui_attacker.h"
#include "ev_cite.h"
#include "mle.h"       /* MLE_TYPE_BASIC */
#include "wifi_freq.h"
#include "rf_distance.h"
#include "tune.h"

static beacon_ap_t     g_aps[MAX_BEACON_APS];
static int             g_count = 0;
static pthread_mutex_t g_mu    = PTHREAD_MUTEX_INITIALIZER;

/* No real AP's BSSID is all-zero or carries the group bit (#269) — a
 * frame reporting one is corrupt or forged, not a new AP. Admitting it
 * anyway gave `rule_mgmt_fuzz` a frame_count of 1 to compute a
 * "per 100 frames" rate from. Same pair karma_detect.c already keys
 * on `f->bssid`; a local copy here rather than a shared header, same
 * as the other two independent copies of mac_is_zero() in this tree
 * (camera_join.c, devices.c). */
static int mac_is_zero(const uint8_t m[6]) {
    static const uint8_t z[6] = {0};
    return memcmp(m, z, 6) == 0;
}
static int mac_is_group(const uint8_t m[6]) { return (m[0] & 0x01) != 0; }

/* ── BSSIDs the table has forgotten (#188) ─────────────────────
 *
 * The table drops an entry BEACON_AGE_SECS after it was last heard, or
 * sooner when it is full, and the same AP heard again is inserted as if
 * for the first time. EVIL_TWIN's late-arrival signal reads that insert
 * as "the copy arrived after the original", so a router at the edge of
 * range that fell silent for five minutes lifted a pair to CRIT. This
 * is what lets an insert be told from a return.
 *
 * Shape: a ring of (BSSID, the SSID it carried when dropped, the
 * radio's band, enc and vendor-IE hash then, monotonic time it was
 * dropped), newest last, all under g_mu. Static,
 * so nothing is allocated on the frame path; the scan is linear and
 * runs when an entry is dropped, created or renamed, never per beacon
 * of a settled AP.
 *
 * Keyed on the name as well as the address. The question the signal
 * asks is whether this SSID has been heard from this BSSID before, and
 * a BSSID-only memory would let a transmitter make itself "known" by
 * beaconing any name once, five minutes ahead. With the name in the
 * key it has to have sent the name it is copying, and that earlier
 * moment was judged as the arrival it was. The name itself is kept and
 * compared, not a digest of it: the transmitter chooses its SSID, and a
 * second name with the same 32-bit FNV-1a as the one it means to copy
 * takes seconds to find, which made the alibi above available again
 * under a name that copies nothing. An entry dropped while its
 * SSID was still hidden is not remembered: there is no name to key.
 *
 * Capacity 4096: sixteen times the table, 64 bytes each, 256 KiB. For
 * the session, with no age-out, as ruled: a neighbour's router that
 * was last heard on Monday is not an arrival on Thursday. What bounds
 * it is the ring. When it is full the oldest memory is overwritten,
 * and from then on "not found" no longer means "never heard": a BSSID
 * dropped before the overwritten one would read as new. So an entry
 * the memory does not know is stamped UNSURE, which the scorer treats
 * as no arrival, until the memory again reaches back
 * BEACON_RECALL_TRUST_S. A day: past that an AP that returns is
 * counted as new, which is also what "new in 24 h" means elsewhere.
 * That is the quiet failure, and it has a cost that is stated in the
 * EVIL_TWIN assessment: a site that forgets more than 4096 BSSIDs a
 * day, or a beacon flood of random addresses, turns the signal off.
 *
 * It replaces the time-window guard a full table had (evict_age_s1):
 * an entry dropped for room is remembered like one dropped for age, so
 * its re-insert is known exactly, and a BSSID never heard before that
 * arrives at a full table is still an arrival.
 *
 * Two ways round it, and what closes each (#194, 2026-11-12):
 *
 * Announce ahead. One beacon carrying the SSID to be copied, sent when
 * its own arrival is not judged as one or judged on nothing (another
 * band, another security, no or other vendor IEs), then silence for
 * BEACON_AGE_SECS, made the real start a return. So a memory also
 * keeps what the radio looked like: its band, its `enc` and its
 * vendor-IE hash. A return is a return only as the same radio; one
 * that comes back on another band, under another security, or with
 * other vendor IEs, is an arrival. An unknown value on the returning
 * side (band of channel 0, no vendor IEs yet) cannot say "different"
 * and is not; an unknown value in the memory is different from any
 * known one, so an announcement on channel 0 or with no vendor IEs
 * vouches for nothing. What is left: an announcement as the same radio
 * at a moment the gap does not count (inside twin.late_arrival_s of
 * the original's first sighting, while the sensor moves). Not closed:
 * the edge-of-range AP heard once is the same beacon, and a minimum
 * presence before a memory counts would cost that AP, which is the
 * case the memory exists for, and only lengthen the announcement.
 *
 * Beacon flood. About 4,400 beacons from random addresses overflowed
 * the ring and turned the signal off for a day. An entry first heard
 * while the new-BSSID rate is at a flood (BEACON_FLOOD's own test:
 * beacon.flood_thresh new BSSIDs inside beacon.flood_window_s) is not
 * remembered when dropped (`flood_born`). The first
 * BEACON_RECALL_SETTLE_S after the table was empty are exempt, up to a
 * table's worth of entries (MAX_BEACON_APS): every AP in range is first
 * heard in one hop pass at sensor start (22 s at worst at the default
 * dwell), which is a burst at any density and no flood, and a flood
 * started then can leave no more memories than the table holds. What remains is a flood kept
 * under the threshold: at the defaults, 4096 distinct names at under
 * 40 new BSSIDs in 10 s, about 17 minutes, which BEACON_FLOOD does not
 * report. Cost: an AP first heard during a flood, or in a burst after
 * the settle (driving into a dense street), is an arrival when it
 * returns; on a moving sensor the twin scorer ignores arrivals until
 * twin.late_arrival_s after it stops. */
#define BEACON_RECALL_MAX      4096
#define BEACON_RECALL_TRUST_S  86400
#define BEACON_RECALL_SETTLE_S 60

typedef struct {
    uint8_t  bssid[6];
    uint8_t  used;          /* 0: superseded by a later memory of the pair */
    uint8_t  band;          /* wifi_band_t; 0 unknown */
    char     ssid[33];      /* as beacon_ap_t.ssid: 32 octets and a NUL */
    char     enc[10];       /* as beacon_ap_t.enc */
    uint32_t vendor_ies_hash;   /* 0 unknown */
    uint64_t dropped_ms;    /* monotonic */
} beacon_recall_t;

static beacon_recall_t g_recall[BEACON_RECALL_MAX];
static int             g_recall_n;      /* slots in use, holes included */
static int             g_recall_head;   /* next slot written */
static int             g_recall_lost;   /* a live memory was overwritten */
static uint64_t        g_recall_reach_ms;   /* ... dropped at this time */
static time_t          g_listen_since;  /* wall; first insert into an empty table */
static int             g_listen_new;    /* entries created since then */

/* The band as the twin scorer reads it (twin_ap_band()): 6 GHz only on
 * the HE 6 GHz Operation Information source. */
static uint8_t recall_band(const beacon_ap_t *ap) {
    if (ap->channel <= 0) return WIFI_BAND_UNKNOWN;
    if (ap->channel_source == CH_SRC_HE_6GHZ) return WIFI_BAND_6GHZ;
    return (uint8_t)wifi_freq_infer_band(ap->channel);
}

/* The address first: it differs in nearly every slot, so the name is
 * compared about once a scan. 32 octets, as much as the table holds. */
static beacon_recall_t *recall_find(const uint8_t bssid[6], const char *ssid) {
    for (int k = 0; k < g_recall_n; k++) {
        beacon_recall_t *r = &g_recall[(g_recall_head - 1 - k +
                                        2 * BEACON_RECALL_MAX) %
                                       BEACON_RECALL_MAX];
        if (r->used && memcmp(r->bssid, bssid, 6) == 0 &&
            strncmp(r->ssid, ssid, 32) == 0)
            return r;
    }
    return NULL;
}

/* The table is dropping `ap`. Caller holds g_mu. */
static void recall_note_dropped(const beacon_ap_t *ap, uint64_t now_ms) {
    if (!ap->ssid[0]) return;
    /* Born in a flood: the flood is what would fill the ring. An older
     * memory of the pair, from before the flood, is left standing. */
    if (ap->flood_born) return;
    beacon_recall_t *old = recall_find(ap->bssid, ap->ssid);
    if (old) old->used = 0;     /* one memory per pair, the newest */
    beacon_recall_t *r = &g_recall[g_recall_head];
    if (g_recall_n == BEACON_RECALL_MAX) {
        if (r->used) {
            g_recall_lost     = 1;
            g_recall_reach_ms = r->dropped_ms;
        }
    } else {
        g_recall_n++;
    }
    memcpy(r->bssid, ap->bssid, 6);
    r->used       = 1;
    r->band       = recall_band(ap);
    snprintf(r->ssid, sizeof(r->ssid), "%.32s", ap->ssid);
    snprintf(r->enc, sizeof(r->enc), "%.9s", ap->enc);
    r->vendor_ies_hash = ap->fp.vendor_ies_hash;
    r->dropped_ms = now_ms;
    g_recall_head = (g_recall_head + 1) % BEACON_RECALL_MAX;
}

/* What beacon_ap_t.arrival should say for `ap`'s name on its address
 * now. Read after the entry's band, enc and vendor-IE hash are set. */
static uint8_t recall_arrival(const beacon_ap_t *ap, uint64_t now_ms) {
    /* An empty name finds nothing: a hidden entry is never remembered. */
    const beacon_recall_t *r = recall_find(ap->bssid, ap->ssid);
    if (r) {
        uint8_t band = recall_band(ap);
        if (band != WIFI_BAND_UNKNOWN && band != r->band)
            return BEACON_ARRIVAL_NEW;
        if (strncmp(ap->enc, r->enc, sizeof(r->enc)) != 0)
            return BEACON_ARRIVAL_NEW;
        if (ap->fp.vendor_ies_hash &&
            ap->fp.vendor_ies_hash != r->vendor_ies_hash)
            return BEACON_ARRIVAL_NEW;
        return BEACON_ARRIVAL_RETURN;
    }
    if (g_recall_lost &&
        now_ms - g_recall_reach_ms < (uint64_t)BEACON_RECALL_TRUST_S * 1000u)
        return BEACON_ARRIVAL_UNSURE;
    return BEACON_ARRIVAL_NEW;
}

/* Contract in beacon_snoop.h. The same test recall_arrival() makes, so
 * `quiet` is exactly "an unknown entry would be stamped UNSURE now". */
void beacon_recall_stat(beacon_recall_stat_t *out, uint64_t now_ms) {
    pthread_mutex_lock(&g_mu);
    out->slots      = g_recall_n;
    out->max        = BEACON_RECALL_MAX;
    out->overflowed = g_recall_lost;
    out->reach_s    = -1;
    out->quiet      = 0;
    out->quiet_s    = 0;
    if (g_recall_lost) {
        uint64_t back = now_ms >= g_recall_reach_ms ? now_ms - g_recall_reach_ms : 0;
        uint64_t trust = (uint64_t)BEACON_RECALL_TRUST_S * 1000u;
        out->reach_s = (long long)(back / 1000u);
        if (back < trust) {
            out->quiet   = 1;
            out->quiet_s = (long long)((trust - back + 999u) / 1000u);
        }
    }
    pthread_mutex_unlock(&g_mu);
}

/* Ring of timestamps of recently first-seen BSSIDs — the beacon-flood
 * signal (roadmap B4). Written under g_mu from beacon_record's new-entry
 * path; read (with its own lock) by beacon_recent_new_bssids. Sized so a
 * flood well above the alert threshold still fits the window. */
#define BEACON_NEW_TS_RING 256
static time_t   g_new_bssid_ts[BEACON_NEW_TS_RING];
/* Parallel to the stamps (#92 slice 4): the beacon that introduced each
 * new BSSID, so the flood's citation is a frame its count included. */
static uint64_t g_new_bssid_ev[BEACON_NEW_TS_RING];
static int      g_new_bssid_head;

/* The flood count, BEACON_FLOOD's and the memory's (#194). Caller
 * holds g_mu. */
static int new_bssids_locked(time_t now, int window_s) {
    int n = 0;
    for (int i = 0; i < BEACON_NEW_TS_RING; i++)
        if (g_new_bssid_ts[i] && now - g_new_bssid_ts[i] <= window_s) n++;
    return n;
}

/* Caller must hold g_mu. */
static void note_new_bssid(time_t now, uint64_t event_id) {
    g_new_bssid_ts[g_new_bssid_head] = now;
    g_new_bssid_ev[g_new_bssid_head] = event_id;
    g_new_bssid_head = (g_new_bssid_head + 1) % BEACON_NEW_TS_RING;
}

/* Bounded, printable-ASCII copy of a WPS TLV string attribute into a
 * fixed field. The attribute body is not NUL-terminated in the frame,
 * and a hostile AP can claim any length the enclosing IE has room for —
 * the iterator in the caller only proves the bytes exist in the IE,
 * not that they fit the destination, so the copy is clamped here
 * regardless of what the attribute claims.
 *
 * The alphabet is bounded for the same reason the length is: every byte
 * is attacker-chosen. WFA WPS 2.0 §12 defines all four of these
 * attributes as ASCII strings, so anything outside 0x20..0x7e is
 * already not a conforming value. When this filter landed (#77), TPRINT
 * in the ANSI-fallback builds was plain printf and json_escape passed
 * octets >= 0x80 through; since #138 both sanitise for every field
 * (src/netstr.h), so this ASCII-only alphabet is now the stricter
 * per-field rule on top of that floor, kept because the spec asks for
 * ASCII.
 *
 * Strip rather than reject: these are forensic fingerprint fields, and
 * discarding the whole string on one bad byte would let a hostile AP
 * suppress the leak this slice exists to surface. Same reasoning as
 * sanitize_copy() in src/cleartext_creds.c; src/snmp_snoop.c rejects
 * instead because a community string with control bytes is not a
 * community string, whereas a partly-mangled model name is still
 * evidence. The bound is on the write index, not a pre-clamp of `len`,
 * so a long attribute of mostly control bytes still yields the
 * printable bytes that sit past the first dst_sz of input. */
static void wps_attr_str(char *dst, size_t dst_sz,
                          const uint8_t *data, uint16_t len) {
    size_t j = 0;
    for (uint16_t i = 0; i < len && j + 1 < dst_sz; i++) {
        unsigned char c = data[i];
        if (c >= 0x20 && c < 0x7f) dst[j++] = (char)c;
    }
    dst[j] = '\0';
}

int beacon_flood_evidence(time_t now, int window_s, uint64_t *out, int max) {
    if (!out || max <= 0) return 0;
    int k = 0;
    pthread_mutex_lock(&g_mu);
    for (int step = 1; step <= BEACON_NEW_TS_RING && k < max; step++) {
        int slot = (g_new_bssid_head - step + BEACON_NEW_TS_RING)
                   % BEACON_NEW_TS_RING;
        /* The count's own window test, so a cited beacon was counted. */
        if (!g_new_bssid_ts[slot] || now - g_new_bssid_ts[slot] > window_s)
            continue;
        if (g_new_bssid_ev[slot]) out[k++] = g_new_bssid_ev[slot];
    }
    pthread_mutex_unlock(&g_mu);
    ev_cite_reverse(out, k);
    return k;
}

int beacon_ap_evidence(const beacon_ap_t *ap, uint64_t *out, int max) {
    if (!ap) return 0;
    return ev_cite_flatten(ap->ev_ids, BEACON_EVIDENCE_IDS,
                           ap->ev_n, ap->ev_head, out, max);
}

int beacon_recent_new_bssids(time_t now, int window_s) {
    pthread_mutex_lock(&g_mu);
    int n = new_bssids_locked(now, window_s);
    pthread_mutex_unlock(&g_mu);
    return n;
}

/* ── 802.11 beacon parser ────────────────────────────────── */

/* Family labels for a suite bitmap. Ordered strongest-lane-first so a
 * transition-mode BSS reads "SAE+PSK" rather than "PSK+SAE" — the
 * stronger lane is the one the client would prefer, and the weaker one
 * is the finding. */
void rsn_akm_label(uint32_t akm_bits, char *out, size_t sz) {
    if (!out || sz == 0) return;
    out[0] = '\0';
    if (akm_bits == 0) { snprintf(out, sz, "open"); return; }

    static const struct { uint32_t mask; const char *name; } fam[] = {
        { RSN_AKM_SAE_FAMILY, "SAE"    },
        { RSN_AKM_PSK_FAMILY, "PSK"    },
        { RSN_AKM_OWE,        "OWE"    },
        { RSN_SUITE_BIT(1) | RSN_SUITE_BIT(3) | RSN_SUITE_BIT(5) |
          RSN_SUITE_BIT(11) | RSN_SUITE_BIT(12),
                              "802.1X" },
    };
    size_t off = 0;
    uint32_t named = 0;
    for (size_t i = 0; i < sizeof(fam) / sizeof(fam[0]); i++) {
        if (!(akm_bits & fam[i].mask)) continue;
        named |= akm_bits & fam[i].mask;
        int n = snprintf(out + off, sz - off, "%s%s",
                         off ? "+" : "", fam[i].name);
        if (n < 0 || (size_t)n >= sz - off) return;
        off += (size_t)n;
    }
    /* Suites this build does not name still have to show up, or a row
     * would silently read "open" for a BSS that is anything but. */
    if (akm_bits & ~named)
        snprintf(out + off, sz - off, "%s?", off ? "+" : "");
}

/* Shared Information-Element walker (roadmap B3b).
 *
 * Split out of beacon_parse() so the managed-mode nl80211 scan path can
 * reach the same parser. Before this, sloth had two Wi-Fi code paths of
 * very different depth — this one with the full RSN/WPS/RNR/11k/QBSS/
 * vendor decode, and src/platform/linux_wifi.c with SSID plus three
 * booleans — so the *same AP reported different detail depending on
 * which interface mode observed it*. That is a correctness
 * inconsistency, not a missing feature.
 *
 * Takes the IE blob rather than a frame because that is what nl80211
 * hands over (NL80211_BSS_INFORMATION_ELEMENTS); the beacon path passes
 * dot11 + 36. `privacy` is the capability field's Privacy bit, which
 * both sources have, and `beacon_ms` only feeds the fingerprint.
 *
 * Returns 1 always — an empty or malformed IE blob still yields a
 * usable enc/ssid, with the malformed-frame counters set. */
int beacon_parse_ies(const uint8_t *ies, int ies_len, int privacy,
                     uint16_t beacon_ms,
                     char ssid_out[33], int *channel_out, char enc_out[10],
                     beacon_rsn_t *rsn_out, reg_ie_t *reg_out)
{
    /* One memset rather than a field-by-field reset. The header
     * promises rsn_out is "fully zeroed on entry", but clearing each
     * field by hand makes that a promise the next field addition
     * quietly breaks — which is exactly what happened when akm_bits
     * and pairwise_bits landed (#60). Zeroing the object makes the
     * documented contract structural. */
    if (rsn_out) memset(rsn_out, 0, sizeof(*rsn_out));
    /* The regulatory envelope accumulates in a local and is published
     * to both outputs after the walk. Parsing straight into reg_out
     * would leave rsn_out->reg empty for the callers that pass only an
     * rsn — and that copy is the one beacon_record retains, so the two
     * outputs have to come from one parse rather than one of them
     * being the privileged destination. */
    reg_ie_t reg;
    reg_ie_reset(&reg);
    reg_6g_t reg6g;          /* #101 slice B; published like `reg` */
    reg_6g_reset(&reg6g);
    /* FNV-1a 32-bit, seeded with the offset basis. Used below to
     * accumulate a stable hash of every non-Microsoft tag-221 IE
     * body so two same-vendor APs (same firmware, same caps) produce
     * an identical hash, while a rogue mimicking the SSID/cipher but
     * built on different silicon produces a different one. */
    uint32_t vendor_hash = 2166136261u;
    int      vendor_hash_seen = 0;
    /* IE-ordering fingerprint (#77). IEEE 802.11-2020 §9.3.3.2 (Table
     * 9-34) fixes the order of beacon elements, but which optional
     * elements an implementation emits, and how faithfully it follows
     * that order, is a property of the stack — hostapd, a vendor SDK,
     * ESP-IDF, a hand-rolled beacon-spam loop. Element *presence and
     * order* as a device fingerprint is the technique Vanhoef et al.,
     * "Why MAC Address Randomization is not Enough" (AsiaCCS 2016),
     * applied to probe requests; this is the AP-side analogue.
     *
     * Only element identity is hashed, never bodies: an SSID rename or
     * a channel change must not move it, and vendor_ies_hash already
     * covers vendor bodies. Identity is the Element ID, plus the
     * extension ID for 255 (every 11ax/11be element shares that tag)
     * and OUI + OUI type for 221 (WMM and WPS share an OUI). */
    uint32_t order_hash  = 2166136261u;
    int      order_count = 0;
    /* PHY tier: one classifier, shared with the probe-request path
     * (dot11_ie_phy_note, #127), fed from this walk. */
    dot11_phy_t phy = { 0, 0, 0, 0 };

    ssid_out[0]  = '\0';
    *channel_out = 0;

    int rsn_found = 0;
    int wpa_found = 0;
    int sae_found = 0;

    tlv_it_t       it;
    uint16_t       etag;
    int            elen;
    const uint8_t *ebody;
    tlv_init(&it, ies, ies_len);

    while (tlv_next(&it, &etag, &elen, &ebody) == TLV_OK) {
        /* 1+1 framing, so both narrow losslessly. `ie` stays the
         * element header because every per-tag decoder below indexes
         * its body from ie + 2. */
        const uint8_t  tag = (uint8_t)etag;
        const uint8_t  tln = (uint8_t)elen;
        const uint8_t *ie  = ebody - 2;
        /* RSN IE present (tag 48) but too short to hold even the version
         * + group-cipher selector — truncated / crafted. The full RSN
         * decoder below requires tln >= 8, so this would otherwise be
         * silently skipped. Independent count; does not alter parse flow. */
        if (tag == 48 && tln < 8 && rsn_out) rsn_out->truncated_rsn++;
        /* The sensor-wide fault must see short RSNEs too: the full
         * decoder below only runs at tln >= 8, so an element cut inside
         * Version or the Group Data Cipher (tln 1, 3, 4, 5, 7) used to
         * reach truncated_rsn but never rsn_malformed. Lengths 2
         * (Version only) and 6 (+ Group) are complete per §9.4.2.24 and
         * rsn_ie_parse() does not mark them truncated. */
        if (tag == 48 && tln < 8) {
            rsn_ie_t short_rsn;
            rsn_ie_parse(ie + 2, tln, &short_rsn);
            if (short_rsn.truncated) sh_parse_fault_note(SH_PF_RSN_MALFORMED);
        }

        /* Elements that announce an event rather than describe the BSS
         * — Channel Switch (37), Quiet (40), Extended Channel Switch
         * (60), Channel Switch Wrapper (196), Quiet Channel (198) — come
         * and go for a few beacons on an unchanged AP. Hashing them
         * would make every DFS move look like a different stack. */
        if (tag != 37 && tag != 40 && tag != 60 &&
            tag != 196 && tag != 198) {
            order_hash ^= tag; order_hash *= 16777619u;
            if (tag == 255 && tln >= 1) {
                order_hash ^= ie[2]; order_hash *= 16777619u;
            } else if (tag == 221 && tln >= 4) {
                for (int b = 2; b < 6; b++) {
                    order_hash ^= ie[b]; order_hash *= 16777619u;
                }
            }
            order_count++;
        }

        /* Regulatory envelope (#101). Offered every element rather than
         * folded into the chain below: tags 7, 32 and 35 belong to
         * reg_ie.c, and keeping the dispatch flat means this file does
         * not have to know which tags those are. Cheap — a switch on a
         * tag that is almost never one of the three. */
        reg_ie_element(&reg, tag, ie + 2, (int)tln);
        reg_6g_element(&reg6g, tag, ie + 2, (int)tln);
        dot11_ie_phy_note(&phy, tag, ie + 2, (int)tln);

        if (tag == 0) {
            /* SSID. Lengths > 32 are invalid per 802.11 — a fuzz signal.
             * A later SSID element overwrites an earlier one, as it
             * always has here. */
            if (dot11_ie_ssid_copy(ie + 2, (int)tln, ssid_out) && rsn_out)
                rsn_out->oversize_ssid++;

        } else if (tag == 11 && rsn_out && tln >= 3) {
            /* QBSS Load (802.11e): station count (2 bytes LE) + channel
             * utilisation (1 byte, 0..255) + admission capacity (2 bytes).
             * AP-self-reported congestion — no math required. */
            rsn_out->has_qbss       = 1;
            rsn_out->qbss_stations  = ie[2] | (ie[3] << 8);
            rsn_out->qbss_chan_util = ie[4];
        } else if (tag == 45)  {
            if (rsn_out) rsn_out->fp.flags |= AP_FP_FLAG_HT_PRESENT;
        } else if (tag == 61 && tln >= 2 && rsn_out) {
            /* HT Operation (§9.4.2.56): Primary Channel(1), then the
             * HT Operation Information byte —
             *   bits 0-1  Secondary Channel Offset (1 above, 3 below)
             *   bit  2    STA Channel Width (0 = 20 only, 1 = any)
             *
             * The pair is what says 40 MHz: width alone means "may use
             * more than 20", and only a non-zero secondary offset says
             * where the other half is. Reading the width bit on its own
             * reports 40 MHz for a 20 MHz BSS. */
            rsn_out->oper_primary_channel = ie[2];
            rsn_out->oper_channel_source  = CH_SRC_HT_OPER;
            rsn_out->oper_secondary_offset = ie[3] & 0x03;
            int any_width = (ie[3] >> 2) & 0x01;
            rsn_out->oper_width =
                (any_width && rsn_out->oper_secondary_offset) ? CH_WIDTH_40
                                                              : CH_WIDTH_20;
        } else if (tag == 191) {
            if (rsn_out) rsn_out->fp.flags |= AP_FP_FLAG_VHT_PRESENT;
        } else if (tag == 192 && tln >= 3 && rsn_out) {
            /* VHT Operation (§9.4.2.158): Channel Width(1), CCFS0(1),
             * CCFS1(1). Width 0 means "defer to HT" — so it must not
             * overwrite what tag 61 already decided. Width 1 is 80 MHz
             * unless CCFS1 is present, which promotes it to 160 or
             * 80+80 depending on how far apart the two centres are. */
            uint8_t w = ie[2];
            rsn_out->oper_center_seg0 = ie[3];
            rsn_out->oper_center_seg1 = ie[4];
            if (w == 1) {
                if (ie[4] == 0) {
                    rsn_out->oper_width = CH_WIDTH_80;
                } else {
                    int gap = ie[4] > ie[3] ? ie[4] - ie[3] : ie[3] - ie[4];
                    /* Adjacent 80s (centres 8 apart) are one 160 MHz
                     * channel; anything further is genuinely 80+80. */
                    rsn_out->oper_width = (gap == 8) ? CH_WIDTH_160
                                                     : CH_WIDTH_80P80;
                }
            } else if (w == 2) {
                rsn_out->oper_width = CH_WIDTH_160;
            } else if (w == 3) {
                rsn_out->oper_width = CH_WIDTH_80P80;
            }
        } else if (tag == 255 && tln >= 1) {
            uint8_t ext = ie[2];
            if (ext == 35 && rsn_out)
                rsn_out->fp.flags |= AP_FP_FLAG_HE_PRESENT;
            /* The 802.11be tier is dot11_ie_phy_note()'s, above: it
             * sets EHT on 106, 107 or 108 independently of the
             * operation-IE decode below, because an AP advertising
             * Wi-Fi 7 without an EHT Operation element is ordinary.
             * Ext 81 counted here until #127; it is not a Multi-Link
             * element (that is 107, MLE_EXT_ID). */
            if (ext == 36 && tln >= 7 && rsn_out) {
                /* HE Operation (§9.4.2.249). Fixed part after the ext
                 * ID: HE Operation Parameters(3), BSS Color(1), Basic
                 * MCS(2). Three optional fields follow, each present
                 * only if its bit is set, and *in this order* — get the
                 * order wrong and the 6 GHz block is read from the
                 * wrong offset, which yields a plausible channel number
                 * rather than an obvious failure. */
                uint8_t p0 = ie[3], p1 = ie[4];
                int vht_op_present  = (p1 & 0x40) != 0;   /* param bit 14 */
                int cohost_present  = (p1 & 0x80) != 0;   /* bit 15       */
                int sixghz_present  = (ie[5] & 0x02) != 0;/* bit 17       */
                (void)p0;
                int off = 3 + 3 + 1 + 2;      /* ext + params + colour + MCS */
                if (vht_op_present) off += 3;
                if (cohost_present) off += 1;
                if (sixghz_present && off + 5 <= 2 + (int)tln) {
                    /* 6 GHz Operation Info: Primary Channel(1),
                     * Control(1), CCFS0(1), CCFS1(1), Min Rate(1).
                     * This is the durable 6 GHz channel fix — much
                     * 6 GHz gear omits the DS Parameter Set entirely. */
                    rsn_out->oper_primary_channel = ie[off];
                    rsn_out->oper_channel_source  = CH_SRC_HE_6GHZ;
                    rsn_out->oper_center_seg0     = ie[off + 2];
                    rsn_out->oper_center_seg1     = ie[off + 3];
                    switch (ie[off + 1] & 0x03) {
                    case 0: rsn_out->oper_width = CH_WIDTH_20;  break;
                    case 1: rsn_out->oper_width = CH_WIDTH_40;  break;
                    case 2: rsn_out->oper_width = CH_WIDTH_80;  break;
                    case 3: rsn_out->oper_width =
                                ie[off + 3] ? CH_WIDTH_160 : CH_WIDTH_80;
                            break;
                    default: break;
                    }
                }
            }
            if (ext == 107 && rsn_out &&
                tln >= 3 && (ie[3] & 0x07) == MLE_TYPE_BASIC) {
                /* Multi-Link Element (#67). The body is handed on so
                 * the capture path can take the MLD identity out of it;
                 * parsing an identity is not a shared-parser concern.
                 *
                 * The LAST Basic-variant one (#104 slice 6). A frame can
                 * carry several MLEs: hostapd's hostapd_eid_eht_ml_beacon()
                 * follows the Basic MLE with a Reconfiguration MLE while
                 * an affiliated AP is being removed. Before this slice
                 * the last ext-107 element of ANY type won, so during
                 * exactly that window the Basic MLE was replaced by one
                 * mle_parse() refuses and the AP MLD dropped out of the
                 * roster — hence the type filter. Type is Multi-Link
                 * Control bits 0-2, at ie[3].
                 *
                 * Last, not first, among the Basic ones: hostapd's
                 * ieee802_11_parse_mle() (src/common/ieee802_11_common.c)
                 * overwrites elems->basic_mle on every Basic MLE, so the
                 * last is the one hostapd_process_ml_assoc_req() acts on.
                 * This parser also feeds the (Re)Association Request
                 * path (src/assoc_track.c), the CVE-2026-58374 vector;
                 * reading the first would let a benign Basic MLE stand in
                 * front of the malformed one for the structural rules.
                 * It is also hostapd's own ML Probe Response order: the
                 * AP-MLD-ID Basic MLE first, the BSS's own last. */
                rsn_out->mle_body = ie + 2;
                rsn_out->mle_len  = tln;
            }
            if (ext == 106 && tln >= 6 && rsn_out) {
                /* EHT Operation (§9.4.2.311): Params(1), Basic MCS(4),
                 * then EHT Operation Information when params bit 0 is
                 * set — Control(1), CCFS0(1), CCFS1(1). Control bits
                 * 0-2 are the channel width, where 4 is 320 MHz. */
                int info_present = (ie[3] & 0x01) != 0;
                int off = 3 + 1 + 4;
                if (info_present && off + 3 <= 2 + (int)tln) {
                    int w = ie[off] & 0x07;
                    rsn_out->oper_center_seg0 = ie[off + 1];
                    rsn_out->oper_center_seg1 = ie[off + 2];
                    switch (w) {
                    case 0: rsn_out->oper_width = CH_WIDTH_20;  break;
                    case 1: rsn_out->oper_width = CH_WIDTH_40;  break;
                    case 2: rsn_out->oper_width = CH_WIDTH_80;  break;
                    case 3: rsn_out->oper_width = CH_WIDTH_160; break;
                    case 4: rsn_out->oper_width = CH_WIDTH_320; break;
                    default: break;
                    }
                    /* Only claim the channel when nothing better did:
                     * HE's 6 GHz block names a primary channel, EHT's
                     * control field does not. */
                    if (rsn_out->oper_channel_source == CH_SRC_UNKNOWN)
                        rsn_out->oper_channel_source = CH_SRC_EHT_OPER;
                }
            }

        } else if (tag == 201 && tln >= 4 && rsn_out) {
            /* 802.11ax/be Reduced Neighbor Report (RNR).
             * Body is one or more Neighbor AP Info Fields, each:
             *   bytes 0-1  TBTT Information Header (little-endian):
             *     bits  0-1 Type
             *     bit   2   Filtered Neighbor AP
             *     bits  4-7 TBTT Info Count (zero-based: count = N+1)
             *     bits  8-15 TBTT Info Length (per entry, bytes)
             *   byte  2    Operating Class
             *   byte  3    Channel Number
             *   bytes 4+   TBTT Info entries (count * len bytes total)
             *
             * Each TBTT entry (when len >= 7) contains:
             *   byte 0       TBTT Offset
             *   bytes 1-6    BSSID
             *   (more fields when len >= 11)
             *
             * We extract (BSSID, channel) per neighbor — same shape as
             * the 802.11k path so they merge into one neighbor list. */
            const uint8_t *p = ie + 2;
            int rem = tln;
            while (rem >= 4 &&
                   rsn_out->neighbor_count < MAX_AP_NEIGHBORS) {
                uint16_t h     = (uint16_t)(p[0] | (uint16_t)(p[1] << 8));
                int tbtt_count = ((h >> 4) & 0xF) + 1;
                int tbtt_len   = (h >> 8) & 0xFF;
                uint8_t channel = p[3];
                if (tbtt_len <= 0) break;
                int field_len = 4 + tbtt_count * tbtt_len;
                if (field_len > rem) break;
                const uint8_t *tp = p + 4;
                for (int t = 0;
                     t < tbtt_count &&
                     rsn_out->neighbor_count < MAX_AP_NEIGHBORS;
                     t++, tp += tbtt_len) {
                    if (tbtt_len < 7) continue;
                    ap_neighbor_t *n =
                        &rsn_out->neighbors[rsn_out->neighbor_count];
                    memcpy(n->bssid, tp + 1, 6);
                    n->channel  = channel;
                    n->phy_type = 0;       /* RNR doesn't carry PHY type */
                    int dup = 0;
                    for (int k = 0; k < rsn_out->neighbor_count; k++)
                        if (memcmp(rsn_out->neighbors[k].bssid,
                                   n->bssid, 6) == 0) {
                            dup = 1;
                            break;
                        }
                    if (!dup) rsn_out->neighbor_count++;
                }
                p   += field_len;
                rem -= field_len;
            }

        } else if (tag == 52 && tln >= 13 && rsn_out) {
            /* 802.11k Neighbor Report Element.
             *   6 BSSID + 4 BSSID Info + 1 OperClass + 1 Channel +
             *   1 PHY Type [+ subelements].
             * Each tag-52 IE is ONE neighbor. APs that advertise
             * multiple neighbors emit multiple tag-52 IEs. */
            if (rsn_out->neighbor_count < MAX_AP_NEIGHBORS) {
                ap_neighbor_t *n =
                    &rsn_out->neighbors[rsn_out->neighbor_count];
                memcpy(n->bssid, ie + 2, 6);
                n->channel  = ie[2 + 11];   /* offset 11 = channel    */
                n->phy_type = ie[2 + 12];   /* offset 12 = PHY type   */
                /* De-dupe against existing entries — APs sometimes
                 * advertise the same neighbor across re-beacons we'd
                 * accumulate; we want a unique set. */
                int dup = 0;
                for (int k = 0; k < rsn_out->neighbor_count; k++) {
                    if (memcmp(rsn_out->neighbors[k].bssid, n->bssid, 6) == 0) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup) rsn_out->neighbor_count++;
            }

        } else if (tag == 37 && tln >= 3 && rsn_out) {
            /* Channel Switch Announcement (§9.4.2.19):
             *   Switch Mode(1)  New Channel(1)  Switch Count(1)
             * Switch Mode 1 means "stop transmitting until the switch",
             * which is what makes a spoofed CSA an effective silencer
             * even if the client never follows the move. */
            rsn_out->csa_present      = 1;
            rsn_out->csa_switch_mode  = ie[2];
            rsn_out->csa_new_channel  = ie[3];
            rsn_out->csa_switch_count = ie[4];
        } else if (tag == 60 && tln >= 4 && rsn_out) {
            /* Extended CSA (§9.4.2.55) adds the operating class, which
             * is how a 6 GHz or 160 MHz move is expressed at all. It
             * takes precedence over tag 37 when both are present —
             * same announcement, more of it. */
            rsn_out->csa_present      = 1;
            rsn_out->csa_switch_mode  = ie[2];
            rsn_out->csa_new_op_class = ie[3];
            rsn_out->csa_new_channel  = ie[4];
            rsn_out->csa_switch_count = ie[5];
        } else if (tag == 3 && tln == 1) {
            /* DS Parameter Set — channel number. Best-effort: much
             * 6 GHz and HE gear omits it entirely, which is why the
             * operation IEs above are the durable source (#66). */
            *channel_out = ie[2];
            if (rsn_out && rsn_out->oper_channel_source == CH_SRC_UNKNOWN) {
                rsn_out->oper_primary_channel = ie[2];
                rsn_out->oper_channel_source  = CH_SRC_DS_PARAM;
            }

        } else if (tag == 48 && tln >= 8) {
            /* RSN (WPA2/WPA3), decoded by the one RSNE parser (#128).
             * An element with an undefined Version still marks the BSS
             * as RSN-protected — it is not open — but carries no suites
             * this build can read. */
            rsn_found = 1;
            rsn_ie_t r;
            rsn_ie_parse(ie + 2, (int)tln, &r);
            /* One predicate for the label and the bitmap. Testing AKM
             * 8/9 here while akm_bits counted 24/25 as SAE is how an
             * SAE-EXT-KEY-only BSS came to read "WPA2" (#128). */
            if (RSN_AKM_FAMILY_SAE(r.akm_bits)) sae_found = 1;
            if (r.truncated) {
                sh_parse_fault_note(SH_PF_RSN_MALFORMED);
                if (rsn_out) rsn_out->truncated_rsn++;
            }
            if (rsn_out) {
                if (r.has_group && RSN_SEL_STD(r.group_sel))
                    snprintf(rsn_out->group, sizeof(rsn_out->group), "%s",
                             rsn_cipher_name(RSN_SEL_TYPE(r.group_sel)));
                /* The first pairwise suite feeds the display string
                 * (most beacons advertise one, and that is the primary
                 * cipher); every suite feeds the bitmap, which is what
                 * "was TKIP also on offer?" needs (#60). */
                if (r.pairwise_count > 0 && RSN_SEL_STD(r.first_pairwise_sel))
                    snprintf(rsn_out->pairwise, sizeof(rsn_out->pairwise),
                             "%s", rsn_cipher_name(
                                       RSN_SEL_TYPE(r.first_pairwise_sel)));
                rsn_out->pairwise_bits |= r.pairwise_bits;
                /* Every suite lands in the bitmap even when the display
                 * string is already full at three — the fourth AKM is
                 * exactly the one a crowded transition-mode BSS hides
                 * (#60, #62). */
                rsn_out->akm_bits |= r.akm_bits;
                int akm_taken = 0;
                for (int k = 0; k < r.akm_count && akm_taken < 3; k++) {
                    uint32_t sel = be32(r.akm + 4 * k);
                    if (!RSN_SEL_STD(sel)) continue;
                    const char *nm = rsn_akm_name(RSN_SEL_TYPE(sel));
                    int cur = (int)strlen(rsn_out->akm);
                    int sz  = (int)sizeof(rsn_out->akm);
                    int rem = sz - cur - 1;
                    if (rem > 0) {
                        snprintf(rsn_out->akm + cur, rem + 1,
                                 "%s%s", akm_taken ? "," : "", nm);
                        akm_taken++;
                    }
                }
                if (r.has_caps)
                    rsn_out->mfp = r.mfpr ? 2 : (r.mfpc ? 1 : 0);
            }

        } else if (tag == 127 && rsn_out) {
            /* Extended Capabilities (§9.4.2.26). Bit 84 is "Beacon
             * Protection Enabled" (802.11-2020 Table 9-153), global bit
             * index 84 -> octet 84/8=10, bit 84%8=4 (mask 0x10). An
             * element shorter than 11 octets does not reach bit 84,
             * which per the clause's own convention means the bit reads
             * 0 — the field is simply absent, not malformed (#300). */
            if (tln >= 11)
                rsn_out->bp_ext_cap84 = (ie[2 + 10] & 0x10) != 0;

        } else if (tag == 76 && rsn_out) {
            /* Management MIC Element (§9.4.2.90): Key ID (2), BIPN (6),
             * then an 8- or 16-octet MIC -> body length 16 or 24. Must
             * be the last element of a protected beacon (#300) — true
             * exactly when this element's body tiled the rest of the
             * region, i.e. the iterator has nothing left after it. */
            rsn_out->mme_present = 1;
            rsn_out->mme_is_last = (it.off == it.len);
            if (tln == 16 || tln == 24) {
                rsn_out->mme_key_id = (uint16_t)(ie[2] | ((uint16_t)ie[3] << 8));
                uint64_t bipn = 0;
                for (int b = 0; b < 6; b++)
                    bipn |= ((uint64_t)ie[4 + b]) << (8 * b);
                rsn_out->mme_bipn    = bipn;
                rsn_out->mme_mic_len = (tln == 16) ? 8 : 16;
                rsn_out->mme_valid   = 1;
            }

        } else if (tag == 221 && tln >= 4) {
            uint8_t o0 = ie[2], o1 = ie[3], o2 = ie[4];
            uint8_t ty = ie[5];
            int     is_microsoft = (o0==0x00 && o1==0x50 && o2==0xf2);
            /* Wi-Fi Alliance OUI 50:6F:9A. Type 0x1C is the OWE
             * Transition Mode element: it names the companion BSS an
             * OWE network runs in the clear so legacy clients can still
             * join. Legitimate by design, and the open half is the
             * downgrade lane (#62). */
            if (rsn_out && o0==0x50 && o1==0x6f && o2==0x9a && ty==0x1c)
                rsn_out->owe_trans = 1;
            /* Microsoft Vendor-Specific OUI 00:50:F2.
             *   type 1 = WPA IE
             *   type 4 = Wi-Fi Protected Setup IE                     */
            if (is_microsoft) {
                if (ty == 0x01) {
                    wpa_found = 1;
                    /* Recorded separately from `enc`: the finding for
                     * #62 is WPA1 *alongside* RSN, and `enc` reports
                     * only the strongest mode present. */
                    if (rsn_out) rsn_out->has_wpa1 = 1;
                }
                if (rsn_out && ty == 0x04) {
                    rsn_out->has_wps = 1;
                    int uuid_e_zero_seen = 0;
                    /* Walk WPS attributes (TLV body after OUI+type):
                     * 2-octet ID, 2-octet length, big-endian (WSC 2.0
                     * §12). On the shared iterator since #127; an
                     * attribute that does not fit ends the walk and is
                     * tallied, where it used to stop silently. The
                     * per-BSSID fuzz counters are not moved by it —
                     * they count element-level faults only. */
                    tlv_it_t       wi;
                    uint16_t       aid;
                    int            alen;
                    const uint8_t *adata;
                    tlv_init16(&wi, ie + 6, (int)tln - 4, 1);
                    while (tlv_next(&wi, &aid, &alen, &adata) == TLV_OK) {
                        if (aid == 0x1044 && alen >= 1) {
                            /* Wi-Fi Protected Setup State */
                            rsn_out->wps_state =
                                (adata[0] == 0x02) ? 2 :
                                (adata[0] == 0x01) ? 1 : 0;
                        } else if (aid == 0x1057 && alen >= 1) {
                            /* AP Setup Locked */
                            rsn_out->wps_locked =
                                (adata[0] == 0x01) ? 2 : 1;
                        } else if (aid == 0x1047 && alen == 16) {
                            /* WPS UUID-E. An all-zero UUID is a known
                             * tell for some Pineapple firmware revisions
                             * — legit APs ship a random / per-device UUID. */
                            int all_zero = 1;
                            for (int z = 0; z < 16; z++)
                                if (adata[z] != 0) { all_zero = 0; break; }
                            if (all_zero) uuid_e_zero_seen = 1;
                        } else if (aid == 0x1008 && alen >= 2) {
                            /* Config Methods bitmap */
                            rsn_out->wps_config_methods =
                                (uint16_t)((adata[0] << 8) | adata[1]);
                        } else if (aid == 0x1012 && alen >= 2) {
                            /* Device Password ID. 0x0004 = Push Button
                             * (PBC) — see the struct comment. */
                            rsn_out->wps_device_pwd_id =
                                (uint16_t)((adata[0] << 8) | adata[1]);
                        } else if (aid == 0x1021 && alen >= 1) {
                            /* Manufacturer */
                            wps_attr_str(rsn_out->wps_manufacturer,
                                         sizeof(rsn_out->wps_manufacturer),
                                         adata, (uint16_t)alen);
                        } else if (aid == 0x1023 && alen >= 1) {
                            /* Model Name */
                            wps_attr_str(rsn_out->wps_model_name,
                                         sizeof(rsn_out->wps_model_name),
                                         adata, (uint16_t)alen);
                        } else if (aid == 0x1024 && alen >= 1) {
                            /* Model Number */
                            wps_attr_str(rsn_out->wps_model_number,
                                         sizeof(rsn_out->wps_model_number),
                                         adata, (uint16_t)alen);
                        } else if (aid == 0x1042 && alen >= 1) {
                            /* Serial Number */
                            wps_attr_str(rsn_out->wps_serial,
                                         sizeof(rsn_out->wps_serial),
                                         adata, (uint16_t)alen);
                        }
                    }
                    if (wi.status == TLV_OVERRUN)
                        sh_parse_fault_note(SH_PF_IE_OVERRUN);
                    if (uuid_e_zero_seen)
                        rsn_out->fp.flags |= AP_FP_FLAG_WPS_UUID_ZERO;
                }
            }
            /* Vendor-IE hash — FNV-1a over OUI+type+body of every
             * non-Microsoft tag-221 IE. Order matters and is preserved
             * (same firmware emits IEs in the same order beacon after
             * beacon); a rogue mimicking the same SSID/cipher on
             * different silicon will land a different hash. */
            if (rsn_out && !is_microsoft) {
                int hlen = 2 + (int)tln;   /* tag, len, body */
                for (int b = 0; b < hlen; b++) {
                    vendor_hash ^= (uint32_t)ie[b];
                    vendor_hash *= 16777619u;
                }
                vendor_hash_seen = 1;
            }
            /* AP vendor fingerprint — first non-Microsoft OUI we
             * recognise wins. The table is dot11_oui_vendor()'s (#127),
             * shared with the probe-request fingerprint; it names
             * Microsoft too, which almost every AP emits for WMM/WPS and
             * so says nothing about the AP, hence the explicit skip. */
            if (rsn_out && !rsn_out->vendor[0] && !is_microsoft) {
                const char *v = dot11_oui_vendor(ie + 2);
                if (v) snprintf(rsn_out->vendor, sizeof(rsn_out->vendor),
                                "%s", v);
            }
        }

    }

    if (it.status == TLV_OVERRUN) {
        /* The walk stopped on an element that does not fit — a
         * malformed-frame signal (mdk4 mode m / crafted injection); the
         * rest of the frame is untrustworthy. Every such stop reaches
         * the sensor-wide tally (#126).
         *
         * The per-BSSID `ie_overruns` keeps its pre-#126 meaning: an
         * element whose declared length runs off the end. A tail of one
         * octet — too short to be an element header at all — was never
         * counted there, and counting it now would move MGMT_FUZZ scores
         * and the ie_order_hash gate below on frames that scored 0
         * yesterday. It is still a fault, so the tally sees it. */
        sh_parse_fault_note(SH_PF_IE_OVERRUN);
        if (rsn_out && it.len - it.off >= 2) rsn_out->ie_overruns++;
    }

    if (rsn_out) {
        /* An operation IE that named a primary channel outranks the DS
         * Parameter Set — it is what the BSS is actually operating on,
         * and on 6 GHz it is often the only source there is (#66). IE
         * order in a beacon is not guaranteed, so this resolves after
         * the walk rather than inside it. */
        if (rsn_out->oper_channel_source != CH_SRC_UNKNOWN &&
            rsn_out->oper_channel_source != CH_SRC_DS_PARAM &&
            rsn_out->oper_primary_channel > 0)
            *channel_out = rsn_out->oper_primary_channel;

        snprintf(rsn_out->phy, sizeof(rsn_out->phy), "%s",
                 dot11_phy_tier(&phy));
        rsn_out->fp.beacon_interval_ms = beacon_ms;
        /* Leave fp.vendor_ies_hash at 0 when the beacon had no
         * non-Microsoft tag-221 IE — the alerts code treats 0 on
         * either side as "no signal" and falls through to WARN. */
        rsn_out->fp.vendor_ies_hash = vendor_hash_seen ? vendor_hash : 0u;
        /* An overrun leaves only a prefix of the element list; hashing
         * it would name a stack that does not exist. 0 = not decoded,
         * and beacon_record never lets 0 overwrite a real value. */
        if (order_count > 0 && rsn_out->ie_overruns == 0) {
            rsn_out->fp.ie_order_hash  = order_hash ? order_hash : 1u;
            rsn_out->fp.ie_order_count = (uint16_t)order_count;
        }
    }

    if (rsn_out) rsn_out->reg = reg;
    if (rsn_out) rsn_out->reg6g = reg6g;
    if (reg_out) *reg_out = reg;

    /* Determine encryption, strongest first.
     *
     * The `privacy` arm is an inference from one bit of the capability
     * field, taken only because no RSN (tag 48) or WPA1 vendor IE
     * parsed in this frame — which is also what a truncated, crafted or
     * weakly-received RSN IE leaves behind, so "WEP" here means
     * "protected by something this frame did not let me read" at least
     * as often as it means RC4. Per frame that is the honest answer and
     * the fuzz counters record the doubt; what must not follow from it
     * is a durable verdict, which is beacon_record's job (#232). */
    if (sae_found)
        strncpy(enc_out, "WPA3",  10);
    else if (rsn_found)
        strncpy(enc_out, "WPA2",  10);
    else if (wpa_found)
        strncpy(enc_out, "WPA",   10);
    else if (privacy)
        strncpy(enc_out, "WEP",   10);
    else
        strncpy(enc_out, "OPEN",  10);

    return 1;
}

int beacon_enc_rank(const char *enc) {
    if (!enc) return 0;
    if (strcmp(enc, "WPA3") == 0) return 4;
    if (strcmp(enc, "WPA2") == 0) return 3;
    if (strcmp(enc, "WPA")  == 0) return 2;
    if (strcmp(enc, "WEP")  == 0) return 1;
    return 0;
}

/* The byte entry point stays for the tests and fuzz harnesses written
 * against it (#130); it decodes once and hands the view on. */
int beacon_parse(const uint8_t *dot11, int len, int8_t signal,
                 char ssid_out[33], uint8_t bssid_out[6],
                 int *channel_out, char enc_out[10], uint16_t *beacon_ms_out,
                 beacon_rsn_t *rsn_out)
{
    dot11_frame_t f;
    dot11_frame_decode(dot11, len, NULL, &f);
    return beacon_parse_frame(&f, signal, ssid_out, bssid_out, channel_out,
                              enc_out, beacon_ms_out, rsn_out);
}

int beacon_parse_frame(const dot11_frame_t *f, int8_t signal,
                       char ssid_out[33], uint8_t bssid_out[6],
                       int *channel_out, char enc_out[10],
                       uint16_t *beacon_ms_out, beacon_rsn_t *rsn_out)
{
    if (!f || !f->p) return 0;
    const uint8_t *dot11 = f->p;
    const int      len   = f->len;
    /* Management (type 0), Beacon (subtype 8), protocol version 0 —
     * what comparing FC octet 0 whole against 0x80 used to check.
     *
     * Protected is not consulted, as it never was here: a Beacon is
     * not a robust management frame (see assoc_track.c) and is
     * never encrypted, so there is no ciphertext case to refuse; a
     * forged beacon with the bit set is parsed like any other, which
     * is what the beacon detectors are for. */
    if (len < 2 || f->proto != 0 || f->type != 0 || f->subtype != 8)
        return 0;

    /* Management header (24, or 28 with HT Control under the +HTC/Order
     * bit) + the 12 fixed octets: Timestamp(8), Beacon Interval(2),
     * Capability(2). This was a hardcoded 36 until 2026-10-14, so a
     * beacon carrying +HTC had its interval, Privacy bit and entire IE
     * list read four octets early — SSID, RSN and the vendor/IE-order
     * fingerprints all come out of that walk. */
    int hdr = f->hdr_len;
    if (hdr < 0 || len < hdr + 12) return 0;

    /* BSSID is Address 3 (§9.3.3.1) */
    memcpy(bssid_out, f->bssid, 6);

    /* Beacon interval: little-endian TUs (1 TU = 1024 µs), after the
     * 8-octet Timestamp. */
    uint32_t bi_tu = (uint32_t)(dot11[hdr + 8] |
                                ((uint32_t)dot11[hdr + 9] << 8));
    *beacon_ms_out = (uint16_t)(bi_tu * 1024 / 1000);

    /* Capability Information; bit 4 = Privacy */
    uint16_t cap     = (uint16_t)(dot11[hdr + 10] |
                                 ((uint16_t)dot11[hdr + 11] << 8));
    int      privacy = (cap >> 4) & 1;

    (void)signal;
    int ok = beacon_parse_ies(dot11 + hdr + 12, len - hdr - 12,
                              privacy, *beacon_ms_out,
                              ssid_out, channel_out, enc_out, rsn_out,
                              NULL /* rides rsn_out->reg instead (#101) */);

    /* Timestamp: the 8 little-endian octets that open the fixed params,
     * so at `hdr`, not at a fixed 24 — the AP's TSF timer value when it
     * transmitted this beacon (#77). Set after the IE walk because
     * beacon_parse_ies zeroes rsn_out on entry — and because that
     * function is also the managed-mode nl80211 entry point, which sees
     * an IE blob and no frame, so leaving has_tsf at 0 there is exactly
     * right. */
    if (ok && rsn_out) {
        uint64_t tsf = 0;
        for (int b = 7; b >= 0; b--)
            tsf = (tsf << 8) | (uint64_t)dot11[hdr + b];
        rsn_out->tsf       = tsf;
        rsn_out->has_tsf   = 1;
        rsn_out->tsf_bi_tu = (uint16_t)bi_tu;
    }
    return ok;
}

/* ── AP table ────────────────────────────────────────────── */

/* Append `signal` to the AP's RSSI ring, evict samples older than
 * RSSI_WIN_SECS, and re-derive rssi_min/max_60s. The ring is the
 * carrier; the int8_t min/max fields are the projection consumed
 * by the alerts code and views. 0 dBm is impossible for real Wi-Fi
 * (always negative) so 0 doubles as "unseen" in the projection. */
static void rssi_ring_push(beacon_ap_t *ap, int8_t signal, time_t now) {
    rssi_ring_t *r = &ap->rssi_ring;
    r->dbm[r->head] = signal;
    r->ts [r->head] = now;
    r->head = (r->head + 1) % RSSI_WIN_SAMPLES;
    if (r->count < RSSI_WIN_SAMPLES) r->count++;
    int8_t lo = 0, hi = 0;
    int    init = 0;
    for (int k = 0; k < r->count; k++) {
        if (now - r->ts[k] > RSSI_WIN_SECS) continue;
        int8_t v = r->dbm[k];
        if (!init) { lo = v; hi = v; init = 1; }
        else {
            if (v < lo) lo = v;
            if (v > hi) hi = v;
        }
    }
    ap->rssi_min_60s = init ? lo : 0;
    ap->rssi_max_60s = init ? hi : 0;
}

/* The distance data point (src/rf_distance.h), after the frame's
 * regulatory elements are merged so a TPC Report in this very beacon is
 * the power the estimate uses. 6 GHz only on the HE 6 GHz Operation
 * Information source, the ap_band_label() rule. */
static void dist_note(beacon_ap_t *ap, int8_t signal, time_t now) {
    rf_ctx_t c;
    rf_ctx_ap(&c, &ap->reg, ap->channel,
              ap->channel_source == CH_SRC_HE_6GHZ ? WIFI_BAND_6GHZ
                                                   : WIFI_BAND_UNKNOWN);
    rf_track_observe(&ap->dist, signal, now, &c);
}

/* ── Beacon TBTT jitter (#77) ─────────────────────────────────
 *
 * See ap_beacon_timing_t in sloth.h for the derivation. In short: the
 * AP beacons at TBTTs that are whole multiples of its Beacon Interval
 * and stamps each beacon with its own TSF, so the residual between the
 * observed TSF delta and the nearest multiple is the AP's own
 * medium-access deferral, on the AP's clock.
 *
 * This is the observable only — no threshold, no verdict, no signature
 * row. The "8-40 TU means Marauder" figure in the issue has no source
 * that could be verified here, and agents/AGENTS.md requires detectors
 * to cite theirs. The measurement is spec-grounded; the attribution is
 * not, so only the measurement ships. */

/* Throw away the accumulated residuals and start a fresh baseline at
 * `tsf`. Called when the evidence says the timer itself changed rather
 * than the beacon schedule: samples taken against the old timer
 * describe a different clock, and keeping them would blend two APs (or
 * two boots of one AP) into a single figure. */
static void tbtt_rebase(ap_beacon_timing_t *t, uint64_t tsf, uint16_t bi_tu)
{
    t->resets++;
    t->last_tsf  = tsf;
    t->bi_tu     = bi_tu;
    t->have_last = 1;
    t->samples   = 0;
    t->sum_us    = 0;
    t->sumsq_us  = 0;
}

/* Fold one beacon's timestamp into a BSSID's jitter accumulator. */
static void tbtt_push(ap_beacon_timing_t *t, const beacon_rsn_t *rsn)
{
    /* No timestamp (managed-mode path), or no beacon interval to
     * normalise against: nothing measurable, and nothing recorded. An
     * interval of 0 is not a divisor and 802.11 does not define one. */
    if (!rsn || !rsn->has_tsf || rsn->tsf_bi_tu == 0) return;

    const uint64_t bi_us = (uint64_t)rsn->tsf_bi_tu * 1024ull;  /* 1 TU = 1024 µs */

    /* First beacon from this BSSID establishes the baseline and is not
     * itself a sample — a residual needs two timestamps. */
    if (!t->have_last) {
        t->last_tsf  = rsn->tsf;
        t->bi_tu     = rsn->tsf_bi_tu;
        t->have_last = 1;
        return;
    }
    /* A changed Beacon Interval changes what "the nearest TBTT" means;
     * residuals either side of it are not the same measurement. */
    if (t->bi_tu != rsn->tsf_bi_tu) {
        tbtt_rebase(t, rsn->tsf, rsn->tsf_bi_tu);
        return;
    }
    /* TSF running backwards is a new timer, not a new beacon: an AP
     * reboot, or another radio adopting this BSSID. Unsigned subtraction
     * would wrap it into an enormous forward delta. */
    if (rsn->tsf < t->last_tsf) {
        tbtt_rebase(t, rsn->tsf, rsn->tsf_bi_tu);
        return;
    }

    uint64_t delta = rsn->tsf - t->last_tsf;

    /* Implausible gap — flagged judgement call (§4.2). The cap is
     * BEACON_AGE_SECS (300 s), the window after which this table drops
     * the BSSID outright. A delta longer than the entry's own maximum
     * lifetime cannot have come from an entry we tracked continuously,
     * so it is a reset or adopted timer rather than a long absence, and
     * rounding it to a TBTT count would manufacture a residual out of
     * an unrelated clock. Anchoring to an existing in-tree constant
     * beats inventing a number: there is no published bound on how long
     * an AP may go unheard, and a cap the table itself already enforces
     * is at least not arbitrary. */
    if (delta > (uint64_t)BEACON_AGE_SECS * 1000000ull) {
        tbtt_rebase(t, rsn->tsf, rsn->tsf_bi_tu);
        return;
    }

    /* Whole TBTTs elapsed, rounded to nearest. 0 means both frames fall
     * on the same TBTT — a retransmission, or the same beacon captured
     * twice. No interval elapsed, so there is nothing to measure; the
     * baseline stands rather than being moved by a duplicate. */
    uint64_t n = (delta + bi_us / 2) / bi_us;
    if (n == 0) return;

    /* delta is capped at 300 s and n*bi_us at delta + bi_us/2, so both
     * are far inside int64_t; |resid| <= bi_us/2 <= ~33.6 ms, whose
     * square is ~1.1e15 — 1024 of those still fit a uint64. Nothing
     * here can overflow or sign-flip on a hostile timestamp. */
    int64_t resid = (int64_t)delta - (int64_t)(n * bi_us);

    /* Decay instead of saturating at the cap: halving all three keeps
     * Σx/n and Σx²/n intact while bounding the sums, so a long-lived AP
     * reports a *rolling* figure rather than freezing on whatever its
     * first 1024 beacons said. */
    if (t->samples >= TBTT_JITTER_MAX_SAMPLES) {
        t->samples  /= 2;
        t->sum_us   /= 2;
        t->sumsq_us /= 2;
    }
    t->last_tsf  = rsn->tsf;
    t->samples  += 1;
    t->sum_us   += resid;
    t->sumsq_us += (uint64_t)(resid * resid);
}

int beacon_tbtt_jitter(const ap_beacon_timing_t *t,
                       uint32_t *stddev_us, int64_t *mean_us)
{
    if (stddev_us) *stddev_us = 0;
    if (mean_us)   *mean_us   = 0;
    if (!t || t->samples < TBTT_JITTER_MIN_SAMPLES) return 0;

    double n    = (double)t->samples;
    double mean = (double)t->sum_us / n;
    /* Population variance via Σx²/n − mean². The accumulator cannot
     * answer the two-pass form without keeping every sample, and the
     * cancellation this form is known for needs mean² to dominate the
     * variance — residuals here are small and centred near zero, so it
     * does not. A tiny negative from rounding clamps to 0. */
    double var  = (double)t->sumsq_us / n - mean * mean;
    if (var < 0.0) var = 0.0;

    if (stddev_us) *stddev_us = (uint32_t)(sqrt(var) + 0.5);
    if (mean_us)   *mean_us   = (int64_t)(mean < 0.0 ? mean - 0.5 : mean + 0.5);
    return 1;
}

/* Compact FNV-1a fingerprint of a beacon's security/IE posture — the
 * tuple that a legit multi-VAP AP varies per VAP but a PineAP/KARMA
 * radio keeps identical across every SSID it spoofs (#30 ie_uniformity).
 * Never returns 0 for a real beacon, so 0 stays "unknown". */
static uint32_t ap_ie_fingerprint(const char *enc, const beacon_rsn_t *rsn) {
    uint32_t h = 2166136261u;
    #define FP_MIX_STR(str) do { const char *_p = (str); \
        while (_p && *_p) { h ^= (uint8_t)*_p++; h *= 16777619u; } } while (0)
    FP_MIX_STR(enc);
    if (rsn) {
        FP_MIX_STR(rsn->pairwise);
        FP_MIX_STR(rsn->group);
        FP_MIX_STR(rsn->akm);
        h ^= (uint32_t)rsn->mfp;            h *= 16777619u;
        h ^= rsn->fp.vendor_ies_hash;       h *= 16777619u;
    }
    #undef FP_MIX_STR
    return h ? h : 1u;                        /* avoid the "unknown" sentinel */
}

/* AP Setup Locked transition tracking (#82). A change between *known*
 * states earns a ring slot; unknown (0) on either side records
 * nothing, so a beacon that simply omits the attribute is not a
 * transition. A completed locked->unlocked step is one lockout cycle
 * -- the sawtooth a Reaver run leaves behind. */
static void wps_lock_note(beacon_ap_t *ap, int to_locked, time_t now) {
    int from = ap->wps_locked;
    if (!to_locked || !from || from == to_locked) return;
    int i = ap->wps_lock_n % WPS_LOCK_RING;
    ap->wps_lock_ts[i] = now;
    ap->wps_lock_to[i] = (uint8_t)to_locked;
    ap->wps_lock_n++;
    if (from == 2 && to_locked == 1) ap->wps_lock_cycles++;
}

/* Readers of the ring wps_lock_note() writes. Contracts in
 * beacon_snoop.h; they are here so the modular indexing has exactly
 * one writer and one set of readers in one file. */

int wps_lock_history(const beacon_ap_t *ap, wps_lock_evt_t *out, int max) {
    if (!ap || !out || max <= 0) return 0;
    int keep = max < WPS_LOCK_RING ? max : WPS_LOCK_RING;
    if (ap->wps_lock_n < keep) keep = ap->wps_lock_n;
    /* Walk lifetime entry numbers, not slots. Entry k lives at slot
     * k % WPS_LOCK_RING, so after a wrap slot 0 holds a *newer* entry
     * than slot WPS_LOCK_RING-1 and iterating slots would hand the
     * caller its history out of order. */
    int first = ap->wps_lock_n - keep;
    for (int k = 0; k < keep; k++) {
        int slot = (first + k) % WPS_LOCK_RING;
        out[k].ts = ap->wps_lock_ts[slot];
        out[k].to = ap->wps_lock_to[slot];
    }
    return keep;
}

int wps_lock_cycles_in_window(const beacon_ap_t *ap, time_t now,
                              int window_s) {
    if (!ap) return 0;
    int have = ap->wps_lock_n < WPS_LOCK_RING ? ap->wps_lock_n
                                              : WPS_LOCK_RING;
    time_t floor_t = now - (time_t)window_s;
    int n = 0;
    for (int i = 0; i < have; i++)
        if (ap->wps_lock_to[i] == 1 && ap->wps_lock_ts[i] &&
            ap->wps_lock_ts[i] >= floor_t) n++;
    return n;
}

int wps_lock_dropped(const beacon_ap_t *ap) {
    if (!ap) return 0;
    int have = ap->wps_lock_n < WPS_LOCK_RING ? ap->wps_lock_n
                                              : WPS_LOCK_RING;
    return ap->wps_lock_n - have;
}

/* Beacon Protection state merge (#300 slice 1). Called from both the
 * update and the new-entry paths of beacon_record_ev() below, against
 * `ap` already zeroed (new entry) or already holding prior state
 * (update) — the same contract every other sticky field in this
 * function follows.
 *
 * Once bp_state reaches PROTECTED it is frozen here: a BSSID is never
 * demoted by this function, only by a future DOWNGRADE rule that gets
 * to decide what "held it for a while, then stopped" means. Freezing
 * bp_consec_mme at the same time is what keeps a single forged,
 * MME-less beacon from erasing the very baseline a future FORGED rule
 * needs it to compare against. */
static void bp_state_merge(beacon_ap_t *ap, const beacon_rsn_t *rsn) {
    ap->bp_capable = (uint8_t)(rsn->bp_ext_cap84 != 0);
    int qualifies = rsn->bp_ext_cap84 && rsn->mme_present &&
                    rsn->mme_is_last && rsn->mme_valid;
    if (ap->bp_state != BP_STATE_PROTECTED) {
        if (qualifies) {
            if (ap->bp_consec_mme < 0xffffu) ap->bp_consec_mme++;
            if (ap->bp_consec_mme >= (uint16_t)tune_val(TUNE_BP_CONSEC_MME))
                ap->bp_state = BP_STATE_PROTECTED;
        } else {
            ap->bp_consec_mme = 0;
        }
    }
    /* The MME baseline tracks the latest valid element regardless of
     * bp_state — REPLAY (not built yet) needs it from the first valid
     * MME, not only once PROTECTED is reached. */
    if (rsn->mme_valid) {
        ap->mme_key_id   = rsn->mme_key_id;
        ap->mme_bipn_max = rsn->mme_bipn;
        ap->mme_mic_len  = rsn->mme_mic_len;
    }
}

void beacon_record(const uint8_t *bssid, const char *ssid,
                   int8_t signal, int channel,
                   const char *enc, uint16_t beacon_ms,
                   const beacon_rsn_t *rsn)
{
    beacon_record_ev(bssid, ssid, signal, channel, enc, beacon_ms, rsn, 0);
}

void beacon_record_ev(const uint8_t *bssid, const char *ssid,
                      int8_t signal, int channel,
                      const char *enc, uint16_t beacon_ms,
                      const beacon_rsn_t *rsn, uint64_t event_id)
{
    if (mac_is_zero(bssid) || mac_is_group(bssid)) return;

    time_t now = sloth_wall();
    pthread_mutex_lock(&g_mu);

    /* update existing entry */
    for (int i = 0; i < g_count; i++) {
        if (memcmp(g_aps[i].bssid, bssid, 6) == 0) {
            g_aps[i].signal_dbm = signal;
            g_aps[i].channel    = channel;
            g_aps[i].beacon_ms  = beacon_ms;
            g_aps[i].last_seen  = now;
            /* Encryption is upgrade-only within a record (#232), on the
             * terms operating_width below already uses: an IE missing
             * from one frame is not a configuration change. Before
             * this, `enc` was written at slot creation and never again,
             * so the first beacon decided it for the entry's life — and
             * the first beacon is the one most likely to be wrong,
             * because the Privacy-only "WEP" arm of beacon_parse_ies
             * above is what a lost RSN IE produces. The field case was
             * a single 5 GHz beacon at -86 dBm from a dual-band car
             * hotspot's far radio: labelled WEP, never corrected, and
             * EVIL_TWIN then read it as an OPEN/WEP clone of the
             * hotspot's own WPA2 SSID on the other band and went CRIT.
             *
             * Only a label that needed an RSN or WPA IE to parse may
             * replace a stored one, so OPEN never becomes WEP off one
             * flipped capability bit (that would hide an OPEN finding
             * behind a corrupted frame), and a weaker parsed posture
             * never replaces a stronger one. A real downgrade on one
             * BSSID is therefore not visible here by design; it is
             * visible where it is durable and timestamped, in
             * ssid_akm_history's per-AKM-set windows (src/db.c), which
             * SAE_PSK_REGRESSION already reads. */
            if (beacon_enc_rank(enc) >= BEACON_ENC_RANK_PARSED &&
                beacon_enc_rank(enc) > beacon_enc_rank(g_aps[i].enc))
                strncpy(g_aps[i].enc, enc, 9);
            rssi_ring_push(&g_aps[i], signal, now);
            g_aps[i].frame_count++;
            ev_cite_push(g_aps[i].ev_ids, BEACON_EVIDENCE_IDS,
                         &g_aps[i].ev_n, &g_aps[i].ev_head, event_id);
            /* A name this entry did not have a beacon ago is judged
             * as a name, not waved through on the entry's age; below,
             * once this beacon's band and vendor IEs are on the entry. */
            int renamed = ssid[0] && strncmp(g_aps[i].ssid, ssid, 32) != 0;
            if (ssid[0]) {
                strncpy(g_aps[i].ssid, ssid, 32);
                /* Track distinct SSIDs per BSSID for KARMA/Pineapple
                 * detection. Append if not already present, cap at
                 * MAX_AP_SSID_HISTORY (drops past that). */
                int dup = 0;
                for (int k = 0; k < g_aps[i].ssid_history_n; k++)
                    if (strncmp(g_aps[i].ssid_history[k], ssid, 32) == 0) {
                        /* KARMA's citation for this SSID follows its
                         * newest frame (#92 slice 4): the AP lives for
                         * the whole run, and its first beacon is long
                         * gone from the FIFO evidence ring by the time
                         * the alert is read. 0 keeps the older id. */
                        if (event_id) g_aps[i].ssid_history_ev[k] = event_id;
                        dup = 1; break;
                    }
                if (!dup && g_aps[i].ssid_history_n < MAX_AP_SSID_HISTORY) {
                    int hn = g_aps[i].ssid_history_n;
                    snprintf(g_aps[i].ssid_history[hn], 33, "%s", ssid);
                    g_aps[i].ssid_history_fp[hn] = ap_ie_fingerprint(enc, rsn);
                    g_aps[i].ssid_history_ev[hn] = event_id;
                    g_aps[i].ssid_history_n++;
                }
            }
            if (rsn) {
                snprintf(g_aps[i].pairwise, sizeof(g_aps[i].pairwise),
                         "%s", rsn->pairwise);
                snprintf(g_aps[i].group, sizeof(g_aps[i].group),
                         "%s", rsn->group);
                snprintf(g_aps[i].akm, sizeof(g_aps[i].akm),
                         "%s", rsn->akm);
                g_aps[i].mfp           = rsn->mfp;
                g_aps[i].akm_bits      = rsn->akm_bits;
                g_aps[i].pairwise_bits = rsn->pairwise_bits;
                /* Sticky: an AP that has ever advertised WPA1 or an OWE
                 * transition has offered that lane, and a later beacon
                 * that omits the IE does not retract it. Matches how
                 * has_wps accumulates two lines below. */
                if (rsn->has_wpa1)  g_aps[i].has_wpa1  = 1;
                g_aps[i].primary_channel  = (uint8_t)rsn->oper_primary_channel;
                g_aps[i].channel_source   = (uint8_t)rsn->oper_channel_source;
                g_aps[i].secondary_offset = (uint8_t)rsn->oper_secondary_offset;
                g_aps[i].center_seg0      = (uint8_t)rsn->oper_center_seg0;
                g_aps[i].center_seg1      = (uint8_t)rsn->oper_center_seg1;
                /* Width is upgrade-only within a record: a beacon that omits
                 * the VHT Operation IE should not silently narrow an AP we have
                 * already seen operating at 80 MHz. */
                if (rsn->oper_width > g_aps[i].operating_width)
                    g_aps[i].operating_width = (uint16_t)rsn->oper_width;
                if (rsn->owe_trans) g_aps[i].owe_trans = 1;
                /* A pending switch is live only while the AP keeps announcing
                 * it. Clearing on a beacon without the IE is what makes the
                 * [b] column mean "switching now" rather than "switched once,
                 * some time ago". */
                g_aps[i].pending_csa_channel =
                    rsn->csa_present ? (uint8_t)rsn->csa_new_channel : 0;
                g_aps[i].pending_csa_count =
                    rsn->csa_present ? (uint8_t)rsn->csa_switch_count : 0;
                /* Vendor IE / WPS — only overwrite if we found new
                 * info; preserve a previously-set vendor on bare
                 * re-records. */
                if (rsn->vendor[0])
                    snprintf(g_aps[i].vendor, sizeof(g_aps[i].vendor),
                             "%s", rsn->vendor);
                if (rsn->has_wps) g_aps[i].has_wps = 1;
                if (rsn->wps_state)  g_aps[i].wps_state  = rsn->wps_state;
                wps_lock_note(&g_aps[i], rsn->wps_locked, now);
                if (rsn->wps_locked) g_aps[i].wps_locked = rsn->wps_locked;
                /* Not sticky, unlike the rest of this block: a live
                 * session flag must be able to clear (#82). */
                g_aps[i].wps_config_methods = rsn->wps_config_methods;
                g_aps[i].wps_device_pwd_id  = rsn->wps_device_pwd_id;
                if (rsn->wps_manufacturer[0])
                    snprintf(g_aps[i].wps_manufacturer,
                             sizeof(g_aps[i].wps_manufacturer),
                             "%s", rsn->wps_manufacturer);
                if (rsn->wps_model_name[0])
                    snprintf(g_aps[i].wps_model_name,
                             sizeof(g_aps[i].wps_model_name),
                             "%s", rsn->wps_model_name);
                if (rsn->wps_model_number[0])
                    snprintf(g_aps[i].wps_model_number,
                             sizeof(g_aps[i].wps_model_number),
                             "%s", rsn->wps_model_number);
                if (rsn->wps_serial[0])
                    snprintf(g_aps[i].wps_serial,
                             sizeof(g_aps[i].wps_serial),
                             "%s", rsn->wps_serial);
                if (rsn->phy[0])
                    snprintf(g_aps[i].phy, sizeof(g_aps[i].phy),
                             "%s", rsn->phy);
                /* QBSS Load — only overwrite when the IE was present so a
                 * bare re-record doesn't wipe a prior occupancy reading. */
                if (rsn->has_qbss) {
                    g_aps[i].has_qbss       = 1;
                    g_aps[i].qbss_stations  = rsn->qbss_stations;
                    g_aps[i].qbss_chan_util = rsn->qbss_chan_util;
                }
                /* Accumulate malformed-IE counts across frames (#33),
                 * saturating rather than wrapping the uint16 counters. */
                if (g_aps[i].fuzz_ie_overruns   < 0xffff)
                    g_aps[i].fuzz_ie_overruns   += (uint16_t)rsn->ie_overruns;
                if (g_aps[i].fuzz_oversize_ssid < 0xffff)
                    g_aps[i].fuzz_oversize_ssid += (uint16_t)rsn->oversize_ssid;
                if (g_aps[i].fuzz_truncated_rsn < 0xffff)
                    g_aps[i].fuzz_truncated_rsn += (uint16_t)rsn->truncated_rsn;
                /* Regulatory envelope (#101) — per element, so a beacon
                 * that omits the Country IE does not replace a stored
                 * country with "". */
                reg_ie_merge(&g_aps[i].reg, &rsn->reg);
                reg_6g_merge(&g_aps[i].reg6g, &rsn->reg6g);
                /* Neighbors — merge new entries by BSSID; cap at the
                 * stored array size. */
                for (int k = 0; k < rsn->neighbor_count; k++) {
                    const ap_neighbor_t *nk = &rsn->neighbors[k];
                    int found = 0;
                    for (int m = 0; m < g_aps[i].neighbor_count; m++)
                        if (memcmp(g_aps[i].neighbors[m].bssid, nk->bssid, 6) == 0) {
                            g_aps[i].neighbors[m] = *nk;
                            found = 1;
                            break;
                        }
                    if (!found && g_aps[i].neighbor_count < MAX_AP_NEIGHBORS)
                        g_aps[i].neighbors[g_aps[i].neighbor_count++] = *nk;
                }
                /* Fingerprint — OR-merge the flag bits (any beacon
                 * that ever showed a capability counts), but overwrite
                 * vendor_ies_hash with the latest non-zero observation.
                 * OUI is stable from BSSID; beacon_interval is stable
                 * from the AP. */
                g_aps[i].fp.flags |= rsn->fp.flags;
                if (rsn->fp.vendor_ies_hash)
                    g_aps[i].fp.vendor_ies_hash = rsn->fp.vendor_ies_hash;
                /* Same latest-non-zero rule for the order hash (#77); the
                 * count travels with it so the pair never disagrees. */
                if (rsn->fp.ie_order_hash) {
                    g_aps[i].fp.ie_order_hash  = rsn->fp.ie_order_hash;
                    g_aps[i].fp.ie_order_count = rsn->fp.ie_order_count;
                }
                if (rsn->fp.beacon_interval_ms)
                    g_aps[i].fp.beacon_interval_ms = rsn->fp.beacon_interval_ms;
                /* TBTT jitter (#77) — one residual per beacon that
                 * carried a timestamp. NOP on the managed-mode path. */
                tbtt_push(&g_aps[i].tbtt, rsn);
                bp_state_merge(&g_aps[i], rsn);
            }
            if (renamed)
                g_aps[i].arrival = recall_arrival(&g_aps[i], sloth_mono_ms());
            dist_note(&g_aps[i], signal, now);
            pthread_mutex_unlock(&g_mu);
            return;
        }
    }

    /* new entry — evict oldest if full */
    int slot = g_count < MAX_BEACON_APS ? g_count++ : 0;
    if (slot == 0 && g_count == MAX_BEACON_APS) {
        time_t oldest = g_aps[0].last_seen;
        for (int i = 1; i < g_count; i++) {
            if (g_aps[i].last_seen < oldest) {
                oldest = g_aps[i].last_seen;
                slot   = i;
            }
        }
        sh_evict_note(SH_EVICT_BEACON_AP);   /* #91 wave 6 */
        recall_note_dropped(&g_aps[slot], sloth_mono_ms());
    }

    note_new_bssid(now, event_id);   /* beacon-flood rate signal (roadmap B4) */
    /* Heard first inside a flood (#194): not remembered when dropped.
     * Contract above, "BSSIDs the table has forgotten". */
    if (!g_listen_since || g_count == 1) {
        g_listen_since = now;
        g_listen_new   = 0;
    }
    g_listen_new++;
    int settled = now - g_listen_since >= BEACON_RECALL_SETTLE_S ||
                  g_listen_new > MAX_BEACON_APS;
    int flood_born = settled &&
                     new_bssids_locked(now,
                         (int)tune_val(TUNE_BEACON_FLOOD_WINDOW_S)) >=
                     (int)tune_val(TUNE_BEACON_FLOOD_THRESH);
    memset(&g_aps[slot], 0, sizeof(g_aps[slot]));
    memcpy(g_aps[slot].bssid, bssid, 6);
    strncpy(g_aps[slot].ssid,  ssid, 32);
    strncpy(g_aps[slot].enc,   enc,  9);
    g_aps[slot].signal_dbm = signal;
    g_aps[slot].channel    = channel;
    g_aps[slot].beacon_ms  = beacon_ms;
    g_aps[slot].first_seen = now;
    g_aps[slot].flood_born = (uint8_t)flood_born;
    g_aps[slot].first_seen_channel = channel;   /* #101: never updated */
    g_aps[slot].last_seen  = now;
    g_aps[slot].frame_count = 1;
    ev_cite_push(g_aps[slot].ev_ids, BEACON_EVIDENCE_IDS,
                 &g_aps[slot].ev_n, &g_aps[slot].ev_head, event_id);
    if (ssid[0]) {
        snprintf(g_aps[slot].ssid_history[0], 33, "%s", ssid);
        g_aps[slot].ssid_history_fp[0] = ap_ie_fingerprint(enc, rsn);
        g_aps[slot].ssid_history_ev[0] = event_id;
        g_aps[slot].ssid_history_n = 1;
    }
    if (rsn) {
        snprintf(g_aps[slot].pairwise, sizeof(g_aps[slot].pairwise),
                 "%s", rsn->pairwise);
        snprintf(g_aps[slot].group, sizeof(g_aps[slot].group),
                 "%s", rsn->group);
        snprintf(g_aps[slot].akm, sizeof(g_aps[slot].akm),
                 "%s", rsn->akm);
        g_aps[slot].mfp           = rsn->mfp;
        g_aps[slot].akm_bits      = rsn->akm_bits;
        g_aps[slot].pairwise_bits = rsn->pairwise_bits;
        g_aps[slot].has_wpa1      = rsn->has_wpa1 ? 1 : 0;
        g_aps[slot].primary_channel  = (uint8_t)rsn->oper_primary_channel;
        g_aps[slot].channel_source   = (uint8_t)rsn->oper_channel_source;
        g_aps[slot].secondary_offset = (uint8_t)rsn->oper_secondary_offset;
        g_aps[slot].center_seg0      = (uint8_t)rsn->oper_center_seg0;
        g_aps[slot].center_seg1      = (uint8_t)rsn->oper_center_seg1;
        /* Width is upgrade-only within a record: a beacon that omits
         * the VHT Operation IE should not silently narrow an AP we have
         * already seen operating at 80 MHz. */
        if (rsn->oper_width > g_aps[slot].operating_width)
            g_aps[slot].operating_width = (uint16_t)rsn->oper_width;
        g_aps[slot].owe_trans     = rsn->owe_trans ? 1 : 0;
        /* A pending switch is live only while the AP keeps announcing
         * it. Clearing on a beacon without the IE is what makes the
         * [b] column mean "switching now" rather than "switched once,
         * some time ago". */
        g_aps[slot].pending_csa_channel =
            rsn->csa_present ? (uint8_t)rsn->csa_new_channel : 0;
        g_aps[slot].pending_csa_count =
            rsn->csa_present ? (uint8_t)rsn->csa_switch_count : 0;
        snprintf(g_aps[slot].vendor, sizeof(g_aps[slot].vendor),
                 "%s", rsn->vendor);
        g_aps[slot].has_wps    = rsn->has_wps;
        g_aps[slot].wps_state  = rsn->wps_state;
        g_aps[slot].wps_locked = rsn->wps_locked;
        g_aps[slot].wps_config_methods = rsn->wps_config_methods;
        g_aps[slot].wps_device_pwd_id  = rsn->wps_device_pwd_id;
        snprintf(g_aps[slot].wps_manufacturer,
                 sizeof(g_aps[slot].wps_manufacturer),
                 "%s", rsn->wps_manufacturer);
        snprintf(g_aps[slot].wps_model_name,
                 sizeof(g_aps[slot].wps_model_name),
                 "%s", rsn->wps_model_name);
        snprintf(g_aps[slot].wps_model_number,
                 sizeof(g_aps[slot].wps_model_number),
                 "%s", rsn->wps_model_number);
        snprintf(g_aps[slot].wps_serial,
                 sizeof(g_aps[slot].wps_serial),
                 "%s", rsn->wps_serial);
        snprintf(g_aps[slot].phy, sizeof(g_aps[slot].phy),
                 "%s", rsn->phy);
        g_aps[slot].has_qbss       = rsn->has_qbss;
        g_aps[slot].qbss_stations  = rsn->qbss_stations;
        g_aps[slot].qbss_chan_util = rsn->qbss_chan_util;
        g_aps[slot].fuzz_ie_overruns   = (uint16_t)rsn->ie_overruns;
        g_aps[slot].fuzz_oversize_ssid = (uint16_t)rsn->oversize_ssid;
        g_aps[slot].fuzz_truncated_rsn = (uint16_t)rsn->truncated_rsn;
        /* Same merge as the update path above, against the slot's
         * freshly zeroed envelope — so "absent in this frame" means
         * absent on a new entry too, not a stored zero (#101). */
        reg_ie_merge(&g_aps[slot].reg, &rsn->reg);
        reg_6g_merge(&g_aps[slot].reg6g, &rsn->reg6g);
        int nc = rsn->neighbor_count;
        if (nc > MAX_AP_NEIGHBORS) nc = MAX_AP_NEIGHBORS;
        memcpy(g_aps[slot].neighbors, rsn->neighbors,
               (size_t)nc * sizeof(ap_neighbor_t));
        g_aps[slot].neighbor_count = nc;
        g_aps[slot].fp = rsn->fp;
        /* Establishes the jitter baseline; the first beacon from a
         * BSSID is never itself a sample (#77). */
        tbtt_push(&g_aps[slot].tbtt, rsn);
        bp_state_merge(&g_aps[slot], rsn);
    }
    /* fp.oui mirrors bssid[0..2] — set unconditionally (independent
     * of whether the parser populated rsn). */
    g_aps[slot].fp.oui[0] = bssid[0];
    g_aps[slot].fp.oui[1] = bssid[1];
    g_aps[slot].fp.oui[2] = bssid[2];
    /* Set the attacker-OUI flag bits inline so downstream consumers
     * (JSONL, iOS client, Twins view) see the marker without having
     * to re-run the lookup. The bits never clear — an OUI on the
     * Hak5/Espressif list stays there for the life of the entry. */
    if (oui_is_hak5(g_aps[slot].fp.oui))
        g_aps[slot].fp.flags |= AP_FP_FLAG_HAK5_OUI;
    if (oui_is_espressif(g_aps[slot].fp.oui))
        g_aps[slot].fp.flags |= AP_FP_FLAG_ESPRESSIF_OUI;
    /* Last: the memory compares the radio as well as the name. */
    g_aps[slot].arrival = recall_arrival(&g_aps[slot], sloth_mono_ms());
    rssi_ring_push(&g_aps[slot], signal, now);
    dist_note(&g_aps[slot], signal, now);

    pthread_mutex_unlock(&g_mu);
}

int beacon_find_ssid(const uint8_t bssid[6], char ssid_out[33])
{
    if (!bssid || !ssid_out) return 0;
    ssid_out[0] = '\0';
    int hit = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_count; i++) {
        if (memcmp(g_aps[i].bssid, bssid, 6) != 0) continue;
        if (g_aps[i].ssid[0]) {
            snprintf(ssid_out, 33, "%s", g_aps[i].ssid);
            hit = 1;
        }
        break;
    }
    pthread_mutex_unlock(&g_mu);
    return hit;
}

int beacon_find_mfp(const uint8_t bssid[6])
{
    if (!bssid) return -1;
    int found = -1;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_count; i++) {
        if (memcmp(g_aps[i].bssid, bssid, 6) != 0) continue;
        found = g_aps[i].mfp;
        break;
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

int beacon_find_interval_ms(const uint8_t bssid[6])
{
    if (!bssid) return 0;
    int found = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_count; i++) {
        if (memcmp(g_aps[i].bssid, bssid, 6) != 0) continue;
        found = g_aps[i].beacon_ms;
        break;
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

void beacon_reveal_hidden_ssid(const uint8_t *bssid, const char *ssid)
{
    if (!ssid || !ssid[0]) return;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_count; i++) {
        if (memcmp(g_aps[i].bssid, bssid, 6) != 0) continue;
        if (g_aps[i].ssid[0]) break;     /* already known — leave alone */
        snprintf(g_aps[i].ssid, sizeof(g_aps[i].ssid), "%s", ssid);
        g_aps[i].revealed = 1;
        /* Its name is known only now, so only now can it be asked
         * whether that name has been here before (#188). */
        g_aps[i].arrival = recall_arrival(&g_aps[i], sloth_mono_ms());
        break;
    }
    pthread_mutex_unlock(&g_mu);
}

int beacon_note_probe_resp_ies(const uint8_t *bssid, const uint8_t *ies,
                               int ies_len, int privacy, time_t now)
{
    if (!bssid || !ies || ies_len <= 0) return 0;
    /* Automatic, like the beacon path's own rsn in on_probe_frame():
     * nothing here assumes there is only one monitor thread. */
    beacon_rsn_t rsn;
    char ssid[33], enc[10];
    int  ch = 0;
    beacon_parse_ies(ies, ies_len, privacy, 0, ssid, &ch, enc, &rsn, NULL);
    if (!rsn.has_wps) return 0;

    int merged = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_count; i++) {
        beacon_ap_t *a = &g_aps[i];
        if (memcmp(a->bssid, bssid, 6) != 0) continue;
        a->has_wps = 1;
        if (rsn.wps_state) a->wps_state = rsn.wps_state;
        wps_lock_note(a, rsn.wps_locked, now);
        if (rsn.wps_locked) a->wps_locked = rsn.wps_locked;
        if (rsn.fp.flags & AP_FP_FLAG_WPS_UUID_ZERO)
            a->fp.flags |= AP_FP_FLAG_WPS_UUID_ZERO;
        if (rsn.wps_manufacturer[0])
            snprintf(a->wps_manufacturer, sizeof(a->wps_manufacturer),
                     "%s", rsn.wps_manufacturer);
        if (rsn.wps_model_name[0])
            snprintf(a->wps_model_name, sizeof(a->wps_model_name),
                     "%s", rsn.wps_model_name);
        if (rsn.wps_model_number[0])
            snprintf(a->wps_model_number, sizeof(a->wps_model_number),
                     "%s", rsn.wps_model_number);
        if (rsn.wps_serial[0])
            snprintf(a->wps_serial, sizeof(a->wps_serial),
                     "%s", rsn.wps_serial);
        a->wps_probe_resp_n++;
        merged = 1;
        break;
    }
    pthread_mutex_unlock(&g_mu);
    return merged;
}

static int cmp_signal_desc(const void *a, const void *b) {
    const beacon_ap_t *x = (const beacon_ap_t *)a;
    const beacon_ap_t *y = (const beacon_ap_t *)b;
    return (int)y->signal_dbm - (int)x->signal_dbm;
}

void beacon_snapshot(sloth_state_t *s)
{
    time_t now = sloth_wall();
    pthread_mutex_lock(&g_mu);

    /* age out stale entries in-place */
    int i = 0;
    uint64_t now_ms = sloth_mono_ms();
    while (i < g_count) {
        if (now - g_aps[i].last_seen > BEACON_AGE_SECS) {
            recall_note_dropped(&g_aps[i], now_ms);
            g_aps[i] = g_aps[--g_count];
        } else {
            i++;
        }
    }

    /* sort by signal strength, strongest first */
    qsort(g_aps, (size_t)g_count, sizeof(beacon_ap_t), cmp_signal_desc);

    int n = g_count < MAX_BEACON_APS ? g_count : MAX_BEACON_APS;
    memcpy(s->beacon_aps, g_aps, (size_t)n * sizeof(beacon_ap_t));
    s->beacon_count = n;
    if (s->beacon_sel >= n) s->beacon_sel = n > 0 ? n - 1 : 0;

    pthread_mutex_unlock(&g_mu);
}

void beacon_clear(void)
{
    pthread_mutex_lock(&g_mu);
    g_count = 0;
    /* The operator clearing the table starts the session's memory over
     * with it: everything in earshot is then re-inserted together. */
    g_recall_n = g_recall_head = g_recall_lost = 0;
    g_recall_reach_ms = 0;
    g_listen_since = 0;
    g_listen_new   = 0;
    memset(g_new_bssid_ts, 0, sizeof(g_new_bssid_ts));
    memset(g_new_bssid_ev, 0, sizeof(g_new_bssid_ev));
    g_new_bssid_head = 0;
    pthread_mutex_unlock(&g_mu);
}

/* ── 802.11k topology predicates (#51) ──────────────────────
 * Live here because this file is what parses tag 52 into
 * beacon_ap_t.neighbors[]; the consumers (the evil-twin rule, the
 * twins view) sit above beacon data and would otherwise need a
 * module cycle to share this. Contract in sloth.h. */

int ap_advertises_neighbor(const beacon_ap_t *ap, const uint8_t bssid[6])
{
    if (!ap || !bssid) return 0;
    int n = ap->neighbor_count;
    if (n > MAX_AP_NEIGHBORS) n = MAX_AP_NEIGHBORS;
    for (int i = 0; i < n; i++)
        if (memcmp(ap->neighbors[i].bssid, bssid, 6) == 0) return 1;
    return 0;
}

int ap_infrastructure_peers(const beacon_ap_t *a, const beacon_ap_t *b)
{
    if (!a || !b) return 0;
    /* An AP listing itself is a parse artefact, not a relationship. */
    if (memcmp(a->bssid, b->bssid, 6) == 0) return 0;
    return ap_advertises_neighbor(a, b->bssid) ||
           ap_advertises_neighbor(b, a->bssid);
}

/* Contract in sloth.h. The numeric ranges this used to carry — a third
 * copy of the band plan, after a prior now-replaced band_for() in two
 * view files — are gone as of #167: the spans live in wifi_freq.h and
 * this function is only the labelling. (The old 181-233 "6 GHz" range
 * was never reachable from a real channel number, since 6 GHz runs
 * 1-233, the same numbers 5 GHz and 2.4 GHz use.) */
const char *ap_band_label(int channel, uint8_t channel_source)
{
    if (channel <= 0) return "?";
    if (channel_source == CH_SRC_HE_6GHZ) return "6 GHz";
    switch (wifi_freq_infer_band(channel)) {
    case WIFI_BAND_2GHZ: return "2.4 GHz";
    case WIFI_BAND_5GHZ: return "5 GHz";
    default:             return "?";
    }
}
