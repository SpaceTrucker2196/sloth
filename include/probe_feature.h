#ifndef SLOTH_PROBE_FEATURE_H
#define SLOTH_PROBE_FEATURE_H

#include <stddef.h>
#include <stdint.h>

/* Per-burst probe-request feature record (#229, phase 1, slice A1).
 *
 * NOTHING CALLS THIS MODULE. There is no switch, no file output and no
 * call from the capture path; neither daemon links a symbol of it. It
 * exists so the record, its distances and its three cannot-link rules
 * can be tested and fuzzed before the owner rules on the log that would
 * carry them (address form, retention, line format).
 *
 * What it is for: comparing two randomised addresses on the shape of
 * their probe requests. A result is evidence that two addresses are a
 * POSSIBLE SAME RADIO, never more: element content identifies a model
 * and OS build, not one radio, and every input is attacker-supplied
 * (docs/wiki/probe-features.md, docs/wiki/mac-randomisation.md).
 *
 * Shape: C99, fixed-size arrays, no allocation, no globals, no clock.
 * All state is in structs the caller owns; time is the frame timestamp
 * the caller passes, in microseconds, because a burst is 100 ms wide
 * and sloth_wall() counts seconds.
 *
 * Four parts:
 *   pfeat_ie_extract()   one probe request's element list -> pfeat_ie_t
 *   pfeat_agg_*()        frames -> bursts, keyed by (address, band)
 *   pfeat_pair()         two bursts -> distances (no verdict)
 *   pfeat_cannot_link()  two addresses -> three rule results, kept
 *                        outside any score */

/* ── Sizes ──────────────────────────────────────────────────────── */

#define PFEAT_TAGS_MAX      48   /* element IDs kept, in order            */
#define PFEAT_ELEM_MAX      64   /* octets kept of one capability element */
#define PFEAT_VENDOR_MAX     8   /* Vendor Specific elements kept         */
#define PFEAT_VENDOR_BODY   32   /* octets kept of one vendor body        */
#define PFEAT_FRAMES_MAX    16   /* frames kept per burst                 */
#define PFEAT_SSID_MAX       8   /* directed-SSID digests kept per burst  */
#define PFEAT_OPEN_MAX      32   /* bursts open at once                   */
#define PFEAT_IF_MAX         8   /* receiving interfaces                  */

/* A burst is the frames of one address in one band inside this long
 * from its first frame (issue #229 section 5.1: "about 100 ms"). */
#define PFEAT_BURST_US      100000u

/* The longest silence that still counts as a seam between an old
 * address and a new one: SEQNUM_CORR_DT_MAX_S (include/seqnum_track.h,
 * #94), in microseconds. Kept equal by tests/test_probe_feature.c. */
#define PFEAT_SEAM_MAX_US   30000000u

enum { PFEAT_BAND_NONE = 0, PFEAT_BAND_2G4 = 1, PFEAT_BAND_5G = 2,
       PFEAT_BAND_6G = 3 };

/* An entry of pfeat_ie_t.tags: the Element ID, or for Element ID 255
 * this bit plus the Element ID Extension (IEEE 802.11-2020 9.4.2.1). */
#define PFEAT_TAG_EXT       0x100u

/* ── Element record ─────────────────────────────────────────────── */

/* One capability element: its true length and the first PFEAT_ELEM_MAX
 * octets of its body. Octets past `len` are zero. */
typedef struct {
    uint8_t present;
    uint8_t len;                     /* as on the air, 0..255 */
    uint8_t b[PFEAT_ELEM_MAX];
} pfeat_elem_t;

/* One Vendor Specific element (tag 221, 9.4.2.25). `body` is what
 * follows the OUI and the type octet. `hash` covers the whole body
 * after masking, so two bodies that differ only past the kept prefix
 * still compare unequal. It is unkeyed FNV-1a and is not a digest of
 * anything private; do not treat it as one. */
typedef struct {
    uint8_t  oui[3];
    uint8_t  has_type;
    uint8_t  type;
    uint8_t  wps;                    /* 00:50:F2 type 4, attributes walked */
    uint8_t  len;                    /* body length as on the air          */
    uint8_t  body[PFEAT_VENDOR_BODY];
    uint64_t hash;
} pfeat_vendor_t;

/* What one probe request's element list says about the radio's build.
 * Nothing in it derives from the SSID element, so two frames of one
 * burst that differ only in the SSID they ask for give the same bytes:
 * the struct is zeroed before it is filled and may be compared with
 * memcmp().
 *
 * MASKED, each with its source, and nothing else:
 *   SSID body (9.4.2.2)            never stored; see pfeat_ssid_t
 *   DSSS Parameter Set (9.4.2.4)   Current Channel: the channel the
 *                                  frame was sent on, a new value for
 *                                  every channel of one scan. The tag
 *                                  keeps its place in `tags`; the octet
 *                                  is not stored.
 *   WPS attributes (WSC 2.0 section 12, the table src/eap_parse.h and
 *   src/beacon_snoop.h already cite): Association State 0x1002,
 *   Configuration Error 0x1009 and Device Password ID 0x1012 report
 *   the state of a registration in progress, not the build. Their
 *   value octets are zeroed; type and length stay.
 *
 * NOT MASKED, because no field list with a source was found for them:
 * every other Vendor Specific body (Apple, Microsoft, Broadcom, the
 * Wi-Fi Alliance's P2P and the rest) and every capability element.
 * A field in one of those that changes from scan to scan reads as
 * distance here. That is known and is phase 3's to measure.
 *
 * The WPS text attributes (Device Name, Manufacturer, Model) are part
 * of the body and are NOT masked or digested: a device name can name
 * its owner. The record is memory-only in this slice. Whatever writes
 * it must decide that first. */
typedef struct {
    uint16_t       tags[PFEAT_TAGS_MAX];
    uint8_t        n_tags;
    uint8_t        tags_trunc;       /* more elements than PFEAT_TAGS_MAX */
    uint8_t        n_vendor;
    uint8_t        vendor_trunc;     /* more vendor elements than kept    */
    pfeat_elem_t   rates;            /* tag 1,   9.4.2.3   */
    pfeat_elem_t   xrates;           /* tag 50,  9.4.2.12  */
    pfeat_elem_t   ht;               /* tag 45,  9.4.2.55  */
    pfeat_elem_t   vht;              /* tag 191, 9.4.2.157 */
    pfeat_elem_t   he;               /* tag 255 ext 35     */
    pfeat_elem_t   eht;              /* tag 255 ext 108    */
    pfeat_elem_t   extcap;           /* tag 127, 9.4.2.26  */
    pfeat_vendor_t vendor[PFEAT_VENDOR_MAX];
} pfeat_ie_t;

/* The SSID element of one probe request, as the record may hold it:
 * a SipHash-2-4 digest under the caller's per-run key (src/siphash.h,
 * the #156 method) and never the octets. `wildcard` is the zero-length
 * SSID, which is not digested. */
typedef struct {
    uint8_t  present;
    uint8_t  wildcard;
    uint64_t digest;
} pfeat_ssid_t;

/* Walk a probe request's element list (the frame body; a probe request
 * has no fixed fields) into `out`, and its SSID element into `ssid`
 * (may be NULL). `key` may be NULL only when `ssid` is NULL.
 *
 * Returns 0, or -1 and leaves both outputs zeroed when the list is
 * rejected. One bad element rejects the whole frame, because after a
 * lying length nothing that follows can be trusted (src/bytes.h):
 *   an element that overruns the list, or a tail too short for a header
 *   SSID longer than 32 octets (9.4.2.2)
 *   Supported Rates of 0 or more than 8 octets (9.4.2.3)
 *   DSSS Parameter Set not 1 octet (9.4.2.4)
 *   HT Capabilities not 26 octets (9.4.2.55)
 *   VHT Capabilities not 12 octets (9.4.2.157)
 *   Extended Supported Rates or Extended Capabilities of 0 octets
 *   Element ID 255 with no Element ID Extension octet (9.4.2.1)
 *   a Vendor Specific element shorter than its OUI (9.4.2.25)
 *   a WPS element whose attributes do not tile its body
 *   a second SSID, rates, DSSS, HT, VHT, HE, EHT or Extended
 *     Capabilities element
 * An empty list (ielen 0) is not rejected: it is a probe request with
 * no elements, and its record says so. */
int pfeat_ie_extract(const uint8_t *ies, int ielen, const uint8_t key[16],
                     pfeat_ie_t *out, pfeat_ssid_t *ssid);

/* ── Burst record ───────────────────────────────────────────────── */

/* Why a burst may be missing frames. */
#define PFEAT_PART_HOP_TAIL  0x01u  /* the receiver retuned while it was open */
#define PFEAT_PART_HOP_HEAD  0x02u  /* it began inside PFEAT_BURST_US of a
                                     * retune: its start may be unheard     */
#define PFEAT_PART_EVICTED   0x04u  /* closed early to make room            */

typedef struct {
    uint32_t dt_us;                  /* since the burst's first frame */
    uint16_t seq;                    /* 12-bit sequence number        */
    uint8_t  channel;
    uint8_t  ifidx;
    int8_t   rssi;
} pfeat_frame_obs_t;

typedef struct {
    uint8_t  mac[6];                 /* transmitter address              */
    uint8_t  addr_local;             /* locally administered bit set     */
    uint8_t  band;                   /* PFEAT_BAND_*                     */
    uint8_t  partial;                /* PFEAT_PART_* bits, 0 = whole     */
    uint8_t  ie_varied;              /* a later frame's elements (SSID
                                      * aside) differed from the first's */
    uint8_t  n_frames;               /* entries of frame[]               */
    uint8_t  n_ssid;                 /* entries of ssid[]                */
    uint8_t  ssid_trunc;             /* more distinct digests than kept  */
    uint8_t  if_mask;                /* bit i: a frame came from ifidx i */
    uint16_t frames_total;           /* frames heard, kept or not        */
    uint16_t wildcard;               /* frames with the zero-length SSID */
    uint16_t seq_first, seq_last;
    uint64_t first_us, last_us;
    uint64_t ssid[PFEAT_SSID_MAX];   /* distinct directed-SSID digests   */
    pfeat_frame_obs_t frame[PFEAT_FRAMES_MAX];
    pfeat_ie_t ie;                   /* the first frame's                */
} pfeat_burst_t;

/* One probe request as the caller hands it over. `ts_us` is the frame's
 * own capture timestamp. `ifidx` is a small index the caller assigns to
 * each receiving interface, below PFEAT_IF_MAX. */
typedef struct {
    uint8_t        ta[6];
    uint64_t       ts_us;
    uint8_t        band;
    uint8_t        channel;
    uint8_t        ifidx;
    int8_t         rssi;
    uint16_t       seq;              /* 0..4095 */
    const uint8_t *ies;
    int            ielen;
} pfeat_frame_t;

typedef void (*pfeat_emit_fn)(const pfeat_burst_t *b, void *ctx);

typedef struct {
    uint8_t       on;                /* set by pfeat_agg_init() only */
    uint8_t       key[16];
    pfeat_emit_fn emit;
    void         *ctx;
    uint8_t       used[PFEAT_OPEN_MAX];
    uint8_t       hop_seen[PFEAT_IF_MAX];
    uint64_t      hop_us[PFEAT_IF_MAX];
    /* What happened, for the caller's own counters. */
    uint32_t      n_frames;          /* accepted          */
    uint32_t      n_rejected;        /* PFEAT_BAD_IE      */
    uint32_t      n_bad_arg;         /* PFEAT_BAD_ARG     */
    uint32_t      n_bursts;          /* emitted           */
    uint32_t      n_evicted;         /* of those, evicted */
    pfeat_burst_t open[PFEAT_OPEN_MAX];
} pfeat_agg_t;

enum {
    PFEAT_OK      =  0,
    PFEAT_OFF     = -1,  /* the aggregator was never initialised: nothing
                          * was parsed, digested or stored */
    PFEAT_BAD_ARG = -2,  /* group address, unknown band, ifidx or seq out
                          * of range, NULL */
    PFEAT_BAD_IE  = -3   /* pfeat_ie_extract() rejected the list */
};

/* A zeroed pfeat_agg_t is OFF, and stays off until this is called:
 * every other function returns PFEAT_OFF (or does nothing) on it and
 * builds no record. `key` is the caller's per-run random key; digests
 * made under one key mean nothing under another. `emit` receives each
 * closed burst; the pointer is valid only during the call. */
void pfeat_agg_init(pfeat_agg_t *a, const uint8_t key[16],
                    pfeat_emit_fn emit, void *ctx);

/* Take one probe request. Closes (emits) the address's open burst in
 * this band first when the frame falls outside it. Does not close any
 * other address's burst: that is pfeat_agg_flush(), which the caller
 * runs from its tick. */
int pfeat_agg_observe(pfeat_agg_t *a, const pfeat_frame_t *f);

/* The receiver on `ifidx` left its channel at `now_us`. Every open
 * burst that has a frame from that interface and whose window has not
 * ended is marked PFEAT_PART_HOP_TAIL, and a burst whose first frame
 * arrives on it within PFEAT_BURST_US is marked PFEAT_PART_HOP_HEAD.
 * A retune after a burst's window ended cut nothing and marks nothing. */
void pfeat_agg_hop(pfeat_agg_t *a, uint8_t ifidx, uint64_t now_us);

/* Close every burst whose window has ended by `now_us`. Returns how
 * many were emitted. A burst that no later frame closes is closed only
 * here, so the caller runs it from its poll tick, and once with
 * UINT64_MAX at shutdown, which closes everything. */
int pfeat_agg_flush(pfeat_agg_t *a, uint64_t now_us);

/* Bursts open now. */
int pfeat_agg_open_count(const pfeat_agg_t *a);

/* ── Pair features ──────────────────────────────────────────────── */

/* Distances between two bursts. Numbers only: there is no score and no
 * verdict here, and the cannot-link rules are not folded in. Each
 * group has a `_valid` flag; a field whose flag is 0 was not computed
 * and reads 0. The result does not depend on argument order. */
typedef struct {
    /* Element distance. Valid ONLY when both bursts are in one band: a
     * radio sends different elements on 2.4 and 5 GHz, so a cross-band
     * comparison would measure the band and not the radio. */
    uint8_t  ie_valid;
    uint8_t  ie_tags_differ;         /* tag order or count differs        */
    uint8_t  ie_lower_bound;         /* something was truncated or varied
                                      * inside a burst: the true distance
                                      * may be larger                     */
    uint16_t ie_presence;            /* elements one side has, the other
                                      * has not                           */
    uint32_t ie_bits_cap;            /* differing bits, the 7 elements    */
    uint32_t ie_bits_vendor;         /* differing bits, vendor bodies     */
    uint32_t ie_bits;                /* their sum                         */

    /* Burst-shape distance. Valid when both bursts are whole and each
     * kept at least two frames. */
    uint8_t  timing_valid;
    uint8_t  frames_differ;          /* |frames_total a - b|, capped 255  */
    uint32_t timing_us;              /* mean |gap a - gap b| over the
                                      * gaps both bursts have             */

    /* Directed-SSID digest sets. Valid when either burst has a digest
     * and neither set was truncated. Digests from two aggregators (two
     * keys) never match; the caller must not mix them. */
    uint8_t  ssid_valid;
    uint8_t  ssid_common;
    uint8_t  ssid_union;

    /* Seam: the silence between the earlier burst's last frame and the
     * later burst's first. Valid when they do not overlap in time. */
    uint8_t  seam_valid;
    uint64_t seam_gap_us;
    /* Sequence continuity across that seam: how far forward, modulo
     * 4096, the later burst's first number is from the earlier burst's
     * last. Valid with the seam. A feature and nothing more: current
     * phones restart the counter at each address
     * (docs/wiki/mac-randomisation.md). */
    uint16_t seq_delta;
} pfeat_pair_t;

void pfeat_pair(const pfeat_burst_t *a, const pfeat_burst_t *b,
                pfeat_pair_t *out);

/* ── Cannot-link rules ──────────────────────────────────────────── */

/* How long one address was heard: the first and last frame of every
 * burst the caller has added. The aggregator keeps nothing once a
 * burst closes, so the span is the caller's. */
typedef struct {
    uint8_t  set;
    uint8_t  mac[6];
    uint64_t first_us, last_us;
} pfeat_span_t;

/* Fold a burst into its address's span. Returns 0, or -1 (span left
 * alone) when the span already belongs to another address. */
int pfeat_span_add(pfeat_span_t *s, const pfeat_burst_t *b);

/* The three rules of issue #229 section 5.2. Each is a separate 0/1
 * result and each alone forbids the link. They are deliberately not
 * part of pfeat_pair_t: a rule is not a feature a later score may
 * outvote. A 0 means "this rule does not forbid it", never "linked".
 *
 *   interleaved   the two spans overlap: one address was heard between
 *                 two frames of the other, so two radios were
 *                 transmitting through the same time (#94's exclusivity
 *                 rule).
 *   capability    both bursts are in one band and they do not advertise
 *                 the same set of HT, VHT, HE and EHT capability
 *                 elements. `capability_checked` is 0, and the rule 0,
 *                 when the bands differ or the elements varied inside
 *                 either burst: it could not be evaluated, which is not
 *                 a pass.
 *   no_seam       there is no order in which one address stopped
 *                 before the other started with at most
 *                 PFEAT_SEAM_MAX_US of silence between them.
 *
 * `same_address` is 1, and every rule 0, when the two spans are one
 * address: there is nothing to link. Unset spans, or a burst that is
 * not of its span's address, give `invalid` 1 and every rule 1: with
 * no evidence the answer is cannot-link (fail closed). */
typedef struct {
    uint8_t invalid;
    uint8_t same_address;
    uint8_t interleaved;
    uint8_t capability;
    uint8_t capability_checked;
    uint8_t no_seam;
} pfeat_rules_t;

void pfeat_cannot_link(const pfeat_span_t *sa, const pfeat_burst_t *a,
                       const pfeat_span_t *sb, const pfeat_burst_t *b,
                       pfeat_rules_t *out);

#endif /* SLOTH_PROBE_FEATURE_H */
