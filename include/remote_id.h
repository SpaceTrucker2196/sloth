#ifndef SLOTH_REMOTE_ID_H
#define SLOTH_REMOTE_ID_H

#include <stddef.h>
#include <stdint.h>

/* ── Drone Remote ID, as bytes: #265 slice 1 (2026-12-01) ─────────
 *
 * Decoders over bytes the caller already holds, and nothing else: no
 * table, record, flag or file, and nothing in either daemon calls them.
 * Where a decoded position may be kept is the owner's decision (#265).
 *
 * ASTM F3411 and EN 4709-002 are paywalled and were not read. Each
 * layout below is from these public documents, fetched 2026-12-01:
 *   [FMT]  github.com/Mattbusel/remoteid docs/format.md at 2179b2f,
 *          "Remote ID byte layouts": the message table, "Encodings"
 *          and "Transports" sections. The published layout document of
 *          an open implementation; none of its code was read.
 *   [ODID] github.com/opendroneid/opendroneid-core-c opendroneid.h at
 *          9af94af: the byte-position comments of the packed
 *          structures, the enumerations and the value limits.
 *   [MSG]  github.com/opendroneid/specs OpenDroneID_Message_0.64.3.pdf
 *          (2019 public draft of F3411): 3.1 byte order, 3.4 scales.
 *          A draft: it differs from the final message elsewhere and is
 *          cited only where [FMT] says the same.
 *   [MLIT] Japan, MLIT Civil Aviation Bureau, Remote ID requirements
 *          (mlit.go.jp/koku/content/001444589.pdf), figure 2: the pack.
 *   [SIG]  Bluetooth SIG assigned numbers, sdo_uuids.yaml.
 *   [IEEE] IEEE Registration Authority public CID listing.
 *   [MAV]  mavlink common.xml at c3c725a, OPEN_DRONE_ID_*: units and
 *          "unknown" values.
 *
 * Decoded: Basic ID, Location, System. Recognised and not decoded:
 * Authentication, Self-ID (free text), Operator ID; no byte of their
 * bodies reaches the output.
 *
 * Every byte is hostile and none of it is authenticated: a decoded
 * frame is what a transmitter claimed. Nothing here reads past the
 * length it was given, and a refused frame leaves *out zeroed. */

#define REMOTE_ID_MSG_LEN   25   /* [MSG] 3.1, [FMT], [MLIT] fig. 2 */
#define REMOTE_ID_PACK_MAX   9   /* [FMT] type 15, [ODID] */
#define REMOTE_ID_UAS_ID    20   /* [FMT] type 0 */
#define REMOTE_ID_UUID16  0xFFFA /* [SIG] "ASTM Remote ID" */

enum {                            /* byte 0 bits 7-4: [FMT], [ODID] */
    REMOTE_ID_T_BASIC    = 0,
    REMOTE_ID_T_LOCATION = 1,
    REMOTE_ID_T_AUTH     = 2,     /* not decoded */
    REMOTE_ID_T_SELF     = 3,     /* not decoded */
    REMOTE_ID_T_SYSTEM   = 4,
    REMOTE_ID_T_OPERATOR = 5,     /* not decoded */
    REMOTE_ID_T_PACK     = 15
};

enum {
    REMOTE_ID_OK    =  0,
    REMOTE_ID_LEN   = -1,   /* not exactly the length the layout says */
    REMOTE_ID_NOT   = -2,   /* not Remote ID: UUID, OUI, type or app code */
    REMOTE_ID_PACK  = -3    /* message size, count, a pack in a pack, or
                             * a beacon payload that is not a pack */
};

/* [FMT] type 0. id_type and ua_type are the raw nibbles ([ODID]
 * ODID_idtype, ODID_uatype). */
typedef struct {
    uint8_t id_type;
    uint8_t ua_type;
    uint8_t raw[REMOTE_ID_UAS_ID];
    /* Set for ID types 1 (serial) and 2 (CAA registration) only, and
     * only when the field is printable ASCII then NULs; else empty. */
    char    text[REMOTE_ID_UAS_ID + 1];
} remote_id_basic_t;

/* [FMT] type 1 and "Encodings". A value whose have_ flag is 0 is 0. */
typedef struct {
    uint8_t  status;              /* [ODID] ODID_status, raw */
    uint8_t  height_over_ground;  /* 1: over ground, 0: over takeoff */
    uint8_t  have_pos, have_track, have_speed, have_vspeed;
    uint8_t  have_alt_baro, have_alt_geo, have_height, have_time;
    int32_t  lat_e7, lon_e7;      /* degrees x 1e7 */
    uint16_t track_deg;           /* 0-359 */
    uint16_t speed_cms;           /* ground speed, cm/s */
    int16_t  vspeed_cms;          /* up is positive [MAV] */
    int32_t  alt_baro_dm, alt_geo_dm, height_dm;
    uint16_t time_ds;             /* 0.1 s after the UTC hour, 0-36000 */
    uint8_t  h_acc, v_acc, baro_acc, speed_acc, time_acc;  /* raw codes */
} remote_id_location_t;

/* [FMT] type 4. The operator's position: where a person stands. */
typedef struct {
    uint8_t  op_loc_type;         /* [ODID] 0 takeoff, 1 live, 2 fixed */
    uint8_t  classification;      /* [ODID] 0 undeclared, 1 EU */
    uint8_t  have_op_pos, have_op_alt, have_ceiling, have_floor;
    uint8_t  have_eu, have_time;
    int32_t  op_lat_e7, op_lon_e7;
    int32_t  op_alt_dm;
    uint16_t area_count;
    uint16_t area_radius_m;
    int32_t  ceiling_dm, floor_dm;
    uint8_t  eu_category, eu_class;  /* only when classification is 1 */
    uint32_t time_2019;              /* seconds since 2019-01-01 UTC;
                                      * protocol version 2 up [ODID] */
} remote_id_system_t;

typedef struct {
    uint8_t type;       /* REMOTE_ID_T_* or an unassigned value */
    uint8_t version;    /* byte 0 bits 3-0 */
    uint8_t decoded;    /* 0: u is all zero */
    union {
        remote_id_basic_t    basic;
        remote_id_location_t location;
        remote_id_system_t   system;
    } u;
} remote_id_msg_t;

typedef struct {
    uint8_t counter;    /* the transport's message counter */
    uint8_t is_pack;
    uint8_t n;
    remote_id_msg_t msg[REMOTE_ID_PACK_MAX];
} remote_id_frame_t;

/* One 25-byte message, not a pack. */
int remote_id_msg_decode(const uint8_t *p, size_t len, remote_id_msg_t *out);

/* A BLE Service Data (AD type 0x16) body after its UUID: application
 * code 0x0D, counter, then one message or one pack. [FMT] Transports. */
int remote_id_ble_decode(uint16_t uuid16, const uint8_t *data, size_t len,
                         remote_id_frame_t *out);

/* The body of a Vendor Specific element (221) of a beacon, from its
 * OUI: FA-0B-BC ([IEEE]: CEN), type 0x0D, counter, pack. [FMT]. */
int remote_id_beacon_decode(const uint8_t *body, size_t len,
                            remote_id_frame_t *out);

#endif
