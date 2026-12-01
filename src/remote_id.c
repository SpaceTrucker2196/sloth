#include "remote_id.h"

#include <string.h>

#include "bytes.h"

/* #265 slice 1. Sources and their tags ([FMT], [ODID], ...) are in
 * include/remote_id.h. */

#define RID_APP_CODE  0x0D      /* [FMT] Transports, BLE and beacon */
#define RID_PACK_HDR  3         /* [FMT] type 15, [MLIT] fig. 2 */

static int32_t rid_i32(const uint8_t *p) {
    uint32_t v = le32(p);
    return v <= INT32_MAX ? (int32_t)v : -(int32_t)(UINT32_MAX - v) - 1;
}

/* [FMT] Encodings: raw * 0.5 - 1000 m; raw 0 is unknown. */
static uint8_t rid_alt(const uint8_t *p, int32_t *dm) {
    uint16_t raw = le16(p);
    if (raw == 0) return 0;
    *dm = (int32_t)raw * 5 - 10000;
    return 1;
}

/* [FMT]: degrees x 1e7, and 0,0 is unknown. A position off the globe
 * ([ODID] MIN_LAT to MAX_LON) is not one. */
static uint8_t rid_pos(const uint8_t *p, int32_t *lat, int32_t *lon) {
    int32_t la = rid_i32(p), lo = rid_i32(p + 4);
    if (la == 0 && lo == 0) return 0;
    if (la < -900000000 || la > 900000000) return 0;
    if (lo < -1800000000 || lo > 1800000000) return 0;
    *lat = la;
    *lon = lo;
    return 1;
}

static void rid_basic(const uint8_t *p, remote_id_basic_t *b) {
    b->id_type = p[1] >> 4;
    b->ua_type = p[1] & 0x0f;
    memcpy(b->raw, p + 2, sizeof(b->raw));
    if (b->id_type != 1 && b->id_type != 2) return;   /* binary IDs */
    size_t n = 0;
    while (n < sizeof(b->raw) && b->raw[n] >= 0x20 && b->raw[n] <= 0x7e) n++;
    for (size_t i = n; i < sizeof(b->raw); i++)
        if (b->raw[i] != 0) return;
    memcpy(b->text, b->raw, n);
}

/* [FMT] byte 1: E/W is bit 1, the speed multiplier bit 0.
 * Direction: 361 is "unknown" ([FMT], [ODID] INV_DIR). 360 is refused
 * too: [ODID]'s ODID_Location_data.Direction comment says 0 <= x < 360,
 * [MAV]'s OPEN_DRONE_ID_LOCATION direction 0 - 35999 centi-degrees.
 * ([ODID] MAX_DIR is 360 and would admit it.)
 * Speeds past [ODID]'s MAX_SPEED_H and MAX_SPEED_V are the "unknown"
 * codes (255, 63) or undefined, and are not reported. */
static void rid_velocity(const uint8_t *p, remote_id_location_t *l) {
    unsigned track = p[2] + ((p[1] & 0x02) ? 180u : 0u);
    if (track < 360) {
        l->have_track = 1;
        l->track_deg = (uint16_t)track;
    }
    unsigned cms = (p[1] & 0x01) ? p[3] * 75u + 6375u : p[3] * 25u;
    if (cms < 25500) {
        l->have_speed = 1;
        l->speed_cms = (uint16_t)cms;
    }
    int v = p[4] < 128 ? p[4] : p[4] - 256;
    if (v >= -124 && v <= 124) {
        l->have_vspeed = 1;
        l->vspeed_cms = (int16_t)(v * 50);
    }
}

static void rid_location(const uint8_t *p, remote_id_location_t *l) {
    l->status = p[1] >> 4;
    l->height_over_ground = (p[1] >> 2) & 1;
    rid_velocity(p, l);
    l->have_pos = rid_pos(p + 5, &l->lat_e7, &l->lon_e7);
    l->have_alt_baro = rid_alt(p + 13, &l->alt_baro_dm);
    l->have_alt_geo = rid_alt(p + 15, &l->alt_geo_dm);
    l->have_height = rid_alt(p + 17, &l->height_dm);
    l->v_acc = p[19] >> 4;
    l->h_acc = p[19] & 0x0f;
    l->baro_acc = p[20] >> 4;
    l->speed_acc = p[20] & 0x0f;
    uint16_t ds = le16(p + 21);
    if (ds <= 36000) {              /* 0xFFFF is unknown */
        l->have_time = 1;
        l->time_ds = ds;
    }
    l->time_acc = p[23] & 0x0f;
}

static void rid_system(const uint8_t *p, unsigned version,
                       remote_id_system_t *s) {
    s->op_loc_type = p[1] & 0x03;
    s->classification = (p[1] >> 2) & 0x07;
    s->have_op_pos = rid_pos(p + 2, &s->op_lat_e7, &s->op_lon_e7);
    s->area_count = le16(p + 10);
    s->area_radius_m = (uint16_t)(p[12] * 10);
    s->have_ceiling = rid_alt(p + 13, &s->ceiling_dm);
    s->have_floor = rid_alt(p + 15, &s->floor_dm);
    if (s->classification == 1) {
        s->have_eu = 1;
        s->eu_category = p[17] >> 4;
        s->eu_class = p[17] & 0x0f;
    }
    s->have_op_alt = rid_alt(p + 18, &s->op_alt_dm);
    if (version >= 2) {             /* [ODID]: new in version 2 */
        s->have_time = 1;
        s->time_2019 = le32(p + 20);
    }
}

int remote_id_msg_decode(const uint8_t *p, size_t len, remote_id_msg_t *out) {
    memset(out, 0, sizeof(*out));
    if (!p || len != REMOTE_ID_MSG_LEN) return REMOTE_ID_LEN;
    if (p[0] >> 4 == REMOTE_ID_T_PACK) return REMOTE_ID_PACK;
    out->type = p[0] >> 4;
    out->version = p[0] & 0x0f;
    out->decoded = 1;
    switch (out->type) {
    case REMOTE_ID_T_BASIC:    rid_basic(p, &out->u.basic); break;
    case REMOTE_ID_T_LOCATION: rid_location(p, &out->u.location); break;
    case REMOTE_ID_T_SYSTEM:
        rid_system(p, out->version, &out->u.system);
        break;
    default: out->decoded = 0; break;
    }
    return REMOTE_ID_OK;
}

/* The header, then exactly count messages; no padding is documented,
 * so a pack that does not tile its payload is refused whole. */
static int rid_pack(const uint8_t *p, size_t len, remote_id_frame_t *out) {
    if (len < RID_PACK_HDR) return REMOTE_ID_LEN;
    unsigned n = p[2];
    if (p[1] != REMOTE_ID_MSG_LEN || n < 1 || n > REMOTE_ID_PACK_MAX)
        return REMOTE_ID_PACK;
    if (len != RID_PACK_HDR + (size_t)n * REMOTE_ID_MSG_LEN)
        return REMOTE_ID_LEN;
    for (unsigned i = 0; i < n; i++) {
        int rc = remote_id_msg_decode(p + RID_PACK_HDR + i * REMOTE_ID_MSG_LEN,
                                      REMOTE_ID_MSG_LEN, &out->msg[i]);
        if (rc != REMOTE_ID_OK) return rc;
    }
    out->is_pack = 1;
    out->n = (uint8_t)n;
    return REMOTE_ID_OK;
}

int remote_id_ble_decode(uint16_t uuid16, const uint8_t *data, size_t len,
                         remote_id_frame_t *out) {
    memset(out, 0, sizeof(*out));
    if (uuid16 != REMOTE_ID_UUID16) return REMOTE_ID_NOT;
    if (!data || len < 3) return REMOTE_ID_LEN;
    if (data[0] != RID_APP_CODE) return REMOTE_ID_NOT;
    int rc;
    if (data[2] >> 4 == REMOTE_ID_T_PACK) {
        rc = rid_pack(data + 2, len - 2, out);
    } else {
        rc = remote_id_msg_decode(data + 2, len - 2, &out->msg[0]);
        out->n = 1;
    }
    if (rc != REMOTE_ID_OK) memset(out, 0, sizeof(*out));
    else out->counter = data[1];
    return rc;
}

int remote_id_beacon_decode(const uint8_t *body, size_t len,
                            remote_id_frame_t *out) {
    static const uint8_t oui_type[4] = { 0xFA, 0x0B, 0xBC, 0x0D };
    memset(out, 0, sizeof(*out));
    if (!body || len < 6) return REMOTE_ID_LEN;
    if (memcmp(body, oui_type, sizeof(oui_type)) != 0) return REMOTE_ID_NOT;
    if (body[5] >> 4 != REMOTE_ID_T_PACK) return REMOTE_ID_PACK;
    int rc = rid_pack(body + 5, len - 5, out);
    if (rc != REMOTE_ID_OK) memset(out, 0, sizeof(*out));
    else out->counter = body[4];
    return rc;
}
