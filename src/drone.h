#ifndef SLOTH_DRONE_H
#define SLOTH_DRONE_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "remote_id.h"

/* ── Drones heard by their Remote ID: #265 slice 2 ────────────────
 *
 * sloth-wifi's BLE path (ble_hci.c) and its beacon path
 * (capture/probe.c) hand each Remote ID frame here; src/remote_id.c
 * decodes it and this table keeps, per transmitter, the newest Basic ID
 * and Location. sloth-wifi's db_tick() writes the table to sloth.db's
 * `drones` and `drone_track` (schema v26, slice 3); no record or view
 * yet.
 *
 * The System message carries the operator's position: where a person
 * stands. The owner's ruling of 2026-12-15 ("Store it, never share"):
 * sloth.db keeps it like other heard rows, and the fleet export always
 * withholds it. sloth.db keeps it on the `drones` row; slothweb's fleet
 * export reads no drone table.
 *
 * Every frame is a claim by whatever sent it; nothing is
 * authenticated. */

#define DRONE_MAX 16

enum { DRONE_VIA_BLE = 1, DRONE_VIA_BEACON = 2 };

typedef struct {
    uint8_t  mac[6];          /* transmitter, transmission order */
    uint8_t  via;             /* DRONE_VIA_* bits seen */
    int8_t   rssi;            /* last; 0 unknown */
    time_t   first_seen, last_seen;
    uint32_t frames;          /* Remote ID frames decoded */
    uint8_t  have_basic;
    uint8_t  id_type, ua_type;
    char     id[REMOTE_ID_UAS_ID + 1];   /* printable or empty */
    uint8_t  have_location;
    remote_id_location_t loc;
    time_t   loc_seen;        /* when `loc` was last decoded */
    uint8_t  have_system;
    remote_id_system_t sys;   /* operator position: personal, never shared */
    time_t   sys_seen;        /* when `sys` was last decoded */
} drone_t;

/* A BLE Service Data body after its UUID. `clipped` set: the advert
 * carried more than the copy kept, so it is not decoded. Returns 1 when
 * a frame was decoded and kept. */
int drone_note_ble(const uint8_t mac[6], uint16_t uuid16,
                   const uint8_t *data, size_t len, int clipped,
                   int have_rssi, int8_t rssi, time_t ts);

/* A beacon's element region (after the 12 fixed octets). Each Vendor
 * Specific element is offered to remote_id_beacon_decode(). Returns the
 * number of frames kept. */
int drone_note_beacon_ies(const uint8_t bssid[6], const uint8_t *ies,
                          int ies_len, int8_t signal, time_t ts);

/* Copy up to `max` rows, newest first. Returns the count. */
int  drone_snapshot(drone_t *out, int max);
void drone_clear(void);

#endif
