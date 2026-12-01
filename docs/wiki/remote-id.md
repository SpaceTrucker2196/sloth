---
name: remote-id
description: Drone Remote ID decoders (#265 slice 1) — BLE service data 0xFFFA and the Wi-Fi beacon vendor element, Basic ID, Location and System messages, the public source of every field; built and wired to nothing
type: reference
---

# Remote ID

**Summary**: Drones broadcast who and where they are, and where the operator stands, over Bluetooth LE and in Wi-Fi beacons. `src/remote_id.c` decodes those bytes. It is the first slice of #265 and **nothing calls it**: no daemon decodes, shows or stores a Remote ID frame.

**Sources**: `include/remote_id.h`, `src/remote_id.c`, `tests/test_remote_id.c`, `tests/fuzz/fuzz_remote_id.c`, issue #265, and the public documents under § Sources of the layouts.

**Last updated**: 2026-12-01 (new page; #265 slice 1).

---

## Limits

- **Receive only.** There is no encoder.
- **Nothing is authenticated.** A frame is a claim by a transmitter;
  anyone can send one with any serial and any position.
- **The System message says where a person stands.** Keeping it is a
  schema and JSONL change, and the owner's decision. Until then a test
  (`test_nothing_calls_the_module`) fails if any file under `src/` or
  `include/` but the module's own two names it.

## Functions

| Function | Input |
|---|---|
| `remote_id_msg_decode()` | one 25-octet message |
| `remote_id_ble_decode()` | a Service Data body after its UUID: app code 0x0D, counter, one message or one pack |
| `remote_id_beacon_decode()` | the body of element 221: FA-0B-BC, 0x0D, counter, one pack |

Lengths are exact: a short frame, trailing octets, a message size other
than 25, a count outside 1 to 9 or a pack inside a pack refuses the
whole frame and leaves the output zeroed. Units are integers (degrees x
1e7, decimetres, cm/s); a value the sender marked unknown has its
`have_` flag at 0.

## Sources of the layouts

ASTM F3411 and EN 4709-002 were not read. Fetched 2026-12-01:

- **FMT**: [remoteid docs/format.md](https://github.com/Mattbusel/remoteid/blob/2179b2f0e6874e6c9065f131445f14d48835959a/docs/format.md),
  the layout document of an open implementation.
- **ODID**: [opendroneid.h](https://github.com/opendroneid/opendroneid-core-c/blob/9af94af4f55e90636ddf6499ee20db629622e6f3/libopendroneid/opendroneid.h),
  byte-position comments, enumerations and limits.
- **MSG**: [OpenDroneID_Message_0.64.3.pdf](https://github.com/opendroneid/specs/blob/c4c8bb8f2a89bcd760b0bbda1c5840b73125b1fe/OpenDroneID_Message_0.64.3.pdf),
  a 2019 draft, cited only where FMT agrees.
- **MLIT**: [Japan's Remote ID requirements](https://www.mlit.go.jp/koku/content/001444589.pdf), figure 2.
- **SIG**: [Bluetooth SIG sdo_uuids.yaml](https://bitbucket.org/bluetooth-SIG/public/src/main/assigned_numbers/uuids/sdo_uuids.yaml).
- **IEEE**: [the CID listing](https://standards-oui.ieee.org/cid/cid.txt).
- **MAV**: [MAVLink common.xml](https://github.com/mavlink/mavlink/blob/c3c725aaabb0e10a363d432ade31a5b56ec7eb35/message_definitions/v1.0/common.xml).

| Field | Octets | Source |
|---|---|---|
| Message type, protocol version | 0 | FMT, ODID, MSG 3.2 |
| Little-endian numbers | all | FMT, MSG 3.1 |
| Basic ID: ID type, UA type, ID | 1, 2-21 | FMT, ODID, MSG 3.3 |
| Location: status, height type, E/W, multiplier | 1 | FMT, ODID |
| Location: direction, ground speed | 2, 3 | FMT (layout and scale). Speed limit: ODID `MAX_SPEED_H`. Direction: 361 is unknown (FMT, ODID `INV_DIR`); 360 is refused, from the ODID `ODID_Location_data.Direction` comment ("0 <= x < 360") and MAV `OPEN_DRONE_ID_LOCATION.direction` ("0 - 35999 centi-degrees"), although ODID `MAX_DIR` is 360 |
| Location: vertical speed | 4 | FMT, ODID, MSG 3.4; up positive: MAV |
| Location: latitude, longitude | 5-12 | FMT, ODID, MSG 3.4 |
| Location: pressure and geodetic altitude, height | 13-18 | FMT, ODID, MSG 3.4 |
| Location: accuracies, time, time accuracy | 19-23 | FMT, ODID |
| System: location type, classification | 1 | FMT, ODID |
| System: operator position | 2-9 | FMT, ODID, MSG 3.7 |
| System: count, radius, ceiling | 10-14 | FMT, ODID, MSG 3.7 |
| System: floor, EU category and class, operator altitude | 15-19 | FMT, ODID |
| System: timestamp (protocol version 2 up) | 20-23 | FMT, ODID |
| Pack: type 0xF, size 25, count | 0-2 | MLIT figure 2, FMT |
| BLE: UUID 0xFFFA | | SIG |
| BLE: app code 0x0D, counter | 0, 1 | FMT |
| Beacon: FA-0B-BC, type 0x0D, counter | 0-4 | IEEE (the assignment, to CEN), FMT |

FMT is one project's document and the only source used here for the
direction and ground-speed scales, the BLE app code 0x0D and counter,
and the beacon framing. None of it has been checked against a drone on
the air.

## Not decoded

- Authentication, Self-ID (free text) and Operator ID: the type is
  reported, no octet of the body.
- Wi-Fi NAN, the French 6A-5C-35 element, and the older 90-3A-E6
  beacon OUI.
- Reserved bits and octets.
- The meaning of the status, aircraft-type and accuracy codes: raw
  numbers here.

## Left for later slices

- The calls from the BLE and beacon paths. `ble_adv_report_t` keeps 27
  octets of service data, which is one message exactly: a Bluetooth 5
  pack is clipped before it could reach the decoder.
- Storage, JSONL, views: stop for the owner (#265).

## Related pages

- [[ble]] — what sloth receives over Bluetooth LE.
- [[adsb]] — aircraft that are not drones.
- [[index]]
