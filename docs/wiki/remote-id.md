---
name: remote-id
description: Drone Remote ID decoders (#265 slice 1) — BLE service data 0xFFFA and the Wi-Fi beacon vendor element, Basic ID, Location and System messages, the public source of every field; built and wired to nothing
type: reference
---

# Remote ID

**Summary**: Drones broadcast who and where they are, and where the operator stands, over Bluetooth LE and in Wi-Fi beacons. `src/remote_id.c` decodes those bytes. Since #265 slice 2, sloth-wifi's BLE path and beacon path feed each frame to `src/drone.c`, which keeps the newest Basic ID, Location and System message per transmitter. Since slice 3, sloth-wifi writes that table to sloth.db (`drones`, `drone_track`, schema v26; [[sqlite-schema]] § Drones). Since slice 4, the `drone` record carries it on the stream ([[jsonl-schema]] § `drone`), without the operator's position. No view or export reads it yet.

**Sources**: `include/remote_id.h`, `src/remote_id.c`, `src/drone.h`, `src/drone.c`, `tests/test_remote_id.c`, `tests/fuzz/fuzz_remote_id.c`, issue #265, and the public documents under § Bibliography.

**Last updated**: 2026-12-15 (slice 4: the `drone` JSONL record, 2.24.0, without the operator's position), 2026-12-15 (slice 3: sloth.db `drones` and `drone_track`, schema v26), 2026-12-15 (second source for the values that rested on FMT alone: ODIDC and RXA).

---

## Limits

- **Receive only.** There is no encoder.
- **Nothing is authenticated.** A frame is a claim by a transmitter;
  anyone can send one with any serial and any position.
- **The System message says where a person stands.** Owner's ruling,
  2026-12-15 ("Store it, never share"): sloth.db keeps the operator's
  position like other heard rows, and the fleet export always withholds
  it. Slice 3 stores it on the `drones` row; slothweb's fleet export
  reads no drone table. Two tests fail if another file names the
  decoder (`test_only_the_drone_table_calls_the_module`, which lets
  `src/db.c` read the decoded fields) or the drone table
  (`test_only_two_paths_feed_the_drone_table`; `src/db.c` is its sixth
  caller).

## The drone table (slice 2)

| Caller | When |
|---|---|
| `src/ble_hci.c` `observe_locked()` | every BLE advertisement whose first Service Data UUID is 0xFFFA; a clipped body is not decoded |
| `src/capture/probe.c` | every beacon the monitor radio decodes; each Vendor Specific element FA-0B-BC is offered |

One row per transmitter address, at most `DRONE_MAX` (16); a full table
drops the row heard longest ago. A row keeps the carriers seen, the last
RSSI, first and last time, the frame count, and the newest Basic ID,
Location and System message.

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

## Gist of the format

In our own words, as `src/remote_id.c` decodes it, so nobody needs the
standard to work on this page's code. Tags in brackets are in
§ Bibliography; § Sources by field says which backs each value.

A message is 25 octets. Octet 0 is the type (high nibble) and protocol
version (low nibble). Numbers are little-endian.

| Type | Message | Octets 1-24 |
|---|---|---|
| 0 | Basic ID | 1: ID type (high nibble), aircraft type (low). 2-21: the ID, text for ID types 1 (serial) and 2 (registration) |
| 1 | Location | 1: flags. 2: direction. 3: ground speed. 4: vertical speed. 5-12: latitude, longitude. 13-18: pressure altitude, geodetic altitude, height. 19-20, 23: accuracy codes. 21-22: time |
| 2, 3, 5 | Authentication, Self-ID, Operator ID | not decoded |
| 4 | System | 1: location type, classification. 2-9: operator latitude, longitude. 10-11: aircraft count. 12: area radius. 13-16: ceiling, floor. 17: EU category, class. 18-19: operator altitude. 20-23: timestamp, version 2 up |
| 15 | Pack | 1: message size, 25. 2: count, 1 to 9. Then that many messages |

| Value | Decoding | Unknown |
|---|---|---|
| Latitude, longitude | signed 32-bit, degrees x 1e7 | 0,0; or off the globe |
| Altitude, height | unsigned 16-bit x 0.5 m - 1000 m | raw 0 |
| Direction | raw degrees, + 180 when octet 1 bit 1 is set | 360 and over |
| Ground speed | raw x 0.25 m/s; with octet 1 bit 0 set, raw x 0.75 + 63.75 m/s | 255 m/s and over |
| Vertical speed | signed, x 0.5 m/s, up positive | beyond +-62 m/s |
| Location time | tenths of a second after the UTC hour | over 36000 |
| Area radius | raw x 10 m | none |
| System timestamp | seconds since 2019-01-01 UTC | none |

| Carrier | Framing |
|---|---|
| Bluetooth LE | service data UUID 0xFFFA, then app code 0x0D, a counter, and one message or pack |
| Wi-Fi beacon | element 221, FA-0B-BC, type 0x0D, a counter, and one pack |

## Bibliography

The owner ruled on 2026-12-01 that builds do **not** read ASTM F3411,
including copies a government hosts: this gist and these documents are
what the decoder rests on. Accessed 2026-12-01.

The owner also ruled that the decoder stays unconnected until the values
that rest on FMT alone (the direction and speed scales, the BLE app code
and counter, the beacon type and counter) have a second source. F3411
cannot be that source. Since 2026-12-15 each of those values has one:
ODIDC and RXA below, two open implementations from the opendroneid
project, written apart from FMT. They were read, not copied.

Cited:

- **FMT**: Mattbusel, *Remote ID byte layouts*, `docs/format.md` in
  remoteid, commit 2179b2f. The layout document of an open
  implementation; its code was not read. The repository dates from
  2026-11-17.
  <https://github.com/Mattbusel/remoteid/blob/2179b2f0e6874e6c9065f131445f14d48835959a/docs/format.md>
- **ODID**: opendroneid, `libopendroneid/opendroneid.h` in
  opendroneid-core-c, commit 9af94af. Byte-position comments,
  enumerations and limits.
  <https://github.com/opendroneid/opendroneid-core-c/blob/9af94af4f55e90636ddf6499ee20db629622e6f3/libopendroneid/opendroneid.h>
- **MSG**: opendroneid, *OpenDroneID Message* 0.64.3, 2019 draft, in
  specs, commit c4c8bb8. Cited only where FMT agrees.
  <https://github.com/opendroneid/specs/blob/c4c8bb8f2a89bcd760b0bbda1c5840b73125b1fe/OpenDroneID_Message_0.64.3.pdf>
- **MLIT**: Japan, MLIT Civil Aviation Bureau, Remote ID requirements,
  figure 2. <https://www.mlit.go.jp/koku/content/001444589.pdf>
- **SIG**: Bluetooth SIG, assigned numbers, `sdo_uuids.yaml`.
  <https://bitbucket.org/bluetooth-SIG/public/src/main/assigned_numbers/uuids/sdo_uuids.yaml>
- **IEEE**: IEEE Registration Authority, CID listing.
  <https://standards-oui.ieee.org/cid/cid.txt>
- **ODIDC**: opendroneid, `libopendroneid/opendroneid.c` and
  `libopendroneid/wifi.c` in opendroneid-core-c, commit 9af94af
  (Apache 2.0). `SPEED_DIV` {0.25, 0.75} and `decodeSpeedHorizontal()`
  (x 0.75 + 255 x 0.25 with the multiplier); `decodeDirection()` (+ 180
  with the E/W flag); `odid_wifi_build_message_pack_beacon_frame()`
  (FA-0B-BC, `oui_type` 0x0D, then `ODID_service_info.message_counter`
  and the pack).
  <https://github.com/opendroneid/opendroneid-core-c/blob/9af94af4f55e90636ddf6499ee20db629622e6f3/libopendroneid/opendroneid.c>,
  <https://github.com/opendroneid/opendroneid-core-c/blob/9af94af4f55e90636ddf6499ee20db629622e6f3/libopendroneid/wifi.c>
- **RXA**: opendroneid, the Android receiver, commit a2d8e03 (Apache
  2.0). `BluetoothScanner.java`: service data 0xFFFA, application code
  0x0D. `OpenDroneIdDataManager.java` and `OpenDroneIdParser.java`
  `parseData()`: the BLE message starts 6 octets into the advertisement
  (length, AD type, the two UUID octets, the code, the counter) and the
  counter is the octet before it; `calcSpeed()`, `calcDirection()`.
  `WiFiBeaconScanner.java`: FA-0B-BC, vendor type 0x0D, then the counter
  and the pack.
  <https://github.com/opendroneid/receiver-android/tree/a2d8e03561fdf94330fed81ebe95366c4388107d/Android/app/src/main/java/org/opendroneid/android>
- **MAV**: MAVLink, `common.xml`, commit c3c725a.
  <https://github.com/mavlink/mavlink/blob/c3c725aaabb0e10a363d432ade31a5b56ec7eb35/message_definitions/v1.0/common.xml>

Seen while building slice 1 and not cited then: web search results that
quoted parts of F3411-19, including how direction is encoded.

Not read: ASTM F3411, EN 4709-002.

## Sources by field

| Field | Octets | Source |
|---|---|---|
| Message type, protocol version | 0 | FMT, ODID, MSG 3.2 |
| Little-endian numbers | all | FMT, MSG 3.1 |
| Basic ID: ID type, UA type, ID | 1, 2-21 | FMT, ODID, MSG 3.3 |
| Location: status, height type, E/W, multiplier | 1 | FMT, ODID |
| Location: direction, ground speed | 2, 3 | FMT (layout and scale); scales also ODIDC `decodeDirection()`, `decodeSpeedHorizontal()` and RXA `calcDirection()`, `calcSpeed()`. Speed limit: ODID `MAX_SPEED_H`. Direction: 361 is unknown (FMT, ODID `INV_DIR`); 360 is refused, from the ODID `ODID_Location_data.Direction` comment ("0 <= x < 360") and MAV `OPEN_DRONE_ID_LOCATION.direction` ("0 - 35999 centi-degrees"), although ODID `MAX_DIR` is 360 |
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
| BLE: app code 0x0D, counter | 0, 1 | FMT, RXA |
| Beacon: FA-0B-BC, type 0x0D, counter | 0-4 | IEEE (the assignment, to CEN), FMT, ODIDC, RXA |

FMT was the only source for the direction and ground-speed scales, the
BLE app code 0x0D and counter, and the beacon framing until 2026-12-15;
ODIDC and RXA now agree with it on each. None of it has been checked
against a drone on the air.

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
