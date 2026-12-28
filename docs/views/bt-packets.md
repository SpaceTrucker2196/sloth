# BT packets  `[^]`

The newest packets off the Ubertooth capture stream, one row per packet,
newest first.

## Protocol

Bluetooth Low Energy advertising runs on three channels (37, 38 and 39).
Each packet starts with an Access Address, then a two-octet header with
the PDU type and the address-type bits (TxAdd, RxAdd), a payload and a
CRC ([Core Specification v5.4](https://www.bluetooth.com/specifications/specs/core-specification-5-4/),
Vol 6 Part B §2.1, §2.3, §3.1.1). Classic Bluetooth (BR/EDR) packets
start with an access code built from the lower 24 bits of an address,
the LAP (Vol 2 Part B §6.3).

An Ubertooth One receives **one** RF channel at a time, and it receives
Low Energy or BR/EDR, not both. The rows are a sample of the air.

## What sloth captures

sloth does not drive the dongle. The operator runs `ubertooth-btle` or
`ubertooth-rx` into a file or FIFO and sloth reads it with
`--bt-capture PATH` ([ubertooth](../wiki/ubertooth.md)). Each record the
link-layer parsers get becomes one row (`src/bt_pkt_log.c`); the ring
holds the newest 256.

Per row: the capture time, the channel (the Link Layer channel index for
Low Energy, the RF channel for BR/EDR), the signal in dBm, the PDU type,
the advertiser's address with `P` (public) or `R` (random), the other
address a `SCAN_REQ`, `CONNECT_IND` or `ADV_DIRECT_IND` names, and the
local name when the advertising data carries one.

What a row never has:

- **No payload.** Only the fields the parser decoded inside the trusted
  length. A data-channel packet (`DATA`) shows its Access Address and
  nothing else.
- **Nothing from a packet whose CRC failed.** `CRC_BAD` shows the
  channel and the signal only.
- **No address for BR/EDR.** A receiver gets the LAP from the air, not
  the full address, so the row says `LAP xxxxxx`. `INQUIRY` is a packet
  on an inquiry access code, which names no device.

The local name is the transmitter's text. Any octet that is not
printable ASCII shows as `?`.

## View

```
 BT packets: 1284  stream streaming  1 of 40 channels  [p] pause  [up/dn] move  [c] clear
 Time       Ch  RSSI  PDU              Address              Peer                 Name
 14:02:07   37   -61  ADV_IND          c1:22:33:44:55:66 R  -                    node
 14:02:07   37   -70  SCAN_REQ         c1:22:33:44:55:66 R  46:05:04:03:02:01 R
 14:02:07   37   -58  SCAN_RSP         c1:22:33:44:55:66 R  -                    node
 14:02:06   37   -83  CRC_BAD          -                    -
 14:02:06   37   -66  ADV_NONCONN_IND  02:00:5e:00:53:10 P  -
```

`p` (or space) holds the list so a row can be read; the arrow keys then
move the selection, and `p` again returns to live. `c` clears the rows.
A `~` after the name marks a packet whose length field claimed more
octets than the record held. `CONNECT_IND` and `SCAN_REQ` are bright;
`CRC_BAD` and `MALFORMED` are heat orange.

## What's normal

- A steady flow of `ADV_IND` and `ADV_NONCONN_IND` from phones, watches,
  tags and beacons, with many random (`R`) addresses that change every
  few minutes.
- `SCAN_REQ` and `SCAN_RSP` pairs when a phone near the dongle scans
  actively.
- Some `CRC_BAD`: weak or colliding packets.

## What's suspicious

- **A very high rate of advertising from many new random addresses** —
  an advertising flood. See [BLE](ble.md) and its alerts.
- **`CONNECT_IND` to a device of yours from an address you do not
  know** — something connected to it.
- **A high share of `CRC_BAD` that starts suddenly** — interference on
  the channel, or a bad antenna.

This view shows packets; it raises no alert. The detectors work from the
device table ([BLE](ble.md)).

## See also

- [BLE](ble.md) — one row per advertiser.
- [ubertooth](../wiki/ubertooth.md) — the capture stream and its limits.
- [jsonl-schema](../wiki/jsonl-schema.md) — the `bt_packet` record.
