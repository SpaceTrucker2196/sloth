# ble-watchlist: BLE advertisement categories

`ble_watchlist.csv` carries the schema of sloth's BLE watchlist rows
(`ble_wl_row_t` in sloth's
[`src/ble_watchlist.h`](https://github.com/SpaceTrucker2196/sloth/blob/fa366881644ad32160f5ca8e586af0fdedac00c4/src/ble_watchlist.h) at `fa366881`) and
**no rows**, because sloth ships none: `g_rows` is a NULL pointer and
the count zero by construction (`src/ble_watchlist.c`). A consumer
reads zero rows as "no claim", which is what `ble_watchlist_match()`
already returns. An empty file is not "nothing to find": it is
"nothing sourced yet".

Columns: `category` (at most 15 characters), `match` (`mfr`,
`svc_data` or `uuid16`), `id` (company ID or 16-bit UUID, hex),
`subtype`, `min_len`, `max_len` (-1 for any), `source` (required:
a row with no source is refused, as `ble_watchlist_set_table()`
refuses it).

"A row lands with the primary source that documents the payload shape,
one per commit (owner standard, sloth #145: no row without a primary
source)." The candidate categories and what each still needs are in
sloth's
[`research/bluetooth/ble-watchlist-categories.md`](https://github.com/SpaceTrucker2196/sloth/blob/fa366881644ad32160f5ca8e586af0fdedac00c4/research/bluetooth/ble-watchlist-categories.md).
Category, never identity: a match says "an advertiser of this kind is
in range", never "this tag" and never "this person".

**Licence.** The schema and its notes were written by the owner of sloth
and sloth-comint. sloth carries them under its own licence; sloth-comint
publishes them under PolyForm Noncommercial 1.0.0.

## signatures.csv (2.0.0, sloth-comint#11)

Graded signatures, one per row, for device classes (`alpr`, `axon`,
`ring`, `camera-glasses`, `tracker`, `card-skimmer`). No code here
compiles or loads them: `gen_sloth` and `load_db` read
`ble_watchlist.csv`, still with no rows, and not this file. Columns:

| Column | Meaning |
|---|---|
| `id` | unique across both packs' `signatures.csv` |
| `class` | a category, never an identity |
| `kind` | `oui` (an IEEE MA-L block), `addr_prefix` (6 to 11 hex digits of an address no registry assigned), `ssid_prefix`, `name_prefix` (Bluetooth, BLE or classic; all prefixes are case-sensitive), `ble_company` (manufacturer data), `ble_uuid16` (a UUID listed or in service data), `ble_svc_data16` (service data only) |
| `value` | hex for an address, `0xHHHH` for a Bluetooth number, else the text |
| `subtype`, `min_len` | for `ble_company` and `ble_svc_data16`: the first payload octet after the id, and the least payload octets after it, or -1 |
| `grade` | `high`, `medium` or `low`; follows from `basis` |
| `basis` | why, below |
| `registrant` | the registry's name for an assigned number, byte for byte; empty when nothing assigns it |
| `source` | the registry file and the document the row rests on |

| `basis` | `grade` | When |
|---|---|---|
| `maker` | high | the registry assigns it to the maker, and the number (with its subtype, if it has one) is the class's own |
| `shared` | medium | assigned to the maker, who uses it for other products too, or has others use it for theirs |
| `vendor` | medium | in no registry; the maker's own document or published firmware states it |
| `observed` | medium | in no registry; a published first-hand examination of the device states it |
| `generic` | low | a module maker's block or a module's default name, on any product built from it |

A consumer alerts at or above the lowest grade it is set to.
`tests/test_sig.c` holds each row to the registries here and each grade
to its basis. Every document below was fetched on 2026-11-30.

- **alpr**: the SSID is from J. Gaines (GainSec), "SSID will look like:
  Flock-XXXX", with an example, on a camera in hand. The hotspot is off
  until a button sequence. The Flock block is the maker's; the cameras
  uplink over cellular.
- **axon**: the block is Axon's and covers more than body cameras, so
  the class is the maker.
- **ring**: the setup article names "Ring-" or "Ring Setup" networks. A
  resident's own SSID can start the same way.
- **camera-glasses**: the SIG names the registrants. NullPxl's banrays
  README prints a capture of glasses powering on with 0x01AB and 0xFD5F;
  Help Net Security names the makers of 0x058E, 0x0D53 and 0x03C2 and
  says a match also fires on the same companies' VR headsets.
- **tracker**, Find My: "Who Can Find My Devices?" Table 2: company
  0x004C, type 0x12, length 25, so 27 octets after the company. A shorter
  type 0x12 is not that advertisement and does not match. Phones and
  laptops send the same frame ("devices and accessories in lost mode";
  the paper's own test advertiser is an iPhone 8 in flight mode), so a
  match may be a lost or offline iPhone or MacBook: `shared`.
- **tracker**, Samsung: "FD59 for non-registered tags, and FD5A for
  registered tags" (Yu et al.).
- **tracker**, Google: the Find Hub Network specification's frame: UUID
  0xFEAA, frame type 0x40 or 0x41 (unwanted tracking protection), a
  20-octet or longer identifier. The specification is an extension of
  Fast Pair and offers the frame to "over-the-ear or TWS headphones", so
  it is not a tag's own: `shared`, both rows.
- **tracker**, Tile: FEEC before activation; finders filter on FEED
  (Kumar, Raymaker, Specter). The same paper, section 1: Tile partnered
  with 19 manufacturers "to embed its protocol into laptops, headphones,
  and smartwatches", so neither UUID is a tag's own: `shared`.
- **tracker**, DULT: the IETF draft requires service data 0xFCB2, a
  network id and a near-owner octet. The SIG assigns the UUID to Apple;
  any network's tag may carry it, hence `shared`.
- **card-skimmer**: Bhaskar et al., "Please Pay Inside" (USENIX Security
  2019): the modules' default profiles. The section 3 table prints the
  names as "RNBT-*" and "HC-05/06"; page 383, under "Incorrectly detected
  skimmers", prints "RNBT-xxxx", the form the prefix `RNBT-` is taken
  from. The paper says legitimate products
  with the same modules "will look exactly like skimmers". They are
  Bluetooth Classic devices: a BLE-only receiver hears none of them.

Left out, for want of a source that could be fetched and cited: Raven
gunshot detectors (the published teardown gives SSIDs the device joins,
none it advertises, and no UUID); Axon, Snap, Meta and Tile UUIDs or
company numbers with an assignment and no document showing their use
(0xFC81, 0xFE6B, 0xFE6C, 0x034D, 0xFE45, 0xFEB7, 0xFEB8, 0xFD84,
0x067C); Meta and Luxottica address blocks (not shown on glasses);
Espressif and Silicon Labs blocks for any of these makers.
