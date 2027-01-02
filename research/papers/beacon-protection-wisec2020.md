---
source_url: https://wisec2020.ins.jku.at/proceedings/wisec20-32.pdf
retrieved: 2027-01-02
topics: [beacon-protection, bigtk, mme, bipn, csa, 802.11, wifi, pmf]
alert_kinds: [ALERT_TYPE_BCN_PROT_FORGED, ALERT_TYPE_BCN_PROT_REPLAY, ALERT_TYPE_BCN_PROT_DOWNGRADE]
citation: "Mathy Vanhoef, Prasant Adhikari, Christina Poepper, \"Protecting Wi-Fi Beacons from Outsider Forgeries\", ACM WiSec 2020"
---
# Protecting Wi-Fi beacons from outsider forgeries

Filed against issue #300. Management frame protection (PMF) does not
cover beacons. The paper shows what an outsider can do with a forged one
and gives the defence that IEEE 802.11-2020 adopted as Beacon Protection.

## What a forged beacon does (section 3)

- Power elements (3.2.2): the Country and Power Constraint elements and
  Cisco's DTPC element lower a client's transmit power.
- The WMM parameters (3.3): a client's throughput falls to almost zero.
- The Channel Switch Announcement (3.6): clients leave the channel and
  lose the connection.
- HT, VHT and HE bandwidth elements (3.7.1): a partial
  machine-in-the-middle position, and a disconnect on Linux with PMF on.
- The Quiet element (3.2.1): none of the devices tested obeyed it.

`BCN_PROT_FORGED` is CRIT when the forged beacon changes one of these
against the AP's own beacons.

## The defence (section 4)

- The Management MIC Element (MME) must be the last element of the
  beacon (4.2). It carries a Key ID, a 48-bit packet number (BIPN) and a
  MIC.
- The AP raises the BIPN for every beacon. A receiver ignores a beacon
  whose BIPN is not above the last one (4.2).
- The Timestamp is outside the MIC, because the hardware writes it just
  before transmission (5.1).
- The key is made at random when the AP starts (4.2). On rotation the old
  key stays in use until every client has the new one, and the Key ID
  says which of the two is in use (4.4).
- A client checks beacons only after it has connected (4.2). A connected
  client that sees a beacon with no MME or a wrong one tells the real AP
  with a WNM Notification frame (4.3).

The sensor has no key and cannot check the MIC. The position of the MME,
the Key ID, the BIPN and the length of the MIC are in the clear, and
those are what `src/bcn_prot.c` compares.

## Why one odd beacon is not enough

An AP that restarts begins a new BIPN with a new key; an AP that rotates
its key changes the Key ID; an AP whose protection is turned off sends no
MME. In each case every later beacon is of the new kind. A forgery is
different: the AP's own beacons go on. So `BCN_PROT_FORGED` and
`BCN_PROT_REPLAY` wait for the AP's next beacon in its own stream, and a
change that stays is a new stream or `BCN_PROT_DOWNGRADE`. This is
sloth's reading of the design, not a rule of the paper.

## What it does not say

The paper tests clients. It does not measure how APs behave at a restart
or how often an honest AP sends a beacon without its MME. The time limits
in `src/bcn_prot.h` are not from it and are not measured.
