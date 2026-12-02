# oui-builtin: sloth's own short OUI table

`oui_builtin.csv` is the 118-row MA-L table sloth compiles into
`oui_lookup()` (`g_oui` in sloth's `src/oui.c`), and the table
slothweb's vendor generator falls back to when no IEEE registry CSV is
present (`/api/health` then says `"vendor_table":"sloth"`). Columns:
`oui` (six upper-case hex digits, the 24-bit assignment) and
`vendor` (the short display name sloth prints, not the registry's
legal name). Rows are in the source's order, which is ascending by
`oui`: sloth binary-searches the table, and a consumer's generator
refuses a file that is not sorted.

**Where the rows came from.** Moved from
[`src/oui.c`](https://github.com/SpaceTrucker2196/sloth/blob/fa366881644ad32160f5ca8e586af0fdedac00c4/src/oui.c)
at sloth `fa366881`, and, but for the twelve corrections below, held
byte for byte to that source by sloth-comint's parity check. The source carries no per-row citation:
each row is an IEEE MA-L assignment
(<https://standards-oui.ieee.org/oui/oui.csv>) under a short brand name.
sloth's documentation says 117 rows (`docs/wiki/architecture-split.md`
§3.1, #184 §1); the table has 118, counted from the source and from the
compiled array.

**Corrections (1.0.2, sloth#267).** Twelve rows named a company that does
not hold the block. Each now has a short name of the holder in the IEEE
registry (the `ieee-registry` pack's `oui.csv`):

| `oui` | Was | Now | IEEE holder |
|---|---|---|---|
| `001329` | TP-Link | VSST | VSST Co., LTD |
| `001731` | Atheros | ASUSTek | ASUSTek COMPUTER INC. |
| `001A2B` | Broadcom | Ayecom | Ayecom Technology Co., Ltd. |
| `001AEF` | Qualcomm | Loopcomm | Loopcomm Technology, Inc. |
| `001CA0` | Netgear | Production Resource Group | Production Resource Group, LLC |
| `001EE5` | Broadcom | Cisco-Linksys | Cisco-Linksys, LLC |
| `002214` | Qualcomm | Rinnai | RINNAI KOREA |
| `0026B9` | Apple | Dell | Dell Inc. |
| `009049` | Netgear | Entridia | ENTRIDIA CORPORATION |
| `00904C` | Broadcom | Epigram | Epigram, Inc. |
| `904CE5` | Netgear | Hon Hai | Hon Hai Precision Ind. Co.,Ltd. |
| `E0D55E` | TP-Link | GIGA-BYTE | GIGA-BYTE TECHNOLOGY CO.,LTD. |

Four rows (`54607E`, `8CECB4`, `C4C604`, `D0AD45`) are in none of the
registry's four files and stay as they were moved.

**Licence.** The assignments are the IEEE Registration Authority's
public listing. The short names and the selection were written in sloth
(SLOTH SOURCE-AVAILABLE LICENSE 1.0) by the owner of both repositories.
sloth carries them under its own licence; sloth-comint publishes them
under PolyForm Noncommercial 1.0.0.