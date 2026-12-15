# domain-ngrams: trigram counts of popular domain labels

`domain_ngrams.csv` is the table sloth's DGA score reads (sloth#225).
It holds counts only. The list it was made from is not in this
repository and is never put in a pack (owner ruling 2026-11-25 on
sloth#225: the derived table only, never the raw list).

## Columns

`trigram,count`, one row per trigram seen, in the order of the symbol
set below (first symbol slowest). No other column.

- `trigram`: three symbols from `abcdefghijklmnopqrstuvwxyz0123456789-^$`.
  `^` is the start of a label and `$` its end.
- `count`: how many times the trigram occurs over all labels, a
  positive integer.

## How it was made

`tools/ngram_gen LIST.csv OUT.csv` (`tools/ngram_count.c`, tested by
`tests/test_ngram.c`). For each `rank,domain` line of the list:

1. The label is the first label of the pay-level domain, lower case
   (`google.com` gives `google`).
2. A label is refused when the domain has no dot, the label is empty or
   longer than 63 bytes, holds a byte outside `a-z`, `0-9` and `-`, or
   starts with `xn--` (an IDN's ASCII form is not the text people type).
3. The label is framed as `^label$` and each of its trigrams counted.

Run on the list below: 998 561 labels counted, 1 439 refused,
50 672 rows (the tool's own output).

## The list

Tranco list **Q2ZV4**, the standard daily list, from
<https://tranco-list.eu/list/Q2ZV4/1000000>. Owner ruling 2026-12-15 on
sloth#225 ("Use the standard list"), which replaces the 2026-11-28
choice of an Umbrella and Majestic list.

| Item | Value |
|---|---|
| Providers | Chrome UX Report (CrUX), Farsight, Majestic, Cloudflare Radar, Cisco Umbrella |
| Period | 2026-11-15 to 2026-12-14 (30 days) |
| Pay-level domains | on |
| Created | 2026-12-14T22:00Z |
| Downloaded | 2026-12-15, `https://tranco-list.eu/download/Q2ZV4/1000000` |
| Lines | 1 000 000 |
| SHA-256 of the download | `7c76b7d3827e66bc2b8b5ca83c1a2f5ac39b4785fd3aacdc25c374bb062d9d15` |

## Terms and attribution

Tranco is a research ranking by V. Le Pochat, T. Van Goethem,
S. Tajalizadehkhoob, M. Korczyński and W. Joosen, "Tranco: A
Research-Oriented Top Sites Ranking Hardened Against Manipulation",
NDSS 2019. Tranco states it is not affiliated with the providers. The
terms the providers' data carries, as tranco-list.eu states them:

- Cisco Umbrella: free of charge.
- Majestic: CC BY 3.0.
- Farsight: in the default list only.
- Chrome UX Report: CC BY-SA 4.0.
- Cloudflare Radar: CC BY-NC 4.0.

Not verified: whether a table of trigram counts is a work derived from
the list under those terms. The table carries no domain, no rank and no
row of the list; it is published here under the repository's licence
with the attribution above, for noncommercial use as Cloudflare Radar's
terms require.

## Refresh

Download a new list, run `build/ngram_gen` on it, and publish a new
pack version with this file's table updated. The list's SHA-256 goes
here; the list does not.
