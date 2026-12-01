#ifndef SSID_PATTERN_H
#define SSID_PATTERN_H

#include <stddef.h>
#include <stdint.h>

/* Owner-defined SSID patterns (#264): the parser, a small fixed list
 * and the matcher, as pure functions over bytes. WIRED TO NOTHING: no
 * switch, no file, no rule, no record.
 *
 * Patterns and labels are personal. A pattern names a network its owner
 * is looking for, so this module performs no output and no logging, and
 * errors are codes that carry no text of the pattern. Nothing that
 * calls it may put either one in a log, an export or the fleet wire.
 *
 * Language:
 *   no wildcard   the SSID starts with the text (a prefix)
 *   *             any run of characters, the empty one included
 *   ?             exactly one character
 *   A pattern holding a wildcard matches the WHOLE SSID: "ab?" is three
 *   characters, "*ab" ends in ab, "*ab*" contains it.
 * A character is one UTF-8 scalar value (RFC 3629) or, in an SSID that
 * is not UTF-8 there, one octet; an SSID is 0 to 32 arbitrary octets
 * (IEEE 802.11-2020 9.4.2.2). Matching is exact on octets: case counts,
 * and no Unicode normalisation. There is no escape, so a literal * or ?
 * cannot be written; ? stands for either.
 *
 * At least SSIDPAT_MIN_FIXED characters are neither * nor ?, so no
 * pattern matches an empty (hidden) SSID or every network in range. */

#define SSIDPAT_MAX        8    /* patterns in a list */
#define SSIDPAT_TEXT_MAX   64   /* octets of pattern text */
#define SSIDPAT_LABEL_MAX  24   /* octets of label */
#define SSIDPAT_SSID_MAX   32   /* octets of SSID, 802.11-2020 9.4.2.2 */
#define SSIDPAT_MIN_FIXED  2    /* characters that are not * or ? */

/* Bound on the matcher's loop for one pattern against one SSID. */
#define SSIDPAT_STEPS_MAX  ((SSIDPAT_TEXT_MAX + 1) * (SSIDPAT_SSID_MAX + 1))

typedef enum {
    SSIDPAT_OK = 0,
    SSIDPAT_EARG,       /* a NULL argument */
    SSIDPAT_ELEN,       /* pattern or label over its octet limit */
    SSIDPAT_ETEXT,      /* not UTF-8, or a control / bidi character */
    SSIDPAT_EFIXED,     /* fewer than SSIDPAT_MIN_FIXED fixed characters */
    SSIDPAT_ENEVER,     /* needs more than 32 octets: matches no SSID */
    SSIDPAT_EDUP,       /* the same pattern text is already in the list */
    SSIDPAT_EFULL       /* SSIDPAT_MAX patterns already */
} ssidpat_err_t;

typedef struct {
    uint8_t text[SSIDPAT_TEXT_MAX];
    uint8_t len;
    uint8_t wild;                           /* holds a * or a ? */
    char    label[SSIDPAT_LABEL_MAX + 1];   /* "" when none */
} ssidpat_t;

typedef struct {
    ssidpat_t row[SSIDPAT_MAX];
    int       n;
} ssidpat_list_t;

/* Validate text (and label, NULL or "" for none) into *out, which is
 * zeroed on any error. */
ssidpat_err_t ssidpat_parse(ssidpat_t *out, const char *text,
                            const char *label);

/* Parse and append. The list is unchanged on any error. */
ssidpat_err_t ssidpat_add(ssidpat_list_t *l, const char *text,
                          const char *label);

/* 1 when the SSID matches. 0 for an empty SSID, one over 32 octets, or
 * a zeroed pattern. *steps, when asked for, is the loop count, never
 * over SSIDPAT_STEPS_MAX. No allocation, no recursion. */
int ssidpat_match(const ssidpat_t *p, const uint8_t *ssid, size_t len,
                  unsigned *steps);

/* The first row that matches, or -1. */
int ssidpat_find(const ssidpat_list_t *l, const uint8_t *ssid, size_t len);

#endif /* SSID_PATTERN_H */
