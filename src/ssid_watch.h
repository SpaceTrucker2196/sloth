#ifndef SSID_WATCH_H
#define SSID_WATCH_H

#include "ssid_pattern.h"

/* The owner's SSID watch list (#264): the file --ssid-patterns names,
 * read once at start into one list that rule_ssid_watch() matches
 * beacons against (ALERT_TYPE_SSID_WATCH).
 *
 * Owner ruling 2026-12-14: patterns live in a file on the sensor that
 * only its owner can read; the alert carries the heard SSID and the
 * pattern's label; the kind never goes into a fleet export. Patterns
 * and labels are personal, so nothing here prints one: an error names
 * the file's line number and a reason word, never the line's text.
 *
 * The file: one pattern a line, in src/ssid_pattern.h's language, then
 * optionally one TAB and a label. A line that is empty or starts with
 * '#' is skipped ('#' elsewhere is pattern text). Nothing is trimmed:
 * a space is part of an SSID. The file must be a regular file (no
 * symlink), owned by root or by the user sloth runs as, with no group
 * or other permission bits; anything else is refused, because a list a
 * second account can read or write is not the owner's. */

typedef enum {
    SSIDWATCH_OK = 0,
    SSIDWATCH_EOPEN,    /* cannot open, or not a regular file */
    SSIDWATCH_EOWNER,   /* not root's and not this user's */
    SSIDWATCH_EMODE,    /* group or other permission bits set */
    SSIDWATCH_ELONG,    /* a line over the line limit */
    SSIDWATCH_EPATTERN  /* a line ssidpat_add() refused; *err says why */
} ssidwatch_err_t;

/* Longest line: pattern, TAB, label, newline. */
#define SSIDWATCH_LINE_MAX (SSIDPAT_TEXT_MAX + 1 + SSIDPAT_LABEL_MAX + 1)

/* Read path into the list, replacing it; on any error the list is left
 * empty, *line is the 1-based line (0 for a file-level error) and *err
 * the pattern error (SSIDPAT_OK unless SSIDWATCH_EPATTERN). line and
 * err may be NULL. */
ssidwatch_err_t ssid_watch_load(const char *path, int *line,
                                ssidpat_err_t *err);

/* A reason word for a message: no text of any pattern. */
const char *ssid_watch_strerror(ssidwatch_err_t e, ssidpat_err_t pe);

/* The loaded list; n is 0 when no file was named. */
const ssidpat_list_t *ssid_watch_list(void);

/* Tests: replace the list (NULL empties it). */
void ssid_watch_set(const ssidpat_list_t *l);

#endif /* SSID_WATCH_H */
