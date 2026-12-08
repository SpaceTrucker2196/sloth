#ifndef CAPTURE_APRS_AGW_SOURCE_H
#define CAPTURE_APRS_AGW_SOURCE_H

#include <stddef.h>
#include <stdint.h>

#include "capture/aprs_agw_reader.h"

/* ── The --aprs-agw source: #254 slice 3 (2026-12-08) ─────────────
 *
 * Wires src/capture/aprs_agw_reader.h's non-blocking AGW client to a
 * worker thread, the way src/capture/aprs_reader.c wires the file
 * tailer: this is the only file that owns an aprs_agw_reader_t and the
 * only file that calls aprs_agw_reader_step(). Each raw AX.25 UI frame
 * it hands back is turned into an aprs_packet_t and fed to
 * aprs_feed_packet() (src/aprs.h), the same entry point the file
 * reader uses, so an AGW-sourced packet becomes a station row, an
 * aprs_packet record and (with --db) an aprs_packets row exactly as a
 * log-sourced one does. No new field: the tocall, the full digipeater
 * path past one hop, the igate marker, weather and messages are #254
 * slice 4 - this slice proves the pipe with the columns sloth already
 * has.
 *
 * `heard` (the one hop sloth already has a column for) is the
 * digipeater nearest the receiver: scanning the path from the far end,
 * the first one with its repeated (H) bit set, or the source itself
 * when none repeated it (heard direct). `dti` is the information
 * field's first byte when there is one. Audio level and Dire Wolf's
 * decode-error bits do not exist on this path and are left absent
 * (-1), as aprs_packet_t's own comment says a missing one is. The
 * position, symbol, comment, system, status, weather, message and
 * third-party fields stay unset: nothing here decodes them
 * (src/aprs_ax25.h says why that is a later slice, not a bug).
 *
 * --aprs-agw needs --aprs (it supplements the log, owner ruling
 * 2026-11-30, #254) and --allow-active (it dials out and writes one
 * registration frame); both are checked by the caller
 * (src/rf_flags.c), not here, and --strict already refuses
 * --allow-active, so refusing one refuses the other. */

int  aprs_agw_source_configure(const char *host, int port,
                               char *err, size_t errsz);
int  aprs_agw_source_configured(void);

void aprs_agw_source_run(void);     /* start the worker; no-op unless configured */
void aprs_agw_source_stop(void);    /* stop and join it */

/* The tests' seam: one non-blocking step with no thread, as
 * src/capture/aprs_reader.h's aprs_reader_poll_once() is. */
aprs_agw_rd_state_t aprs_agw_source_step_once(uint64_t mono_ms);

#endif /* CAPTURE_APRS_AGW_SOURCE_H */
