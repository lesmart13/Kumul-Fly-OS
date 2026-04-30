/*
 * integrity.c - Integrity scan and fault classification for heal flow
 */

#include "integrity.h"
#include "audit.h"
#include "session.h"
#include "update.h"
#include "driver.h"

static integrity_stats_t integrity_stats;

void integrity_init(void) {
    integrity_stats.scans = 0;
    integrity_stats.session_faults = 0;
    integrity_stats.update_faults = 0;
    integrity_stats.driver_faults = 0;
}

void integrity_scan(integrity_report_t *out) {
    integrity_report_t report;

    report.session_faults = session_integrity_scan();
    report.update_faults = update_integrity_scan();
    report.driver_faults = driver_unhealthy_count();
    report.has_faults = (report.session_faults != 0 ||
                         report.update_faults != 0 ||
                         report.driver_faults != 0) ? 1 : 0;
    report._pad[0] = 0;
    report._pad[1] = 0;
    report._pad[2] = 0;

    integrity_stats.scans++;
    integrity_stats.session_faults += report.session_faults;
    integrity_stats.update_faults += report.update_faults;
    integrity_stats.driver_faults += report.driver_faults;

    if (report.has_faults) {
        audit_record(AUDIT_HEAL, 0, report.session_faults,
                     ((report.update_faults & 0xFFu) << 8) | (report.driver_faults & 0xFFu));
    }

    if (out) {
        *out = report;
    }
}

void integrity_get_stats(integrity_stats_t *out) {
    if (!out) {
        return;
    }
    *out = integrity_stats;
}