/*
 * heal.c - Bounded self-healing orchestration for integrity faults
 */

#include "heal.h"
#include "audit.h"
#include "driver.h"
#include "integrity.h"
#include "session.h"
#include "update.h"

static heal_stats_t heal_stats;

void heal_init(void) {
    heal_stats.detects = 0;
    heal_stats.isolated = 0;
    heal_stats.repaired = 0;
    heal_stats.rejoins = 0;
    heal_stats.rollbacks = 0;
}

int heal_run_once(integrity_report_t *report_out) {
    integrity_report_t report;
    u32 repaired_sessions;
    u32 repaired_updates;
    u32 drivers_before;
    u32 drivers_after;

    integrity_scan(&report);
    if (report_out) {
        *report_out = report;
    }
    if (!report.has_faults) {
        return 0;
    }

    heal_stats.detects++;
    heal_stats.isolated += report.session_faults + report.update_faults + report.driver_faults;

    repaired_sessions = session_repair_all();
    repaired_updates = update_repair_all();
    heal_stats.repaired += repaired_sessions + repaired_updates;

    if (report.update_faults > repaired_updates) {
        for (u8 i = 0; i < 2; i++) {
            if (update_repair_slot(i) != 0 && update_force_rollback(i) == 0) {
                heal_stats.rollbacks++;
            }
        }
    }

    drivers_before = driver_unhealthy_count();
    for (u32 i = 0; i < DRIVER_MAX_SERVERS; i++) {
        driver_server_t *srv = driver_debug_get_server(i);
        if (!srv) {
            break;
        }
        if (!srv->healthy && driver_restart_server(srv->pid) == 0) {
            heal_stats.repaired++;
        }
    }
    drivers_after = driver_unhealthy_count();
    if (drivers_before > drivers_after) {
        heal_stats.rejoins += (drivers_before - drivers_after);
    }

    if (repaired_sessions != 0 || repaired_updates != 0 || drivers_before > drivers_after) {
        audit_record(AUDIT_HEAL, 0,
                     repaired_sessions + repaired_updates,
                     ((drivers_before & 0xFFu) << 8) | (drivers_after & 0xFFu));
    }

    return 1;
}

void heal_get_stats(heal_stats_t *out) {
    if (!out) {
        return;
    }
    *out = heal_stats;
}