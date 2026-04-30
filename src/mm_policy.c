/*
 * mm_policy.c — M18 Memory Management Hardening
 */

#include "mm_policy.h"
#include "ai_telemetry.h"
#include "audit.h"
#include "cap.h"

/* ── module state ───────────────────────────────────────────────────────── */
static mm_policy_stats_t     mm_stats;
static mm_reclaim_contract_t reclaim_table[MM_RECLAIM_MAX];
static u32                   current_pressure;

/* ── init ────────────────────────────────────────────────────────────────── */
void mm_policy_init(void) {
    u32 i;
    mm_stats.guard_checks        = 0u;
    mm_stats.guard_blocks        = 0u;
    mm_stats.wx_checks           = 0u;
    mm_stats.wx_blocks           = 0u;
    mm_stats.pressure_level      = MM_PRESSURE_OK;
    mm_stats.pressure_transitions = 0u;
    mm_stats.reclaim_contracts   = 0u;
    mm_stats.reclaim_fulfilled   = 0u;
    mm_stats.telemetry_feeds     = 0u;

    for (i = 0u; i < MM_RECLAIM_MAX; i++) {
        reclaim_table[i].pid          = 0u;
        reclaim_table[i].budget_kb    = 0u;
        reclaim_table[i].reclaimed_kb = 0u;
        reclaim_table[i].fulfilled    = 0u;
    }
    current_pressure = MM_PRESSURE_OK;
}

/* ── guard-zone check ────────────────────────────────────────────────────── */
/*
 * mm_policy_check_guard — block accesses to the null page and guard zone
 * (virtual addresses below MM_GUARD_ZONE_TOP).
 */
int mm_policy_check_guard(u32 vaddr) {
    mm_stats.guard_checks++;
    if (vaddr < MM_GUARD_ZONE_TOP) {
        mm_stats.guard_blocks++;
        audit_record(AUDIT_MM_POLICY, 0u, vaddr, 0x47524400u); /* GRD\0 */
        return -1;
    }
    return 0;
}

/* ── W^X check ───────────────────────────────────────────────────────────── */
/*
 * mm_policy_check_wx — reject any mapping request that combines WRITE and
 * EXEC rights simultaneously (write-XOR-execute invariant).
 */
int mm_policy_check_wx(u8 rights) {
    mm_stats.wx_checks++;
    if ((rights & CAP_RIGHT_WRITE) && (rights & CAP_RIGHT_EXEC)) {
        mm_stats.wx_blocks++;
        audit_record(AUDIT_MM_POLICY, 0u, (u32)rights, 0x57584552u); /* WXER */
        return -1;
    }
    return 0;
}

/* ── pressure FSM ────────────────────────────────────────────────────────── */
int mm_policy_set_pressure(u32 level) {
    if (level > MM_PRESSURE_CRITICAL) { return -1; }
    if (level != current_pressure) {
        mm_stats.pressure_transitions++;
        audit_record(AUDIT_MM_POLICY, 0u, level, 0x50524553u); /* PRES */
    }
    current_pressure = level;
    mm_stats.pressure_level = level;
    return 0;
}

u32 mm_policy_get_pressure(void) {
    return current_pressure;
}

/* ── cooperative reclaim contracts ──────────────────────────────────────── */
int mm_policy_add_reclaim_contract(u32 pid, u32 budget_kb) {
    u32 i;
    if (budget_kb == 0u) { return -1; }
    for (i = 0u; i < MM_RECLAIM_MAX; i++) {
        if (reclaim_table[i].pid == 0u) {
            reclaim_table[i].pid          = pid;
            reclaim_table[i].budget_kb    = budget_kb;
            reclaim_table[i].reclaimed_kb = 0u;
            reclaim_table[i].fulfilled    = 0u;
            mm_stats.reclaim_contracts++;
            audit_record(AUDIT_MM_POLICY, pid, budget_kb, 0x52434F4Eu); /* RCON */
            return 0;
        }
    }
    return -1;  /* table full */
}

int mm_policy_fulfil_reclaim(u32 pid, u32 reclaimed_kb) {
    u32 i;
    for (i = 0u; i < MM_RECLAIM_MAX; i++) {
        if (reclaim_table[i].pid == pid) {
            reclaim_table[i].reclaimed_kb += reclaimed_kb;
            if (!reclaim_table[i].fulfilled &&
                reclaim_table[i].reclaimed_kb >= reclaim_table[i].budget_kb) {
                reclaim_table[i].fulfilled = 1u;
                mm_stats.reclaim_fulfilled++;
                audit_record(AUDIT_MM_POLICY, pid, reclaimed_kb, 0x52464C4Cu); /* RFLC */
            }
            return 0;
        }
    }
    return -1;
}

/* ── telemetry feed ──────────────────────────────────────────────────────── */
/*
 * mm_policy_telemetry_feed — emit one AI telemetry record encoding current
 * pressure level so the AI resource-prediction pipeline can observe memory
 * state transitions.
 */
void mm_policy_telemetry_feed(void) {
    ai_telemetry_emit(AI_TELEM_SRC_MEMPRESS,
                      (u8)current_pressure,
                      0u,
                      mm_stats.guard_blocks,
                      mm_stats.wx_blocks);
    mm_stats.telemetry_feeds++;
}

/* ── stats ───────────────────────────────────────────────────────────────── */
void mm_policy_get_stats(mm_policy_stats_t *out) {
    if (!out) { return; }
    *out = mm_stats;
}
