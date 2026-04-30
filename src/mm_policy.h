/*
 * mm_policy.h — M18 Memory Management Hardening
 *
 * Provides:
 *  - Null-page and guard-zone access blocking
 *  - W^X (write-XOR-execute) mapping policy enforcement
 *  - Tiered memory pressure FSM: OK → LOW → HIGH → CRITICAL
 *  - Cooperative per-process reclaim contracts
 *  - AI telemetry feed for pressure transitions
 */

#ifndef MM_POLICY_H
#define MM_POLICY_H

#include "types.h"

/* Pressure levels (aligned with mempressure.h constants) */
#define MM_PRESSURE_OK       0u
#define MM_PRESSURE_LOW      1u
#define MM_PRESSURE_HIGH     2u
#define MM_PRESSURE_CRITICAL 3u

/* Guard zone: virtual addresses 0x0000..0x0FFF are null/guard pages */
#define MM_GUARD_ZONE_TOP    0x1000u

/* Max reclaim contracts tracked */
#define MM_RECLAIM_MAX       8u

typedef struct {
    u32 pid;
    u32 budget_kb;
    u32 reclaimed_kb;
    u32 fulfilled;    /* 1 when reclaimed_kb >= budget_kb                   */
} mm_reclaim_contract_t;

typedef struct {
    u32 guard_checks;
    u32 guard_blocks;
    u32 wx_checks;
    u32 wx_blocks;
    u32 pressure_level;
    u32 pressure_transitions;
    u32 reclaim_contracts;
    u32 reclaim_fulfilled;
    u32 telemetry_feeds;
} mm_policy_stats_t;

void mm_policy_init(void);
int  mm_policy_check_guard(u32 vaddr);          /* -1 if blocked by guard zone */
int  mm_policy_check_wx(u8 rights);             /* -1 if W+X simultaneously    */
int  mm_policy_set_pressure(u32 level);
u32  mm_policy_get_pressure(void);
int  mm_policy_add_reclaim_contract(u32 pid, u32 budget_kb);
int  mm_policy_fulfil_reclaim(u32 pid, u32 reclaimed_kb);
void mm_policy_telemetry_feed(void);            /* emit AI telemetry record    */
void mm_policy_get_stats(mm_policy_stats_t *out);

#endif /* MM_POLICY_H */
