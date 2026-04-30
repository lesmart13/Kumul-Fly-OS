/*
 * mempressure.h — Unified memory-pressure protocol
 * Closes gap: Resource optimization — voluntary memory shedding before
 *             OOM; no silent process kills.
 */

#ifndef MEMPRESSURE_H
#define MEMPRESSURE_H

#include "types.h"

/* Pressure levels */
#define MEM_PRESSURE_NONE     0   /* normal operation                        */
#define MEM_PRESSURE_LOW      1   /* > 80 % frames allocated                 */
#define MEM_PRESSURE_HIGH     2   /* > 90 % frames allocated                 */
#define MEM_PRESSURE_CRITICAL 3   /* > 95 % — last resort before OOM         */

/*
 * Each registered task may provide a "shed hint" — the number of KiB it
 * is willing to release voluntarily at each pressure level.  In a full OS
 * this would be an IPC callback; here it is a static registration table.
 */
typedef struct {
    u32 pid;
    u32 shed_low_kb;       /* KiB to shed at PRESSURE_LOW      */
    u32 shed_high_kb;      /* KiB to shed at PRESSURE_HIGH     */
    u32 shed_critical_kb;  /* KiB to shed at PRESSURE_CRITICAL */
    u32 min_resident_kb;   /* never shed below this floor       */
} mem_pressure_reg_t;

#define MEM_PRESSURE_MAX_REGS 16

void mempressure_init(void);

/* Register a task's shedding contract. */
void mempressure_register(u32 pid, u32 low_kb, u32 high_kb,
                          u32 critical_kb, u32 min_kb);

/*
 * Evaluate current memory usage against thresholds and return the
 * current pressure level.
 * `allocated_frames` and `total_frames` come from the PMM.
 */
u8 mempressure_level(u32 allocated_frames, u32 total_frames);

/*
 * Notify all registered tasks that memory pressure is at `level`.
 * Each task's mem_used_kb in the scheduler is reduced by its shed hint.
 * An audit record is written for each notification.
 */
void mempressure_notify(u8 level);

/* Print pressure registry to VGA. */
void mempressure_dump(void);

#endif /* MEMPRESSURE_H */
