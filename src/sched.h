/*
 * sched.h — Intent-aware cooperative scheduler
 * Closes gaps:
 *   Resource optimization — workloads declare their intent profile;
 *                           the scheduler makes binding priority guarantees
 *   Privacy              — task lifecycle events are audit-logged
 */

#ifndef SCHED_H
#define SCHED_H

#include "types.h"
#include "irq.h"

/* ── Intent profiles ─────────────────────────────────────────────────────── */
/*
 * A process declares its intent at creation time.  The scheduler uses this
 * to determine its quantum, priority, and power-domain hints.
 *
 * INTERACTIVE  — human-facing UI thread; low latency, moderate CPU
 * REALTIME     — audio/video pipeline; hard deadline, highest priority
 * BATCH        — background compile, indexing; best effort
 * IDLE         — maintenance tasks; runs only when nothing else wants CPU
 * SYSTEM       — kernel capability servers; elevated trust
 */
#define INTENT_INTERACTIVE  0
#define INTENT_REALTIME     1
#define INTENT_BATCH        2
#define INTENT_IDLE         3
#define INTENT_SYSTEM       4
#define INTENT_COUNT        5

/* ── Quantum table (ticks per intent) ───────────────────────────────────── */
/*
 * REALTIME gets the shortest quantum (preempts quickly, runs first).
 * IDLE gets the longest to avoid thrashing the scheduler.
 */
#define QUANTUM_REALTIME     1
#define QUANTUM_INTERACTIVE  4
#define QUANTUM_SYSTEM       4
#define QUANTUM_BATCH        8
#define QUANTUM_IDLE         16

/* ── Task control block ──────────────────────────────────────────────────── */
#define TASK_STATE_FREE     0
#define TASK_STATE_READY    1
#define TASK_STATE_RUNNING  2
#define TASK_STATE_BLOCKED  3
#define TASK_STATE_ZOMBIE   4

/* Maximum concurrent tasks at this bare-metal stage */
#define SCHED_MAX_TASKS 16

typedef struct {
    u32 table_base;
} capability_set_t;

typedef struct {
    u32 eax;
    u32 ebx;
    u32 ecx;
    u32 edx;
    u32 esi;
    u32 edi;
    u32 ebp;
    u32 esp;
    u32 eip;
    u32 eflags;
    u32 cs;
    u32 ds;
    u32 es;
    u32 fs;
    u32 gs;
    u32 ss;
} thread_context_t;

typedef struct {
    u32 pid;
    u8  state;          /* TASK_STATE_* */
    u8  intent;         /* INTENT_* */
    u8  context_valid;  /* context populated from trap/capture path */
    u8  _pad[1];
    u32 quantum_left;   /* ticks remaining in current slice */
    u32 total_ticks;    /* total CPU ticks consumed (telemetry) */
    capability_set_t caps;
    u32 page_directory; /* physical address of this task's page directory */
    u32 mem_budget_kb;  /* soft memory budget; used by memory-pressure protocol */
    u32 mem_used_kb;    /* current estimated usage */
    thread_context_t context;
} task_t;

typedef struct {
    u32 context_switches;
    u32 irq_context_saves;
    u32 irq_context_restores;
    u32 irq_restore_skips;
} sched_context_stats_t;

/* ── Scheduler API ───────────────────────────────────────────────────────── */

void sched_init(void);

/*
 * Spawn a new task.  Returns assigned PID, or 0 on failure.
 * `mem_budget_kb` = 0 → unlimited (subject to PMM availability).
 */
u32 sched_spawn(u8 intent, u32 cap_table_base, u32 mem_budget_kb);

/* Mark a task as blocked (waiting for I/O or IPC). */
void sched_block(u32 pid);

/* Unblock a previously blocked task. */
void sched_unblock(u32 pid);

/* Retire a task (zombie → reclaimed on next tick). */
void sched_exit(u32 pid);

/*
 * Run one scheduling tick.
 * In a full OS this is called from the PIT ISR.
 * At bare-metal stage we call it manually from kernel_main.
 * Returns the PID of the task selected to run next.
 */
u32 sched_tick(void);

/* Run one scheduling tick using an IRQ trap frame as save/restore source. */
u32 sched_tick_from_irq(irq_regs_t *regs);

/* Print task table to VGA (diagnostic). */
void sched_dump(void);

/* Return pointer to task by PID; NULL if not found. */
task_t *sched_get_task(u32 pid);

/* Return currently running PID (0 when idle/no task selected). */
u32 sched_current_pid(void);

/* Return number of tasks currently marked RUNNING. */
u32 sched_running_count(void);

/* Return current task page directory (0 if no active task mapping). */
u32 sched_current_page_directory(void);

/* Assign page directory physical address to task; 0 on success. */
int sched_set_page_directory(u32 pid, u32 page_directory);

/* Read scheduler context-switch counters used by hardening selftests. */
void sched_get_context_stats(sched_context_stats_t *out);

#endif /* SCHED_H */
