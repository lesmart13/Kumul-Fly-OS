/*
 * sched.c — Intent-aware cooperative scheduler implementation
 * Closes gap: Resource optimization (intent profiles, binding priority)
 */

#include "sched.h"
#include "audit.h"
#include "ai_telemetry.h"
#include "types.h"
#include "vmm.h"

extern unsigned int kernel_tick_count;

/* ── Quantum lookup ──────────────────────────────────────────────────────── */
static const u32 intent_quantum[INTENT_COUNT] = {
    [INTENT_INTERACTIVE] = QUANTUM_INTERACTIVE,
    [INTENT_REALTIME]    = QUANTUM_REALTIME,
    [INTENT_BATCH]       = QUANTUM_BATCH,
    [INTENT_IDLE]        = QUANTUM_IDLE,
    [INTENT_SYSTEM]      = QUANTUM_SYSTEM,
};

/*
 * Priority order (lower value = higher priority).
 * The scheduler always picks the highest-priority READY task.
 */
static const u8 intent_priority[INTENT_COUNT] = {
    [INTENT_REALTIME]    = 0,
    [INTENT_SYSTEM]      = 1,
    [INTENT_INTERACTIVE] = 2,
    [INTENT_BATCH]       = 3,
    [INTENT_IDLE]        = 4,
};

/* ── Task table ──────────────────────────────────────────────────────────── */
static task_t tasks[SCHED_MAX_TASKS];
static u32    next_pid   = 1;
static u32    current_pid = 0;
static thread_context_t context_shadow;
static sched_context_stats_t context_stats;

static void sched_capture_context_from_irq(thread_context_t *ctx, const irq_regs_t *regs) {
    if (!ctx || !regs) {
        return;
    }

    ctx->eax = regs->eax;
    ctx->ebx = regs->ebx;
    ctx->ecx = regs->ecx;
    ctx->edx = regs->edx;
    ctx->esi = regs->esi;
    ctx->edi = regs->edi;
    ctx->ebp = regs->ebp;
    ctx->esp = ((regs->cs & 0x3u) != 0u) ? regs->useresp : regs->esp;
    ctx->eip = regs->eip;
    ctx->eflags = regs->eflags;
    ctx->cs = regs->cs;
    ctx->ds = regs->ds;
    ctx->es = regs->es;
    ctx->fs = regs->fs;
    ctx->gs = regs->gs;
    ctx->ss = regs->ss;
}

static void sched_restore_context_to_irq(irq_regs_t *regs, const thread_context_t *ctx) {
    if (!regs || !ctx) {
        return;
    }

    regs->eax = ctx->eax;
    regs->ebx = ctx->ebx;
    regs->ecx = ctx->ecx;
    regs->edx = ctx->edx;
    regs->esi = ctx->esi;
    regs->edi = ctx->edi;
    regs->ebp = ctx->ebp;
    regs->eip = ctx->eip;
    regs->eflags = ctx->eflags;
    regs->cs = ctx->cs;
    regs->ds = ctx->ds;
    regs->es = ctx->es;
    regs->fs = ctx->fs;
    regs->gs = ctx->gs;
    regs->ss = ctx->ss;
    regs->useresp = ctx->esp;
    regs->esp = ctx->esp;
}

static void sched_capture_context(thread_context_t *ctx) {
    u32 eflags;

    if (!ctx) {
        return;
    }

    __asm__ volatile ("pushf; pop %0" : "=r"(eflags));
    ctx->eflags = eflags;

    __asm__ volatile ("mov %%eax, %0" : "=r"(ctx->eax));
    __asm__ volatile ("mov %%ebx, %0" : "=r"(ctx->ebx));
    __asm__ volatile ("mov %%ecx, %0" : "=r"(ctx->ecx));
    __asm__ volatile ("mov %%edx, %0" : "=r"(ctx->edx));
    __asm__ volatile ("mov %%esi, %0" : "=r"(ctx->esi));
    __asm__ volatile ("mov %%edi, %0" : "=r"(ctx->edi));
    __asm__ volatile ("mov %%ebp, %0" : "=r"(ctx->ebp));
    __asm__ volatile ("mov %%esp, %0" : "=r"(ctx->esp));

    __asm__ volatile ("mov %%cs, %0" : "=r"(ctx->cs));
    __asm__ volatile ("mov %%ds, %0" : "=r"(ctx->ds));
    __asm__ volatile ("mov %%es, %0" : "=r"(ctx->es));
    __asm__ volatile ("mov %%fs, %0" : "=r"(ctx->fs));
    __asm__ volatile ("mov %%gs, %0" : "=r"(ctx->gs));
    __asm__ volatile ("mov %%ss, %0" : "=r"(ctx->ss));

    ctx->eip = (u32)(unsigned long)&&sched_ctx_resume_point;
sched_ctx_resume_point:
    ;
}

static void sched_restore_context(const thread_context_t *ctx) {
    if (!ctx) {
        return;
    }

    /* Keep a shadow snapshot for diagnostics and deterministic selftests. */
    context_shadow = *ctx;
}

/* ── VGA output ──────────────────────────────────────────────────────────── */
static void sc_print_str(const char *s);
static void sc_print_hex(u32 v);
static void sc_print_u8(u8 v);

void sched_init(void) {
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        tasks[i].pid           = 0;
        tasks[i].state         = TASK_STATE_FREE;
        tasks[i].intent        = INTENT_BATCH;
        tasks[i].context_valid = 0;
        tasks[i].quantum_left  = 0;
        tasks[i].total_ticks   = 0;
        tasks[i].caps.table_base = 0;
        tasks[i].page_directory = 0;
        tasks[i].mem_budget_kb = 0;
        tasks[i].mem_used_kb   = 0;
        tasks[i].context.eax = 0;
        tasks[i].context.ebx = 0;
        tasks[i].context.ecx = 0;
        tasks[i].context.edx = 0;
        tasks[i].context.esi = 0;
        tasks[i].context.edi = 0;
        tasks[i].context.ebp = 0;
        tasks[i].context.esp = 0;
        tasks[i].context.eip = 0;
        tasks[i].context.eflags = 0;
        tasks[i].context.cs = 0;
        tasks[i].context.ds = 0;
        tasks[i].context.es = 0;
        tasks[i].context.fs = 0;
        tasks[i].context.gs = 0;
        tasks[i].context.ss = 0;
    }
    next_pid    = 1;
    current_pid = 0;
    context_stats.context_switches = 0u;
    context_stats.irq_context_saves = 0u;
    context_stats.irq_context_restores = 0u;
    context_stats.irq_restore_skips = 0u;
}

u32 sched_spawn(u8 intent, u32 cap_table_base, u32 mem_budget_kb) {
    if (intent >= INTENT_COUNT) { intent = INTENT_BATCH; }

    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].state == TASK_STATE_FREE) {
            tasks[i].pid           = next_pid++;
            tasks[i].state         = TASK_STATE_READY;
            tasks[i].intent        = intent;
            tasks[i].context_valid = 0;
            tasks[i].quantum_left  = intent_quantum[intent];
            tasks[i].total_ticks   = 0;
            tasks[i].caps.table_base = cap_table_base;
            tasks[i].page_directory = 0;
            tasks[i].mem_budget_kb = mem_budget_kb;
            tasks[i].mem_used_kb   = 0;
            tasks[i].context.eax = 0;
            tasks[i].context.ebx = 0;
            tasks[i].context.ecx = 0;
            tasks[i].context.edx = 0;
            tasks[i].context.esi = 0;
            tasks[i].context.edi = 0;
            tasks[i].context.ebp = 0;
            tasks[i].context.esp = 0;
            tasks[i].context.eip = 0;
            tasks[i].context.eflags = 0;
            tasks[i].context.cs = 0;
            tasks[i].context.ds = 0;
            tasks[i].context.es = 0;
            tasks[i].context.fs = 0;
            tasks[i].context.gs = 0;
            tasks[i].context.ss = 0;

            audit_record(AUDIT_SCHED_SPAWN, tasks[i].pid, 0, (u32) intent);
            ai_telemetry_emit(AI_TELEM_SRC_SCHED, 1, tasks[i].pid, (u32)intent, mem_budget_kb);
            return tasks[i].pid;
        }
    }
    return 0; /* no free slot */
}

void sched_block(u32 pid) {
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].pid == pid &&
            (tasks[i].state == TASK_STATE_RUNNING || tasks[i].state == TASK_STATE_READY)) {
            tasks[i].state = TASK_STATE_BLOCKED;
            return;
        }
    }
}

void sched_unblock(u32 pid) {
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].pid == pid && tasks[i].state == TASK_STATE_BLOCKED) {
            tasks[i].state        = TASK_STATE_READY;
            tasks[i].quantum_left = intent_quantum[tasks[i].intent];
            return;
        }
    }
}

void sched_exit(u32 pid) {
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].pid == pid) {
            audit_record(AUDIT_SCHED_EXIT, pid, 0, tasks[i].total_ticks);
            tasks[i].state = TASK_STATE_ZOMBIE;
            tasks[i].page_directory = 0;
            tasks[i].context_valid = 0;
            if (current_pid == pid) {
                u32 *kpd = vmm_kernel_directory();
                if (kpd) {
                    vmm_switch_address_space(kpd);
                }
                current_pid = 0;
            }
            return;
        }
    }
}

u32 sched_tick_from_irq(irq_regs_t *regs) {
    int prev_slot = -1;

    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].state == TASK_STATE_RUNNING) {
            prev_slot = i;
            break;
        }
    }

    /* 1. Age running task's quantum */
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].state == TASK_STATE_RUNNING) {
            tasks[i].total_ticks++;
            if (tasks[i].quantum_left > 0) {
                tasks[i].quantum_left--;
            }
            if (tasks[i].quantum_left == 0) {
                /* Quantum expired → back to READY */
                tasks[i].state        = TASK_STATE_READY;
                tasks[i].quantum_left = intent_quantum[tasks[i].intent];
            }
        }
        /* Reap zombies */
        if (tasks[i].state == TASK_STATE_ZOMBIE) {
            tasks[i].state = TASK_STATE_FREE;
            tasks[i].pid   = 0;
            tasks[i].context_valid = 0;
            tasks[i].page_directory = 0;
        }
    }

    /* 2. Pick highest-priority READY task */
    int    best_slot     = -1;
    u8     best_priority = 0xFF;

    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].state == TASK_STATE_READY) {
            u8 p = intent_priority[tasks[i].intent];
            if (p < best_priority) {
                best_priority = p;
                best_slot     = i;
            }
        }
    }

    if (best_slot >= 0) {
        if (prev_slot >= 0 && prev_slot != best_slot) {
            if (regs) {
                sched_capture_context_from_irq(&tasks[prev_slot].context, regs);
                context_stats.irq_context_saves++;
            } else {
                sched_capture_context(&tasks[prev_slot].context);
            }
            tasks[prev_slot].context_valid = 1;
            if (tasks[prev_slot].state == TASK_STATE_RUNNING) {
                tasks[prev_slot].state = TASK_STATE_READY;
            }
            context_stats.context_switches++;
        }

        tasks[best_slot].state = TASK_STATE_RUNNING;
        current_pid = tasks[best_slot].pid;

        if (tasks[best_slot].page_directory != 0) {
            vmm_switch_address_space((u32 *)(unsigned long)tasks[best_slot].page_directory);
        } else {
            u32 *kpd = vmm_kernel_directory();
            if (kpd) {
                vmm_switch_address_space(kpd);
            }
        }

        if (regs) {
            if (tasks[best_slot].context_valid) {
                sched_restore_context_to_irq(regs, &tasks[best_slot].context);
                context_stats.irq_context_restores++;
            } else {
                context_stats.irq_restore_skips++;
            }
        }

        sched_restore_context(&tasks[best_slot].context);

        ai_telemetry_emit(AI_TELEM_SRC_SCHED, 2, current_pid,
                          (u32)tasks[best_slot].intent,
                          tasks[best_slot].quantum_left);
    }

    return current_pid;
}

u32 sched_tick(void) {
    return sched_tick_from_irq((irq_regs_t *)0);
}

task_t *sched_get_task(u32 pid) {
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].pid == pid) { return &tasks[i]; }
    }
    return (void *) 0;
}

u32 sched_current_pid(void) {
    return current_pid;
}

u32 sched_running_count(void) {
    u32 count = 0u;
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].state == TASK_STATE_RUNNING) {
            count++;
        }
    }
    return count;
}

u32 sched_current_page_directory(void) {
    task_t *task = sched_get_task(current_pid);
    if (!task) {
        u32 *kpd = vmm_kernel_directory();
        return (u32)(unsigned long)kpd;
    }
    if (task->page_directory != 0) {
        return task->page_directory;
    }
    return (u32)(unsigned long)vmm_kernel_directory();
}

int sched_set_page_directory(u32 pid, u32 page_directory) {
    task_t *task = sched_get_task(pid);
    if (!task || page_directory == 0) {
        return -1;
    }
    task->page_directory = page_directory;
    return 0;
}

void sched_get_context_stats(sched_context_stats_t *out) {
    if (!out) {
        return;
    }
    *out = context_stats;
}

void sched_dump(void) {
    static const char *state_name[] = {
        "FREE   ", "READY  ", "RUNNING", "BLOCKED", "ZOMBIE "
    };
    static const char *intent_name[] = {
        "INTERACTIVE", "REALTIME   ", "BATCH      ", "IDLE       ", "SYSTEM     "
    };

    sc_print_str("=== TASK TABLE ===\n");
    for (int i = 0; i < SCHED_MAX_TASKS; i++) {
        if (tasks[i].state == TASK_STATE_FREE) { continue; }
        sc_print_str("  PID=");
        sc_print_hex(tasks[i].pid);
        sc_print_str(" ");
        sc_print_str(state_name[tasks[i].state]);
        sc_print_str(" ");
        sc_print_str(intent_name[tasks[i].intent]);
        sc_print_str(" Q=");
        sc_print_u8((u8)tasks[i].quantum_left);
        sc_print_str(" MEM=");
        sc_print_hex(tasks[i].mem_used_kb);
        sc_print_str("K\n");
    }
}

/* ── Minimal VGA output ──────────────────────────────────────────────────── */
#define SC_VGA  ((volatile unsigned short *) 0xB8000)
#define SC_W    80
#define SC_H    25
#define SC_CLR  0x0B   /* cyan on black for scheduler output */

static int sc_row = 0, sc_col = 0;
void sched_set_cursor(int r, int c) { sc_row = r; sc_col = c; }

static void sc_putc(char c) {
    if (c == '\n') { sc_col = 0; sc_row++; }
    else {
        SC_VGA[sc_row * SC_W + sc_col] =
            (unsigned short)((SC_CLR << 8) | (unsigned char) c);
        if (++sc_col >= SC_W) { sc_col = 0; sc_row++; }
    }
    if (sc_row >= SC_H) { sc_row = 0; }
}
static void sc_print_str(const char *s) { for (; *s; s++) sc_putc(*s); }
static void sc_print_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    sc_putc('0'); sc_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) sc_putc(d[(v >> sh) & 0xF]);
}
static void sc_print_u8(u8 v) {
    const char *d = "0123456789ABCDEF";
    sc_putc(d[v >> 4]); sc_putc(d[v & 0xF]);
}
