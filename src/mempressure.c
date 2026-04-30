/*
 * mempressure.c — Unified memory-pressure protocol implementation
 * Closes gap: Resource optimization (voluntary shedding, no silent kills)
 */

#include "mempressure.h"
#include "sched.h"
#include "audit.h"
#include "ai_telemetry.h"
#include "types.h"

static mem_pressure_reg_t regs[MEM_PRESSURE_MAX_REGS];
static int reg_count = 0;

void mempressure_init(void) {
    for (int i = 0; i < MEM_PRESSURE_MAX_REGS; i++) {
        regs[i].pid             = 0;
        regs[i].shed_low_kb     = 0;
        regs[i].shed_high_kb    = 0;
        regs[i].shed_critical_kb = 0;
        regs[i].min_resident_kb = 0;
    }
    reg_count = 0;
}

void mempressure_register(u32 pid, u32 low_kb, u32 high_kb,
                          u32 critical_kb, u32 min_kb)
{
    if (reg_count >= MEM_PRESSURE_MAX_REGS) { return; }
    regs[reg_count].pid              = pid;
    regs[reg_count].shed_low_kb      = low_kb;
    regs[reg_count].shed_high_kb     = high_kb;
    regs[reg_count].shed_critical_kb = critical_kb;
    regs[reg_count].min_resident_kb  = min_kb;
    reg_count++;
}

u8 mempressure_level(u32 allocated_frames, u32 total_frames) {
    if (total_frames == 0) { return MEM_PRESSURE_NONE; }

    /* Use integer arithmetic: percent = allocated * 100 / total */
    u32 pct = (allocated_frames * 100u) / total_frames;

    if (pct >= 95) {
        ai_telemetry_emit(AI_TELEM_SRC_MEMPRESS, 1, 0, MEM_PRESSURE_CRITICAL, pct);
        return MEM_PRESSURE_CRITICAL;
    }
    if (pct >= 90) {
        ai_telemetry_emit(AI_TELEM_SRC_MEMPRESS, 1, 0, MEM_PRESSURE_HIGH, pct);
        return MEM_PRESSURE_HIGH;
    }
    if (pct >= 80) {
        ai_telemetry_emit(AI_TELEM_SRC_MEMPRESS, 1, 0, MEM_PRESSURE_LOW, pct);
        return MEM_PRESSURE_LOW;
    }
    ai_telemetry_emit(AI_TELEM_SRC_MEMPRESS, 1, 0, MEM_PRESSURE_NONE, pct);
    return MEM_PRESSURE_NONE;
}

void mempressure_notify(u8 level) {
    if (level == MEM_PRESSURE_NONE) { return; }

    for (int i = 0; i < reg_count; i++) {
        u32 pid = regs[i].pid;
        u32 shed = 0;

        if (level == MEM_PRESSURE_LOW)      { shed = regs[i].shed_low_kb;      }
        else if (level == MEM_PRESSURE_HIGH) { shed = regs[i].shed_high_kb;     }
        else                                 { shed = regs[i].shed_critical_kb;  }

        task_t *t = sched_get_task(pid);
        if (t) {
            u32 new_usage = (t->mem_used_kb > shed)
                            ? t->mem_used_kb - shed
                            : 0;
            if (new_usage < regs[i].min_resident_kb) {
                new_usage = regs[i].min_resident_kb;
            }
            t->mem_used_kb = new_usage;
            audit_record(AUDIT_MEM_PRESS, pid, 0, (u32)level);
            ai_telemetry_emit(AI_TELEM_SRC_MEMPRESS, 2, pid, level, new_usage);
        }
    }
}

/* ── VGA dump ────────────────────────────────────────────────────────────── */
#define MP_VGA  ((volatile unsigned short *) 0xB8000)
#define MP_W    80
#define MP_H    25
#define MP_CLR  0x0E   /* yellow on black */

static int mp_row = 0, mp_col = 0;
void mempressure_set_cursor(int r, int c) { mp_row = r; mp_col = c; }

static void mp_putc(char c) {
    if (c == '\n') { mp_col = 0; mp_row++; }
    else {
        MP_VGA[mp_row * MP_W + mp_col] =
            (unsigned short)((MP_CLR << 8) | (unsigned char) c);
        if (++mp_col >= MP_W) { mp_col = 0; mp_row++; }
    }
    if (mp_row >= MP_H) { mp_row = 0; }
}
static void mp_str(const char *s) { for (; *s; s++) mp_putc(*s); }
static void mp_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    mp_putc('0'); mp_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) mp_putc(d[(v >> sh) & 0xF]);
}

void mempressure_dump(void) {
    mp_str("=== MEM PRESSURE REGISTRY ===\n");
    for (int i = 0; i < reg_count; i++) {
        mp_str("  PID="); mp_hex(regs[i].pid);
        mp_str(" LOW="); mp_hex(regs[i].shed_low_kb);
        mp_str("K HIGH="); mp_hex(regs[i].shed_high_kb);
        mp_str("K CRIT="); mp_hex(regs[i].shed_critical_kb);
        mp_str("K MIN="); mp_hex(regs[i].min_resident_kb);
        mp_str("K\n");
    }
}
