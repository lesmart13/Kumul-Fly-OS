/*
 * perfmgr.h — Phase 6 performance and optimization manager
 *
 * Tracks boot speed, RAM efficiency, CPU/GPU scheduling efficiency,
 * AI-driven adaptive tuning, and battery/energy optimization state.
 */

#ifndef PERFMGR_H
#define PERFMGR_H

#include "types.h"

typedef struct {
    u32 boot_ticks;
    u32 boot_fast_path;
    u32 ram_used_kb;
    u32 ram_used_pct;
    u32 cpu_efficiency_pct;
    u32 gpu_efficiency_pct;
    u32 ai_tune_events;
    u32 ai_freq_target_pct;
    u32 energy_saver_active;
    u32 battery_level;
} perf_stats_t;

void perfmgr_init(void);
void perfmgr_boot_finalize(u32 boot_ticks, u32 allocated_frames, u32 total_frames);
void perfmgr_update_cpu(u32 runnable_count, u32 selected_pid, u8 selected_intent);
void perfmgr_update_gpu(u32 submits, u32 violations);
int  perfmgr_ai_tune(u8 mem_pressure_pct, u8 io_ratio, u8 cache_miss_rate, u8 run_wait_ratio);
void perfmgr_energy_eval(u8 platform_class, u32 battery_level);
void perfmgr_get_stats(perf_stats_t *out);

#endif /* PERFMGR_H */
