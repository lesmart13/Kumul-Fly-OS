/*
 * perfmgr.c — Phase 6 performance and optimization manager
 */

#include "perfmgr.h"
#include "ai_infer.h"
#include "sched.h"
#include "audit.h"
#include "platform.h"

static perf_stats_t perf_stats;

void perfmgr_init(void)
{
    perf_stats.boot_ticks = 0;
    perf_stats.boot_fast_path = 0;
    perf_stats.ram_used_kb = 0;
    perf_stats.ram_used_pct = 0;
    perf_stats.cpu_efficiency_pct = 0;
    perf_stats.gpu_efficiency_pct = 0;
    perf_stats.ai_tune_events = 0;
    perf_stats.ai_freq_target_pct = 0;
    perf_stats.energy_saver_active = 0;
    perf_stats.battery_level = 0xFFu;
}

void perfmgr_boot_finalize(u32 boot_ticks, u32 allocated_frames, u32 total_frames)
{
    perf_stats.boot_ticks = boot_ticks;
    perf_stats.boot_fast_path = (boot_ticks <= 10u) ? 1u : 0u;

    perf_stats.ram_used_kb = allocated_frames * 4u;
    if (total_frames == 0) {
        perf_stats.ram_used_pct = 0;
    } else {
        perf_stats.ram_used_pct = (allocated_frames * 100u) / total_frames;
    }

    audit_record(AUDIT_PERF, 0, boot_ticks,
                 (perf_stats.ram_used_pct & 0xFFu) |
                 ((perf_stats.boot_fast_path & 0x1u) << 8));
}

void perfmgr_update_cpu(u32 runnable_count, u32 selected_pid, u8 selected_intent)
{
    u32 eff = 0;

    if (selected_pid == 0) {
        perf_stats.cpu_efficiency_pct = 0;
        return;
    }

    eff = (runnable_count > 0) ? 80u : 70u;
    if (selected_intent == INTENT_REALTIME) {
        eff += 15u;
    } else if (selected_intent == INTENT_SYSTEM ||
               selected_intent == INTENT_INTERACTIVE) {
        eff += 10u;
    } else {
        eff += 5u;
    }

    if (eff > 100u) eff = 100u;
    perf_stats.cpu_efficiency_pct = eff;
}

void perfmgr_update_gpu(u32 submits, u32 violations)
{
    if (submits == 0u) {
        perf_stats.gpu_efficiency_pct = 100u;
        return;
    }
    if (violations >= submits) {
        perf_stats.gpu_efficiency_pct = 0u;
        return;
    }
    perf_stats.gpu_efficiency_pct = ((submits - violations) * 100u) / submits;
}

int perfmgr_ai_tune(u8 mem_pressure_pct, u8 io_ratio, u8 cache_miss_rate, u8 run_wait_ratio)
{
    ai_feature_vec_t fv;
    ai_response_t out;

    fv.mem_pressure_pct = mem_pressure_pct;
    fv.io_ratio = io_ratio;
    fv.cache_miss_rate = cache_miss_rate;
    fv.run_wait_ratio = run_wait_ratio;

    if (ai_infer_query(AI_QUERY_POWER_HINT, &fv, &out, 0) != 0) {
        return -1;
    }

    perf_stats.ai_tune_events++;
    perf_stats.ai_freq_target_pct = (u32)out.freq_target_pct;
    audit_record(AUDIT_PERF, 0, out.freq_target_pct, 0x4149544Eu); /* AITN */
    return 0;
}

void perfmgr_energy_eval(u8 platform_class, u32 battery_level)
{
    perf_stats.battery_level = battery_level;

    if (battery_level == 0xFFu) {
        /* AC-powered / unknown battery path */
        perf_stats.energy_saver_active =
            (platform_class == PLATFORM_CLASS_IOT) ? 1u : 0u;
        return;
    }

    if (platform_class == PLATFORM_CLASS_MOBILE ||
        platform_class == PLATFORM_CLASS_IOT) {
        perf_stats.energy_saver_active = (battery_level <= 35u) ? 1u : 0u;
    } else {
        perf_stats.energy_saver_active = (battery_level <= 20u) ? 1u : 0u;
    }
}

void perfmgr_get_stats(perf_stats_t *out)
{
    if (!out) {
        return;
    }
    *out = perf_stats;
}
