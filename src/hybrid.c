/*
 * hybrid.c — Cloud + Local Hybrid Execution Policy implementation
 */

#include "hybrid.h"
#include "audit.h"
#include "platform.h"

static hybrid_entry_t workloads[HYBRID_MAX_WORKLOADS];
static u32 wl_count = 0;
static hybrid_stats_t hy_stats;
static hybrid_policy_t hy_policy;
static hybrid_policy_t hy_prev_policy;
static u8 hy_prev_valid = 0;
static u32 g_tick = 0;

static void hy_tick(void) { g_tick++; }

static int hybrid_validate_threshold(u32 v)
{
    return v >= 1u && v <= 100u;
}

static int hybrid_validate_policy(const hybrid_policy_t *p)
{
    if (!p) return 0;
    if (p->use_platform_defaults > 1u) return 0;
    if (!hybrid_validate_threshold(p->adaptive_threshold)) return 0;
    if (!hybrid_validate_threshold(p->desktop_threshold)) return 0;
    if (!hybrid_validate_threshold(p->mobile_threshold)) return 0;
    if (!hybrid_validate_threshold(p->web_threshold)) return 0;
    if (!hybrid_validate_threshold(p->iot_threshold)) return 0;
    return 1;
}

static u32 hybrid_threshold_for_platform(void)
{
    if (!hy_policy.use_platform_defaults) {
        return hy_policy.adaptive_threshold;
    }

    switch (platform_class()) {
        case PLATFORM_CLASS_DESKTOP: return hy_policy.desktop_threshold;
        case PLATFORM_CLASS_MOBILE:  return hy_policy.mobile_threshold;
        case PLATFORM_CLASS_WEB:     return hy_policy.web_threshold;
        case PLATFORM_CLASS_IOT:     return hy_policy.iot_threshold;
        default:                     return hy_policy.adaptive_threshold;
    }
}

void hybrid_init(void)
{
    u32 i;
    for (i = 0; i < HYBRID_MAX_WORKLOADS; i++) {
        workloads[i].workload_id    = 0;
        workloads[i].mode           = HYBRID_MODE_LOCAL_ONLY;
        workloads[i].placement      = HYBRID_PLACE_LOCAL;
        workloads[i].priority       = 0;
        workloads[i]._pad           = 0;
        workloads[i].exec_hash      = 0;
        workloads[i].local_cost     = 0;
        workloads[i].tick_scheduled = 0;
    }
    wl_count                   = 0;
    hy_stats.scheduled         = 0;
    hy_stats.placed_local      = 0;
    hy_stats.placed_cloud      = 0;
    hy_stats.migrated_to_cloud = 0;
    hy_stats.migrated_to_local = 0;
    hy_stats.adaptive_decisions = 0;
    hy_policy.adaptive_threshold = HYBRID_ADAPTIVE_THRESHOLD;
    hy_policy.desktop_threshold = 65u;
    hy_policy.mobile_threshold = 50u;
    hy_policy.web_threshold = 45u;
    hy_policy.iot_threshold = 30u;
    hy_policy.use_platform_defaults = 1;
    hy_policy._pad[0] = 0;
    hy_policy._pad[1] = 0;
    hy_policy._pad[2] = 0;
    hy_prev_policy = hy_policy;
    hy_prev_valid = 0;
    g_tick                     = 0;
}

static hybrid_entry_t *find_workload(u32 workload_id)
{
    u32 i;
    for (i = 0; i < wl_count; i++) {
        if (workloads[i].workload_id == workload_id) {
            return &workloads[i];
        }
    }
    return (hybrid_entry_t *)0;
}

int hybrid_schedule(u32 workload_id, u8 mode, u8 priority,
                    u32 exec_hash, u32 local_cost)
{
    hybrid_entry_t *w;
    if (wl_count >= HYBRID_MAX_WORKLOADS) return -1;
    if (find_workload(workload_id) != (hybrid_entry_t *)0) return -1;

    hy_tick();
    w = &workloads[wl_count++];
    w->workload_id    = workload_id;
    w->mode           = mode;
    w->priority       = priority;
    w->_pad           = 0;
    w->exec_hash      = exec_hash;
    w->local_cost     = local_cost;
    w->tick_scheduled = g_tick;

    /* Placement decision */
    if (mode == HYBRID_MODE_LOCAL_ONLY) {
        w->placement = HYBRID_PLACE_LOCAL;
        hy_stats.placed_local++;
    } else if (mode == HYBRID_MODE_CLOUD_ONLY) {
        w->placement = HYBRID_PLACE_CLOUD;
        hy_stats.placed_cloud++;
    } else {
        /* ADAPTIVE: high cost → cloud, low cost → local */
        u32 adaptive_threshold = hybrid_threshold_for_platform();
        hy_stats.adaptive_decisions++;
        if (local_cost > adaptive_threshold) {
            w->placement = HYBRID_PLACE_CLOUD;
            hy_stats.placed_cloud++;
        } else {
            w->placement = HYBRID_PLACE_LOCAL;
            hy_stats.placed_local++;
        }
    }

    hy_stats.scheduled++;
    audit_record(AUDIT_HYBRID, workload_id,
                 ((u32)mode << 8) | (u32)w->placement,
                 local_cost);
    return 0;
}

u8 hybrid_get_placement(u32 workload_id)
{
    hybrid_entry_t *w = find_workload(workload_id);
    return w ? w->placement : 0xFFu;
}

int hybrid_migrate_placement(u32 workload_id, u8 new_placement)
{
    hybrid_entry_t *w = find_workload(workload_id);
    if (!w) return -1;

    hy_tick();
    if (new_placement == HYBRID_PLACE_CLOUD &&
        w->placement  == HYBRID_PLACE_LOCAL) {
        hy_stats.migrated_to_cloud++;
    } else if (new_placement == HYBRID_PLACE_LOCAL &&
               w->placement  == HYBRID_PLACE_CLOUD) {
        hy_stats.migrated_to_local++;
    }
    w->placement = new_placement;
    audit_record(AUDIT_HYBRID, workload_id,
                 0x4D470000u | (u32)new_placement, /* 'MG' + placement */
                 w->exec_hash);
    return 0;
}

void hybrid_get_stats(hybrid_stats_t *out)
{
    if (!out) return;
    *out = hy_stats;
}

int hybrid_set_policy(const hybrid_policy_t *in)
{
    if (!hybrid_validate_policy(in)) {
        return -1;
    }

    hy_prev_policy = hy_policy;
    hy_prev_valid = 1;
    hy_policy = *in;
    audit_record(AUDIT_HYBRID, 0x504F4C59u /* POLY */,
                 hy_policy.use_platform_defaults,
                 0x53455450u /* SETP */);
    return 0;
}

void hybrid_get_policy(hybrid_policy_t *out)
{
    if (!out) {
        return;
    }
    *out = hy_policy;
}

int hybrid_rollback_policy(void)
{
    hybrid_policy_t tmp;
    if (!hy_prev_valid) {
        return -1;
    }
    tmp = hy_policy;
    hy_policy = hy_prev_policy;
    hy_prev_policy = tmp;
    audit_record(AUDIT_HYBRID, 0x504F4C59u /* POLY */, 0,
                 0x52424B50u /* RBKP */);
    return 0;
}
