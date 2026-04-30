/*
 * hybrid.h — Cloud + Local Hybrid Execution Policy
 *
 * Routes workloads to local or cloud execution based on the current platform's
 * compute capacity, a per-workload cost estimate, and an explicit policy mode.
 *
 * Three modes:
 *   LOCAL_ONLY  — always execute on-device regardless of cost.
 *   CLOUD_ONLY  — always delegate to the cloud, never run locally.
 *   ADAPTIVE    — compare local_cost to HYBRID_ADAPTIVE_THRESHOLD; if cost
 *                 exceeds the threshold, delegate to cloud, otherwise keep
 *                 local.  Keeps expensive work off constrained devices
 *                 (IoT, low-battery mobile) while maximising privacy for
 *                 cheap tasks on capable desktop-class hardware.
 */

#ifndef HYBRID_H
#define HYBRID_H

#include "types.h"

#define HYBRID_MAX_WORKLOADS  8

/* ── Execution modes ─────────────────────────────────────────────────────── */
#define HYBRID_MODE_LOCAL_ONLY  0x00   /* always run on-device                 */
#define HYBRID_MODE_CLOUD_ONLY  0x01   /* always delegate to cloud             */
#define HYBRID_MODE_ADAPTIVE    0x02   /* cost-based adaptive placement        */

/* ── Placement values ────────────────────────────────────────────────────── */
#define HYBRID_PLACE_LOCAL   0x00
#define HYBRID_PLACE_CLOUD   0x01

/* Adaptive threshold: local_cost > this → cloud placement (0-100 scale) */
#define HYBRID_ADAPTIVE_THRESHOLD  50u

/* ── Workload entry ──────────────────────────────────────────────────────── */
typedef struct {
    u32 workload_id;
    u8  mode;           /* HYBRID_MODE_*                                       */
    u8  placement;      /* current HYBRID_PLACE_*                              */
    u8  priority;       /* 0-255; higher = more latency-sensitive              */
    u8  _pad;
    u32 exec_hash;      /* content hash of the workload binary / task          */
    u32 local_cost;     /* normalised compute cost 0-100                       */
    u32 tick_scheduled;
} hybrid_entry_t;

/* ── Aggregate stats ─────────────────────────────────────────────────────── */
typedef struct {
    u32 scheduled;
    u32 placed_local;
    u32 placed_cloud;
    u32 migrated_to_cloud;
    u32 migrated_to_local;
    u32 adaptive_decisions;
} hybrid_stats_t;

typedef struct {
    u32 adaptive_threshold; /* manual fallback threshold (1..100) */
    u32 desktop_threshold;  /* default threshold when class=DESKTOP */
    u32 mobile_threshold;   /* default threshold when class=MOBILE  */
    u32 web_threshold;      /* default threshold when class=WEB     */
    u32 iot_threshold;      /* default threshold when class=IOT     */
    u8  use_platform_defaults; /* 0=use adaptive_threshold, 1=class defaults */
    u8  _pad[3];
} hybrid_policy_t;

void hybrid_init(void);
int  hybrid_schedule(u32 workload_id, u8 mode, u8 priority,
                     u32 exec_hash, u32 local_cost);
u8   hybrid_get_placement(u32 workload_id);
int  hybrid_migrate_placement(u32 workload_id, u8 new_placement);
void hybrid_get_stats(hybrid_stats_t *out);
int  hybrid_set_policy(const hybrid_policy_t *in);
void hybrid_get_policy(hybrid_policy_t *out);
int  hybrid_rollback_policy(void);

#endif /* HYBRID_H */
