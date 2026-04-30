/*
 * ai_infer.h — Kernel AI inference IPC service
 * Closes gaps:
 *   AI integration  — on-device inference at kernel level; no cloud dependency
 *   Offline-first   — intelligence stays fully available without network
 *   Resource optim. — predictive prefetch hints fed back to VMM/scheduler
 *
 * At this bare-metal stage we implement a real, deterministic inference
 * engine using a tiny lookup table model (no floating-point, no heap
 * beyond the kernel heap).  The "model" maps a 4-feature behavioral
 * vector to a scheduling recommendation.  Future milestone: load a
 * quantized INT8 model from a signed bundle at boot.
 */

#ifndef AI_INFER_H
#define AI_INFER_H

#include "types.h"

/* ── Query types ─────────────────────────────────────────────────────────── */
#define AI_QUERY_SCHED_HINT    0x01  /* recommend intent profile for a task   */
#define AI_QUERY_PREFETCH_HINT 0x02  /* recommend page to prefetch next       */
#define AI_QUERY_POWER_HINT    0x03  /* recommend CPU frequency target        */
#define AI_QUERY_ANOMALY       0x04  /* behavioural anomaly detection         */

/* ── Feature vector (4 u8 fields, all 0-255 normalised) ─────────────────── */
typedef struct {
    u8 run_wait_ratio;    /* 0=no wait, 255=always waiting (I/O bound)       */
    u8 cache_miss_rate;   /* 0=perfect, 255=thrashing                        */
    u8 io_ratio;          /* fraction of time blocked on I/O                 */
    u8 mem_pressure_pct;  /* current % of mem_budget consumed                */
} ai_feature_vec_t;

/* ── Response ────────────────────────────────────────────────────────────── */
typedef struct {
    u8  recommended_intent;    /* INTENT_* from sched.h                      */
    u8  confidence;            /* 0-255                                       */
    u32 prefetch_va;           /* suggested virtual address to prefetch       */
    u8  freq_target_pct;       /* 0-100 % of max CPU frequency               */
    u8  anomaly_score;         /* 0=normal, 255=highly anomalous             */
} ai_response_t;

void ai_infer_init(void);

/*
 * Submit a query to the kernel AI service.
 * Caller must hold a valid CAP_AI_INFER capability (checked externally).
 * Returns 0 on success, -1 if the service is unavailable.
 */
int ai_infer_query(u8 query_type, const ai_feature_vec_t *features,
                   ai_response_t *out, u32 caller_pid);

/* Print service status to VGA. */
void ai_infer_dump(void);

#endif /* AI_INFER_H */
