/*
 * ai_infer.c — Kernel AI inference service (on-device, offline-capable)
 * Closes gaps: AI integration, offline-first, resource optimisation
 *
 * Model: 4-feature → recommendation via a 16-entry lookup table.
 *        All arithmetic is integer; no FPU required.
 *        The table is the "trained model" — in a production OS it would
 *        be loaded from a signed capability bundle at boot.
 */

#include "ai_infer.h"
#include "sched.h"
#include "types.h"
#include "audit.h"
#include "ai_privacy.h"

extern unsigned int kernel_tick_count;

/* ── Model table ─────────────────────────────────────────────────────────── */
/*
 * Each row: { run_wait_thresh, cache_miss_thresh, io_thresh, mem_thresh,
 *             recommended_intent, confidence, freq_pct }
 * The first 4 fields are upper-bound thresholds (<=).
 * The table is scanned top-to-bottom; first match wins.
 */
typedef struct {
    u8 rw_max;       /* run_wait_ratio  <= this → match */
    u8 cm_max;       /* cache_miss_rate <= this → match */
    u8 io_max;       /* io_ratio        <= this → match */
    u8 mp_max;       /* mem_pressure    <= this → match */
    u8 intent;
    u8 confidence;
    u8 freq_pct;
} ai_model_row_t;

/*
 * The lookup table encodes domain knowledge about workload characteristics:
 *   - Very low everything → IDLE, 25 % freq
 *   - High I/O ratio      → INTERACTIVE (waiting on user/device), low freq
 *   - High cache miss + low I/O → BATCH (CPU-bound compute), high freq
 *   - High run_wait_ratio → REALTIME (latency-critical)
 *   - High mem pressure   → BATCH + reduce freq to avoid thrashing
 *   - Default fallback    → BATCH
 */
static const ai_model_row_t ai_model[] = {
    /*  rw   cm   io   mp  intent             conf  freq */
    {  20,   20,  20,  20, INTENT_IDLE,        240,  25 },
    { 255,   50, 200, 100, INTENT_INTERACTIVE, 200,  50 },
    {  50,  200,  50, 150, INTENT_BATCH,       210,  90 },
    { 200,   80,  80,  80, INTENT_REALTIME,    230, 100 },
    { 255,  255,  80, 220, INTENT_BATCH,       180,  40 },
    { 255,  255, 255, 255, INTENT_BATCH,       150,  60 },  /* fallback */
};

#define AI_MODEL_ROWS (sizeof(ai_model) / sizeof(ai_model[0]))

/* ── Query counters (telemetry, no cloud) ────────────────────────────────── */
static u32 ai_total_queries    = 0;
static u32 ai_sched_queries    = 0;
static u32 ai_prefetch_queries = 0;
static u32 ai_power_queries    = 0;
static u32 ai_anomaly_queries  = 0;

void ai_infer_init(void) {
    ai_total_queries    = 0;
    ai_sched_queries    = 0;
    ai_prefetch_queries = 0;
    ai_power_queries    = 0;
    ai_anomaly_queries  = 0;
}

/* ── Core inference ──────────────────────────────────────────────────────── */
static void do_sched_infer(const ai_feature_vec_t *f, ai_response_t *out) {
    for (u32 i = 0; i < AI_MODEL_ROWS; i++) {
        const ai_model_row_t *r = &ai_model[i];
        if (f->run_wait_ratio  <= r->rw_max &&
            f->cache_miss_rate <= r->cm_max &&
            f->io_ratio        <= r->io_max &&
            f->mem_pressure_pct <= r->mp_max)
        {
            out->recommended_intent = r->intent;
            out->confidence         = r->confidence;
            out->freq_target_pct    = r->freq_pct;
            return;
        }
    }
    /* Should never reach here (last row is catch-all), but be safe */
    out->recommended_intent = INTENT_BATCH;
    out->confidence         = 100;
    out->freq_target_pct    = 60;
}

/*
 * Prefetch hint: suggest the page most likely to be accessed next.
 * Heuristic: if io_ratio is high, next access is likely data; else code.
 * In production this would use a Markov chain over access history.
 */
static void do_prefetch_infer(const ai_feature_vec_t *f, ai_response_t *out) {
    if (f->io_ratio > 128) {
        /* I/O-bound: hint at the data region base */
        out->prefetch_va = 0x00300000;
    } else {
        /* CPU-bound: hint at code region base */
        out->prefetch_va = 0x00100000;
    }
}

/*
 * Anomaly detection: a simple distance metric from "normal" operation.
 * Normal: rw~64, cm~32, io~64, mp~32.
 * Distance is sum of absolute deviations; normalised to 0-255.
 */
static void do_anomaly_infer(const ai_feature_vec_t *f, ai_response_t *out) {
    u32 d = 0;
    d += (f->run_wait_ratio  > 64) ? (f->run_wait_ratio  - 64) : (64 - f->run_wait_ratio);
    d += (f->cache_miss_rate > 32) ? (f->cache_miss_rate - 32) : (32 - f->cache_miss_rate);
    d += (f->io_ratio        > 64) ? (f->io_ratio        - 64) : (64 - f->io_ratio);
    d += (f->mem_pressure_pct > 32) ? (f->mem_pressure_pct - 32) : (32 - f->mem_pressure_pct);
    /* d is in [0, 4*255].  Normalise: score = d * 255 / 1020 ≈ d / 4 */
    out->anomaly_score = (u8)(d > 1020 ? 255 : d / 4);
}

int ai_infer_query(u8 query_type, const ai_feature_vec_t *features,
                   ai_response_t *out, u32 caller_pid)
{
    if (!features || !out) { return -1; }
    if (ai_privacy_check(AI_PRIV_DOMAIN_INFER, 0u) != 0) {
        return -1;
    }

    /* Zero output */
    out->recommended_intent = INTENT_BATCH;
    out->confidence         = 0;
    out->prefetch_va        = 0;
    out->freq_target_pct    = 60;
    out->anomaly_score      = 0;

    ai_total_queries++;

    switch (query_type) {
        case AI_QUERY_SCHED_HINT:
            do_sched_infer(features, out);
            ai_sched_queries++;
            break;
        case AI_QUERY_PREFETCH_HINT:
            do_prefetch_infer(features, out);
            ai_prefetch_queries++;
            break;
        case AI_QUERY_POWER_HINT:
            do_sched_infer(features, out); /* reuse — freq_target_pct is set */
            ai_power_queries++;
            break;
        case AI_QUERY_ANOMALY:
            do_anomaly_infer(features, out);
            ai_anomaly_queries++;
            break;
        default:
            return -1;
    }

    audit_record(AUDIT_AI_QUERY, caller_pid, (u32)query_type,
                 (u32)out->recommended_intent);
    return 0;
}

/* ── VGA dump ────────────────────────────────────────────────────────────── */
#define AI_VGA  ((volatile unsigned short *) 0xB8000)
#define AI_W    80
#define AI_H    25
#define AI_CLR  0x0D   /* magenta on black */

static int ai_row = 0, ai_col = 0;
void ai_infer_set_cursor(int r, int c) { ai_row = r; ai_col = c; }

static void ai_putc(char c) {
    if (c == '\n') { ai_col = 0; ai_row++; }
    else {
        AI_VGA[ai_row * AI_W + ai_col] =
            (unsigned short)((AI_CLR << 8) | (unsigned char) c);
        if (++ai_col >= AI_W) { ai_col = 0; ai_row++; }
    }
    if (ai_row >= AI_H) { ai_row = 0; }
}
static void ai_str(const char *s) { for (; *s; s++) ai_putc(*s); }
static void ai_hex(u32 v) {
    const char *d = "0123456789ABCDEF";
    ai_putc('0'); ai_putc('x');
    for (int sh = 28; sh >= 0; sh -= 4) ai_putc(d[(v >> sh) & 0xF]);
}

void ai_infer_dump(void) {
    ai_str("=== AI INFERENCE SERVICE ===\n");
    ai_str("  Total queries  : "); ai_hex(ai_total_queries);    ai_str("\n");
    ai_str("  Sched hints    : "); ai_hex(ai_sched_queries);    ai_str("\n");
    ai_str("  Prefetch hints : "); ai_hex(ai_prefetch_queries); ai_str("\n");
    ai_str("  Power hints    : "); ai_hex(ai_power_queries);    ai_str("\n");
    ai_str("  Anomaly checks : "); ai_hex(ai_anomaly_queries);  ai_str("\n");
    ai_str("  Model rows     : "); ai_hex((u32)AI_MODEL_ROWS);  ai_str("\n");
    ai_str("  Network needed : NO (fully offline)\n");
}
