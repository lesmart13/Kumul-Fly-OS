/*
 * ai_telemetry.c — Bounded AI telemetry bus implementation
 */

#include "ai_telemetry.h"
#include "ai_privacy.h"

extern unsigned int kernel_tick_count;

static ai_telem_event_t telem_ring[AI_TELEM_CAPACITY];
static u32 telem_head = 0;
static u32 telem_count = 0;
static ai_telem_stats_t telem_stats;
static int telem_ready = 0;

static int ai_telemetry_emit_internal(u8 source, u8 code, u32 pid, u32 value0, u32 value1) {
    ai_telem_event_t *e;

    if (!telem_ready) {
        return -1;
    }

    if (telem_count >= AI_TELEM_CAPACITY) {
        telem_stats.dropped_events++;
        return -1;
    }

    e = &telem_ring[telem_head];
    e->tick = kernel_tick_count;
    e->source = source;
    e->code = code;
    e->_pad[0] = 0;
    e->_pad[1] = 0;
    e->pid = pid;
    e->value0 = value0;
    e->value1 = value1;

    telem_head = (telem_head + 1) % AI_TELEM_CAPACITY;
    telem_count++;
    telem_stats.total_events++;
    if (source < 4) {
        telem_stats.source_counts[source]++;
    }

    return 0;
}

void ai_telemetry_init(void) {
    for (u32 i = 0; i < AI_TELEM_CAPACITY; i++) {
        telem_ring[i].tick = 0;
        telem_ring[i].source = 0;
        telem_ring[i].code = 0;
        telem_ring[i]._pad[0] = 0;
        telem_ring[i]._pad[1] = 0;
        telem_ring[i].pid = 0;
        telem_ring[i].value0 = 0;
        telem_ring[i].value1 = 0;
    }

    telem_head = 0;
    telem_count = 0;
    telem_stats.total_events = 0;
    telem_stats.dropped_events = 0;
    for (u32 i = 0; i < 4; i++) {
        telem_stats.source_counts[i] = 0;
    }
    telem_ready = 1;
}

void ai_telemetry_emit(u8 source, u8 code, u32 pid, u32 value0, u32 value1) {
    if (ai_privacy_check(AI_PRIV_DOMAIN_TELEM, 0u) != 0) {
        return;
    }
    (void)ai_telemetry_emit_internal(source, code, pid, value0, value1);
}

int ai_telemetry_emit_raw(u8 source, u8 code, u32 pid, u32 value0, u32 value1) {
    if (ai_privacy_check(AI_PRIV_DOMAIN_TELEM, 1u) != 0) {
        return -1;
    }
    return ai_telemetry_emit_internal(source, code, pid, value0, value1);
}

void ai_telemetry_get_stats(ai_telem_stats_t *out) {
    if (!out) {
        return;
    }
    *out = telem_stats;
}
