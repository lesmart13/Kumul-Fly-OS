/*
 * ai_telemetry.h — Bounded AI telemetry bus for kernel subsystems
 */

#ifndef AI_TELEMETRY_H
#define AI_TELEMETRY_H

#include "types.h"

#define AI_TELEM_CAPACITY 256

#define AI_TELEM_SRC_SCHED       1
#define AI_TELEM_SRC_MEMPRESS    2
#define AI_TELEM_SRC_IPC         3

typedef struct {
    u32 tick;
    u8 source;
    u8 code;
    u8 _pad[2];
    u32 pid;
    u32 value0;
    u32 value1;
} ai_telem_event_t;

typedef struct {
    u32 total_events;
    u32 dropped_events;
    u32 source_counts[4];
} ai_telem_stats_t;

void ai_telemetry_init(void);
void ai_telemetry_emit(u8 source, u8 code, u32 pid, u32 value0, u32 value1);
int ai_telemetry_emit_raw(u8 source, u8 code, u32 pid, u32 value0, u32 value1);
void ai_telemetry_get_stats(ai_telem_stats_t *out);

#endif /* AI_TELEMETRY_H */
