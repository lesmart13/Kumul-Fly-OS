/*
 * integrity.h - Integrity scan and fault classification for heal flow
 */

#ifndef INTEGRITY_H
#define INTEGRITY_H

#include "types.h"

typedef struct {
    u32 scans;
    u32 session_faults;
    u32 update_faults;
    u32 driver_faults;
} integrity_stats_t;

typedef struct {
    u32 session_faults;
    u32 update_faults;
    u32 driver_faults;
    u8  has_faults;
    u8  _pad[3];
} integrity_report_t;

void integrity_init(void);
void integrity_scan(integrity_report_t *out);
void integrity_get_stats(integrity_stats_t *out);

#endif /* INTEGRITY_H */