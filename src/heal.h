/*
 * heal.h - Bounded self-healing orchestration for integrity faults
 */

#ifndef HEAL_H
#define HEAL_H

#include "types.h"
#include "integrity.h"

typedef struct {
    u32 detects;
    u32 isolated;
    u32 repaired;
    u32 rejoins;
    u32 rollbacks;
} heal_stats_t;

void heal_init(void);
int heal_run_once(integrity_report_t *report_out);
void heal_get_stats(heal_stats_t *out);

#endif /* HEAL_H */