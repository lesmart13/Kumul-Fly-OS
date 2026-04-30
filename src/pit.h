/*
 * pit.h - programmable interval timer setup
 */

#ifndef PIT_H
#define PIT_H

#include "types.h"

void pit_init(u32 hz);
u32 pit_ticks(void);

#endif /* PIT_H */
