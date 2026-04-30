/*
 * tss.h - x86 task state segment support
 */

#ifndef TSS_H
#define TSS_H

#include "types.h"

void tss_init(u32 kernel_stack_top);
void tss_set_kernel_stack(u32 kernel_stack_top);

#endif /* TSS_H */
