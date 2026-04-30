/*
 * gdt.h - x86 GDT initialization for kernel/user privilege levels
 */

#ifndef GDT_H
#define GDT_H

#include "types.h"

#define GDT_KERNEL_CS 0x08u
#define GDT_KERNEL_DS 0x10u
#define GDT_USER_CS   0x1Bu
#define GDT_USER_DS   0x23u
#define GDT_TSS_SEL   0x28u

void gdt_init(void);
void gdt_set_tss_descriptor(u32 base, u32 limit);

#endif /* GDT_H */
