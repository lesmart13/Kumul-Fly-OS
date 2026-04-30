/*
 * irq.h - exception/IRQ dispatch core
 */

#ifndef IRQ_H
#define IRQ_H

#include "types.h"

typedef struct {
    u32 gs;
    u32 fs;
    u32 es;
    u32 ds;
    u32 edi;
    u32 esi;
    u32 ebp;
    u32 esp;
    u32 ebx;
    u32 edx;
    u32 ecx;
    u32 eax;
    u32 int_no;
    u32 err_code;
    u32 eip;
    u32 cs;
    u32 eflags;
    u32 useresp;
    u32 ss;
} irq_regs_t;

typedef void (*irq_handler_t)(irq_regs_t *regs);

typedef struct {
    u32 syscall_traps;
    u32 last_syscall_num;
    u32 last_return_code;
    u32 last_cap_index;
    u32 last_abi_version;
    u32 nested_entries;
} irq_syscall_stats_t;

void irq_init(void);
void irq_enable(void);
void irq_disable(void);
void irq_install_handler(u8 irq, irq_handler_t handler);
void irq_uninstall_handler(u8 irq);
void irq_common_handler(irq_regs_t *regs);
void irq_get_syscall_stats(irq_syscall_stats_t *out);

#endif /* IRQ_H */
