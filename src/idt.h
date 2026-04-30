/*
 * idt.h - x86 interrupt descriptor table setup
 */

#ifndef IDT_H
#define IDT_H

#include "types.h"

void idt_install_exception_gates(void);
void idt_install_irq_gates(void);
void idt_install_syscall_gate(void);
void idt_init(void);

#endif /* IDT_H */
