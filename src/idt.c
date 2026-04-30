/*
 * idt.c - installs exception, IRQ, and syscall trap gates
 */

#include "idt.h"
#include "gdt.h"
#include "serial.h"

typedef struct {
    u16 offset_low;
    u16 selector;
    u8 zero;
    u8 type_attr;
    u16 offset_high;
} __attribute__((packed)) idt_entry_t;

typedef struct {
    u16 limit;
    u32 base;
} __attribute__((packed)) idt_ptr_t;

extern void *isr_stub_table[32];
extern void *irq_stub_table[16];
extern void isr_stub_128(void);

static idt_entry_t idt[256];
static idt_ptr_t idt_ptr;

static void idt_set_gate(u8 vector, u32 handler, u16 selector, u8 type_attr) {
    idt[vector].offset_low = (u16)(handler & 0xFFFFu);
    idt[vector].selector = selector;
    idt[vector].zero = 0u;
    idt[vector].type_attr = type_attr;
    idt[vector].offset_high = (u16)((handler >> 16) & 0xFFFFu);
}

void idt_install_exception_gates(void) {
    for (u32 i = 0u; i < 32u; i++) {
        idt_set_gate((u8)i, (u32)(unsigned long)isr_stub_table[i], GDT_KERNEL_CS, 0x8Eu);
    }
}

void idt_install_irq_gates(void) {
    for (u32 i = 0u; i < 16u; i++) {
        idt_set_gate((u8)(32u + i), (u32)(unsigned long)irq_stub_table[i], GDT_KERNEL_CS, 0x8Eu);
    }
}

void idt_install_syscall_gate(void) {
    /* int 0x80 syscall trap, callable from ring3 (DPL=3). */
    idt_set_gate(0x80u, (u32)(unsigned long)isr_stub_128, GDT_KERNEL_CS, 0xEEu);
}

void idt_init(void) {
    for (u32 i = 0u; i < 256u; i++) {
        idt[i].offset_low = 0u;
        idt[i].selector = 0u;
        idt[i].zero = 0u;
        idt[i].type_attr = 0u;
        idt[i].offset_high = 0u;
    }

    idt_install_exception_gates();
    idt_install_irq_gates();
    idt_install_syscall_gate();

    idt_ptr.limit = (u16)(sizeof(idt) - 1u);
    idt_ptr.base = (u32)(unsigned long)&idt[0];

    __asm__ volatile ("lidt %0" :: "m"(idt_ptr));
    serial_write_str("[idt] exceptions, IRQs, int80 installed\n");
}
