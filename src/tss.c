/*
 * tss.c - x86 task state segment for ring transitions
 */

#include "tss.h"
#include "gdt.h"
#include "serial.h"

typedef struct {
    u32 prev_tss;
    u32 esp0;
    u32 ss0;
    u32 esp1;
    u32 ss1;
    u32 esp2;
    u32 ss2;
    u32 cr3;
    u32 eip;
    u32 eflags;
    u32 eax;
    u32 ecx;
    u32 edx;
    u32 ebx;
    u32 esp;
    u32 ebp;
    u32 esi;
    u32 edi;
    u32 es;
    u32 cs;
    u32 ss;
    u32 ds;
    u32 fs;
    u32 gs;
    u32 ldt;
    u16 trap;
    u16 iomap_base;
} __attribute__((packed)) tss_entry_t;

static tss_entry_t tss;

void tss_set_kernel_stack(u32 kernel_stack_top) {
    tss.esp0 = kernel_stack_top;
    tss.ss0 = GDT_KERNEL_DS;
}

void tss_init(u32 kernel_stack_top) {
    u8 *p = (u8 *)&tss;
    for (u32 i = 0; i < (u32)sizeof(tss); i++) {
        p[i] = 0u;
    }

    tss.ss0 = GDT_KERNEL_DS;
    tss.esp0 = kernel_stack_top;
    tss.cs = GDT_USER_CS;
    tss.ss = GDT_USER_DS;
    tss.ds = GDT_USER_DS;
    tss.es = GDT_USER_DS;
    tss.fs = GDT_USER_DS;
    tss.gs = GDT_USER_DS;
    tss.iomap_base = (u16)sizeof(tss);

    gdt_set_tss_descriptor((u32)(unsigned long)&tss, (u32)sizeof(tss) - 1u);

    __asm__ volatile ("ltr %0" :: "r"((u16)GDT_TSS_SEL));
    serial_write_str("[tss] loaded with ltr\n");
}
