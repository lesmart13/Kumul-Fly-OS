/*
 * gdt.c - x86 segmentation setup (ring0/ring3 + TSS descriptor slot)
 */

#include "gdt.h"
#include "serial.h"

typedef struct {
    u16 limit_low;
    u16 base_low;
    u8 base_mid;
    u8 access;
    u8 gran;
    u8 base_high;
} __attribute__((packed)) gdt_entry_t;

typedef struct {
    u16 limit;
    u32 base;
} __attribute__((packed)) gdt_ptr_t;

static gdt_entry_t gdt[6];
static gdt_ptr_t gdt_ptr;

static void gdt_set_gate(u32 idx, u32 base, u32 limit, u8 access, u8 gran) {
    gdt[idx].base_low = (u16)(base & 0xFFFFu);
    gdt[idx].base_mid = (u8)((base >> 16) & 0xFFu);
    gdt[idx].base_high = (u8)((base >> 24) & 0xFFu);

    gdt[idx].limit_low = (u16)(limit & 0xFFFFu);
    gdt[idx].gran = (u8)((limit >> 16) & 0x0Fu);
    gdt[idx].gran |= (u8)(gran & 0xF0u);
    gdt[idx].access = access;
}

static void gdt_flush(void) {
    __asm__ volatile ("lgdt %0" :: "m"(gdt_ptr));
    __asm__ volatile (
        "movw $0x10, %%ax\n"
        "movw %%ax, %%ds\n"
        "movw %%ax, %%es\n"
        "movw %%ax, %%fs\n"
        "movw %%ax, %%gs\n"
        "movw %%ax, %%ss\n"
        "ljmp $0x08, $.gdt_flush_done\n"
        ".gdt_flush_done:\n"
        : : : "ax", "memory");
}

void gdt_set_tss_descriptor(u32 base, u32 limit) {
    /* Access: present + ring0 + type=32-bit available TSS */
    gdt_set_gate(5u, base, limit, 0x89u, 0x00u);
}

void gdt_init(void) {
    gdt_ptr.limit = (u16)(sizeof(gdt) - 1u);
    gdt_ptr.base = (u32)(unsigned long)&gdt[0];

    /* Null descriptor */
    gdt_set_gate(0u, 0u, 0u, 0u, 0u);
    /* Kernel code/data */
    gdt_set_gate(1u, 0u, 0xFFFFFu, 0x9Au, 0xCFu);
    gdt_set_gate(2u, 0u, 0xFFFFFu, 0x92u, 0xCFu);
    /* User code/data (DPL3) */
    gdt_set_gate(3u, 0u, 0xFFFFFu, 0xFAu, 0xCFu);
    gdt_set_gate(4u, 0u, 0xFFFFFu, 0xF2u, 0xCFu);
    /* TSS slot installed by tss_init */
    gdt_set_gate(5u, 0u, 0u, 0u, 0u);

    gdt_flush();
    serial_write_str("[gdt] ring0/ring3 segments installed\n");
}
