/*
 * pit.c - programs PIT channel 0 and hooks IRQ0
 */

#include "pit.h"

#include "irq.h"
#include "sched.h"
#include "serial.h"

#define PIT_CMD      0x43u
#define PIT_CH0_DATA 0x40u
#define PIT_BASE_HZ  1193182u

static volatile u32 g_pit_ticks;

static void outb(u16 port, u8 value) {
    __asm__ volatile ("outb %0, %1" :: "a"(value), "Nd"(port));
}

static void pit_irq_handler(irq_regs_t *regs) {
    g_pit_ticks++;
    (void)sched_tick_from_irq(regs);
}

void pit_init(u32 hz) {
    u32 divisor_u32;
    u16 divisor;

    if (hz == 0u) {
        hz = 100u;
    }

    divisor_u32 = PIT_BASE_HZ / hz;
    if (divisor_u32 == 0u) {
        divisor_u32 = 1u;
    }
    if (divisor_u32 > 0xFFFFu) {
        divisor_u32 = 0xFFFFu;
    }
    divisor = (u16)divisor_u32;

    g_pit_ticks = 0u;

    outb(PIT_CMD, 0x36u);
    outb(PIT_CH0_DATA, (u8)(divisor & 0xFFu));
    outb(PIT_CH0_DATA, (u8)((divisor >> 8) & 0xFFu));

    irq_install_handler(0u, pit_irq_handler);

    serial_write_str("[pit] configured hz=");
    serial_write_dec(hz);
    serial_write_str("\n");
}

u32 pit_ticks(void) {
    return g_pit_ticks;
}
