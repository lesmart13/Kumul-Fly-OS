/*
 * irq.c - PIC remap + exception/IRQ/syscall dispatch
 */

#include "irq.h"

#include "sched.h"
#include "serial.h"
#include "syscall.h"

#define PIC1_CMD  0x20u
#define PIC1_DATA 0x21u
#define PIC2_CMD  0xA0u
#define PIC2_DATA 0xA1u

#define ICW1_ICW4 0x01u
#define ICW1_INIT 0x10u
#define ICW4_8086 0x01u

extern void page_fault_handler(u32 error_code);

static irq_handler_t irq_handlers[16];
static irq_syscall_stats_t irq_sys_stats;
static volatile u32 irq_entry_depth;

static void outb(u16 port, u8 value) {
    __asm__ volatile ("outb %0, %1" :: "a"(value), "Nd"(port));
}

static u8 inb(u16 port) {
    u8 value;
    __asm__ volatile ("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static void io_wait(void) {
    __asm__ volatile ("outb %%al, $0x80" :: "a"(0));
}

static void pic_send_eoi(u8 irq) {
    if (irq >= 8u) {
        outb(PIC2_CMD, 0x20u);
    }
    outb(PIC1_CMD, 0x20u);
}

static void pic_remap(void) {
    u8 m1 = inb(PIC1_DATA);
    u8 m2 = inb(PIC2_DATA);
    (void)m2;

    outb(PIC1_CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();
    outb(PIC2_CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();

    outb(PIC1_DATA, 0x20u);
    io_wait();
    outb(PIC2_DATA, 0x28u);
    io_wait();

    outb(PIC1_DATA, 4u);
    io_wait();
    outb(PIC2_DATA, 2u);
    io_wait();

    outb(PIC1_DATA, ICW4_8086);
    io_wait();
    outb(PIC2_DATA, ICW4_8086);
    io_wait();

    /* Keep only PIT unmasked by default. */
    outb(PIC1_DATA, (u8)(m1 | 0xFEu));
    outb(PIC2_DATA, 0xFFu);

    serial_write_str("[irq] PIC remapped to 0x20/0x28\n");
}

static void handle_exception(irq_regs_t *regs) {
    if (!regs) {
        return;
    }

    if (regs->int_no == 14u) {
        page_fault_handler(regs->err_code);
        __asm__ volatile ("cli");
        for (;;) {
            __asm__ volatile ("hlt");
        }
    }

    serial_write_str("[irq] exception vector=");
    serial_write_dec(regs->int_no);
    serial_write_str(" err=");
    serial_write_hex32(regs->err_code);
    serial_write_str("\n");

    __asm__ volatile ("cli");
    for (;;) {
        __asm__ volatile ("hlt");
    }
}

static void handle_syscall(irq_regs_t *regs) {
    syscall_frame_t frame;
    int rc;
    u32 current = sched_current_pid();
    u32 caller = 0u;

    if ((regs->cs & 0x3u) != 0u) {
        caller = current;
    }

    frame.abi_version = regs->edi;
    frame.syscall_num = regs->eax;
    frame.arg0 = regs->ebx;
    frame.arg1 = regs->ecx;
    frame.arg2 = regs->edx;
    frame.caller_pid = caller;
    frame.cap_index = regs->esi;

    irq_sys_stats.syscall_traps++;
    irq_sys_stats.last_syscall_num = frame.syscall_num;
    irq_sys_stats.last_cap_index = frame.cap_index;
    irq_sys_stats.last_abi_version = frame.abi_version;

    rc = syscall_dispatch(&frame);
    regs->eax = (u32)rc;
    irq_sys_stats.last_return_code = (u32)rc;
}

void irq_init(void) {
    for (u32 i = 0u; i < 16u; i++) {
        irq_handlers[i] = (irq_handler_t)0;
    }
    irq_sys_stats.syscall_traps = 0u;
    irq_sys_stats.last_syscall_num = 0u;
    irq_sys_stats.last_return_code = 0u;
    irq_sys_stats.last_cap_index = 0u;
    irq_sys_stats.last_abi_version = 0u;
    irq_sys_stats.nested_entries = 0u;
    irq_entry_depth = 0u;
    pic_remap();
}

void irq_enable(void) {
    __asm__ volatile ("sti");
}

void irq_disable(void) {
    __asm__ volatile ("cli");
}

void irq_install_handler(u8 irq, irq_handler_t handler) {
    if (irq < 16u) {
        irq_handlers[irq] = handler;

        if (irq < 8u) {
            u8 mask = inb(PIC1_DATA);
            mask = (u8)(mask & (u8)~(1u << irq));
            outb(PIC1_DATA, mask);
        } else {
            u8 line = (u8)(irq - 8u);
            u8 mask1 = inb(PIC1_DATA);
            u8 mask2 = inb(PIC2_DATA);
            mask1 = (u8)(mask1 & (u8)~(1u << 2));
            mask2 = (u8)(mask2 & (u8)~(1u << line));
            outb(PIC1_DATA, mask1);
            outb(PIC2_DATA, mask2);
        }
    }
}

void irq_uninstall_handler(u8 irq) {
    if (irq < 16u) {
        irq_handlers[irq] = (irq_handler_t)0;
    }
}

void irq_common_handler(irq_regs_t *regs) {
    if (!regs) {
        return;
    }

    irq_entry_depth++;
    if (irq_entry_depth > 1u) {
        irq_sys_stats.nested_entries++;
        serial_write_str("[irq] nested interrupt entry\n");
    }

    if (regs->int_no < 32u) {
        handle_exception(regs);
        irq_entry_depth--;
        return;
    }

    if (regs->int_no == 0x80u) {
        handle_syscall(regs);
        irq_entry_depth--;
        return;
    }

    if (regs->int_no >= 32u && regs->int_no < 48u) {
        u8 irq = (u8)(regs->int_no - 32u);
        if (irq_handlers[irq]) {
            irq_handlers[irq](regs);
        } else if (irq == 0u) {
            (void)sched_tick_from_irq(regs);
        }
        pic_send_eoi(irq);
    }

    irq_entry_depth--;
}

void irq_get_syscall_stats(irq_syscall_stats_t *out) {
    if (!out) {
        return;
    }
    *out = irq_sys_stats;
}
