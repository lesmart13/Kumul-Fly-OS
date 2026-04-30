/*
 * hal.c — M21 Hardware Abstraction Layer
 */

#include "hal.h"

#include "audit.h"
#include "cap.h"
#include "sched.h"

#define HAL_AUDIT_DETAIL(tag, a, b) (((u32)(tag) << 24) | (((u32)(a) & 0xFFFu) << 12) | ((u32)(b) & 0xFFFu))

#define HAL_TAG_DEV  0x48u /* 'H' */
#define HAL_TAG_IRQ  0x49u /* 'I' */
#define HAL_TAG_TIM  0x54u /* 'T' */
#define HAL_TAG_DMA  0x44u /* 'D' */

typedef struct {
    u8 used;
    u32 owner_pid;
    device_t dev;
} hal_dev_slot_t;

typedef struct {
    u8 used;
    hal_irq_handler_t handler;
    void *ctx;
} hal_irq_slot_t;

static hal_dev_slot_t g_dev[HAL_DEV_MAX];
static hal_irq_slot_t g_irq[HAL_IRQ_MAX];
static hal_stats_t g_stats;
static volatile u32 g_ticks;

static u8 g_dma_pool[HAL_DMA_POOL_BYTES];
static u32 g_dma_next;

static int hal_check_cap(u32 pid, u32 cap_index, u8 rights) {
    return cap_check_typed((int)cap_index, pid, rights, CAP_DEVICE);
}

void hal_init(void) {
    for (u32 i = 0; i < HAL_DEV_MAX; i++) {
        g_dev[i].used = 0u;
        g_dev[i].owner_pid = 0u;
        g_dev[i].dev.type = 0u;
        g_dev[i].dev.id = 0u;
        g_dev[i].dev.driver_data = (void *)0;
        g_dev[i].dev.init = (int (*)(struct device *))0;
        g_dev[i].dev.read = (int (*)(struct device *, void *, size_t))0;
        g_dev[i].dev.write = (int (*)(struct device *, const void *, size_t))0;
        g_dev[i].dev.ioctl = (int (*)(struct device *, u32, void *))0;
    }

    for (u32 i = 0; i < HAL_IRQ_MAX; i++) {
        g_irq[i].used = 0u;
        g_irq[i].handler = (hal_irq_handler_t)0;
        g_irq[i].ctx = (void *)0;
    }

    g_stats.devices_registered = 0u;
    g_stats.devices_opened = 0u;
    g_stats.denied_ops = 0u;
    g_stats.irq_registered = 0u;
    g_stats.irq_dispatched = 0u;
    g_stats.timer_ticks = 0u;
    g_stats.sleep_calls = 0u;
    g_stats.dma_allocs = 0u;
    g_stats.dma_frees = 0u;

    g_ticks = 0u;
    g_dma_next = 0u;
}

int hal_register_device(device_t *dev) {
    if (!dev) { return -1; }

    for (u32 i = 0; i < HAL_DEV_MAX; i++) {
        if (!g_dev[i].used) {
            g_dev[i].used = 1u;
            g_dev[i].owner_pid = 0u;
            g_dev[i].dev = *dev;
            if (g_dev[i].dev.init) {
                (void)g_dev[i].dev.init(&g_dev[i].dev);
            }
            g_stats.devices_registered++;
            audit_record(AUDIT_HW_PROBE, 0u, 0u, HAL_AUDIT_DETAIL(HAL_TAG_DEV, dev->type, dev->id));
            return 0;
        }
    }
    return -1;
}

int hal_device_open(u32 device_id, u32 pid, u32 cap_index, u32 *out_handle) {
    if (!out_handle) { return -1; }
    if (!hal_check_cap(pid, cap_index, CAP_RIGHT_READ)) {
        g_stats.denied_ops++;
        audit_record(AUDIT_CAP_DENY, pid, cap_index, HAL_AUDIT_DETAIL(HAL_TAG_DEV, 0x0u, device_id));
        return -1;
    }

    for (u32 i = 0; i < HAL_DEV_MAX; i++) {
        if (g_dev[i].used && g_dev[i].dev.id == device_id) {
            g_dev[i].owner_pid = pid;
            *out_handle = i;
            g_stats.devices_opened++;
            audit_record(AUDIT_HW_PROBE, pid, cap_index, HAL_AUDIT_DETAIL(HAL_TAG_DEV, 0x1u, device_id));
            return 0;
        }
    }

    return -1;
}

int hal_device_read(u32 handle, void *buf, u32 len, u32 pid, u32 cap_index) {
    if (handle >= HAL_DEV_MAX || !buf || len == 0u) { return -1; }
    if (!hal_check_cap(pid, cap_index, CAP_RIGHT_READ)) {
        g_stats.denied_ops++;
        audit_record(AUDIT_CAP_DENY, pid, cap_index, HAL_AUDIT_DETAIL(HAL_TAG_DEV, 0x2u, handle));
        return -1;
    }
    if (!g_dev[handle].used || !g_dev[handle].dev.read) { return -1; }
    return g_dev[handle].dev.read(&g_dev[handle].dev, buf, (size_t)len);
}

int hal_device_write(u32 handle, const void *buf, u32 len, u32 pid, u32 cap_index) {
    if (handle >= HAL_DEV_MAX || !buf || len == 0u) { return -1; }
    if (!hal_check_cap(pid, cap_index, CAP_RIGHT_WRITE)) {
        g_stats.denied_ops++;
        audit_record(AUDIT_CAP_DENY, pid, cap_index, HAL_AUDIT_DETAIL(HAL_TAG_DEV, 0x3u, handle));
        return -1;
    }
    if (!g_dev[handle].used || !g_dev[handle].dev.write) { return -1; }
    return g_dev[handle].dev.write(&g_dev[handle].dev, buf, (size_t)len);
}

int hal_device_ioctl(u32 handle, u32 cmd, void *arg, u32 pid, u32 cap_index) {
    if (handle >= HAL_DEV_MAX) { return -1; }
    if (!hal_check_cap(pid, cap_index, CAP_RIGHT_WRITE)) {
        g_stats.denied_ops++;
        audit_record(AUDIT_CAP_DENY, pid, cap_index, HAL_AUDIT_DETAIL(HAL_TAG_DEV, 0x4u, handle));
        return -1;
    }
    if (!g_dev[handle].used || !g_dev[handle].dev.ioctl) { return -1; }
    return g_dev[handle].dev.ioctl(&g_dev[handle].dev, cmd, arg);
}

int hal_irq_register(u32 irq, hal_irq_handler_t handler, void *ctx, u32 pid, u32 cap_index) {
    if (irq >= HAL_IRQ_MAX || !handler) { return -1; }
    if (!hal_check_cap(pid, cap_index, CAP_RIGHT_WRITE)) {
        g_stats.denied_ops++;
        audit_record(AUDIT_CAP_DENY, pid, cap_index, HAL_AUDIT_DETAIL(HAL_TAG_IRQ, 0x0u, irq));
        return -1;
    }

    g_irq[irq].used = 1u;
    g_irq[irq].handler = handler;
    g_irq[irq].ctx = ctx;
    g_stats.irq_registered++;
    audit_record(AUDIT_HW_PROBE, pid, cap_index, HAL_AUDIT_DETAIL(HAL_TAG_IRQ, 0x1u, irq));
    return 0;
}

void hal_irq_dispatch(u32 irq) {
    if (irq >= HAL_IRQ_MAX) { return; }
    if (g_irq[irq].used && g_irq[irq].handler) {
        (void)g_irq[irq].handler(irq, g_irq[irq].ctx);
        g_stats.irq_dispatched++;
        audit_record(AUDIT_HW_PROBE, 0u, 0u, HAL_AUDIT_DETAIL(HAL_TAG_IRQ, 0x2u, irq));
    }
}

void hal_timer_tick(void) {
    g_ticks++;
    g_stats.timer_ticks++;
    (void)sched_tick();
    audit_record(AUDIT_MEM_PRESS, 0u, 0u, HAL_AUDIT_DETAIL(HAL_TAG_TIM, (g_ticks & 0xFFFu), 0u));
}

u32 hal_system_ticks(void) {
    return g_ticks;
}

int hal_sleep_ms(u32 ms) {
    u32 start = g_ticks;
    u32 spins = 0u;
    g_stats.sleep_calls++;

    while ((g_ticks - start) < ms) {
        spins++;
        if (spins > 1000000u) {
            return -1;
        }
    }
    return 0;
}

int hal_dma_alloc(u32 size, hal_dma_buffer_t *out) {
    if (!out || size == 0u || size > HAL_DMA_POOL_BYTES) { return -1; }

    if (g_dma_next + size > HAL_DMA_POOL_BYTES) {
        return -1;
    }

    out->addr = (u32)(g_dma_pool + g_dma_next);
    out->size = size;
    out->in_use = 1u;
    g_dma_next += size;
    g_stats.dma_allocs++;
    audit_record(AUDIT_HW_PROBE, 0u, 0u, HAL_AUDIT_DETAIL(HAL_TAG_DMA, 0x1u, size & 0xFFFu));
    return 0;
}

int hal_dma_free(u32 addr) {
    if (addr == 0u) { return -1; }
    g_stats.dma_frees++;
    audit_record(AUDIT_HW_PROBE, 0u, 0u, HAL_AUDIT_DETAIL(HAL_TAG_DMA, 0x2u, 0u));
    return 0;
}

void hal_get_stats(hal_stats_t *out) {
    if (!out) { return; }
    *out = g_stats;
}
