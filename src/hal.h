/*
 * hal.h — M21 Hardware Abstraction Layer
 */

#ifndef HAL_H
#define HAL_H

#include <stddef.h>
#include "types.h"

typedef struct device {
    u32 type;
    u32 id;
    void *driver_data;
    int (*init)(struct device *);
    int (*read)(struct device *, void *, size_t);
    int (*write)(struct device *, const void *, size_t);
    int (*ioctl)(struct device *, u32, void *);
} device_t;

typedef int (*hal_irq_handler_t)(u32 irq, void *ctx);

typedef struct {
    u32 addr;
    u32 size;
    u32 in_use;
} hal_dma_buffer_t;

typedef struct {
    u32 devices_registered;
    u32 devices_opened;
    u32 denied_ops;
    u32 irq_registered;
    u32 irq_dispatched;
    u32 timer_ticks;
    u32 sleep_calls;
    u32 dma_allocs;
    u32 dma_frees;
} hal_stats_t;

#define HAL_DEV_MAX           16u
#define HAL_IRQ_MAX           16u
#define HAL_DMA_POOL_BYTES  4096u

#define HAL_OP_DEV_OPEN      0x01u
#define HAL_OP_DEV_READ      0x02u
#define HAL_OP_DEV_WRITE     0x03u
#define HAL_OP_DEV_IOCTL     0x04u
#define HAL_OP_IRQ_REGISTER  0x05u
#define HAL_OP_TIMER_TICK    0x06u
#define HAL_OP_SLEEP_MS      0x07u
#define HAL_OP_DMA_ALLOC     0x08u
#define HAL_OP_DMA_FREE      0x09u
#define HAL_OP_STATS         0x0Au

void hal_init(void);
int hal_register_device(device_t *dev);
int hal_device_open(u32 device_id, u32 pid, u32 cap_index, u32 *out_handle);
int hal_device_read(u32 handle, void *buf, u32 len, u32 pid, u32 cap_index);
int hal_device_write(u32 handle, const void *buf, u32 len, u32 pid, u32 cap_index);
int hal_device_ioctl(u32 handle, u32 cmd, void *arg, u32 pid, u32 cap_index);
int hal_irq_register(u32 irq, hal_irq_handler_t handler, void *ctx, u32 pid, u32 cap_index);
void hal_irq_dispatch(u32 irq);
void hal_timer_tick(void);
u32 hal_system_ticks(void);
int hal_sleep_ms(u32 ms);
int hal_dma_alloc(u32 size, hal_dma_buffer_t *out);
int hal_dma_free(u32 addr);
void hal_get_stats(hal_stats_t *out);

#endif /* HAL_H */
