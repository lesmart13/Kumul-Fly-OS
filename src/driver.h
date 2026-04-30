/*
 * driver.h — Driver isolation manager (ring-3 server model)
 * Closes gap: monolithic ring-0 driver attack surface.
 */
#ifndef DRIVER_H
#define DRIVER_H

#include "types.h"

#define DRIVER_MAX_SERVERS 16

/* ── Driver class codes ──────────────────────────────────────────────────── */
#define DRIVER_CLASS_NET      0x01
#define DRIVER_CLASS_STORAGE  0x02
#define DRIVER_CLASS_INPUT    0x03
#define DRIVER_CLASS_AUDIO    0x04
#define DRIVER_CLASS_GPU      0x05
#define DRIVER_CLASS_SENSOR   0x06

/* ── Lifecycle states ────────────────────────────────────────────────────── */
#define DRIVER_STATE_EMPTY       0x00   /* slot unused                        */
#define DRIVER_STATE_DETECTED    0x01   /* PID registered, caps not yet bound */
#define DRIVER_STATE_VERIFIED    0x02   /* caps validated by class policy     */
#define DRIVER_STATE_BOUND       0x03   /* caps bound; ready to activate      */
#define DRIVER_STATE_ACTIVE      0x04   /* running and healthy                */
#define DRIVER_STATE_DEGRADED    0x05   /* fault signalled; still running     */
#define DRIVER_STATE_RESTARTING  0x06   /* restart in progress                */
#define DRIVER_STATE_QUARANTINED 0x07   /* restart limit exhausted; isolated  */

#define DRIVER_MAX_RESTARTS 3

/* ── Capability class policy ─────────────────────────────────────────────── */
/* Each class declares which cap types the driver is permitted to hold.       */
#define DRIVER_CAP_POLICY_NET     0x01   /* CAP_NET required                  */
#define DRIVER_CAP_POLICY_STORAGE 0x02   /* CAP_FS required                   */
#define DRIVER_CAP_POLICY_INPUT   0x03   /* CAP_IO_PORT required              */
#define DRIVER_CAP_POLICY_AUDIO   0x04   /* CAP_IO_PORT required              */
#define DRIVER_CAP_POLICY_GPU     0x05   /* CAP_MEM_PHYS required             */
#define DRIVER_CAP_POLICY_SENSOR  0x06   /* CAP_SENSOR required               */

/* ── Supervisor stats ────────────────────────────────────────────────────── */
typedef struct {
    u32 registered;        /* total servers ever registered                   */
    u32 activations;       /* transitions into ACTIVE                         */
    u32 faults;            /* total fault events                              */
    u32 restarts;          /* successful restart attempts                     */
    u32 quarantines;       /* servers moved to QUARANTINED                    */
    u32 heartbeat_ticks;   /* total heartbeat tick advances                   */
    u32 active_count;      /* currently ACTIVE servers                        */
    u32 degraded_count;    /* currently DEGRADED servers                      */
    u32 quarantine_count;  /* currently QUARANTINED servers                   */
} driver_supervisor_stats_t;

/* ── Driver server record ────────────────────────────────────────────────── */
typedef struct {
    u32 pid;
    u8  driver_class;
    u8  state;             /* DRIVER_STATE_*                                  */
    u8  restart_count;
    u8  _pad;
    u32 heartbeat_count;   /* incremented on each heartbeat tick              */
    u32 last_heartbeat;    /* kernel tick of most recent heartbeat            */
    int cap_device;
    int cap_irq;
    int cap_io;
    /* Legacy field kept for heal-module compat */
    u8  healthy;           /* 1 = ACTIVE, 0 = anything else                   */
    u8  _pad2[3];
} driver_server_t;

void driver_init(void);

/* Register and fully activate a driver server through the FSM. */
int driver_register_server(u8 driver_class, u32 pid,
                           int cap_device, int cap_irq, int cap_io);

/* Signal a fault; transitions ACTIVE→DEGRADED and schedules a restart. */
void driver_mark_fault(u32 pid);

/*
 * Attempt a restart of the server for `pid`.
 * Returns 0 on success (→ACTIVE), -1 if quarantined or not found.
 */
int driver_restart_server(u32 pid);

/* Advance the heartbeat tick for all ACTIVE servers. */
void driver_tick_heartbeat(void);

/* Quarantine a server explicitly (e.g. after external policy decision). */
int driver_quarantine(u32 pid);

/* True if the server slot is healthy (state == ACTIVE). */
u32 driver_unhealthy_count(void);

/* Fill supervisor aggregate statistics. */
void driver_get_supervisor_stats(driver_supervisor_stats_t *out);

/* Debug accessor for the heal module. */
driver_server_t *driver_debug_get_server(u32 index);

/* Print driver server table to VGA. */
void driver_dump(void);

#endif /* DRIVER_H */
