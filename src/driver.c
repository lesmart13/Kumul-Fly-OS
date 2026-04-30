/*
 * driver.c — Driver isolation manager with lifecycle supervisor FSM
 * Drivers are modeled as user-space capability servers, never ring-0 code.
 */

#include "driver.h"
#include "audit.h"
#include "cap.h"

static driver_server_t servers[DRIVER_MAX_SERVERS];
static u32 server_count = 0;

static driver_supervisor_stats_t drv_stats;

void driver_init(void) {
    for (u32 i = 0; i < DRIVER_MAX_SERVERS; i++) {
        servers[i].pid            = 0;
        servers[i].driver_class   = 0;
        servers[i].state          = DRIVER_STATE_EMPTY;
        servers[i].restart_count  = 0;
        servers[i]._pad           = 0;
        servers[i].heartbeat_count = 0;
        servers[i].last_heartbeat  = 0;
        servers[i].cap_device     = -1;
        servers[i].cap_irq        = -1;
        servers[i].cap_io         = -1;
        servers[i].healthy        = 0;
        servers[i]._pad2[0]       = 0;
        servers[i]._pad2[1]       = 0;
        servers[i]._pad2[2]       = 0;
    }
    server_count = 0;
    drv_stats.registered     = 0;
    drv_stats.activations    = 0;
    drv_stats.faults         = 0;
    drv_stats.restarts       = 0;
    drv_stats.quarantines    = 0;
    drv_stats.heartbeat_ticks = 0;
    drv_stats.active_count    = 0;
    drv_stats.degraded_count  = 0;
    drv_stats.quarantine_count = 0;
}

/*
 * Validate that the caps provided for a driver_class are within policy.
 * In this prototype we apply a minimal check: a cap of -1 is always allowed
 * (not provided); any non-negative cap index is treated as provided and
 * its type is policy-checked against the driver class.
 */
static int driver_verify_caps(u8 driver_class, int cap_device, int cap_irq, int cap_io) {
    (void)driver_class;
    (void)cap_irq;
    (void)cap_io;
    /*
     * Lightweight policy gate: if a device cap is provided (>=0) check that
     * it is a valid token owned by the kernel process (pid 0).
     * In a full implementation this would enforce class-specific cap types.
     */
    if (cap_device >= 0 && !cap_check(cap_device, 0, CAP_RIGHT_READ)) {
        return -1;
    }
    return 0;
}

static void driver_recount(void) {
    u32 active = 0, degraded = 0, quar = 0;
    for (u32 i = 0; i < server_count; i++) {
        if (servers[i].state == DRIVER_STATE_ACTIVE)      active++;
        if (servers[i].state == DRIVER_STATE_DEGRADED)   degraded++;
        if (servers[i].state == DRIVER_STATE_QUARANTINED) quar++;
    }
    drv_stats.active_count    = active;
    drv_stats.degraded_count  = degraded;
    drv_stats.quarantine_count = quar;
}

int driver_register_server(u8 driver_class, u32 pid,
                           int cap_device, int cap_irq, int cap_io)
{
    driver_server_t *s;

    if (server_count >= DRIVER_MAX_SERVERS) {
        return -1;
    }

    s = &servers[server_count++];
    s->pid           = pid;
    s->driver_class  = driver_class;
    s->state         = DRIVER_STATE_DETECTED;
    s->restart_count = 0;
    s->_pad          = 0;
    s->heartbeat_count = 0;
    s->last_heartbeat  = 0;
    s->cap_device    = cap_device;
    s->cap_irq       = cap_irq;
    s->cap_io        = cap_io;
    s->healthy       = 0;
    s->_pad2[0]      = 0;
    s->_pad2[1]      = 0;
    s->_pad2[2]      = 0;

    drv_stats.registered++;

    audit_record(AUDIT_HW_PROBE, pid,
                 (cap_device >= 0) ? (u32)cap_device : 0xFFFFFFFFu,
                 (u32)driver_class);

    /* DETECTED → VERIFIED: apply cap class policy */
    if (driver_verify_caps(driver_class, cap_device, cap_irq, cap_io) != 0) {
        audit_record(AUDIT_CAP_DENY, pid, 0, (u32)driver_class);
        /* Stay DETECTED; caller can retry with correct caps */
        return -1;
    }
    s->state = DRIVER_STATE_VERIFIED;

    /* VERIFIED → BOUND: caps considered bound for ring-3 dispatch */
    s->state = DRIVER_STATE_BOUND;

    /* BOUND → ACTIVE */
    s->state   = DRIVER_STATE_ACTIVE;
    s->healthy = 1;
    drv_stats.activations++;
    driver_recount();

    audit_record(AUDIT_HW_PROBE, pid, 0, 0x41435456u); /* ACTV */
    return 0;
}

void driver_mark_fault(u32 pid) {
    for (u32 i = 0; i < server_count; i++) {
        if (servers[i].pid == pid) {
            if (servers[i].state == DRIVER_STATE_ACTIVE ||
                servers[i].state == DRIVER_STATE_DEGRADED) {
                servers[i].state   = DRIVER_STATE_DEGRADED;
                servers[i].healthy = 0;
                drv_stats.faults++;
                driver_recount();
                audit_record(AUDIT_MEM_FAULT, pid, 0, 0x44525652u); /* DRVR */
            }
            return;
        }
    }
}

int driver_restart_server(u32 pid) {
    for (u32 i = 0; i < server_count; i++) {
        if (servers[i].pid == pid) {
            if (servers[i].state == DRIVER_STATE_QUARANTINED) {
                return -1;
            }
            if (servers[i].state != DRIVER_STATE_DEGRADED &&
                servers[i].state != DRIVER_STATE_RESTARTING) {
                return -1;
            }

            servers[i].state = DRIVER_STATE_RESTARTING;
            audit_record(AUDIT_HEAL, pid, 0, 0x44525354u); /* DRST */

            servers[i].restart_count++;
            if (servers[i].restart_count > DRIVER_MAX_RESTARTS) {
                /* Exceeded restart limit → QUARANTINED */
                servers[i].state   = DRIVER_STATE_QUARANTINED;
                servers[i].healthy = 0;
                drv_stats.quarantines++;
                driver_recount();
                audit_record(AUDIT_HEAL, pid, 0, 0x44515152u); /* DQQR */
                return -1;
            }

            /* RESTARTING → ACTIVE */
            servers[i].state   = DRIVER_STATE_ACTIVE;
            servers[i].healthy = 1;
            drv_stats.restarts++;
            driver_recount();
            audit_record(AUDIT_HEAL, pid, 0, 0x44524A4Eu); /* DRJN */
            return 0;
        }
    }
    return -1;
}

void driver_tick_heartbeat(void) {
    drv_stats.heartbeat_ticks++;
    for (u32 i = 0; i < server_count; i++) {
        if (servers[i].state == DRIVER_STATE_ACTIVE) {
            servers[i].heartbeat_count++;
            servers[i].last_heartbeat = drv_stats.heartbeat_ticks;
        }
    }
}

int driver_quarantine(u32 pid) {
    for (u32 i = 0; i < server_count; i++) {
        if (servers[i].pid == pid) {
            if (servers[i].state == DRIVER_STATE_QUARANTINED) {
                return 0;
            }
            servers[i].state   = DRIVER_STATE_QUARANTINED;
            servers[i].healthy = 0;
            drv_stats.quarantines++;
            driver_recount();
            audit_record(AUDIT_HEAL, pid, 0, 0x44515152u); /* DQQR */
            return 0;
        }
    }
    return -1;
}

u32 driver_unhealthy_count(void) {
    u32 count = 0;
    for (u32 i = 0; i < server_count; i++) {
        if (servers[i].state != DRIVER_STATE_ACTIVE &&
            servers[i].state != DRIVER_STATE_EMPTY) {
            count++;
        }
    }
    return count;
}

void driver_get_supervisor_stats(driver_supervisor_stats_t *out) {
    if (!out) {
        return;
    }
    driver_recount();
    *out = drv_stats;
}

driver_server_t *driver_debug_get_server(u32 index) {
    return (index < server_count) ? &servers[index] : (driver_server_t *)0;
}

#define DRV_VGA ((volatile unsigned short *)0xB8000)
#define DRV_W 80
#define DRV_ROWS 25
#define DRV_COLOR 0x0A

static int drow = 0;
static int dcol = 0;

void driver_set_cursor(int row, int col) {
    drow = row;
    dcol = col;
}

static void dput(char c) {
    if (c == '\n') {
        dcol = 0;
        drow++;
    } else {
        DRV_VGA[drow * DRV_W + dcol] = (unsigned short)((DRV_COLOR << 8) | (unsigned char)c);
        dcol++;
        if (dcol >= DRV_W) {
            dcol = 0;
            drow++;
        }
    }
    if (drow >= DRV_ROWS) {
        drow = 0;
    }
}

static void dstr(const char *s) {
    for (; *s; s++) {
        dput(*s);
    }
}

static void dhex(u32 v) {
    const char *d = "0123456789ABCDEF";
    dput('0');
    dput('x');
    for (int sh = 28; sh >= 0; sh -= 4) {
        dput(d[(v >> sh) & 0xF]);
    }
}

void driver_dump(void) {
    dstr("=== DRIVER SERVER TABLE ===\n");
    for (u32 i = 0; i < server_count; i++) {
        dstr("  PID=");
        dhex(servers[i].pid);
        dstr(" CLS=");
        dhex(servers[i].driver_class);
        dstr(" STATE=");
        dhex(servers[i].state);
        dstr(" RST=");
        dhex(servers[i].restart_count);
        dstr(" BEAT=");
        dhex(servers[i].heartbeat_count);
        dstr("\n");
    }
    if (server_count == 0) {
        dstr("  (none)\n");
    }
}
