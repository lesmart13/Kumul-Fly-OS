/*
 * audit.h — Immutable kernel audit log
 * Closes gap: Privacy / data ownership — every capability use is recorded
 *             in a tamper-evident, hash-chained log readable by the user.
 */

#ifndef AUDIT_H
#define AUDIT_H

#include "types.h"

/* ── Event codes ─────────────────────────────────────────────────────────── */
#define AUDIT_CAP_MINT    0x01   /* capability token created                  */
#define AUDIT_CAP_USE     0x02   /* capability exercised                      */
#define AUDIT_CAP_DENY    0x03   /* access denied (no/wrong capability)       */
#define AUDIT_CAP_REVOKE  0x04   /* capability explicitly revoked             */
#define AUDIT_CAP_EXPIRE  0x05   /* capability auto-revoked on expiry         */
#define AUDIT_MEM_FAULT   0x06   /* page fault / protection violation         */
#define AUDIT_SCHED_SPAWN 0x07   /* new task spawned                          */
#define AUDIT_SCHED_EXIT  0x08   /* task exited                               */
#define AUDIT_MEM_PRESS   0x09   /* memory pressure event                     */
#define AUDIT_AI_QUERY    0x0A   /* AI inference service queried              */
#define AUDIT_UPDATE_SLOT 0x0B   /* A/B slot switch requested                 */
#define AUDIT_HW_PROBE    0x0C   /* hardware device probed / bound            */
#define AUDIT_COMPOSITOR  0x0D   /* scene-graph submission                    */
#define AUDIT_SESSION     0x0E   /* session save/load operation               */
#define AUDIT_IPC         0x0F   /* IPC request path result                   */
#define AUDIT_AI_SECURITY 0x10   /* AI anomaly tiering decision               */
#define AUDIT_TRUST       0x11   /* zero-trust attestation decision           */
#define AUDIT_HEAL        0x12   /* integrity/heal orchestration event        */
#define AUDIT_IMMUT       0x13   /* immutable-core guard / slot verify event  */
#define AUDIT_DRIVER      0x14   /* driver supervisor lifecycle transition     */
#define AUDIT_PLATFORM    0x15   /* platform class registration                */
#define AUDIT_APPRT       0x16   /* unified app runtime lifecycle event        */
#define AUDIT_DEVLINK     0x17   /* device-to-device continuity link event     */
#define AUDIT_HYBRID      0x18   /* hybrid cloud/local placement decision      */
#define AUDIT_PERF        0x19   /* performance manager tuning/metrics event   */
#define AUDIT_DEVX        0x1A   /* developer ecosystem runtime operation      */
#define AUDIT_UIX         0x1B   /* adaptive UI/UX runtime operation           */
#define AUDIT_ASSISTANT   0x1C   /* assistant policy decision and execution     */
#define AUDIT_AI_PRIV     0x1D   /* AI privacy policy enforcement decision      */
#define AUDIT_FS          0x1E   /* filesystem object / journal operation      */
#define AUDIT_FS_SNAP     0x1F   /* CoW snapshot / Merkle integrity event    */
#define AUDIT_MM_POLICY   0x20   /* memory management policy enforcement     */
#define AUDIT_NETSERV     0x21   /* network service flow operation           */
#define AUDIT_AI_LEARN    0x22   /* AI user behavior learning event          */
#define AUDIT_HAL         0x23   /* HAL device/IRQ/timer/DMA operation       */
#define AUDIT_USERMODE    0x24   /* user-mode exec/exit/ELF validation       */
/* ── Log entry ───────────────────────────────────────────────────────────── */
typedef struct {
    u32 tick;        /* kernel tick at time of event                          */
    u8  event;       /* AUDIT_* event code                                    */
    u8  _pad[3];
    u32 pid;         /* process that triggered the event                      */
    u32 token_id;    /* capability token involved (0 if N/A)                  */
    u32 detail;      /* event-specific detail word                            */
    u32 chain_hash;  /* simple running XOR hash over previous entry           */
} audit_entry_t;

#define AUDIT_LOG_CAPACITY 512

void audit_init(void);

/*
 * Record one event.  This is the single write point; the ring-buffer
 * advances monotonically.  Once full, oldest entries are overwritten but
 * the chain_hash allows detection of tampering within the retained window.
 */
void audit_record(u8 event, u32 pid, u32 token_id, u32 detail);

/*
 * Print the last `count` audit entries to the VGA console.
 * Requires CAP_AUDIT_READ — caller must verify before calling.
 */
void audit_dump(u32 count);

/* Expose current log cursor (for cap module to read tick). */
u32 audit_tick(void);

/* Total number of audit events recorded since boot. */
u32 audit_total_events(void);

/* Copy the most recent audit entry; returns 0 on success, -1 if empty. */
int audit_peek_last(audit_entry_t *out);

#endif /* AUDIT_H */
