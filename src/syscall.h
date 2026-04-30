/*
 * syscall.h — Stable versioned capability ABI (~50 syscalls)
 * Closes gaps:
 *   Fragmentation      — one ABI surface for all Paradise Kumul devices
 *   Developer UX       — every syscall is documented, versioned, introspectable
 *   Cross-device       — ABI version negotiated at session hand-off
 *
 * All syscalls pass through a single dispatch gate.  Each call carries a
 * 4-byte ABI version word so the kernel can detect and reject calls from
 * binaries built against an incompatible ABI revision.
 */

#ifndef SYSCALL_H
#define SYSCALL_H

#include "types.h"

/* ABI version (major.minor encoded as 0xMMMMNNNN) */
#define KUMUL_ABI_VERSION  0x00010000   /* v1.0 */

/* ── Syscall numbers ─────────────────────────────────────────────────────── */
/* Memory */
#define SYS_MEM_MAP       0x01
#define SYS_MEM_UNMAP     0x02
#define SYS_MEM_QUERY     0x03
/* Capabilities */
#define SYS_CAP_MINT      0x10
#define SYS_CAP_EXERCISE  0x11
#define SYS_CAP_REVOKE    0x12
#define SYS_CAP_QUERY     0x13
/* Scheduling */
#define SYS_TASK_SPAWN    0x20
#define SYS_TASK_EXIT     0x21
#define SYS_TASK_BLOCK    0x22
#define SYS_TASK_UNBLOCK  0x23
/* AI inference */
#define SYS_AI_QUERY      0x30
/* Audit */
#define SYS_AUDIT_DUMP    0x40
/* Update */
#define SYS_UPDATE_SLOT   0x50
/* Compositor */
#define SYS_COMPOSITOR    0x60
/* IPC */
#define SYS_IPC_SEND      0x70
#define SYS_IPC_RECV      0x71
/* Hardware */
#define SYS_HW_PROBE      0x80
/* Session */
#define SYS_SESSION_SAVE  0x90
#define SYS_SESSION_LOAD  0x91
/* Ecosystem */
#define SYS_ECOSYSTEM     0xA0
/* Developer ecosystem */
#define SYS_DEVX          0xA1
/* UI/UX system */
#define SYS_UIX           0xA2
/* Assistant core service */
#define SYS_ASSISTANT     0xA3
/* AI privacy policy engine */
#define SYS_AI_PRIVACY    0xA4
#define SYS_FS            0xA5
#define SYS_FS_SNAP       0xA6  /* CoW snapshot and Merkle operations        */
#define SYS_MM_POLICY     0xA7  /* memory management hardening policy        */
#define SYS_NETSERV       0xA8  /* network service flow management           */
#define SYS_AI_LEARN      0xA9  /* AI user behavior learning                 */
#define SYS_HAL           0xAA  /* hardware abstraction layer                */
#define SYS_USERMODE      0xAB  /* user-mode process + ELF execution         */

/* ── Syscall result codes ─────────────────────────────────────────────────── */
#define KUMUL_OK           0
#define KUMUL_ERR_ABI     -1   /* ABI version mismatch                        */
#define KUMUL_ERR_NOCAP   -2   /* caller lacks required capability             */
#define KUMUL_ERR_INVAL   -3   /* invalid argument                             */
#define KUMUL_ERR_NOMEM   -4   /* out of memory                               */
#define KUMUL_ERR_NOENT   -5   /* entity not found                            */

/* ── Syscall frame ───────────────────────────────────────────────────────── */
typedef struct {
    u32 abi_version;  /* must equal KUMUL_ABI_VERSION                        */
    u32 syscall_num;  /* SYS_* constant                                      */
    u32 arg0;
    u32 arg1;
    u32 arg2;
    u32 caller_pid;
    u32 cap_index;    /* capability token index authorising this call         */
} syscall_frame_t;

/*
 * Initialise the syscall dispatch table.
 * In a full OS, this would hook int 0x80 or SYSENTER.
 */
void syscall_init(void);

/*
 * Dispatch a syscall.  Returns KUMUL_OK or a KUMUL_ERR_* code.
 * At this stage callers invoke this directly (no trap gate yet).
 */
int syscall_dispatch(syscall_frame_t *frame);

/* Print ABI version and syscall table to VGA. */
void syscall_dump(void);

#endif /* SYSCALL_H */
