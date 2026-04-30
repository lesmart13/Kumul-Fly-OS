/*
 * cap.h — Capability token system (Gap: privilege escalation / broken access control)
 *
 * Every kernel resource is accessed only through an explicit, unforgeable
 * capability token.  A process that does not hold a token for a resource
 * cannot access it at all — there is no ambient authority.
 *
 * At this bare-metal stage the "capability table" is a flat kernel-resident
 * array.  Future work: per-process CSpace, IPC transfer.
 */

#ifndef CAP_H
#define CAP_H

#include "types.h"

/* ── Capability types ────────────────────────────────────────────────────── */
#define CAP_NULL         0x00   /* invalid / empty slot                       */
#define CAP_MEM_PHYS     0x01   /* physical memory frame range                */
#define CAP_MEM_VIRT     0x02   /* virtual address range                      */
#define CAP_IO_PORT      0x03   /* x86 I/O port range                         */
#define CAP_IRQ          0x04   /* interrupt line                             */
#define CAP_DEVICE       0x05   /* hardware device (HCD-described)            */
#define CAP_NET          0x06   /* network access                             */
#define CAP_FS           0x07   /* filesystem subtree                         */
#define CAP_SENSOR       0x08   /* sensor (camera, mic, GPS …)               */
#define CAP_DEBUG        0x09   /* debug-attach to another process            */
#define CAP_TELEMETRY    0x0A   /* telemetry emission (user-granted)          */
#define CAP_AI_INFER     0x0B   /* query the kernel AI inference service      */
#define CAP_COMPOSITOR   0x0C   /* submit scene graph to compositor           */
#define CAP_AUDIT_READ   0x0D   /* read the immutable audit log               */
#define CAP_SESSION      0x0E   /* cross-device session object                */
#define CAP_UPDATE       0x0F   /* trigger system update / slot switch        */
#define CAP_DEVLINK      0x10   /* device-to-device session continuity link   */
#define CAP_HYBRID       0x11   /* hybrid cloud/local execution scope grant   */
#define CAP_DEVX         0x12   /* developer ecosystem / package/runtime admin */
#define CAP_UIX          0x13   /* adaptive UI/UX runtime policy and control   */
#define CAP_ASSISTANT    0x14   /* OS assistant intent execution service        */
#define CAP_AI_POLICY    0x15   /* AI privacy/policy control and query surface  */
#define CAP_MM_POLICY    0x16   /* memory management hardening policy control   */
#define CAP_NETSERV      0x17   /* network service flow management              */
#define CAP_AI_LEARN     0x18   /* AI user behavior learning service            */
#define CAP_USERMODE     0x19   /* user-mode process/ELF execution service      */

/* ── Rights flags (bitmask, stored in cap.rights) ───────────────────────── */
#define CAP_RIGHT_READ    (1u << 0)
#define CAP_RIGHT_WRITE   (1u << 1)
#define CAP_RIGHT_EXEC    (1u << 2)
#define CAP_RIGHT_GRANT   (1u << 3)  /* may delegate to another process        */
#define CAP_RIGHT_REVOKE  (1u << 4)  /* may revoke a previously granted cap    */

/* ── Expiry ──────────────────────────────────────────────────────────────── */
#define CAP_EXPIRY_NEVER   0xFFFFFFFF
#define CAP_USES_UNLIMITED 0xFFFF

/* ── Token structure ─────────────────────────────────────────────────────── */
typedef struct {
    u8  type;          /* CAP_* type                                         */
    u8  rights;        /* CAP_RIGHT_* bitmask                               */
    u16 uses_left;     /* remaining uses; CAP_USES_UNLIMITED = infinite      */
    u32 arg0;          /* type-specific: base address, port number, …       */
    u32 arg1;          /* type-specific: end address, length, …             */
    u32 owner_pid;     /* process that holds this token (0 = kernel)        */
    u32 expiry_ticks;  /* tick count at which this token expires             */
    u32 token_id;      /* globally unique token ID (used in audit log)       */
} cap_t;

/* ── Capability table ────────────────────────────────────────────────────── */
#define CAP_TABLE_SIZE 256

/* Initialise the global capability table. */
void cap_init(void);

/*
 * Mint a new capability token.  Returns the index into the global table,
 * or -1 if the table is full.
 */
int cap_mint(u8 type, u8 rights, u16 uses, u32 arg0, u32 arg1,
             u32 owner_pid, u32 expiry_ticks);

/*
 * Check whether slot `index` holds a valid, non-expired token with the
 * requested rights, owned by `pid`.
 * Returns 1 (yes) or 0 (no).
 */
int cap_check(int index, u32 pid, u8 required_rights);

/*
 * Like cap_check, but additionally enforces capability type.
 * Returns 1 on success, 0 on mismatch/invalid.
 */
int cap_check_typed(int index, u32 pid, u8 required_rights, u8 required_type);

/*
 * Exercise a token: decrement `uses_left` and record in audit log.
 * Returns 0 on success, -1 if the check fails.
 */
int cap_exercise(int index, u32 pid, u8 rights);

/*
 * Revoke a token (zero its slot).  Caller must hold a token with
 * CAP_RIGHT_REVOKE over `index`, or be the kernel (pid == 0).
 */
void cap_revoke(int index, u32 pid);

/* Return current tick count (provided by kernel). */
u32 cap_current_tick(void);

/* Check ownership and expiry only, used by trust attestation pre-checks. */
int cap_has_valid_ttl(int index, u32 pid);

#endif /* CAP_H */
