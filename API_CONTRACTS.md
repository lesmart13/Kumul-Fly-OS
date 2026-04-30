# Paradise Kumul API Contracts (v1)

## 1) Scope

This document defines implementation-facing contracts for:
- Syscall ABI
- Capability token format and semantics
- IPC message envelope
- Core service endpoint operations

Version: `KUMUL_ABI_VERSION = 0x00010000`

---

## 2) Syscall ABI Contract

## 2.1 Frame Layout

```c
typedef struct {
    u32 abi_version;
    u32 syscall_num;
    u32 arg0;
    u32 arg1;
    u32 arg2;
    u32 caller_pid;
    u32 cap_index;
} syscall_frame_t;
```

Rules:
- `abi_version` must match kernel ABI version.
- `cap_index` must reference a token valid for `caller_pid` and required syscall rights.
- Pointer arguments (`arg1`, `arg2`) must be user-mapped and readable/writable as required.

Return codes:
- `0` success (`KUMUL_OK`)
- `<0` failure (`KUMUL_ERR_*`)

---

## 2.2 Syscall Table (v1)

Memory:
- `SYS_MEM_MAP (0x01)`
- `SYS_MEM_UNMAP (0x02)`
- `SYS_MEM_QUERY (0x03)`

Capabilities:
- `SYS_CAP_MINT (0x10)`
- `SYS_CAP_EXERCISE (0x11)`
- `SYS_CAP_REVOKE (0x12)`
- `SYS_CAP_QUERY (0x13)`

Scheduling:
- `SYS_TASK_SPAWN (0x20)`
- `SYS_TASK_EXIT (0x21)`
- `SYS_TASK_BLOCK (0x22)`
- `SYS_TASK_UNBLOCK (0x23)`

AI:
- `SYS_AI_QUERY (0x30)`

Audit:
- `SYS_AUDIT_DUMP (0x40)`

Update:
- `SYS_UPDATE_SLOT (0x50)`

Compositor:
- `SYS_COMPOSITOR (0x60)`

IPC:
- `SYS_IPC_SEND (0x70)`
- `SYS_IPC_RECV (0x71)`

Hardware:
- `SYS_HW_PROBE (0x80)`

Session continuity:
- `SYS_SESSION_SAVE (0x90)`
- `SYS_SESSION_LOAD (0x91)`

---

## 2.3 Argument Contracts by Syscall

### SYS_CAP_MINT
Inputs:
- `arg0`: `cap_type`
- `arg1`: rights bitmask
- `arg2`: reserved (must be 0)
Output:
- non-negative capability index on success
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_CAP_EXERCISE
Inputs:
- `arg0`: capability index to exercise
- `arg1`: required rights mask
- `arg2`: reserved
Output:
- `KUMUL_OK` or error
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_CAP_REVOKE
Inputs:
- `arg0`: capability index to revoke
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_TASK_SPAWN
Inputs:
- `arg0`: intent class
- `arg1`: cap table base/namespace hint
- `arg2`: memory budget KB
Output:
- PID (>0) or error
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_TASK_EXIT
Inputs:
- none (`caller_pid` target)
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_TASK_BLOCK
Inputs:
- none (`caller_pid` target)
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_TASK_UNBLOCK
Inputs:
- `arg0`: PID to unblock
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_AI_QUERY
Inputs:
- `arg0`: query type
- `arg1`: pointer to `ai_feature_vec_t`
- `arg2`: pointer to `ai_response_t`
Rights required:
- `CAP_RIGHT_EXEC`

### SYS_SESSION_SAVE
Inputs:
- `arg0`: session ID
- `arg1`: app hash
- `arg2`: state hash
Rights required:
- `CAP_RIGHT_WRITE`

### SYS_SESSION_LOAD
Inputs:
- `arg0`: session ID
- `arg1`: output pointer to `session_blob_t`
Rights required:
- `CAP_RIGHT_READ`

### SYS_UPDATE_SLOT (planned service implementation)
Inputs:
- `arg0`: slot index
- `arg1`: update descriptor pointer
- `arg2`: flags
Rights required:
- `CAP_RIGHT_WRITE`

### SYS_COMPOSITOR (planned service implementation)
Inputs:
- `arg0`: operation code
- `arg1`: scene graph pointer
- `arg2`: options
Rights required:
- `CAP_RIGHT_WRITE`

### SYS_AUDIT_DUMP (planned service implementation)
Inputs:
- `arg0`: max entries
- `arg1`: output buffer pointer
- `arg2`: reserved
Rights required:
- `CAP_RIGHT_READ`

---

## 3) Capability Contract

## 3.1 Token Structure

```c
typedef struct {
    u8  type;
    u8  rights;
    u16 uses_left;
    u32 arg0;
    u32 arg1;
    u32 owner_pid;
    u32 expiry_ticks;
    u32 token_id;
} cap_t;
```

Fields:
- `type`: resource class (memory, IO, session, compositor, update, etc.)
- `rights`: bitmask (`READ`, `WRITE`, `EXEC`, `GRANT`, `REVOKE`)
- `uses_left`: bounded usage counter (`0xFFFF` unlimited)
- `arg0/arg1`: resource scope (base/size or typed values)
- `owner_pid`: owner process
- `expiry_ticks`: automatic invalidation deadline
- `token_id`: globally unique audit identity

## 3.2 Invariants

- Token type cannot be `CAP_NULL` when exercised.
- Owner PID must match caller PID, unless kernel caller PID is `0`.
- Requested rights must be subset of token rights.
- Expired tokens are auto-revoked on check.
- Exercise decrements `uses_left` unless unlimited.

---

## 4) IPC Envelope Contract

(For service migration from in-kernel modules to user-space servers.)

```c
#define IPC_MAX_PAYLOAD 1024

typedef struct {
    u32 abi_version;
    u32 endpoint_id;
    u32 op_id;
    u32 caller_pid;
    u32 cap_index;
    u32 nonce;
    u32 flags;
    u32 payload_len;
    u8  payload[IPC_MAX_PAYLOAD];
} ipc_msg_t;
```

Rules:
- Endpoint validates capability and operation rights.
- `nonce` is echoed in response for replay-safe matching.
- `payload_len` must not exceed `IPC_MAX_PAYLOAD`.

Response:

```c
typedef struct {
    u32 nonce;
    s32 status;
    u32 payload_len;
    u8  payload[IPC_MAX_PAYLOAD];
} ipc_resp_t;
```

---

## 5) Service Endpoint Contracts

## 5.1 Session Service Endpoint (`EP_SESSION = 0x2001`)

Ops:
- `SESSION_SAVE = 0x01`
- `SESSION_LOAD = 0x02`
- `SESSION_DELETE = 0x03` (planned)

Payloads:

```c
typedef struct {
    u32 session_id;
    u32 app_hash;
    u32 state_hash;
} session_save_req_t;

typedef struct {
    u32 session_id;
} session_load_req_t;

typedef struct {
    u32 session_id;
    u32 owner_pid;
    u32 app_hash;
    u32 state_hash;
    u32 last_tick;
    u8  valid;
    u8  _pad[3];
} session_blob_t;
```

Rights:
- Save requires `CAP_RIGHT_WRITE` on `CAP_SESSION`
- Load requires `CAP_RIGHT_READ` on `CAP_SESSION`

## 5.2 Update Service Endpoint (`EP_UPDATE = 0x2002`)

Ops:
- `UPDATE_PREPARE = 0x01`
- `UPDATE_SWITCH = 0x02`
- `UPDATE_STATUS = 0x03`

Rights:
- `CAP_UPDATE` with `CAP_RIGHT_WRITE`

## 5.3 Compositor Service Endpoint (`EP_COMP = 0x2003`)

Ops:
- `COMP_SUBMIT_SCENE = 0x01`
- `COMP_QUERY_STATS = 0x02`

Rights:
- Submit requires `CAP_COMPOSITOR` + `CAP_RIGHT_WRITE`

## 5.4 Driver Supervisor Endpoint (`EP_DRIVER = 0x2004`)

Ops:
- `DRV_REGISTER = 0x01`
- `DRV_HEARTBEAT = 0x02`
- `DRV_FAULT_REPORT = 0x03`

Rights:
- `CAP_DEVICE`, `CAP_IRQ`, and `CAP_IO_PORT` based on class and operation

---

## 6) Error Model

Common ABI errors:
- `KUMUL_ERR_ABI (-1)`: version mismatch
- `KUMUL_ERR_NOCAP (-2)`: missing or invalid capability
- `KUMUL_ERR_INVAL (-3)`: malformed args/pointers
- `KUMUL_ERR_NOMEM (-4)`: allocation failure
- `KUMUL_ERR_NOENT (-5)`: object not found

Service-layer extension policy:
- Service-specific errors should remain in negative range and map to common classes for telemetry.

---

## 7) Compatibility and Versioning Rules

- ABI version is strict at syscall entry.
- Backward compatibility path:
  - Keep existing syscall numbers stable.
  - Introduce new behavior via flags or new op IDs.
- Breaking changes require ABI major bump.
- Services can have independent minor versioning under fixed kernel ABI major.

---

## 8) Audit Requirements

Each contract-critical action must record an audit event:
- Capability mint, use, deny, revoke, expire
- Session save/load
- Update switch and boot completion
- Driver bind and fault path
- Security faults (page faults, denied operations)

Audit fields required:
- event code
- pid
- token_id or object ID
- detail word
- hash-chain value
