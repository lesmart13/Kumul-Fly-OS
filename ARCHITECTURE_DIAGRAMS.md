# Paradise Kumul Architecture Diagrams

## 1) Layered Architecture

```mermaid
flowchart TB
    HW[Hardware Devices and CPU] --> HAL[Hardware Abstraction Layer]
    HAL --> KC[Kernel Core]
    KC --> SS[System Services Layer]
    SS --> APP[Application Layer]

    subgraph KCX[Kernel Core Subsystems]
      CAP[Capability Engine]
      IPC[IPC Transport]
      SCHED[Scheduler]
      VMM[Virtual Memory]
      INT[Interrupt and Timer]
      AUD[Audit Chain]
    end

    KC --> KCX

    subgraph SSX[System Services]
      FS[Filesystem Service]
      NET[Network Service]
      DRV[Driver Supervisor]
      UPD[Update Service]
      SES[Session Service]
      COMP[Compositor Service]
    end

    SS --> SSX
```

## 2) Boot Flow

```mermaid
sequenceDiagram
    participant FW as Firmware
    participant GRUB as GRUB
    participant K as Kernel Core
    participant SV as Service Supervisor
    participant DR as Driver Supervisor
    participant APP as User Session

    FW->>GRUB: Load boot media
    GRUB->>K: multiboot kernel load
    K->>K: init memory, idt, caps, audit
    K->>SV: start system service manager
    SV->>DR: launch driver supervisor
    DR->>DR: discover and bind drivers via HCD
    SV->>APP: start session and app runtime
```

## 3) Capability-Gated Syscall Path

```mermaid
sequenceDiagram
    participant P as Process
    participant SC as Syscall Gate
    participant CAP as Capability Engine
    participant SVC as Service or Kernel Op
    participant AUD as Audit

    P->>SC: syscall(frame)
    SC->>SC: verify ABI version
    SC->>CAP: cap_check(cap_index, pid, rights)
    alt capability valid
        SC->>SVC: execute operation
        SVC-->>SC: result
        SC->>AUD: record operation event
        SC-->>P: status/result
    else capability denied
        SC->>AUD: record deny event
        SC-->>P: KUMUL_ERR_NOCAP
    end
```

## 4) Driver Plug-and-Play with Sandboxing

```mermaid
flowchart LR
    BUS[Bus Discovery] --> HCD[HCD Manifest Parser]
    HCD --> VERIFY[Signature and ABI Verify]
    VERIFY --> MINT[Mint Scoped Capabilities]
    MINT --> SPAWN[Spawn Driver Server Process]
    SPAWN --> ACTIVE[Driver Active]
    ACTIVE --> HEALTH{Health OK?}
    HEALTH -- Yes --> ACTIVE
    HEALTH -- No --> QUAR[Quarantine Driver]
    QUAR --> RESTART[Restart Isolated Driver]
    RESTART --> ACTIVE
```

## 5) Session Continuity Handoff

```mermaid
sequenceDiagram
    participant A as Device A App
    participant SA as Session Service A
    participant REPL as Snapshot and Sync
    participant SB as Session Service B
    participant B as Device B App

    A->>SA: save(session_id, app_hash, state_hash)
    SA->>REPL: replicate signed session object
    REPL->>SB: deliver verified session object
    B->>SB: load(session_id)
    SB-->>B: restored session blob
```

## 6) A/B Update and Rollback

```mermaid
stateDiagram-v2
    [*] --> SlotA_Active
    SlotA_Active --> SlotB_Pending: update_request_switch
    SlotB_Pending --> SlotB_Active: boot_complete(ok)
    SlotB_Pending --> SlotA_Active: boot_complete(fail) and attempts exceeded
    SlotB_Active --> SlotA_Pending: next update
```
