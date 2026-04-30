# Paradise Kumul OS Architecture Blueprint

## 1) Kernel Type

Paradise Kumul uses a Capability-Centric Hybrid Microkernel design.

- Microkernel trust base:
  - Scheduling
  - IPC primitives
  - Capability validation and revocation
  - Virtual memory map and fault handling
  - Interrupt dispatch and timer core
- Hybrid acceleration path:
  - Select performance-critical paths can run in tightly audited privileged modules when IPC overhead is provably harmful.
- Capability-first security:
  - Every operation carries explicit authorization token context.
  - No ambient global authority.

Why this model:
- Monolithic kernels are fast but large and risky at the privilege boundary.
- Pure microkernels isolate well but can lose throughput in IPC-heavy workloads.
- Hybrid microkernel with hard capability gates keeps isolation while allowing bounded fast paths.

---

## 2) System Layers

### A. Hardware Abstraction Layer (HAL)

Responsibilities:
- CPU mode and feature control
- Interrupt controller and timer abstraction
- MMIO, PIO, DMA mapping adapters
- Power and clock-state abstraction

Design properties:
- Per-architecture backend, single shared interface contract.
- Capability-gated calls only.
- Hardware faults normalized into typed kernel error events.

Current status in prototype:
- Basic x86 low-level operations are embedded in kernel and module code.
- Next step is extracting architecture-specific operations into hal_x86 module boundaries.

### B. Kernel Core

Responsibilities:
- Capability table and checks
- IPC transport and endpoint routing
- Process/thread lifecycle primitives
- Scheduler and timing
- Virtual memory mapping and fault handling

Design properties:
- Mechanism-only bias where possible.
- Security and determinism before policy complexity.

Current status in prototype:
- Capability, VMM, scheduler, syscall, and audit paths are already active.

### C. System Services Layer (mostly user-space servers)

Services:
- Device manager
- Filesystem service
- Network service
- Session continuity service
- Update manager
- Observability and audit service

Design properties:
- Service isolation via process boundaries.
- Typed IPC contracts with capability checks.
- Restartable services without kernel restart.

Current status in prototype:
- Service logic exists as kernel modules/stubs.
- Migration path is to move them to user-space capability servers while preserving API contracts.

### D. Application Layer

Responsibilities:
- Human-facing apps and background workloads
- Stable API usage through syscalls and service IPC
- Session persistence and portability

Design properties:
- Per-app capability space
- Least-privilege startup manifest
- Revocable runtime grants

---

## 3) Filesystem Design

Paradise Kumul FS model: Log-Structured CoW Object Filesystem with verified metadata.

### Security
- Merkle integrity over metadata and data objects
- Signed snapshot roots
- Per-file encryption keys wrapped by user or device keys
- Immutable metadata audit stream

### Performance
- Append-oriented write path for SSD-friendly behavior
- Copy-on-write snapshots and instant clones
- Adaptive read cache with heat scoring
- Background compaction and extent coalescing

### Distributed-readiness
- Content-addressed chunking
- Snapshot send/receive replication stream
- Conflict-safe metadata journal model
- Policy-based replication and offline-first sync

On-disk object groups:
- Superblock and root descriptor
- Object index tree
- Extent map log
- Snapshot graph
- Audit chain segment

---

## 4) Memory Management System

### Address-space model
- Kernel, system-service, and app spaces are distinct.
- Guard pages and null-page guard enforced.
- W^X policy always-on for mapped pages.

### Physical memory strategy
- Frame allocator with future NUMA awareness.
- Support for mixed page sizes and large-page promotion.

### Protection and capabilities
- map and unmap require capability checks.
- Device DMA windows controlled via IOMMU policy capabilities.

### Pressure protocol
- Multi-level pressure states:
  - LOW
  - HIGH
  - CRITICAL
- Cooperative reclaim before hard eviction.
- Target-specific reclaim contracts for services.

### Telemetry-guided optimization
- Working-set and fault-rate feedback into scheduler and prefetch policies.

---

## 5) Process Scheduler (AI-optimized)

Scheduler model: Deterministic class scheduler with bounded AI guidance.

### Deterministic baseline
Classes:
- REALTIME
- INTERACTIVE
- SYSTEM
- BATCH
- IDLE

Baseline guarantees:
- Realtime admission limits
- Starvation prevention for lower classes
- Latency budget tracking for interactive tasks

### AI guidance plane
Inputs:
- Run queue depth
- Cache-miss signal
- I/O wait ratio
- Memory pressure
- Thermal budget

Outputs:
- Quantum tuning
- CPU affinity hints
- Frequency targets
- Prefetch advisories

Safety envelope:
- AI cannot violate hard realtime constraints.
- AI cannot grant privilege or bypass capability checks.
- Deterministic fallback if model confidence is low.

---

## 6) Driver Model (Plug-and-Play + Sandboxed)

Driver architecture: Capability Driver Servers in user space.

### Plug-and-play flow
1. Device discovery from bus scan
2. Hardware Capability Description (HCD) parse
3. Driver package signature and ABI check
4. Capability minting for allowed resource windows
5. Driver server launch and bind

### Sandboxing
- Each driver server runs isolated from kernel and other drivers.
- Capabilities bound to minimal MMIO, IRQ, DMA scopes.
- Faulted driver can be terminated and restarted.

### High-performance mode
- Shared ring buffers for NIC/storage paths
- Zero-copy packet/block transfer where policy allows
- IOMMU enforced DMA isolation

### Lifecycle states
- DETECTED
- VERIFIED
- BOUND
- ACTIVE
- DEGRADED
- RESTARTING
- QUARANTINED

---

## 7) IPC and Capability Contracts

IPC model:
- Message-based endpoints with optional shared-memory data windows.
- Capability token attached to each request context.

Core contract fields:
- caller_pid
- endpoint_id
- operation_id
- capability_id
- nonce and replay token
- payload length and pointer/handle

Capability semantics:
- Type
- Rights bitmask
- Resource scope
- Use count or unlimited
- Expiry tick
- Revocation lineage

Revocation model:
- Direct revoke
- Cascading revoke for delegated children
- Audit event for all revocation actions

---

## 8) Security and Audit Model

Security invariants:
- No operation without explicit capability
- No writable-executable mappings
- No direct framebuffer or device writes for apps
- No driver ring-0 execution by default

Audit chain:
- Immutable append ring
- Hash-linked entry sequence
- Event classes for capability, memory, scheduling, update, compositor, driver, session

Attestation-ready path:
- Boot measurement log roots
- Snapshot integrity verification points
- Remote-reporting optional and user-controlled

---

## 9) Boot and Update Architecture

Boot stages:
1. Firmware and bootloader
2. Kernel load and capability core bring-up
3. Early memory and interrupt initialization
4. System service supervisor start
5. Driver discovery and service bind
6. User session and app launch

Update model:
- A/B slot images
- Signed artifact validation
- Health-gated promotion
- Automatic rollback on failed boot threshold

---

## 10) Implementation Roadmap from Current Prototype

### Phase 1: Kernel boundary hardening
- Extract HAL interfaces from architecture-specific code.
- Introduce explicit kernel IPC endpoint table.
- Move syscall dispatch to endpoint-driven service calls.

### Phase 2: Service separation
- Migrate filesystem, driver manager, update manager to user-space services.
- Preserve current APIs to reduce integration risk.

### Phase 3: Driver server runtime
- Implement driver supervisor and crash restart.
- Enforce capability-scoped MMIO and IRQ channels.

### Phase 4: Filesystem v1
- Implement CoW metadata, snapshot roots, and integrity chain.
- Add encrypted file objects and key hierarchy.

### Phase 5: Distributed sync and continuity
- Snapshot replication protocol
- Session object handoff with cryptographic identity binding

### Phase 6: AI scheduling v2
- Replace heuristic table with bounded model runtime.
- Add confidence-gated policy fallback.

---

## 11) Success Criteria

- Security:
  - Zero ambient authority paths
  - Driver crash does not panic kernel
- Reliability:
  - Service crash recovery under supervisor policy
  - Deterministic rollback after bad update
- Performance:
  - Interactive latency target met under mixed load
  - Throughput parity maintained in accelerated paths
- Operability:
  - Boot smoke test green
  - Self-test and audit markers present in serial diagnostics
