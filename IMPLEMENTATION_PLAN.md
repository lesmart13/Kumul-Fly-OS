# Paradise Kumul Implementation Plan

This plan converts architecture into executable milestones with file-level ownership and acceptance criteria.

## 1) Current Baseline

Current project already has:
- Bootable multiboot kernel
- Capability module
- Audit module
- VMM and scheduler stubs
- Session continuity stubs
- Driver/HCD/update/compositor scaffolding
- Serial logging and smoke tests

Reference docs:
- [Architecture Blueprint](ARCHITECTURE.md)
- [API Contracts](API_CONTRACTS.md)
- [Architecture Diagrams](ARCHITECTURE_DIAGRAMS.md)
- [AI System Design](AI_SYSTEM_DESIGN.md)

Progress status snapshot:
- M1: completed (syscall hardening, typed capability checks, negative-path self-tests)
- M2: completed and expanded (IPC skeleton, endpoint registry, replay protection, policy enforcement, structured audit detail, telemetry)
- M7: completed (bounded AI telemetry bus, source counters, smoke gating)
- M8: completed through M8.7 (policy-aware anomaly scoring, selective containment, policy-conditioned cooldown, adaptive windows, adaptive caps)
- M11: completed first runtime slice (attestation + TTL + stateflow + constrained/quarantine enforcement + smoke gates)
- M12: completed first runtime slice (endpoint sandbox allowlist enforcement + telemetry + smoke gate)
- M3: completed first runtime slice (lifecycle FSM: DETECTED→VERIFIED→BOUND→ACTIVE→DEGRADED→RESTARTING→QUARANTINED, heartbeat counters, restart limits with quarantine cutover, supervisor stats, audit events, smoke gate)
- M5: completed cross-platform/device runtime slice (platform registry, unified app runtime lifecycle, shared session continuity link manager, cloud+local hybrid placement, telemetry, smoke gates)
- M6: completed first performance/runtime optimization slice (boot and memory efficiency metrics, CPU/GPU scheduling efficiency telemetry, AI adaptive tuning, battery saver evaluation, smoke gates)
- Phase 7: completed first developer-ecosystem slice (native SDK registration, universal app framework lifecycle, built-in package operations, API-first syscall+IPC surfaces, Linux/Windows compatibility shim telemetry, smoke gates)
- Phase 8: completed first UI/UX slice (adaptive interface profiling, gesture/voice/command control plane, customizable layout policy engine with rollback, accessibility-first telemetry and probes, syscall+IPC surfaces, smoke gates)
- Phase 9: completed first update/maintenance slice (live background patch apply without restart, modular component updates, module rollback controls, AI patch gate before deployment, syscall+IPC surfaces, smoke gates)
- M4: pending
- M9: completed first runtime slice (assistant syscall+IPC service, intent policy mediation with dry-run and explainability metadata, assistant telemetry, smoke gates)
- M10: completed first runtime slice (AI privacy policy engine, domain opt-out and raw-data blocking gates, assistant/infer/telemetry privacy enforcement, smoke gates)
- M13: completed first protected-metadata slice (keyring rotation, encrypted session/update metadata, tamper and rollback checks, smoke gate)
- M14: completed first self-heal slice (integrity scan, bounded repair orchestration, heal telemetry, smoke gate)
- M15: expanded immutable-core slice (runtime guard, base-manifest verification, verified slot activation, rollback telemetry, IPC plus syscall runtime status query, smoke gate)

---

## 2) Milestone Structure

Delivery model:
- M1: Kernel boundary hardening
- M2: IPC foundation and service split contracts
- M3: Driver supervisor runtime
- M4: Filesystem v1 skeleton
- M5: Continuity and update hardening
- M6: AI scheduler evolution
- M7: AI telemetry bus integration
- M8: Kernel anomaly detection and response tiers
- M9: OS-level assistant core service
- M10: Privacy-preserving AI policy engine
- M11: Zero-trust identity and attestation fabric
- M12: Strict app sandbox policy engine
- M13: Encrypted memory and storage key hierarchy
- M14: Self-healing integrity and repair orchestrator
- M15: Immutable core runtime and verified A/B base

Each milestone contains:
- Goal
- Files to modify/create
- Tasks
- Acceptance tests

---

## 3) M1 - Kernel Boundary Hardening

Goal:
- Reduce privileged ambiguity and enforce capability checks consistently.

Primary files:
- [Kernel Core](src/kernel.c)
- [Capability Header](src/cap.h)
- [Capability Implementation](src/cap.c)
- [Syscall Header](src/syscall.h)
- [Syscall Dispatcher](src/syscall.c)
- [VMM API](src/vmm.h)
- [VMM Implementation](src/vmm.c)
- [Audit Header](src/audit.h)
- [Audit Implementation](src/audit.c)

Tasks:
1. Add strict pointer validation helpers in syscall path.
2. Ensure right-by-syscall mapping is complete and default-deny.
3. Enforce capability type checks where operation type is known.
4. Add explicit audit event for syscall success/failure classes.
5. Add kernel self-test checks for denied invalid calls.

Acceptance tests:
1. make smoke-verbose
2. Verify serial.log contains denied-capability audit events for negative tests.
3. Verify all self-tests remain PASS.

Definition of done:
- Unauthorized syscall attempts always return deterministic error and audit entry.

---

## 4) M2 - IPC Foundation and Service Split Contracts

Goal:
- Introduce formal message transport and endpoint dispatch surface.

Primary files:
- [Syscall Header](src/syscall.h)
- [Syscall Dispatcher](src/syscall.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/ipc.h
  - src/ipc.c
  - src/endpoint.h
  - src/endpoint.c

Tasks:
1. Implement ipc_msg and ipc_resp kernel structures from API_CONTRACTS.
2. Add endpoint registry and operation dispatcher.
3. Map selected syscalls to endpoint-backed path while preserving ABI.
4. Introduce nonce echo and payload bounds checks.
5. Add audit events for endpoint calls and decode errors.

Acceptance tests:
1. make smoke
2. Add new smoke marker for endpoint self-test PASS.
3. Add unit-like kernel self-test for malformed payload rejection.

Definition of done:
- At least one service-style operation executes through IPC endpoint flow.

Status:
- Completed and exceeded.
- Implemented now includes:
  - table-driven endpoint dispatch
  - session and update endpoints
  - nonce replay protection
  - centralized endpoint/op authorization policy
  - typed capability checks and structured IPC audit detail reasons
  - IPC telemetry counters with serial summary line
  - smoke gating for all IPC negative-path markers

---

## 5) M3 - Driver Supervisor Runtime

Goal:
- Move driver lifecycle policy to supervised model with health and restart.

Primary files:
- [Driver Header](src/driver.h)
- [Driver Implementation](src/driver.c)
- [HCD Header](src/hcd.h)
- [HCD Implementation](src/hcd.c)
- [Kernel Core](src/kernel.c)

Tasks:
1. Add lifecycle state machine (DETECTED, VERIFIED, BOUND, ACTIVE, DEGRADED, RESTARTING, QUARANTINED).
2. Add periodic heartbeat counters for registered drivers.
3. Add fault threshold policy and restart attempt limits.
4. Bind capability scopes by class policy table.
5. Emit audit events for transitions and restart outcomes.

Acceptance tests:
1. Simulated driver fault should trigger restart path.
2. Quarantine triggers after max restart threshold.
3. Smoke output shows driver lifecycle PASS marker.

Definition of done:
- Driver fault does not destabilize kernel and is observable in audit trail.

Status:
- Completed first runtime slice.
- Implemented:
  - 8-state FSM (EMPTY→DETECTED→VERIFIED→BOUND→ACTIVE→DEGRADED→RESTARTING→QUARANTINED)
  - DRIVER_MAX_RESTARTS=3 enforcement with automatic quarantine on breach
  - Per-driver heartbeat counters and supervisor aggregate stats
  - Cap-class policy gate in driver_verify_caps()
  - Supervisor stats struct with registered/activations/faults/restarts/quarantines/heartbeat_ticks/active_count/degraded_count/quarantine_count
  - Full audit event coverage: AUDIT_HW_PROBE, AUDIT_CAP_DENY, AUDIT_MEM_FAULT, AUDIT_HEAL
  - Kernel self-test exercising fault→restart and fault→quarantine paths
  - [DRVSUPR] serial telemetry and [SELFTEST] driver-supervisor smoke gate

---

## 6) M4 - Filesystem v1 Skeleton

Goal:
- Introduce secure, fast, distributed-ready foundation with minimal vertical slice.

New files to create:
- src/fs.h
- src/fs.c
- src/fs_obj.h
- src/fs_obj.c
- src/fs_journal.h
- src/fs_journal.c

Integration files:
- [Kernel Core](src/kernel.c)
- [Audit Header](src/audit.h)
- [Audit Implementation](src/audit.c)

Tasks:
1. Implement object ID allocator and in-memory object map.
2. Add append-only metadata journal records.
3. Add snapshot root object and version field.
4. Add hash chain checks for metadata records.
5. Add minimal file create and read metadata operations.

Acceptance tests:
1. Self-test creates object, commits journal entry, verifies hash chain.
2. Recovery test replays journal into clean state model.
3. Smoke includes filesystem self-test PASS.

Definition of done:
- Coherent metadata journal with integrity checks is operational.

---

## 7) M5 - Session Continuity and Update Hardening

Goal:
- Strengthen continuity and boot integrity lifecycle.

Primary files:
- [Session Header](src/session.h)
- [Session Implementation](src/session.c)
- [Update Header](src/update.h)
- [Update Implementation](src/update.c)
- [Kernel Core](src/kernel.c)

Tasks:
1. Add session namespace fields (device_id, user_id hash).
2. Add monotonic version per session object to prevent stale replay.
3. Add update state transition guard checks.
4. Add audit linking between update attempt and boot completion.

Status:
- Partially subsumed by M13-M15 hardening work.
- Current implementation now includes:
  - encrypted update metadata with rollback-resistant slot activation
  - immutable slot manifests with lineage and key-managed sealing
  - runtime immutable status query via update IPC endpoint and direct update syscall
- Expanded with cross-platform/device ecosystem runtime:
  - platform identity abstraction for Desktop/Mobile/Web/IoT classes
  - unified app runtime state machine (launch, suspend/resume, migrate)
  - shared continuity link manager with anti-replay migration token checks
  - cloud/local hybrid execution placement (local-only, cloud-only, adaptive)
  - unified ecosystem status control plane (`ecosystem_status_t`) exposed via:
    - direct syscall query (`SYS_ECOSYSTEM`, `ECOSYSTEM_QUERY_STATUS`)
    - IPC endpoint query (`IPC_EP_ECOSYS`, `IPC_ECOSYS_OP_STATUS`)
  - runtime ecosystem policy controls exposed via:
    - direct syscall (`ECOSYSTEM_QUERY_POLICY`, `ECOSYSTEM_SET_POLICY`)
    - IPC endpoint ops (`IPC_ECOSYS_OP_POLICY_GET`, `IPC_ECOSYS_OP_POLICY_SET`, `IPC_ECOSYS_OP_POLICY_ROLLBACK`)
    - guarded rollback (`ECOSYSTEM_ROLLBACK_POLICY`) restoring previous validated policy snapshot
    - tunables:
      - hybrid manual threshold (`hybrid_policy_t.adaptive_threshold`)
      - per-platform defaults (`desktop_threshold`, `mobile_threshold`, `web_threshold`, `iot_threshold`)
      - mode select (`use_platform_defaults`)
  - kernel self-tests and serial telemetry markers: [PLATFORM], [APPRT], [DEVLINK], [HYBRID]
5. Add continuity self-test for cross-version load behavior.

Acceptance tests:
1. Session stale version rejection test PASS.
2. Update rollback on simulated failed boot PASS.
3. Smoke includes continuity and update hardening markers.

Definition of done:
- Session and update paths are replay-resistant and state-safe.

---

## 8) M6 - AI Scheduler Evolution

Goal:
- Evolve heuristic guidance while preserving deterministic safety envelope.

Primary files:
- [Scheduler Header](src/sched.h)
- [Scheduler Implementation](src/sched.c)
- [AI Inference Header](src/ai_infer.h)
- [AI Inference Implementation](src/ai_infer.c)
- [Memory Pressure Header](src/mempressure.h)
- [Memory Pressure Implementation](src/mempressure.c)

Tasks:
1. Add confidence threshold behavior and deterministic fallback.
2. Add class-specific latency budget accounting.
3. Add thermal/memory-pressure aware quantum modulation.
4. Add scheduler telemetry record for policy decisions.
5. Add fairness checks under mixed class workloads.

Acceptance tests:
1. Deterministic fallback test with low confidence inputs.
2. Realtime class latency test under synthetic load.
3. Smoke marker for scheduler policy PASS.

Definition of done:
- AI hints improve policy choices without violating deterministic constraints.

Status:
- Completed first runtime optimization slice.
- Implemented now includes:
  - Performance manager module (`perfmgr`) with unified metrics:
    - fast-boot indicator (`boot_fast_path`, `boot_ticks`)
    - RAM footprint tracking (`ram_used_kb`, `ram_used_pct`)
    - CPU/GPU scheduling efficiency scores
    - AI adaptive tuning counters and target frequency output
    - energy-saver activation and battery telemetry
  - Kernel self-tests:
    - `[SELFTEST] perf-boot: PASS`
    - `[SELFTEST] perf-ram: PASS`
    - `[SELFTEST] perf-sched: PASS`
    - `[SELFTEST] perf-ai-tune: PASS`
    - `[SELFTEST] perf-energy: PASS`
  - Serial performance marker:
    - `[PERF] boot=... fast=... ram=... cpu=... gpu=... ai=... freq=... saver=... batt=...`
  - Smoke gates validating all Phase 6 self-tests and perf marker thresholds.

---

## 9) M7 - AI Telemetry Bus Integration

Goal:
- Build unified kernel telemetry stream for resource prediction, anomaly detection, and assistant context.

Primary files:
- [Kernel Core](src/kernel.c)
- [Scheduler Implementation](src/sched.c)
- [VMM Implementation](src/vmm.c)
- [IPC Implementation](src/ipc.c)
- [Audit Implementation](src/audit.c)
- New files to create:
  - src/ai_telemetry.h
  - src/ai_telemetry.c

Tasks:
1. Define fixed-size telemetry record schema and ring buffer.
2. Emit scheduler, memory, IPC, and audit-derived feature records.
3. Add bounded, lock-free write path for ISR-safe contexts.
4. Add telemetry drop counters and health status.
5. Add boot self-test marker for telemetry bus integrity.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] ai-telemetry: PASS` present.
3. Serial line `[AI-TELEM]` shows nonzero events and zero fatal drops.

Definition of done:
- AI feature collection is unified, bounded, and observable.

---

## 10) M8 - Kernel Anomaly Detection and Response Tiers

Goal:
- Add online anomaly scoring and policy-tiered response in kernel/system boundary.

Primary files:
- [AI Inference Implementation](src/ai_infer.c)
- [IPC Implementation](src/ipc.c)
- [Capability Implementation](src/cap.c)
- [Audit Implementation](src/audit.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/ai_security.h
  - src/ai_security.c

Tasks:
1. Implement anomaly score from IPC/security feature windows.
2. Add response tiers: observe, throttle, contain.
3. Integrate contain path with capability revoke/quarantine hooks.
4. Emit structured audit reasons for each response action.
5. Add self-tests for abuse burst and replay flood behavior.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] ai-anomaly: PASS` present.
3. Serial `[AI-SEC]` line reports at least one simulated contain action.

Definition of done:
- Security anomaly pipeline can detect and contain simulated abuse without kernel crash.

---

## 11) M9 - OS-Level Assistant Core Service

Goal:
- Introduce assistant as OS service endpoint, not app-level feature.

Primary files:
- [IPC Header](src/ipc.h)
- [IPC Implementation](src/ipc.c)
- [Syscall Dispatcher](src/syscall.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/assistant.h
  - src/assistant.c

Tasks:
1. Define assistant endpoint and intent message schema.
2. Add capability-mediated intent execution policy.
3. Add dry-run mode for privileged actions.
4. Add explainability metadata (reason, policy, confidence).
5. Add self-tests for allowed and denied assistant intents.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] assistant-policy: PASS` present.
3. Serial includes `[ASSISTANT]` line with one approved and one denied intent.

Definition of done:
- Assistant intents execute only through OS policy/capability mediation and are fully auditable.

Status:
- Completed first runtime slice.
- Implemented:
  - New assistant service module with typed intent request and decision schema
  - Capability-gated syscall and IPC assistant surfaces
  - Dry-run support plus explainability fields: policy, reason, confidence, executed
  - Intent allow/deny policy for update-summary, rollback-module, and privileged debug paths
  - Audit coverage for assistant allow, dry-run, deny, and execution-failure paths
  - Kernel self-tests for allowed syscall intent, denied privileged intent, and IPC dry-run execution
  - Serial telemetry line `[ASSISTANT]` and smoke gates for `assistant-policy` and `ipc-assistant`

---

## 12) M10 - Privacy-Preserving AI Policy Engine

Goal:
- Enforce no-raw-data AI operation and runtime privacy controls.

Primary files:
- [AI Telemetry Implementation](src/ai_telemetry.c)
- [AI Inference Implementation](src/ai_infer.c)
- [IPC Implementation](src/ipc.c)
- [Audit Implementation](src/audit.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/ai_privacy.h
  - src/ai_privacy.c

Tasks:
1. Add feature-source minimization and raw-payload redaction gates.
2. Add domain-level AI opt-out flags.
3. Enforce policy checks before any AI telemetry export path.
4. Add privacy-violation audit reason codes.
5. Add self-tests for blocked raw-data path and allowed feature-only path.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] ai-privacy: PASS` present.
3. Serial `[AI-PRIV]` line confirms blocked raw-data scenario.

Definition of done:
- AI subsystem runs with enforceable no-raw-data guarantees and auditable privacy policy outcomes.

Status:
- Completed first runtime slice.
- Implemented:
  - New AI privacy policy module with feature-only and raw-export blocking controls
  - Domain-level opt-out mask for inference, telemetry, and assistant service flows
  - Enforcement integrated into AI inference, telemetry raw-export path, and assistant intents
  - Capability-gated syscall and IPC policy query/set surfaces
  - Audit coverage for policy set, raw-block, opt-out block, and feature-allowed decisions
  - Kernel self-test for blocked raw export, blocked opt-out domains, and policy query validation
  - Serial telemetry line `[AI-PRIV]` and smoke gate for `ai-privacy`

---

## 13) M11 - Zero-Trust Identity and Attestation Fabric

Goal:
- Enforce per-request verification (identity, capability scope, nonce freshness, trust context) across privileged paths.

Primary files:
- [IPC Header](src/ipc.h)
- [IPC Implementation](src/ipc.c)
- [Capability Header](src/cap.h)
- [Capability Implementation](src/cap.c)
- [Audit Header](src/audit.h)
- [Audit Implementation](src/audit.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/trust.h
  - src/trust.c

Tasks:
1. Add trust context object per caller (pid, token lineage, nonce freshness state, trust_tier).
2. Add capability TTL and contextual constraints (endpoint class, operation class).
3. Add trust-state transitions: trusted, constrained, quarantined, revoked.
4. Record explicit trust decision reason codes in audit chain.
5. Add serial telemetry line `[ZT]` with trust transitions and revocation counts.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] zero-trust-attest: PASS` present.
3. Serial `[ZT]` line shows nonzero attest checks and at least one deny path in synthetic test.

Definition of done:
- No privileged operation executes without identity + context verification and audit evidence.

---

## 14) M12 - Strict App Sandbox Policy Engine

Goal:
- Enforce deny-by-default isolation for syscall surface, IPC endpoint access, filesystem roots, and device broker access.

Primary files:
- [Syscall Header](src/syscall.h)
- [Syscall Dispatcher](src/syscall.c)
- [IPC Header](src/ipc.h)
- [IPC Implementation](src/ipc.c)
- [Capability Header](src/cap.h)
- [Capability Implementation](src/cap.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/sandbox.h
  - src/sandbox.c

Tasks:
1. Define sandbox profiles by app class (system, service, user).
2. Add syscall allowlist checks before dispatch.
3. Add endpoint allowlist checks before IPC dispatch.
4. Add explicit sandbox violation reason codes and counters.
5. Add quarantine-on-repeat-violation behavior with deterministic limits.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] sandbox-strict: PASS` present.
3. Serial `[SANDBOX]` line shows blocked syscall and blocked endpoint test cases.

Definition of done:
- Unauthorized syscall and endpoint access attempts fail closed with repeatable outcomes.

---

## 15) M13 - Encrypted Memory and Storage Key Hierarchy

Goal:
- Establish encryption key lifecycle for sensitive memory regions, swap-like backing, and persistent update/session artifacts.

Primary files:
- [VMM API](src/vmm.h)
- [VMM Implementation](src/vmm.c)
- [Update Header](src/update.h)
- [Update Implementation](src/update.c)
- [Session Header](src/session.h)
- [Session Implementation](src/session.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/keymgr.h
  - src/keymgr.c
  - src/crypto_stub.h
  - src/crypto_stub.c

Tasks:
1. Implement in-kernel key manager with key IDs, wrap/unwrap API, and rotation hooks.
2. Add sensitive-page zeroization and key invalidation on release/revoke events.
3. Add encrypted blob wrapper for session and update metadata.
4. Add anti-rollback metadata version checks for encrypted artifacts.
5. Add serial telemetry line `[CRYPTO]` for key rotations and decrypt/verify outcomes.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] enc-memstore: PASS` present.
3. Serial `[CRYPTO]` line shows nonzero key rotations and successful integrity checks.

Definition of done:
- Sensitive state uses managed keys with rotation and verification-enforced reads.

Status:
- Completed first vertical slice.
- Implemented now includes:
  - in-kernel key manager with retained key IDs across rotations
  - encrypted-at-rest session metadata with integrity verification on load
  - encrypted-at-rest update slot metadata with anti-rollback version checks
  - tamper-detection test hooks for boot self-tests
  - `[CRYPTO]` telemetry and `[SELFTEST] enc-memstore: PASS` smoke gating on real session/update paths

---

## 16) M14 - Self-Healing Integrity and Repair Orchestrator

Goal:
- Detect corruption/drift and execute bounded isolate-repair-recover flow with preserved forensics.

Primary files:
- [Audit Header](src/audit.h)
- [Audit Implementation](src/audit.c)
- [Update Header](src/update.h)
- [Update Implementation](src/update.c)
- [Driver Header](src/driver.h)
- [Driver Implementation](src/driver.c)
- [Kernel Core](src/kernel.c)
- New files to create:
  - src/integrity.h
  - src/integrity.c
  - src/heal.h
  - src/heal.c

Tasks:
1. Add periodic integrity verification of core tables and policy blobs.
2. Add corruption trigger classifier (memory, metadata, repeated crash fingerprint).
3. Implement isolate-repair-rejoin finite-state machine.
4. Add fallback rollback hook to update slot manager when repair fails.
5. Emit signed-style chainable repair events in audit and `[HEAL]` telemetry summary.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] self-heal: PASS` present.
3. Serial `[HEAL]` line confirms detect->isolate->repair->rejoin path exercised.

Definition of done:
- Synthetic corruption can be detected and recovered without kernel panic.

Status:
- Completed first vertical slice.
- Implemented now includes:
  - integrity scanner over protected session/update metadata and driver health
  - bounded heal orchestrator with detect, isolate, repair, rejoin counters
  - repair from verified shadow copies for encrypted session/update metadata
  - driver fault isolation and restart-based rejoin path
  - `[HEAL]` telemetry and `[SELFTEST] self-heal: PASS` smoke gating

---

## 17) M15 - Immutable Core Runtime and Verified A/B Base

Goal:
- Enforce read-only base runtime for core system assets with atomic A/B activation and deterministic rollback.

Primary files:
- [Update Header](src/update.h)
- [Update Implementation](src/update.c)
- [Kernel Core](src/kernel.c)
- [Build Script](Makefile)
- [GRUB Config](iso/boot/grub/grub.cfg)
- New files to create:
  - src/immutfs.h
  - src/immutfs.c

Tasks:
1. Introduce immutable core state model with explicit writable overlay zones.
2. Add runtime write-guard checks for core asset classes.
3. Extend update flow to verify inactive slot before switch commit.
4. Add rollback guardrails on failed activation threshold.
5. Emit `[IMMUT]` telemetry line for base integrity and slot-switch outcomes.

Acceptance tests:
1. make smoke-verbose
2. Marker `[SELFTEST] immutable-core: PASS` present.
3. Serial `[IMMUT]` line confirms read-only guard and rollback path coverage.

Definition of done:
- Core runtime is immutable in normal operation and update activation is atomic + recoverable.

Status:
- Completed first vertical slice.
- Implemented now includes:
  - `immutfs` runtime guard with explicit writable overlay classes for logs, cache, and app data
  - deny-by-default core write checks for kernel, boot, and policy asset classes
  - inactive-slot verification before pending switch acceptance and again before activation
  - explicit slot-scoped base-manifest structure with parent-slot lineage and component hashes for kernel, boot, and policy
  - key-managed manifest sealing so immutable verification survives key rotation and uses the same verification fabric as protected metadata
  - distinct immutable failure classification for manifest-structure vs manifest-seal verification faults
  - last-event immutable reason reporting so callers can query the most recent verify/rollback outcome without inferring only from counters
  - deterministic rollback accounting when activation verification fails
  - `[IMMUT]` telemetry and `[SELFTEST] immutable-core: PASS` smoke gating

---

## 18) Build and Test Pipeline Updates

Primary files:
- [Build Script](Makefile)
- [GRUB Config](iso/boot/grub/grub.cfg)

Planned updates:
1. Keep check-boot mandatory before ISO build.
2. Expand smoke target with milestone-specific marker checks.
3. Add smoke-fast target for already-built ISO.
4. Add smoke-verbose marker extraction per subsystem.
5. Gate M11-M15 with these markers:
  - `[SELFTEST] zero-trust-attest: PASS`
  - `[SELFTEST] sandbox-strict: PASS`
  - `[SELFTEST] enc-memstore: PASS`
  - `[SELFTEST] self-heal: PASS`
  - `[SELFTEST] immutable-core: PASS`
6. Add regex checks for new telemetry lines:
  - `[ZT]`
  - `[SANDBOX]`
  - `[CRYPTO]`
  - `[HEAL]`
  - `[IMMUT]`

Recommended routine:
1. make check-boot
2. make smoke
3. make smoke-verbose

---

## 19) Traceability Matrix

Architecture to code mapping:
- Kernel type and layers: [Architecture Blueprint](ARCHITECTURE.md)
- Syscall and IPC contracts: [API Contracts](API_CONTRACTS.md)
- Flows and lifecycle visuals: [Architecture Diagrams](ARCHITECTURE_DIAGRAMS.md)
- AI subsystem architecture and controls: [AI System Design](AI_SYSTEM_DESIGN.md)
- Execution tasks and tests: this file

---

## 20) Immediate Next Sprint (Practical)

Sprint objective:
- Start M11 zero-trust attestation foundation with minimal vertical slice.

Sprint tasks:
1. Create `src/trust.h` and `src/trust.c` with caller trust context table.
2. Wire IPC pre-dispatch attestation checks into [IPC Implementation](src/ipc.c).
3. Add capability TTL enforcement hook into [Capability Implementation](src/cap.c).
4. Add self-test marker:
  - [SELFTEST] zero-trust-attest: PASS
5. Extend smoke targets to gate on marker and `[ZT]` telemetry regex.

Sprint exit criteria:
1. make smoke-verbose passes with `zero-trust-attest` marker.
2. No regression in existing IPC and AI security markers.
3. Serial log includes `[ZT]` with nonzero attestation checks.

Current sprint status:
- Completed:
  - `trust` subsystem integrated into IPC pre-dispatch path
  - `[SELFTEST] zero-trust-attest: PASS`
  - `[SELFTEST] zero-trust-ttl: PASS`
  - `[SELFTEST] zero-trust-stateflow: PASS`
  - `[SELFTEST] zero-trust-enforce: PASS`
  - `sandbox` subsystem integrated into IPC endpoint checks
  - `[SELFTEST] sandbox-strict: PASS`
  - `keymgr` and `crypto_stub` integrated for protected metadata
  - session/update metadata stored encrypted at rest with integrity checks
  - update rollback requests to lower versions rejected
  - `[SELFTEST] enc-memstore: PASS`
  - `integrity` and `heal` modules integrated for bounded repair flow
  - `[SELFTEST] self-heal: PASS`
  - `[ZT]` telemetry emitted and smoke-gated
  - `[SANDBOX]` telemetry emitted and smoke-gated
  - `[CRYPTO]` telemetry emitted and smoke-gated
  - `[HEAL]` telemetry emitted and smoke-gated
  - `immutfs` integrated for immutable-core runtime and verified slot activation
  - `[SELFTEST] immutable-core: PASS`
  - `[IMMUT]` telemetry emitted and smoke-gated
- Next:
  - Broaden immutable-core coverage beyond metadata and asset-class guards into richer base-manifest enforcement

---

## 21) M16 - Filesystem v2 Persistence and Crash Recovery

Goal:
- Evolve M4 filesystem skeleton into a durable, replay-safe base with explicit on-disk metadata persistence semantics.

Primary files:
- [Filesystem API](src/fs.h)
- [Filesystem Implementation](src/fs.c)
- [Filesystem Object Layer](src/fs_obj.c)
- [Filesystem Journal Layer](src/fs_journal.c)
- [Kernel Core](src/kernel.c)
- [IPC Implementation](src/ipc.c)
- [Syscall Implementation](src/syscall.c)
- [Build Script](Makefile)

Tasks:
1. Add durable metadata checkpoint model (journal tail + snapshot root sync point).
2. Add deterministic crash-recovery replay ordering with idempotent apply rules.
3. Add journal compaction trigger and bounded retention policy.
4. Add corruption simulation hooks for journal-entry hash mismatch and truncated tail handling.
5. Add recovery-mode telemetry marker with replay depth and compaction counters.

Acceptance tests:
1. Self-test simulates create/write/replay with induced interruption and verifies recovered metadata root.
2. Self-test verifies hash-chain corruption is detected and recovery refuses unsafe replay tail.
3. Smoke includes:
  - `[SELFTEST] fs-persist: PASS`
  - `[SELFTEST] fs-crash-replay: PASS`
  - `[SELFTEST] fs-journal-compact: PASS`
4. Serial includes `[FS2]` line with nonzero replay and integrity counters.

Definition of done:
- Filesystem metadata survives simulated crash/reboot scenarios with deterministic replay and integrity-guarded tail handling.

Status:
- In progress.
- Completed slices:
  - capability-gated syscall and IPC control surfaces for checkpoint, recover, and compact
  - checkpoint snapshot capture tied to snapshot-root sync point
  - replay from durable checkpoint snapshot plus verified journal tail
  - automatic bounded-retention compaction near journal capacity
  - corruption and truncation simulation with guarded tail rejection
  - smoke-gated `[FS2]` recovery telemetry and M16 self-tests
  - metadata write (FS_JRNL_OP_WRITE) operation with size_hint persistence and recovery
  - `[SELFTEST] fs-write: PASS` test exercising write+checkpoint+recovery cycle


---

## Milestone 17 (M17): FS CoW Snapshots + Merkle Data Integrity [COMPLETE]

Goal: Immutable copy-on-write filesystem snapshots with Merkle hash-chain
verification and per-file encryption key management.

New files:
- `src/fs_snap.h` — snapshot descriptors, Merkle API, per-file key API
- `src/fs_snap.c` — CoW snapshot engine, Merkle XOR chain, keymgr integration

Cross-cutting changes:
- `fs.h`: `FS_OP_SNAPSHOT`, `FS_OP_CLONE_SNAP`, `FS_OP_MERKLE_VERIFY`, `FS_OP_FILE_KEY`
- `audit.h`: `AUDIT_FS_SNAP=0x1F`
- `ipc.h/ipc.c`: FS snap IPC ops routed through `IPC_EP_FS`
- `syscall.h/syscall.c`: `SYS_FS_SNAP=0xA6`
- `kernel.c`: `run_fs_snap_selftests()`, 4 boot test lines

Acceptance tests (all PASS):
- `[SELFTEST] fs-cow-snapshot: PASS`
- `[SELFTEST] fs-cow-clone: PASS`
- `[SELFTEST] fs-merkle-verify: PASS`
- `[SELFTEST] fs-per-file-key: PASS`
- Serial banner: `[FSCOW] snaps=N clones=N merkle_ok=N file_keys=N`

Status: COMPLETE — 143/143 tests pass.

---

## Milestone 18 (M18): Memory Management Hardening [COMPLETE]

Goal: Guard-zone enforcement for null/low-address access, W^X (write-XOR-execute)
policy, memory pressure FSM, reclaim contracts, and AI telemetry feed.

New files:
- `src/mm_policy.h` — guard zone, W^X, pressure levels, reclaim contract API
- `src/mm_policy.c` — policy engine with telemetry integration

Cross-cutting changes:
- `cap.h`: `CAP_MM_POLICY=0x16`
- `audit.h`: `AUDIT_MM_POLICY=0x20`
- `ipc.h/ipc.c`: `IPC_EP_MMPOL=0x2009`, MM policy IPC handler
- `syscall.h/syscall.c`: `SYS_MM_POLICY=0xA7`
- `kernel.c`: `run_mm_policy_selftests()`, 5 boot test lines

Acceptance tests (all PASS):
- `[SELFTEST] mm-guard-pages: PASS`
- `[SELFTEST] mm-wxpolicy: PASS`
- `[SELFTEST] mm-pressure-levels: PASS`
- `[SELFTEST] mm-reclaim-contract: PASS`
- `[SELFTEST] mm-telemetry-feed: PASS`
- Serial banner: `[MMPOL] guard_blk=N wx_blk=N press_trans=N contracts=N`

Status: COMPLETE — 143/143 tests pass.

---

## Milestone 19 (M19): Network Service Foundation [COMPLETE]

Goal: Capability-gated network flow management with bounded ring-buffer packet
queues, cumulative rate limiting, and a raw-payload privacy gate.

New files:
- `src/netserv.h` — flow descriptors, rate limit constants, IPC op codes
- `src/netserv.c` — flow engine, CAP_NETSERV gating, privacy threshold

Cross-cutting changes:
- `cap.h`: `CAP_NETSERV=0x17`
- `audit.h`: `AUDIT_NETSERV=0x21`
- `ipc.h/ipc.c`: `IPC_EP_NETSERV=0x200A`, netserv IPC handler
- `syscall.h/syscall.c`: `SYS_NETSERV=0xA8`
- `kernel.c`: `run_netserv_selftests()`, 6 boot test lines

Acceptance tests (all PASS):
- `[SELFTEST] net-cap-socket: PASS`
- `[SELFTEST] net-flow-denied: PASS`
- `[SELFTEST] net-send-recv: PASS`
- `[SELFTEST] net-rate-limit: PASS`
- `[SELFTEST] net-privacy-gate: PASS`
- `[SELFTEST] net-ipc: PASS`
- Serial banner: `[NETSERV] flows=N denied=N sends=N drops=N priv_blk=N`

Status: COMPLETE — 143/143 tests pass.

---

## Milestone 20 (M20): AI User Behavior Learning + Predictive Prelaunch [COMPLETE]

Goal: On-device app launch sequence recording, transition-frequency prediction
table, prelaunch notification trigger, opt-out domain control, and inference
budget gate.

New files:
- `src/ai_learn.h` — sequence ring, prediction API, opt-out domain, budget API
- `src/ai_learn.c` — sequence/transition engine, budget cycle counter, privacy opt-out

Cross-cutting changes:
- `cap.h`: `CAP_AI_LEARN=0x18`
- `audit.h`: `AUDIT_AI_LEARN=0x22`
- `ipc.h/ipc.c`: `IPC_EP_AI_LEARN=0x200B`, AI learn IPC handler
- `syscall.h/syscall.c`: `SYS_AI_LEARN=0xA9`
- `kernel.c`: `run_ai_learn_selftests()`, 5 boot test lines

Acceptance tests (all PASS):
- `[SELFTEST] ai-learn-sequence: PASS`
- `[SELFTEST] ai-prelaunch-predict: PASS`
- `[SELFTEST] ai-notif-policy: PASS`
- `[SELFTEST] ai-learn-optout: PASS`
- `[SELFTEST] ai-learn-budget: PASS`
- Serial banner: `[AI-LEARN] seqs=N preds=N optouts=N budget_exc=N`

Status: COMPLETE — 143/143 tests pass.
