# 0002: Four-Layer DAG & Workspace Crate Consolidation

- **Status:** Accepted
- **Date:** 2027-01-02

## Context

By the end of the initial kernel-porting sprints, the `ferrux` workspace had accumulated **113 crate directories** plus four diverged ADR-0001 prototype files in the root crate (`src/{uapi,hal_tcb,elf64,ipc}.rs`). This sprawl created five concrete engineering failures:

1. **Duplicate primitives and drifting semantics:** Multiple crates re-implemented `Errno`, bounded vectors/rings, binary cursors, and duplicate IPC/storage/device subsystems (`ferrux-aio`, `ferrux-virtio`, `ferrux-pcie-aer`, `ferrux-tpm-eventlog`, `ferrux-wmi`, `ferrux-pty`, `ferrux-splice`, and duplicate FIFO/MQ/signalfd/timerfd logic inside `shm`/`eventfd`).
2. **Concrete peer coupling and cycle risk:** Subsystem crates imported sibling concrete implementations directly (for example, `ferrux-uart` importing `ferrux-tty`), impeding isolated testing and modular swaps.
3. **Oversized god modules:** Six core modules exceeded 1,500 lines (`ferrux-elf`, `ferrux-tcpip`, `ferrux-hal-aarch64`, `ferrux-drivers-virtio`, `ferrux-ext2`, `ferrux-bpf`, plus `ferrux-shm` at 1,541 lines), hurting reviewability and incremental compilation.
4. **Build and test overhead:** Recompiling the monolithic root `ferrux` crate pulled every compression and crypto module into unrelated subsystems, and separate `tests/*.rs` files per crate multiplied integration-test link binaries.
5. **No mechanical architectural guardrails:** Layer violations and file-size regressions were only caught manually in review.

## Decision

We reorganized the entire workspace across Phase 1 (`PR #236`, `ac5db6d5`) and Phase 3 (`PR #238`, `aec9f5b3`) into a strict **4-layer DAG** of **47 workspace members** (1 root crate + 46 sub-crates; net `-9,922` LOC) enforced by [`.agents/fitness.json`](../../.agents/fitness.json):

1. **Layer 0 — Canonical Foundation ([`ferrux-types`](../../crates/ferrux-types/src/lib.rs) v2):**
   Single source of truth for Linux UAPI `Errno` (`1..=133`), ABA-safe generational `Arena<T, N>`, shared value types (`Pid`, `Fd`, `Uid`, `Gid`, `VirtAddr`, `PhysAddr`, `DmaAddr`, `DevId`, `Timespec`, `PollFlags`, `ClockId`, `CapSet`), deterministic `HashState`, and `VerifyInvariants`. Deleted the obsolete ADR-0001 root duplicates `src/{uapi,hal_tcb,elf64,ipc}.rs`.
2. **Layer 1 — Shared Containers, Boundary Traits & Feature-Gated `ferrux`:**
   - [`ferrux-ds`](../../crates/ferrux-ds/src/lib.rs): Bounded `#![no_std]` containers (`FixedVec`, `InlineVec`, `RingBuf`, `ByteRing`, `FixedMap`) and bounds-checked binary wire cursors (`ByteReader`, `ByteWriter`).
   - [`ferrux-traits`](../../crates/ferrux-traits/src/lib.rs): Subsystem boundary traits (`BlockDevice`, `CharDevice`, `ConsoleDevice`, `EntropySource`, `FileSystem`, `SwapAllocator`, `ReadinessProvider`) that break concrete peer coupling (e.g., decoupling `ferrux-uart` from `ferrux-tty`).
   - Root [`ferrux`](../../src/lib.rs): Feature-gated into `ds`, `fmt`, `crypto`, and `compress` (all enabled by default in [`Cargo.toml`](../../Cargo.toml)) so Layer 2 crates can pull only `ferrux::chacha`, `ferrux::sha256`, or `ferrux::checksum` without compiling unrelated primitive families.
3. **Layer 2 — Consolidated Subsystem, HAL, Driver & Domain Crates (41 crates):**
   Consolidated 113 crate directories into 46 sub-crates (+ 1 root crate = 47 members) by merging cohesive domains (`ferrux-block`, `ferrux-bus`, `ferrux-diag`, `ferrux-firmware`, `ferrux-fs-extras`, `ferrux-isolation`, `ferrux-media-input`, `ferrux-pseudofs`, `ferrux-security`, `ferrux-soc`, `ferrux-sysv-ipc`) and folding sibling extensions into their owners (`wmi` into `ferrux-acpi`, `aer` into `ferrux-pci`, `iommu` into `ferrux-dma`, `splice` into `ferrux-ipc`, `pty` into `ferrux-tty`, `signalfd`/`timerfd` into `ferrux-eventfd`). Removed shallow/wrong-subsystem crates and duplicates (recorded in [`TOMBSTONES.md`](./TOMBSTONES.md)). Split every `>1,500`-line module below 900 lines (and stripped `ferrux-shm` from 1,541 to 683 lines).
4. **Layer 3 — Kernel Assembly & DST (`ferrux-kernel`, `ferrux-sim`):**
   Only Layer 3 may compose Layer 2 subsystems into `DeterministicKernel` and the 16-seed DST harness.
5. **Single-Binary Integration Test Suites:**
   Consolidated multi-file integration tests into `tests/it/main.rs` entrypoints so each crate links one integration binary instead of one per test file.
6. **Anti-Over-Abstraction Guardrails:**
   - **Keep architecture-specific HAL types distinct:** `ferrux-hal-x86-64`, `ferrux-hal-rv64gc`, and `ferrux-hal-aarch64` retain native ISA register, page-table, and interrupt-controller types behind Ring-B rather than forcing a leaky lowest-common-denominator HAL trait.
   - **Keep diagnostic parser error enums distinct from `Errno`:** Wire and binary format parsers (ELF64, ACPI, eBPF, TCP/IP, Ext2) retain typed diagnostic error enums at parser boundaries and map to `ferrux_types::Errno` only at syscall/VFS boundaries.
7. **Mechanical Fitness Ratchets:**
   Added 4-layer `importRules` (`layer0-types-no-upward-imports`, `layer1-core-no-layer2-or-layer3-imports`, `uart-no-concrete-tty-import`, `layer2-subsystems-no-kernel-or-sim-imports`) and a CI-enforced `1,500`-line `rust-module-line-cap` in [`.agents/fitness.json`](../../.agents/fitness.json), bringing `interlinked doctor` to Grade A (`100/100`).

## Alternatives Considered

- **Single monolithic crate:** Eliminates workspace manifest boilerplate, but destroys compile-time layer isolation, prevents enforcing Ring-A/Ring-B boundaries via Cargo dependencies, and slows incremental builds on the `lib/` primitives.
- **Keep 113 fine-grained micro-crates:** Preserves 1:1 Linux directory mirroring for minor subsystems, but causes severe Cargo metadata/link overhead, duplicated helper types, and shallow stub crates that drift from the Linux 7.4.0 oracle.
- **Unify all HALs and parsers behind universal trait objects / `Errno`-only errors:** Reduces type count superficially, but erases ISA-specific compile-time bitfield safety (x86_64 vs RV64GC vs AArch64) and destroys actionable parser diagnostics needed by fuzzers and security audits.

## Consequences

- **Positive:** Clear, mechanically checked 4-layer DAG documented in [`docs/architecture.md`](../architecture.md); net `-9,922` LOC removed with zero lost Linux semantics; faster clean/incremental test links via feature-gated `ferrux` and `tests/it/main.rs`; every production Rust module under 1,500 lines (split hotspots `<900` lines); `interlinked doctor` Grade A (`100/100`).
- **Trade-offs / Risks:** Adding a new subsystem requires placing it in the right layer and updating `importRules` in [`.agents/fitness.json`](../../.agents/fitness.json) if a new crate is added. Domain-consolidated crates (e.g., `ferrux-soc`, `ferrux-security`) must keep internal modules cleanly separated so they do not re-grow past the 1,500-line module cap. See [`docs/assurance-ledger.md`](../assurance-ledger.md) for verified security and gate coverage.
