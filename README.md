# rlinux-nrp

**Deterministic, `#![forbid(unsafe_code)]`, Idiomatic Rust Rewrite of the Linux Kernel ABI & Core Subsystems**

* **Project Repository:** <https://github.com/SamKeightley/rlinux-nrp>
* **Reference Upstream Baseline:** <https://github.com/torvalds/linux>

## Architectural Overview

`rlinux-nrp` re-architects Linux around a **Sans-IO Deterministic State-Machine Core** paired with a **Framekernel Hardware Substrate boundary**:

1. **100% Safe Rust Kernel Core (`#![forbid(unsafe_code)]`):** Every subsystem crate (`rlinux-types`, `rlinux-abi`, `rlinux-mm`, `rlinux-sched`, `rlinux-vfs`, `rlinux-kernel`, `rlinux-sim`) compiles under workspace-wide `unsafe_code = "forbid"`, panic-free Clippy gates (`unwrap_used = "deny"`, `indexing_slicing = "deny"`), and checked integer arithmetic (`arithmetic_side_effects = "deny"`).
2. **Bounded Generational Arenas (`Arena<T, N>` & `GenId<T>`):** Intrusive C linked lists (`struct list_head`) and raw pointers are replaced with fixed-capacity generational handles that eliminate use-after-free and lifetime aliasing while guaranteeing deterministic memory bounds.
3. **Bit-Exact Determinism & DST (`rlinux-sim`):** Time advances exclusively via explicit `KernelEvent::TimerTick` transitions (`LogicalClock`), scheduler ties break canonically by `Pid`, and the entire multi-process kernel state hashes deterministically (FNV-1a 64-bit digest) for FoundationDB/TigerBeetle-style Deterministic Simulation Testing.
4. **Minimal Verified Hardware Boundary (`rlinux-hal-tcb`):** Privileged CPU/MMU/IOMMU side effects are emitted as declarative `HardwareEffect` values and executed behind the `HardwareSubstrate` trait intended for deductive SMT verification (Verus / Kani).

## Workspace Crates

| Crate | `#![no_std]` | Role |
| :--- | :---: | :--- |
| `crates/rlinux-types` | Yes | Linux `Errno`, `Pid`, `Fd`, `VirtAddr`, `Timespec`, and generational `Arena<T, N>` |
| `crates/rlinux-abi` | Yes | Linux `x86_64` syscall numbers, validated `SyscallReq` decoder, `UtsName`, `HardwareEffect` |
| `crates/rlinux-mm` | Yes | Deterministic VMA table, safe `Pod` 4 KiB page pool, `brk`, `mmap`, `munmap` |
| `crates/rlinux-sched` | Yes | Deterministic virtual-deadline / fuel scheduler with canonical `Pid` tie-breaking |
| `crates/rlinux-vfs` | Yes | Deterministic RamFS, `/dev/{null,zero,console}`, FD tables, `openat`, `read`, `write`, `close`, `lseek` |
| `crates/rlinux-hal-tcb` | Yes | Safe `HardwareSubstrate` boundary & 7 Framekernel soundness invariant contracts |
| `crates/rlinux-kernel` | Yes | Top-level `DeterministicKernel::step()` state machine, invariant auditor, Kani harnesses |
| `crates/rlinux-sim` | Host | Deterministic Simulation Testing (DST) multi-process workload & digest verifier |

## Quick Start

```bash
# Execute unit and integration tests across all crates
cargo test --workspace

# Verify zero-unsafe, panic-free, and overflow-checked lints
cargo clippy --workspace --all-targets -- -D warnings

# Run the Deterministic Simulation Testing (DST) multi-process harness
cargo run -p rlinux-sim
```
