# ferrux Implementation Plan

**Repository:** `https://github.com/SamKeightley/ferrux`  
**License:** GPL-2.0-only  
**Toolchain:** Rust Edition 2024, `#![cfg_attr(not(test), no_std)]`, `#![forbid(unsafe_code)]`, zero crates.io dependencies

## 1. Charter & Non-Negotiable Guardrails

- **Ring-A Purity:** All deterministic kernel logic (`crates/ferrux-*` and root `src/`) stays `#![no_std]` (under non-test builds) and `#![forbid(unsafe_code)]`.
- **Zero External Dependencies:** No crates.io dependencies anywhere in the workspace.
- **Strict Workspace Lints:** `[workspace.lints]` forbids `unsafe_code` and denies `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::todo`, `clippy::unimplemented`, `clippy::indexing_slicing`, and `clippy::arithmetic_side_effects`.
- **Bounded Memory & Determinism:** Fixed-capacity generational arenas (`Arena<T, N>` / `GenId<T>`), checked/saturating arithmetic, canonical slot-index iteration, and FNV-1a state hashing (`DeterministicHasher`).
- **Ring-A / Ring-B Boundary:** Ring-A emits declarative `HardwareEffect` commands (`EffectBatch`); Ring-B implements `HardwareSubstrate` (`crates/ferrux-hal-tcb`) to perform architecture-specific execution (address-space switching, TLB flushes, console writes, halting).

## 2. Baseline Reconciliation (`src/` vs `crates/ferrux-*`)

The repository currently houses two complementary layers on `main`:

1. **Root `ferrux` Primitives Crate (`src/`):**
   - Slices 1–224 implement Linux-compatible `lib/` primitives (bitmaps, maple trees, XArray, IDR/IDA, string/kstrto/ctype/math/CRC/hash/crypto/compression, `seq_buf`, `vsprintf`, `seq_file`).
   - Four kernel-facing modules also live in `src/`:
     - `src/uapi.rs` — typed `x86_64` syscall numbers, capability flags, `UtsName`, and `HardwareEffect` batch (overlaps conceptually with `crates/ferrux-abi`).
     - `src/hal_tcb.rs` — sanitized `UserContext` and `HardwareSubstrate` contract (overlaps conceptually with `crates/ferrux-hal-tcb`).
     - `src/elf64.rs` — safe slice-based static `ET_EXEC`/`ET_DYN` `x86_64` ELF64 loader (not yet mirrored as a `crates/ferrux-*` crate).
     - `src/ipc.rs` — bounded anonymous `Pipe` ring buffer with `EPIPE`/`EAGAIN`/EOF semantics (not yet wired into `crates/ferrux-vfs` or `crates/ferrux-kernel`).
2. **Modular Sans-IO Workspace (`crates/ferrux-*`):**
   - `ferrux-types`: `Errno`, `Pid`, `Fd`, `Uid`, `Gid`, `VirtAddr`, `LogicalTick`, `Timespec`, `Arena<T, N>`, `GenId<T>`, `DeterministicHasher`.
   - `ferrux-abi`: `nr::SYS_*`, `OpenFlags`, `ProtFlags`, `Whence`, `ClockId`, `UtsName`, `SyscallReq`/`SyscallResp`, `decode_syscall`, `HardwareEffect`, `EffectBatch`.
   - `ferrux-hal-tcb`: `HardwareSubstrate` trait defining the Ring-B execution contract.
   - `ferrux-mm`: `SafeFrame`, `Vma`, `AddressSpace`, `MemoryManager` (`create_space`, `set_space_owner`, `destroy_space`, `sys_brk`, `sys_mmap_anon`, `sys_munmap`).
   - `ferrux-sched`: `TaskState`, `Task`, `Scheduler` (deterministic `(vruntime_ns, pid.0)` selection, `spawn_task`, `account_and_reschedule`, `sys_sched_yield`, `sys_exit`).
   - `ferrux-vfs`: `InodeKind`, `Inode`, `OpenFile`, `FdTable`, `VfsState` (RamFS, `/dev/{null,zero,console}`, `sys_openat`, `sys_close`, `sys_read`, `sys_write`, `sys_lseek`).
   - `ferrux-kernel`: `KernelEvent`, `StepOutcome`, `DeterministicKernel::step()`, `verify_all_invariants()`, `state_digest()`, Kani proof harness.
   - `ferrux-sim`: 10,000-step dual-run DST runner asserting identical state digests and substrate stats.

### `UtsName` Alignment Note

`crates/ferrux-abi/src/lib.rs` defines `UtsName` with five 65-byte NUL-terminated fields (`sysname`, `nodename`, `release`, `version`, `machine`) returning `"ferrux"` as `nodename` and `"6.12.0-ferrux-0.1"` as `release`. Reconciling `src/uapi.rs` and `crates/ferrux-abi` (including deciding whether `domainname` is required by target libc callers) should happen before exposing a unified UAPI crate.

## 3. Phases 0–5 Roadmap & Dependencies

### Phase 0 — Foundation & Determinism Hardening (Current)
- Keep `main` green with `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
- Enforce capacity checks before mutation in `sys_openat`, POSIX zero-length `sys_write` semantics, `Errno::Eio` on `EffectBatch` saturation, full subsystem state hashing (`vfs`, `mm`, `sched`), real `AddressSpace::owner` assignment in `spawn_process`, and `decode_syscall` in `ferrux-abi`.
- Expand `ferrux-sim` DST coverage to 10,000 transitions exercising `Read`, `Close`, `Munmap`, `Brk`, and `Exit` while asserting identical digests and stats.
- Widen `proof_mmap_preserves_vma_non_overlap` Kani unwind bound to cover the full 64-step gap search.
- *Exit criterion:* All DST and invariant checks green; zero Clippy denials.

### Phase 1 — Process Lifecycle, IPC & UAPI Deduplication
- **Depends on:** Phase 0.
- Wire `wait4` / zombie reaping so `SyscallReq::Exit` transitions to a reapable state rather than immediately freeing resources (resolving the `TODO(phase-1)` in `crates/ferrux-kernel`).
- Integrate `src/ipc.rs` anonymous `Pipe` semantics into `ferrux-vfs` (`pipe2`, `dup`/`dup2`).
- Consolidate duplicated definitions between `src/{uapi,hal_tcb}.rs` and `crates/ferrux-{abi,hal-tcb}`.
- Add `fork`/`clone` (copy or bounded eager clone) and `getppid`/`setpgid` syscall paths.

### Phase 2 — Executable Loading & User Buffer Boundary
- **Depends on:** Phase 1.
- Integrate `src/elf64.rs` static `ET_EXEC`/`ET_DYN` loader with `ferrux-mm` to populate user VMAs (`PT_LOAD`, stack, `auxv`, `argv`/`envp`) for `execve`.
- Define safe user-buffer copy helpers at the Ring-B boundary so `SYS_WRITE` and `SYS_OPENAT` populate validated slices instead of `&[]` in `decode_syscall`.
- Reuse root `ferrux` `lib/` primitives (`string`, `kstrtox`, `cpio`) where needed for initramfs unpacking.

### Phase 3 — Extended VFS, Signals & Time
- **Depends on:** Phase 1.
- Add hierarchical path resolution, `stat`/`fstat`, `getdents64`, `unlink`, and bounded `initramfs` (via `earlycpio`).
- Add deterministic signal delivery model (`sigaction`, `sigprocmask`, `kill`, pending bitsets) checked on syscall return.
- Expand `ClockId` and timer queues while preserving logical-clock determinism.

### Phase 4 — Bare-Metal Ring-B Substrate (`x86_64` First)
- **Depends on:** Phase 2 and Phase 3.
- Implement a dedicated minimal Ring-B crate providing boot entry, paging/TLB, IDT/syscall trap frame, and serial console implementing `HardwareSubstrate`.
- Isolate and minimize any hardware-required `unsafe` solely inside Ring-B behind documented safety invariants and hardware tests (QEMU headless boot).

### Phase 5 — Differential Testing, Formal Proofs & Userspace Bring-Up
- **Depends on:** Phase 4.
- Expand Kani harnesses across `ferrux-vfs`, `ferrux-mm`, `ferrux-sched`, and `ferrux-abi::decode_syscall`.
- Run differential syscall/errno checks against Linux LTP subsets and boot a minimal static userspace payload under QEMU.
