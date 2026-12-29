# 0001: Canonical `crates/ferrux-*` Workspace & Consolidation

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

On `main` (`a4bb01e9`), the repository carries two overlapping kernel-facing layers:

1. **Legacy root modules in `src/`:** Alongside the `lib/` primitives library (Slices 1–224), four kernel-facing modules live at the repository root:
   - `src/uapi.rs` — typed `x86_64` syscall numbers, capability flags, `UtsName`, and `HardwareEffect` batch.
   - `src/hal_tcb.rs` — sanitized `UserContext` and `HardwareSubstrate` Ring-B contract.
   - `src/elf64.rs` — safe slice-based static `ET_EXEC`/`ET_DYN` `x86_64` ELF64 loader.
   - `src/ipc.rs` — bounded anonymous `Pipe` ring buffer with `EPIPE`/`EAGAIN`/EOF semantics.
2. **Modular sans-IO workspace in `crates/ferrux-*`:** `ferrux-types`, `ferrux-abi`, `ferrux-hal-tcb`, `ferrux-mm`, `ferrux-vfs`, `ferrux-sched`, `ferrux-kernel`, and `ferrux-sim`.

Maintaining duplicate definitions across both layers has already introduced concrete drift:

- **`UtsName::release` drift:** `src/uapi.rs` returns `"7.4.0-ferrux"`, whereas `crates/ferrux-abi/src/lib.rs` returns `"6.12.0-ferrux-0.1"`.
- **`Errno` variant naming drift:** `src/errno.rs` defines unprefixed variants (`Errno::Perm`, `Errno::Noent`, `Errno::TooBig`), whereas `crates/ferrux-types/src/lib.rs` defines `E`-prefixed variants (`Errno::Eperm`, `Errno::Enoent`, `Errno::Einval`, `Errno::Enospc`).
- **Syscall constant drift:** `src/uapi.rs` defines additional `nr::SYS_*` constants (`SYS_MPROTECT`, `SYS_EXECVE`, `SYS_WAIT4`, `SYS_EXIT_GROUP`, `SYS_DUP3`, `SYS_PIPE2`, `SYS_GETRANDOM`) not yet present in `crates/ferrux-abi`.

## Decision

1. **Canonical workspace:** `crates/ferrux-*` is the sole canonical home for kernel subsystems, ABI/UAPI definitions, the Ring-B `HardwareSubstrate` boundary, ELF loading, signals, and IPC. The root `ferrux` crate (`src/`) remains strictly the `#![no_std]` Linux `lib/` primitives library (bitmaps, maple tree, XArray, IDR/IDA, string, math, CRC, crypto, compression, `seq_*`).
2. **Canonical `UtsName` release string:** Standardize `UtsName::deterministic_default().release` on `"7.4.0-ferrux"`. Update `crates/ferrux-abi/src/lib.rs` from `"6.12.0-ferrux-0.1"` to `"7.4.0-ferrux"` during Phase 1 ABI alignment so both historical sources match.
3. **Canonical `Errno` naming:** Standardize all workspace crates and new kernel code on `E`-prefixed variant names (`Errno::Einval`, `Errno::Enospc`, `Errno::Ebadf`, `Errno::Enoent`, etc.) as defined in `crates/ferrux-types/src/lib.rs`.
4. **Canonical `state_digest()` contract:** `DeterministicKernel::state_digest()` hashes `clock`, `sched`, `mm`, and `vfs` using FNV-1a 64-bit (`DeterministicHasher`). As Phase 1 crates land, every new stateful subsystem (`ipc`, `signal`, and zombie/process-group state) must implement `hash_state(&mut DeterministicHasher)` with canonical slot-index iteration and be included in `state_digest()`.

## Migration Sequence

Duplicate root kernel-facing modules will be retired in order once their Phase 1 workspace replacements land and pass workspace tests, Clippy, and DST verification:

1. **Deduplicate `src/uapi.rs` and `src/hal_tcb.rs`:**
   - Migrate remaining `nr::SYS_*` constants and capability types into `crates/ferrux-abi`, updating `UtsName::release` to `"7.4.0-ferrux"`.
   - Confirm `UserContext` and `HardwareSubstrate` requirements in `crates/ferrux-hal-tcb`.
   - Retire `src/uapi.rs` and `src/hal_tcb.rs`.
2. **Extract `crates/ferrux-ipc`:**
   - Port bounded anonymous `Pipe` ring-buffer semantics (`EPIPE`, `EAGAIN`, EOF) from `src/ipc.rs` into `crates/ferrux-ipc` using `ferrux-types` `E`-prefixed `Errno`.
   - Wire `pipe2` and FD sharing (`dup`/`dup2`/`dup3`) through `ferrux-vfs` and include IPC state in `state_digest()`.
   - Retire `src/ipc.rs`.
3. **Introduce `crates/ferrux-signal`:**
   - Add deterministic pending/blocked signal bitsets, `rt_sigaction`, `rt_sigprocmask`, and `kill` checked on syscall return.
   - Include signal state in `state_digest()`.
4. **Extract `crates/ferrux-elf`:**
   - Port the safe slice-based static `ET_EXEC`/`ET_DYN` `x86_64` ELF64 loader from `src/elf64.rs` into `crates/ferrux-elf` using `ferrux-types` `E`-prefixed `Errno`.
   - Integrate with `ferrux-mm` for `execve` VMA population (`PT_LOAD`, stack, `auxv`, `argv`/`envp`).
   - Retire `src/elf64.rs`.

## Alternatives Considered

- **Merge `crates/ferrux-*` back into the single root `src/` crate:** Rejected because separating Ring-A subsystems into distinct `#![no_std]`, `#![forbid(unsafe_code)]` crates enforces clean dependency boundaries (e.g., keeping `ferrux-hal-tcb` minimal and isolating `ferrux-sim` test harnesses).
- **Adopt unprefixed `Errno` variants from `src/errno.rs`:** Rejected because `E`-prefixed names (`Errno::Einval`, `Errno::Enospc`) match POSIX/Linux C constants verbatim and prevent shadowing with common domain identifiers.

## Consequences

- **Positive:** Single source of truth for syscall numbers, `UtsName`, `Errno`, Ring-B contracts, and kernel subsystems; removes silent drift across duplicate modules and clarifies Phase 1 crate boundaries.
- **Trade-offs / Risks:** Requires keeping `src/{uapi,hal_tcb,elf64,ipc}.rs` temporarily during Phase 1 until each replacement crate lands and passes `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and the 10,000-step `ferrux-sim` DST digest check.
