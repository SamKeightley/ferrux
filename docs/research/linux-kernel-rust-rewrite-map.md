# Linux Kernel Rust Rewrite Map & Deterministic Architecture Notes

**Sources:** Consolidated from the *Rewrite linux in Rust* Gemini Notebook chats (Linux Kernel Rust Rewrite Map and deterministic rewrite design session, 2026-12-29).

## 1. Core Architecture: Inside-Out Framekernel + Sans-IO Determinism

- **Ring A — Sans-IO Deterministic State-Machine Core (`#![forbid(unsafe_code)]`, `#![no_std]`):** Process scheduling, virtual memory, VFS, IPC, and Linux x86_64 syscall handling run as pure transitions: `DeterministicKernel::step(&mut self, event: KernelEvent) -> Result<StepOutcome, Errno>`. Replaces C intrusive lists with generational arenas (`Arena<T, N>` / `SlotTable`), vtables with exhaustive enums, and `-ERRNO` with `Result<SyscallResp, Errno>`.
- **Bit-Exact Determinism:** Time advances strictly via `KernelEvent::TimerTick` and fixed syscall fuel (`LogicalTick`). Scheduler ties break canonically by `(vruntime_ns, Pid)`. Resource slots allocate lowest free index. State digests use deterministic `xxh64` / FNV-1a hashing.
- **Ring B — Framekernel Verified Hardware Boundary (`hal_tcb.rs`):** Isolates privileged Ring-0 operations (`CR3`/`satp`, trap frames, IOMMU, MMIO) behind the safe `HardwareSubstrate` trait and sanitized `UserContext` (omitting `IF`/`IOPL`), emitting declarative `HardwareEffect` batches.

## 2. Wave 1 Pushed vs. Wave 2 Staged (`feat/deterministic-kernel-subsystems`)

- **Wave 1 Pushed (commit `b4ad2443`):** `src/uapi.rs` (typed x86_64 syscall numbers, `Pid`/`Fd`/`Uid`/`Gid`/`VirtAddr`, `7.4.0-rlinux-nrp` `UtsName`, `HardwareEffect` batch), `src/hal_tcb.rs` (`UserContext`, `HardwareSubstrate`), `src/elf64.rs` (safe static `ET_EXEC`/`ET_DYN` ELF64 loader), `src/ipc.rs` (bounded 256-byte anonymous Pipe ring buffer).
- **Wave 2 Planned (Primitives-First):** `src/primitives.rs` (`SlotTable`, `IntervalMap`, `RingChannel`, `Xxh64Hasher`), `src/mm.rs` (`MapleTree` VMA tracking, `brk`/`mmap`/`mprotect`/`munmap`), `src/vfs.rs` (RamFS, `/dev/{null,zero,console}`, lowest-slot FD table), `src/sched.rs` (fuel-bounded virtual-runtime scheduler), and `src/kernel.rs` (`DeterministicKernel::step()` + `verify_all_invariants()`).

## 3. Linux v7.4 Subsystem Comparison

| Linux Domain | Upstream Linux v7.4 (Rust-for-Linux) | rlinux-nrp Rewrite |
| --- | --- | --- |
| Syscall ABI & ELF (`include/uapi/`, `fs/binfmt_elf.c`) | bindgen headers; entry & ELF loader in C | Wave 1: `uapi.rs`, `elf64.rs`; dynamic linking & ~450+ syscalls pending |
| Arch & Hardware TCB (`arch/*`) | Predominantly C/asm; thin arch bindings | Wave 1: `hal_tcb.rs`; bare-metal boot & `rlinux-sim` pending |
| Process & Scheduling (`kernel/sched/`) | Wrappers for workqueues/tasks/SRCU; EEVDF in C | Wave 2 staged: `sched.rs`; lacks `fork`/`clone`, `wait4`, signals, `futex`, SMP |
| Memory Management (`mm/`) | `KBox`/`KVVec`, folio/VMA abstractions; core in C | Wave 2 staged: `mm.rs`; lacks CoW faults, PTE sync, page cache, swap |
| VFS (`fs/`, `io_uring/`) | Traits for pseudo-FS/debugfs/configfs | Wave 2 staged: `vfs.rs`; lacks mounts, `stat`/`getdents64`, `epoll`, `io_uring`, procfs |
| IPC (`ipc/`, Android Binder) | C Android Binder replaced by `rust_binder` | Wave 1: `ipc.rs`; lacks VFS `pipe2` wiring, `AF_UNIX`, shm, `eventfd` |
| Block & Storage (`block/`, `drivers/nvme/`) | blk-mq bindings, `rnull`, experimental NVMe | Not started (volatile RamFS only) |
| Networking (`net/`) | PHY drivers & Netlink; TCP/IP in C | Not started |
| Device Drivers (`drivers/`) | Apple AGX, NVIDIA Nova, `fwctl`, DRM | Stub: `/dev/console` in Wave 2 |
| Security & Verification (`security/`, `kernel/bpf/`) | Compile-time safety; LSMs/eBPF in C | Types + `verify_all_invariants()` + `xxh64` state digest |

## 4. Critical-Path Roadmap Beyond Wave 2

1. Implement `rlinux-sim` deterministic fuzzer and bare-metal x86_64 TCB crate (`hal_tcb.rs` backends).
2. Full POSIX process lifecycle & dynamic ELF (`fork`/`clone`, `execve`, `wait4`, `PT_INTERP`).
3. VFS–IPC integration (`pipe2`, `dup2`/`fcntl`, `stat`/`getdents64`), `futex`, signals, and `poll`/`epoll`.
4. Line-disciplined TTY/PTY and `AF_UNIX` sockets with `SCM_RIGHTS`.
5. VirtIO-blk/net drivers, persistent storage, and `no_std` TCP/IP stack.
