# rlinux-nrp: Linux Subsystem Parity & Formal Verification Roadmap

**Repository:** [SamKeightley/rlinux-nrp](https://github.com/SamKeightley/rlinux-nrp)  
**Upstream Reference:** [torvalds/linux](https://github.com/torvalds/linux)  
**Source:** Exported from the *rlinux-nrp: Linux Subsystem Parity & Formal Verification Roadmap* Google Sheet.

## 1. Subsystem Parity Matrix

Mapping upstream `torvalds/linux` subsystems to deterministic, `#![forbid(unsafe_code)]` Rust crates & formal verification gates.

- **Total Subsystems Tracked:** 16 (6 bootstrapped in v0.1 / 37.5%, 1 interface defined / 6.3%, 9 planned / 56.3%)
- **Phase Breakdown:** Phase 0: 6 (37.5%) | Phase 1: 4 (25.0%) | Phase 2: 2 (12.5%) | Phase 3: 3 (18.8%) | Phase 4: 1 (6.3%)

| Upstream Linux Path | Subsystem Domain | Target rlinux-nrp Crate | Safety Ring | Replaced C Pattern | Idiomatic Safe Rust Pattern | Determinism Mechanism | Primary Verification Tool | Target Phase | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `include/uapi/asm-generic/errno*` | Error Codes & Core Handles | `rlinux-types` | Ring A: `#![forbid(unsafe_code)]` | Raw int `-ERRNO` & `void*` pointers | Exhaustive `Errno` enum & Generational Arena `GenId<T>` | Deterministic slot allocation order | Kani BMC + Rust Typecheck | Phase 0 | Bootstrapped (v0.1) |
| `arch/x86/entry/syscalls/` | Syscall ABI & Dispatch | `rlinux-abi` | Ring A: `#![forbid(unsafe_code)]` | Assembly jump tables & untyped `long` args | Validated `SyscallReq` enum & `EffectBatch` | Pure Sans-IO decoding | Kani BMC + LTP Diff | Phase 0 | Bootstrapped (v0.1) |
| `kernel/sched/` | Process & Thread Scheduler | `rlinux-sched` | Ring A: `#![forbid(unsafe_code)]` | Intrusive `rb_tree`/`list_head` & per-CPU races | Arena `Task` table + checked `u64` virtual deadline | Fuel-bounded ticks + canonical `Pid` tie-break | Kani BMC + Verus Liveness | Phase 0 | Bootstrapped (v0.1) |
| `mm/mmap.c, mm/nommu.c` | Virtual Memory & VMA Management | `rlinux-mm` | Ring A: `#![forbid(unsafe_code)]` | Raw `struct vm_area_struct` pointers & manual locking | Disjoint `Vma` table + `Pod` page pool handles | Deterministic frame allocator & checked bounds | Kani Non-Overlap Proof + Verus | Phase 0 | Bootstrapped (v0.1) |
| `fs/open.c, fs/read_write.c, fs/ramfs/` | VFS & In-Memory Filesystem | `rlinux-vfs` | Ring A: `#![forbid(unsafe_code)]` | Function pointer structs & manual dentry refcounts | Closed `InodeKind` enum + Arena `FdTable` | Deterministic inode IDs & synchronous step transitions | Kani Invariant Harness | Phase 0 | Bootstrapped (v0.1) |
| `kernel/time/` | Clocks & Timers | `rlinux-kernel` (`LogicalClock`) | Ring A: `#![forbid(unsafe_code)]` | Volatile `jiffies` & direct `RDTSC` hardware reads | Explicit `LogicalTick` & `TimerTick` events | Monotonic event-driven nanosecond counter | Deterministic Simulation (DST) | Phase 0 | Bootstrapped (v0.1) |
| `fs/binfmt_elf.c` | Static & Dynamic ELF64 Loader | `rlinux-elf` | Ring A: `#![forbid(unsafe_code)]` | Unchecked pointer casts over raw ELF headers | Safe slice parser (`zerocopy`/`Pod`) + checked segment bounds | Deterministic stack/auxv layout & seeded `AT_RANDOM` | Kani Parser Fuzz/BMC | Phase 1 | Planned |
| `kernel/fork.c, kernel/exit.c` | Process Lifecycle (`clone3`, `wait4`, `exit`) | `rlinux-sched` / `rlinux-kernel` | Ring A: `#![forbid(unsafe_code)]` | Complex `task_struct` refcount cycles | Parent-child Arena handles & explicit `Zombie` state | Canonical child `Pid` allocation & deterministic wait queue | Kani State Machine Proof | Phase 1 | Planned |
| `fs/pipe.c` | Anonymous Pipes & Fifos | `rlinux-ipc` | Ring A: `#![forbid(unsafe_code)]` | Manual ring-buffer pointer arithmetic | Safe bounded `RingBuffer<[u8; 4096]>` in Arena | Deterministic wakeup order on pipe readiness | Kani Ring-Buffer Proof | Phase 1 | Planned |
| `kernel/signal.c` | POSIX Signals & Delivery | `rlinux-signal` | Ring A: `#![forbid(unsafe_code)]` | Bitwise race conditions & unsafe `sigframe` writes | Typed `SignalSet` bitmask & `UserContext` transition | Delivery strictly at deterministic syscall/tick exit boundary | Kani + LTP Signal Suite | Phase 1 | Planned |
| `arch/x86/mm/, arch/riscv/mm/` | Hardware Page Tables & Trap Entry | `rlinux-hal-tcb` | Ring B: Verified HAL TCB | Scattered inline asm across arch directories | `HardwareSubstrate` trait + OSTD-style `Pod` frames | Deterministic trap serialization into `KernelEvent` | Verus SMT + KernMiri | Phase 2 | Interface Defined (v0.1) |
| `drivers/iommu/, drivers/virtio/` | IOMMU DMA Guards & VirtIO Drivers | `rlinux-drivers-virtio` | Ring A (Driver) + Ring B (IOMMU) | Raw DMA physical pointers & volatile MMIO casts | `DmaCoherent<Pod>` & `IoMem` capability tokens | Event-driven virtqueue completion polling | Verus IOMMU Invariant + Kani | Phase 2 | Planned |
| `fs/ext4/` (Ext2/Ext4 subset) | Persistent Block Filesystem | `rlinux-fs-ext` | Ring A: `#![forbid(unsafe_code)]` | Buffer-head raw casts & lock hierarchies | Safe `Pod` block parser + transactional journal state | Deterministic block allocation & cache eviction (LRU/FIFO) | Kani + Crash Consistency DST | Phase 3 | Planned |
| `kernel/futex/` | Fast Userspace Mutexes | `rlinux-ipc` | Ring A: `#![forbid(unsafe_code)]` | Hash bucket spinlocks & raw user-pointer atomics | Checked `UserVirtAddr` key + canonical FIFO wait queue | Strict FIFO wakeup ordered by arrival tick & `Pid` | Kani Deadlock-Freedom BMC | Phase 3 | Planned |
| `fs/eventpoll.c` | Scalable I/O Multiplexing (`epoll`) | `rlinux-vfs` | Ring A: `#![forbid(unsafe_code)]` | Unsafe intrusive ready-lists & callback lifetimes | Generational epoll interest table & readiness queue | Deterministic event ordering by registration slot | Kani + LTP Epoll Suite | Phase 3 | Planned |
| `net/ipv4/, net/unix/` | TCP/UDP/Unix Networking Stack | `rlinux-net` | Ring A: `#![forbid(unsafe_code)]` | `sk_buff` pointer gymnastics & headroom underflows | Safe slice-backed packet buffers & `smoltcp`-style FSM | Seeded ISN/ephemeral ports + deterministic timer wheel | Kani Packet Parser + DST | Phase 4 | Planned |

## 2. Phase 0–1 Syscall ABI Tracker (x86_64)

Foundational 30 Linux x86_64 syscalls rewritten in safe Rust with Sans-IO determinism and formal verification.

- **Total Syscalls Tracked:** 30
- **Bootstrapped (v0.1):** 13 (43.3%) | **Planned (Phase 1):** 16 (53.3%) | **Planned (Phase 3):** 1 (3.3%)

| x86_64 Nr | Syscall Name | Upstream Linux File | rlinux-nrp Crate | Safe Rust Handler Signature | Determinism Requirement | Verification Gate | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | `read` | `fs/read_write.c` | `rlinux-vfs` | `sys_read(pid, fd, count) -> Result<ReadOutcome, Errno>` | Synchronous bounded buffer read | Unit + Kani + DST | Bootstrapped (v0.1) |
| 1 | `write` | `fs/read_write.c` | `rlinux-vfs` | `sys_write(pid, fd, data: &[u8]) -> Result<usize, Errno>` | Deterministic console/file append | Unit + Kani + DST | Bootstrapped (v0.1) |
| 3 | `close` | `fs/open.c` | `rlinux-vfs` | `sys_close(pid, fd) -> Result<(), Errno>` | Immediate deterministic refcount decrement | Unit + Kani + DST | Bootstrapped (v0.1) |
| 8 | `lseek` | `fs/read_write.c` | `rlinux-vfs` | `sys_lseek(pid, fd, offset, whence) -> Result<u64, Errno>` | Checked `i64`/`u64` offset arithmetic | Unit + Kani | Bootstrapped (v0.1) |
| 9 | `mmap` | `mm/mmap.c` | `rlinux-mm` | `sys_mmap(pid, hint, len, prot, flags) -> Result<VirtAddr, Errno>` | Deterministic lowest-fit VMA gap selection | Unit + Kani Non-Overlap | Bootstrapped (v0.1) |
| 11 | `munmap` | `mm/mmap.c` | `rlinux-mm` | `sys_munmap(pid, addr, len) -> Result<(), Errno>` | Exact page-aligned unmap & frame reclamation | Unit + Kani | Bootstrapped (v0.1) |
| 12 | `brk` | `mm/mmap.c` | `rlinux-mm` | `sys_brk(pid, new_brk) -> Result<VirtAddr, Errno>` | Checked heap bound growth without VMA collision | Unit + Kani + DST | Bootstrapped (v0.1) |
| 24 | `sched_yield` | `kernel/sched/core.c` | `rlinux-sched` | `sys_sched_yield(pid) -> Result<(), Errno>` | Deterministic vruntime penalty & canonical next-`Pid` pick | Unit + DST | Bootstrapped (v0.1) |
| 39 | `getpid` | `kernel/sys.c` | `rlinux-sched` | `sys_getpid(pid) -> Result<Pid, Errno>` | Pure read of canonical Task `Pid` | Unit + DST | Bootstrapped (v0.1) |
| 60 | `exit` | `kernel/exit.c` | `rlinux-sched` | `sys_exit(pid, code) -> Result<StepOutcome, Errno>` | Deterministic FD/MM cleanup & reschedule | Unit + DST | Bootstrapped (v0.1) |
| 63 | `uname` | `kernel/sys.c` | `rlinux-abi` | `sys_uname() -> Result<UtsName, Errno>` | Constant reproducible `UtsName` struct (`"rlinux-nrp"`) | Unit | Bootstrapped (v0.1) |
| 228 | `clock_gettime` | `kernel/time/posix-timers.c` | `rlinux-kernel` | `sys_clock_gettime(clock_id) -> Result<Timespec, Errno>` | Reads deterministic `LogicalClock` nanoseconds | Unit + DST | Bootstrapped (v0.1) |
| 257 | `openat` | `fs/open.c` | `rlinux-vfs` | `sys_openat(pid, dirfd, path, flags, mode) -> Result<Fd, Errno>` | Lowest-available FD slot rule per POSIX | Unit + Kani + DST | Bootstrapped (v0.1) |
| 5 | `fstat` | `fs/stat.c` | `rlinux-vfs` | `sys_fstat(pid, fd) -> Result<Stat, Errno>` | Deterministic timestamps from `LogicalClock` | Kani + LTP | Planned (Phase 1) |
| 10 | `mprotect` | `mm/mprotect.c` | `rlinux-mm` | `sys_mprotect(pid, addr, len, prot) -> Result<(), Errno>` | Deterministic VMA split/merge & TLB flush effect | Kani VMA Split Proof | Planned (Phase 1) |
| 16 | `ioctl` | `fs/ioctl.c` | `rlinux-vfs` | `sys_ioctl(pid, fd, cmd, arg) -> Result<usize, Errno>` | Typed command whitelist (`TIOCGWINSZ`, etc.) | Kani | Planned (Phase 1) |
| 35 | `nanosleep` | `kernel/time/hrtimer.c` | `rlinux-sched` | `sys_nanosleep(pid, req: Timespec) -> Result<(), Errno>` | Wakeup scheduled at exact `LogicalTick + req_ns` | DST Timer Test | Planned (Phase 1) |
| 59 | `execve` | `fs/exec.c` | `rlinux-elf` | `sys_execve(pid, path, argv, envp) -> Result<UserContext, Errno>` | Deterministic ELF load & seeded `AT_RANDOM` | Kani ELF BMC + LTP | Planned (Phase 1) |
| 61 | `wait4` | `kernel/exit.c` | `rlinux-sched` | `sys_wait4(pid, target, options) -> Result<WaitOutcome, Errno>` | Canonical lowest-`Pid` zombie reaping order | Kani + LTP | Planned (Phase 1) |
| 62 | `kill` | `kernel/signal.c` | `rlinux-signal` | `sys_kill(pid, target, sig) -> Result<(), Errno>` | Queues pending signal for next syscall boundary | LTP Signal | Planned (Phase 1) |
| 72 | `fcntl` | `fs/fcntl.c` | `rlinux-vfs` | `sys_fcntl(pid, fd, cmd) -> Result<usize, Errno>` | Deterministic `FD_CLOEXEC` & `F_DUPFD` lowest-slot | LTP Fcntl | Planned (Phase 1) |
| 79 | `getcwd` | `fs/d_path.c` | `rlinux-vfs` | `sys_getcwd(pid, buf_len) -> Result<PathBuf, Errno>` | Canonical normalized path traversal | Unit + LTP | Planned (Phase 1) |
| 80 | `chdir` | `fs/open.c` | `rlinux-vfs` | `sys_chdir(pid, path) -> Result<(), Errno>` | Atomic per-task cwd Inode handle swap | Unit + LTP | Planned (Phase 1) |
| 102 | `getuid` | `kernel/sys.c` | `rlinux-sched` | `sys_getuid(pid) -> Result<Uid, Errno>` | Pure read of Task credentials | Unit | Planned (Phase 1) |
| 158 | `arch_prctl` | `arch/x86/kernel/process_64.c` | `rlinux-abi` | `sys_arch_prctl(pid, code, addr) -> Result<(), Errno>` | Emits `SetFsBase` `HardwareEffect` for TLS | Unit + QEMU Test | Planned (Phase 1) |
| 202 | `futex` | `kernel/futex/syscalls.c` | `rlinux-ipc` | `sys_futex(pid, uaddr, op, val, timeout) -> Result<usize, Errno>` | Canonical FIFO wait queue & `LogicalTick` timeout | Kani Deadlock Proof | Planned (Phase 3) |
| 231 | `exit_group` | `kernel/exit.c` | `rlinux-sched` | `sys_exit_group(pid, status) -> Result<StepOutcome, Errno>` | Terminates thread group in canonical tid order | Unit + LTP | Planned (Phase 1) |
| 292 | `dup3` | `fs/file.c` | `rlinux-vfs` | `sys_dup3(pid, oldfd, newfd, flags) -> Result<Fd, Errno>` | Checked FD bounds & deterministic close-if-open | Kani + LTP | Planned (Phase 1) |
| 293 | `pipe2` | `fs/pipe.c` | `rlinux-ipc` | `sys_pipe2(pid, flags) -> Result<(Fd, Fd), Errno>` | Allocates lowest pair (`fd0 < fd1`) & 4KB safe ring | Kani Ring Proof | Planned (Phase 1) |
| 318 | `getrandom` | `drivers/char/random.c` | `rlinux-kernel` | `sys_getrandom(pid, len, flags) -> Result<EntropyBytes, Errno>` | Seeded ChaCha20 CSPRNG stream (reproducible in DST) | DST Seed Replay | Planned (Phase 1) |

## 3. Verification & Milestone Gates

Phases 0–5 entry criteria, formal proof exit obligations, safe Rust core targets, and conformance gates.

- **Total Phases:** 6 (Phase 0 – Phase 5) | **Completed:** 1 (16.7%) | **Current Active Milestone:** Phase 1 — Static Linux Userland (BusyBox in DST)

| Phase | Milestone Name | Scope Summary | Safe Rust Core % Target | Formal Proof Exit Gate | Determinism / Conformance Exit Gate | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Phase 0 | Deterministic Sans-IO Kernel Bootstrap | Core types, generational arenas, 13 syscalls, VMA/brk/mmap, RamFS, fuel scheduler, DST simulator | 100% (`#![forbid(unsafe_code)]`) | Workspace compiles with `forbid(unsafe_code)`, `deny(panic/unwrap/arithmetic_side_effects)`, Kani arena/VMA proofs | 10,000-step multi-process DST seed replay produces identical FNV-1a state digest | Completed in v0.1 Bootstrap |
| Phase 1 | Static Linux Userland (BusyBox in DST) | ELF64 loader, `clone3`/`execve`/`wait4`, pipes, signals, 35+ syscalls | 100% (`#![forbid(unsafe_code)]`) | Kani bounded model checking across ELF parser, pipe ring buffer, and VMA split/merge | Static musl/BusyBox shell scripts execute deterministically in `rlinux-sim` | Next Up |
| Phase 2 | Verified Framekernel Bare-Metal Boot | `rlinux-hal-tcb` on QEMU x86_64 & riscv64gc, MMU page tables, IOMMU DMA isolation, VirtIO | >90% Safe Core / <10% Verified TCB | Verus SMT proofs for page-table walk, frame disjointness, and 7 Framekernel invariants + KernMiri pass | Boots into BusyBox userland on QEMU x86_64 & RISC-V64 with IOMMU enabled | Planned |
| Phase 3 | Persistent Storage & Concurrency Primitives | Safe Ext2/Ext4 VFS, page cache, `futex`, `epoll`, POSIX timers | >92% Safe Core / <8% Verified TCB | Kani crash-consistency & futex wait-queue deadlock-freedom proofs | Passes Linux Test Project (LTP) core filesystem & ipc/futex syscall suites | Planned |
| Phase 4 | Deterministic SMP & Safe Networking | Multi-core deterministic epoch messaging, TCP/UDP/Unix sockets | >94% Safe Core / <6% Verified TCB | Converos/Loom concurrency model checking + packet parser Kani proofs | Reproducible multi-core network benchmark parity with upstream Linux | Planned |
| Phase 5 | Production Hardening & WCET Certification | cgroups/namespaces subset, WCET static bounds, full ABI differential fuzzing | >95% Safe Core / <5% Verified TCB | Zero unverified `unsafe` lines in entire repository (100% of Ring B proved in Verus) | Differential fuzzing (RusyFuzz/Syzkaller harness) 0 memory-safety or ABI divergences | Planned |
