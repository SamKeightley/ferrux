# Ferrux — Linux Kernel Rust Rewrite Tracker

**Baseline Commit:** [4a23fd245566fd9eb2c538fefc1cb0a145b1c273](https://github.com/stkeights/ferrux/commit/4a23fd245566fd9eb2c538fefc1cb0a145b1c273) (`main`, after merging wave PRs #204 and #206–#211 sequentially on top of `b59dab54e5619d8628715b46249c84e14568cd1e`)
**Previous Baseline:** [09dc080c7c6e296275d622adbd8a265797575480](https://github.com/stkeights/ferrux/commit/09dc080c7c6e296275d622adbd8a265797575480) (`feat(systemdunit): add zero-allocation systemd unit file parser crate`, `2026-12-30T22:55:44Z`)
**Architecture Reference:** [Linux Kernel Rust Rewrite Map & Subsystem Comparison](https://docs.google.com/document/d/1kC7Ulv5YN-QT0MF71jlnVmcm2l1GaDxd3639H6WG1vY/edit)
**Safety Backup Branch:** `backup/pre-reset-6a5dce98` (points to pre-reset HEAD `6a5dce98c04acac55225ac6d1dd56296413eb096`, preserving history prior to removing the 404 post-`09dc080c` synthetic `ferrux-procnet*` crates).

**Scope Note:** The full `torvalds/linux` repository contains tens of thousands of source files, the vast majority of which are board-specific architecture code and vendor device drivers. This tracker deliberately scopes strictly to the real **core kernel subsystems and files** aligned with the *Linux Kernel Rust Rewrite Map & Subsystem Comparison* spec across 9 domains (`include/uapi/`, `arch/x86/`, `init/` & `kernel/`, `mm/`, `fs/`, `ipc/`, `net/`, `block/` & core `drivers/`, and `lib/`). Zero invented files and zero synthetic `/proc/net` template families are tracked here.

## Summary Status at `4a23fd24`

- **Tracked Core Linux Entries:** 50
  - **Completed:** 10 *(unchanged from `09dc080c`)*
  - **Partial:** 38 *(up from 35: `kernel/fork.c`, `mm/memory.c`, and `mm/filemap.c`/`mm/swapfile.c` moved from Not Started to Partial)*
  - **Not Started:** 2 *(down from 5: `arch/x86/kernel/setup.c` and `block/blk-core.c`/`block/blk-mq.c` remain Not Started)*
- **Repository Inventory at `4a23fd24`:**
  - **Root `src/`:** 166 files (162 `.rs` files; 141 excluding `_tests.rs`, `_kunit_data.rs`, and `_tables.rs`)
  - **`crates/` directories:** 112 crates total (0 `ferrux-procnet*` crates)
  - **Root `Cargo.toml` workspace members:** 110 (`.` + 109 crates)
  - **Wired into `ferrux-kernel/Cargo.toml` (13 crates):** `ferrux-types`, `ferrux-abi`, `ferrux-mm`, `ferrux-sched`, `ferrux-vfs`, `ferrux-signal`, `ferrux-ipc`, `ferrux-elf`, `ferrux-timer`, `ferrux-net`, `ferrux-futex`, `ferrux-epoll`, `ferrux-proc`
  - **Present in `crates/` but NOT in root `Cargo.toml` workspace members (3 crates):** `ferrux-pcie-aer`, `ferrux-systemdunit`, `ferrux-tpm-eventlog`
  - **Binary crate with no `src/lib.rs`:** `ferrux-sim`

## Wave Consolidation Status (7 Merged / 3 Pending)

### Merged Tracks Consolidated in This Update (`docs/tracker-fragments/`)

All 7 tracker fragments currently on `main` under `docs/tracker-fragments/` have been folded into the Core Linux Kernel Rewrite Matrix below (fragment files are retained as audit records):

| PR | Branch | Merge Commit | Fragment File | Tests | Consolidated Scope |
| :--- | :--- | :--- | :--- | :--- | :--- |
| #204 | `feat/io-uring-epoll-readiness` | `08ea254d761d7231205ed16ddff3496ed23e6fc8` | `docs/tracker-fragments/io-uring-epoll-readiness.md` | 28/28 | `ferrux-epoll` push/pull readiness module; `ferrux-io-uring` validated SQE/CQE dispatcher |
| #206 | `feat/kernel-fork-execve` | `de2836a2a8cc9db1649d71af090bc186611d9db7` | `docs/tracker-fragments/kernel-fork-execve.md` | 48/48 | `ferrux-kernel` `sys_fork`, `sys_clone`, `sys_execve`, `ProcessStateTable`, `AuxvBuilder` |
| #207 | `feat/mm-cow-faults` | `83666c068fa4c9e824ae2122be4f167e22c3ddd3` | `docs/tracker-fragments/mm-cow-faults.md` | 55/55 | `ferrux-mm` CoW page faults & refcounted frames; `ferrux-swap` refcounted slots & `SwapAllocator` |
| #208 | `feat/drivers-tty-pty-console` | `77aab83ebb680938769ffefba519535e1b20b625` | `docs/tracker-fragments/drivers-tty-pty-console.md` | 31/31 | `ferrux-tty` `CharDevice`/`ConsoleDevice`/`TtyDevice` traits; `ferrux-pty` & `ferrux-uart` adapters |
| #209 | `feat/fs-ext2-mount-initramfs` | `833de1d148c6523a2ca8a4bf0b5f1033a924cd2b` | `docs/tracker-fragments/fs-ext2-mount-initramfs.md` | 30/30 | `ferrux-ext2`/`ferrux-initramfs` `vfs_adapter`; `ferrux-mount` `RootMount` unification |
| #210 | `feat/ipc-subsystem-wiring` | `fb5f1cd7b1b9cd4b2c11855d7fd488c2425ffe0d` | `docs/tracker-fragments/ipc-subsystem-wiring.md` | 43/43 | `ferrux-shm`, `ferrux-msg`, `ferrux-mqueue`, `ferrux-sem`, `ferrux-eventfd` invariant/hash/errno alignment |
| #211 | `feat/fs-virtual-mounts` | `4a23fd245566fd9eb2c538fefc1cb0a145b1c273` | `docs/tracker-fragments/fs-virtual-mounts.md` | 30/30 | `ferrux-tmpfs`, `ferrux-devtmpfs`, `ferrux-procfs` deterministic VFS mount adapters |

### Unmerged / Pending Patch Tracks (3/10)

| Track / PR | Branch & Ref | Status | Pending Artifact / Note |
| :--- | :--- | :--- | :--- |
| PR #205 `drivers-virtio-nvme-blk` | `feat/drivers-virtio-nvme-blk` (`41ff601e`) | Pending (Partial) | 6/7 files pushed; 61 KB `crates/ferrux-drivers-virtio/src/lib.rs` remains in `drivers-virtio-nvme-blk.patch`. `block/blk-core.c`, `block/blk-mq.c` remain **Not Started** on `main`. |
| `net-tcpip-netlink-wiring` | `feat/net-tcpip-netlink-wiring` (`6bdf3bfa`) | Pending | Tracker fragment pushed on branch; large source files (~154 KB) remain in `net-tcpip-netlink-wiring.patch`. |
| `hal-x86-64-adapters` | `feat/hal-x86-64-adapters` (`b59dab54`) | Pending | 5 commits held in `hal-x86-64-adapters.patch`; not yet merged to `main`. |

## Unlisted Crate Disposition (`Cargo.toml` Recommendations)

Three crates exist under `crates/` outside root `Cargo.toml` workspace members:

- **Add to root `Cargo.toml` later (2 kernel-domain crates):**
  - `ferrux-pcie-aer`: Already inherits workspace metadata (`version.workspace = true`, etc.) and depends on `ferrux-types`; belongs in the workspace once PCIe AER wiring is scheduled.
  - `ferrux-tpm-eventlog`: Already inherits workspace metadata and depends on `ferrux-types`; belongs in the workspace once TPM/measured-boot event log parsing is scheduled.
- **Move out of kernel repo (1 userspace crate):**
  - `ferrux-systemdunit`: Standalone zero-allocation `.service`/`.socket`/`.timer` parser with no kernel-crate dependencies; belongs in a separate userspace repository rather than the Linux kernel rewrite workspace.

## Next Real Task Queue (`rlinux-nrp` Critical Path)

1. ~~**Bind `pipe_create()` into `ferrux-vfs` (`fs/pipe.c`):**~~ **Completed** in `feat/fs-pipe-vfs-binding` (`InodeKind::Pipe`, `S_IFIFO`, `insert_pipe_pair`, `pipe_id_for_fd`, `close_fd`, `sys_pipe`, and `Read`/`Write`/`Close` dispatch in `ferrux-kernel`).
2. **Finish `fork`/`clone` & `execve` cross-crate integration (`kernel/fork.c`, `fs/binfmt_elf.c`, `mm/memory.c`):** PR #206 (`sys_fork`, `sys_clone`, `sys_execve`) and PR #207 (`ferrux-mm` CoW/refcounts) are merged, but `ferrux-mm` `AddressSpace` and `ferrux-vfs` `FdTable` arenas remain private; add cross-crate cloning hooks, write initial `argv`/`envp`/`auxv` stack bytes into `SafeFrame` pages, and support `CLONE_THREAD`, `CLONE_CHILD_CLEARTID`, and `PT_INTERP`/shebang.
3. **Wire readiness & `io_uring` into `ferrux-kernel` (`fs/eventpoll.c`, `io_uring/io_uring.c`):** PR #204 hardened both crates; connect `ReadinessProvider` to live pipes/sockets/TTYs/eventfds and add `ferrux-io-uring` dependency in `ferrux-kernel`.
4. **Land `hal-x86-64-adapters` & build bootable target (`arch/x86/`):** Apply the pending patch track, wire `ferrux-hal-tcb` and `ferrux-hal-x86-64` to a real bare-metal x86_64 entry/trap/CR3 stub, and build a runnable QEMU/boot harness and `ferrux-sim` runner.
5. **Wire virtual mounts, root mount, TTY/PTY, and IPC into `ferrux-kernel`:** Add workspace path dependencies and syscall routing for `ferrux-tty`/`ferrux-pty`/`ferrux-uart` (PR #208), `ferrux-mount`/`ferrux-ext2`/`ferrux-initramfs` (PR #209), `ferrux-shm`/`ferrux-msg`/`ferrux-mqueue`/`ferrux-sem`/`ferrux-eventfd` (PR #210), and `ferrux-tmpfs`/`ferrux-devtmpfs`/`ferrux-procfs` (PR #211).
6. **Land storage & networking patch tracks (`block/`, `drivers/virtio/`, `net/ipv4/`):** Apply PR #205 (`drivers-virtio-nvme-blk.patch`) and `net-tcpip-netlink-wiring.patch`, then build a minimal `blk-mq`-style queue abstraction wired to VFS/filesystems and `AF_UNIX` `SCM_RIGHTS`.
7. **Apply unlisted crate disposition:** Add `ferrux-pcie-aer` and `ferrux-tpm-eventlog` to root `Cargo.toml` in a dedicated Cargo PR and move `ferrux-systemdunit` to a userspace repository.

## Core Linux Kernel Rewrite Matrix

### 1. `include/uapi/` — Syscall ABI, Errno & Core Types

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `include/uapi/asm-generic/unistd.h`, `arch/x86/entry/syscalls/syscall_64.tbl` | `src/uapi.rs`, `crates/ferrux-abi` (1,297 lines, wired) | Partial | Core syscall numbers, `SyscallReq`/`SyscallResp`, `UtsName` typed; ~450+ Linux syscalls not yet mapped. |
| `include/uapi/asm-generic/errno.h`, `errno-base.h` | `src/errno.rs`, `crates/ferrux-types` (672 lines, wired) | Completed | Typed `Errno` enum with POSIX/Linux coverage; `#![forbid(unsafe_code)]`. |
| `include/uapi/linux/types.h` | `src/uapi.rs`, `crates/ferrux-types` (wired) | Completed | `Pid`, `Fd`, `Uid`, `Gid`, `VirtAddr`, `GenId`, `PhysAddr` newtypes. |
| `include/uapi/linux/elf.h` | `src/elf64.rs`, `crates/ferrux-elf` (2,148 lines, wired) | Partial | Static `ET_EXEC`/`ET_DYN` ELF64 loader; no `PT_INTERP` or dynamic relocations. |

### 2. `arch/x86/` — Entry, GDT/TSS, Paging, Traps & HAL TCB

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `arch/x86/entry/entry_64.S` | `crates/ferrux-hal-x86-64` (1,409 lines, unwired) | Partial | Safe Ring-B model exists; not wired into `ferrux-kernel` or bare-metal boot. Pending track `hal-x86-64-adapters` (`b59dab54`) unmerged. |
| `arch/x86/kernel/cpu/common.c` (GDT/TSS) | `crates/ferrux-hal-x86-64` (unwired) | Partial | Crate exists; Ring-0 descriptor table load backend pending. |
| `arch/x86/mm/init_64.c` (paging, CR3) | `crates/ferrux-hal-x86-64` (unwired) | Partial | Page-table descriptors exist; live CR3/TLB flush backend pending. |
| `arch/x86/kernel/traps.c`, `arch/x86/kernel/idt.c` | `src/hal_tcb.rs`, `crates/ferrux-hal-tcb` (981 lines, unwired), `crates/ferrux-hal-x86-64` | Partial | `UserContext`, `HardwareSubstrate`, `HardwareEffect` defined; HAL crates not wired into `ferrux-kernel`. |
| `arch/x86/kernel/setup.c` (boot / firmware handoff) | *(none)* | Not Started | No runnable x86_64 kernel binary or QEMU boot harness. |

### 3. `init/` & `kernel/` — Process Lifecycle, Scheduling, Futex, Signals & Time

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `init/main.c` | `crates/ferrux-kernel/src/lib.rs` (1,481 lines) | Partial | `DeterministicKernel::step()` and `verify_all_invariants()` wired across 13 crates; no bare-metal `kmain` or QEMU boot target. |
| `kernel/fork.c` (`fork`/`vfork`/`clone`/`clone3`) | `crates/ferrux-kernel/src/process.rs` (739 lines), `crates/ferrux-kernel/src/lib.rs` | Partial | PR #206 (`de2836a2`, 48/48 tests): deterministic `sys_fork()` and `sys_clone(flags, child_stack, tls)` with `CloneFlags`, 16-byte stack checks, rollback, `ProcessStateTable` cloning, `O_CLOEXEC`/pipe descriptors, `CLONE_SETTLS`, `CLONE_PARENT`, and `sys_wait4` cleanup. Gaps: private `ferrux-mm`/`ferrux-vfs` arenas (no cross-crate CoW/OpenFile refcount sharing yet), no `CLONE_THREAD`/`CLONE_CHILD_CLEARTID`, no bare-metal `UserContext` frame copy. |
| `kernel/exit.c` (`do_exit`, `wait4`) | `crates/ferrux-kernel/src/lib.rs`, `crates/ferrux-sched` | Completed | `SyscallReq::Exit` releases `mm` and `fd_table` immediately, retains zombie until `sys_wait4` or `reap_all_zombies` reaps in lowest-PID order. |
| `kernel/sched/core.c`, `kernel/sched/fair.c` (EEVDF) | `crates/ferrux-sched` (551 lines, wired) | Partial | Fuel-bounded `(vruntime_ns, Pid)` scheduler; lacks SMP, load balancing, and cgroup bandwidth wiring. |
| `kernel/futex/core.c` | `crates/ferrux-futex` (625 lines, wired) | Partial | Wired into `ferrux-kernel`; lacks robust lists, PI futexes, and `futex_waitv`. |
| `kernel/signal.c` | `crates/ferrux-signal` (1,356 lines, wired) | Partial | Wired into `ferrux-kernel`; lacks userspace signal-frame trampoline delivery to `UserContext`. |
| `kernel/time/timer.c`, `hrtimer.c` | `crates/ferrux-timer` (813 lines, wired) | Partial | Monotonic logical clock and `nanosleep` wired; no APIC/HPET/TSC hardware timer source. |
| `kernel/nsproxy.c`, `kernel/cgroup/cgroup.c` | `crates/ferrux-ns` (1,042 lines), `ferrux-cgroup` (1,393), `ferrux-cred` (458), `ferrux-pidfd` (327) | Partial | Standalone crates exist in workspace; none wired into `ferrux-kernel`. |
| `kernel/bpf/core.c`, `kernel/seccomp.c` | `crates/ferrux-bpf` (1,366 lines), `ferrux-seccomp` (1,034), `ferrux-sec` (1,176), `ferrux-landlock` (456) | Partial | Standalone crates exist in workspace; none wired into `ferrux-kernel`. |

### 4. `mm/` — Virtual Memory, Maple Tree, Page Allocator & Faults

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `mm/vma.c`, `lib/maple_tree.c` | `src/maple.rs`, `crates/ferrux-mm` (wired) | Partial | PR #207 (`83666c06`, 55/55 tests): added `cow_mask`, `is_page_cow`, and `effective_page_prot` on `Vma`; `verify_invariants` checks unused `cow_mask` bits and exact refcount agreement. No hardware PTE synchronization. |
| `mm/mmap.c` (`mmap`, `brk`, `mprotect`, `munmap`) | `crates/ferrux-mm` (wired) | Partial | PR #207: added `addr + aligned_len` overflow guard in `sys_munmap` and CoW protection marking on `sys_mprotect` write enable over shared frames; full `ferrux-kernel` syscall coverage pending. |
| `mm/page_alloc.c` (buddy allocator) | `crates/ferrux-mm` (wired) | Partial | PR #207: upgraded logical frame pool accounting from 1-to-1 aliasing check to refcounted sharing (`alloc_frame`/`retain_frame`/`release_frame`); bare-metal physical memory map ingestion pending. |
| `mm/memory.c` (page faults, CoW) | `crates/ferrux-mm` (wired) | Partial | PR #207 (`83666c06`): added deterministic `clone_space_cow`, per-frame `frame_refcounts`, `Vma::cow_mask`, `handle_page_fault` (`Resolved`/`CowPromoted`/`CowCopied`), and `read_page_bytes`/`write_page_bytes`. Gaps: `ferrux-kernel` `fork()` wiring pending; no hardware page-fault trap path. |
| `mm/filemap.c`, `mm/swapfile.c` | `crates/ferrux-swap` (unwired) | Partial | PR #207: added per-slot reference counts (`dup_slot`, `slot_refcount`, `slot_meta`, `is_allocated`, decrement-to-zero `free_slot`), `SwapEntry::INVALID`, and `SwapAllocator` trait. Gaps: crate unwired in `ferrux-kernel`; page cache & block I/O backing unbuilt. |

### 5. `fs/` — VFS, Pipe, FD Table, Binfmt ELF, Epoll, `io_uring` & Core Procfs

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `fs/open.c`, `fs/read_write.c`, `fs/file.c` | `crates/ferrux-vfs` (1,133 lines, wired) | Partial | Lowest-slot FD table with `open`/`read`/`write`/`lseek`/`fcntl`; lacks full `stat`/`getdents64`, symlink/special-device `InodeKind` variants, and mount tree wiring. |
| `fs/pipe.c` (`pipe`, `pipe2`) | `src/ipc.rs`, `crates/ferrux-ipc`, `crates/ferrux-vfs`, `crates/ferrux-kernel` | Completed | `InodeKind::Pipe` + `insert_pipe_pair`/`close_fd` wired to `sys_pipe()`, `Read`, `Write`, `Close`, `fstat` (`S_IFIFO`), and `lseek` (`ESPIPE`); EOF/`EPIPE` and `verify_all_invariants()` tested. |
| `fs/binfmt_elf.c` (`execve` ELF loader) | `src/elf64.rs`, `crates/ferrux-elf` (wired), `crates/ferrux-kernel/src/process.rs` | Partial | PR #206 (`de2836a2`): wired `sys_execve(path, elf_bytes, argv, envp)` end-to-end via `parse_elf64` for static `ET_EXEC`/PIE `ET_DYN` with two-phase validate-before-commit, `AuxvBuilder`, `brk` update, `O_CLOEXEC` cleanup, and signal reset. Gaps: `PT_INTERP` rejected with `Enoexec` (no dynamic linker), no `#!` shebangs, initial stack bytes tracked as metadata rather than written into `SafeFrame` pages. |
| `fs/ramfs/inode.c`, `mm/shmem.c` (`tmpfs`) | `crates/ferrux-vfs`, `ferrux-tmpfs` (unwired), `ferrux-devtmpfs` (unwired) | Partial | PR #211 (`4a23fd24`, 30/30 tests across virtual mounts): `ferrux-tmpfs` (`VFS_FSTYPE`, `S_IFLNK`, `vfs_stat`/`vfs_lstat`/`vfs_read`/`vfs_write`/`export_inode_to_vfs`) and `ferrux-devtmpfs` (`S_IFBLK`, `mount_builtin_into_vfs`) adapters ready; `ferrux-kernel` wiring and dynamic `/tmp`/`/dev` syscall routing pending. |
| `fs/eventpoll.c` (`epoll`) | `crates/ferrux-epoll` (wired) | Partial | PR #204 (`08ea254d`, 28/28 tests): added `readiness` module (`ReadinessSourceKind`, `ReadinessSnapshot`, `ReadinessSource`, `ReadinessProvider`, `EpollNotification`, `pipe_readiness`, `socket_readiness`, `eventfd_readiness`, `tty_readiness`) and `poll_with_provider`/`notify_fd`; `ferrux-kernel` live source wiring pending. |
| `io_uring/io_uring.c` | `crates/ferrux-io-uring` (unwired) | Partial | PR #204 (`08ea254d`): added `IOSQE_*` flags, `IoUringOpcode::requires_fd`, `validate_for_dispatch`, `IoUringCqe`, `IoUringDispatcher`, `submit_validated_batch`, `dispatch_batch`, and `verify_invariants`; still unwired in `ferrux-kernel`. |
| `fs/proc/` (real core: `stat`, `meminfo`, `maps`, `cmdline`, `mounts`) | `crates/ferrux-proc` (429 lines, wired), `ferrux-procfs` (unwired) | Partial | PR #211 (`4a23fd24`): `ferrux-procfs` adds `CORE_VIEWS` (`stat`, `meminfo`, `maps`, `cmdline`, `mounts`), `vfs_stat`/`vfs_read`/`export_core_views`; `ferrux-kernel` wiring pending (views >512 B hit `MAX_FILE_BYTES` `Enospc` until dynamic dispatch is wired). Zero synthetic `ferrux-procnet*` crates. |
| `fs/ext2/`, `fs/namei.c`, `fs/namespace.c` | `crates/ferrux-ext2`, `ferrux-mount`, `ferrux-initramfs` (all unwired) | Partial | PR #209 (`833de1d1`, 30/30 tests): added `vfs_adapter` on `ferrux-ext2` and `ferrux-initramfs` (`PopulateReport`, `Ext2Error` errno mapping) and `root_mount::RootMount` in `ferrux-mount` unifying `RAMFS_FS_ID`/`INITRAMFS_FS_ID`/`EXT2_FS_ID` with `EROFS` checks and `hash_state`. `ferrux-kernel` wiring and symlink/special-device `InodeKind` variants pending. |

### 6. `ipc/` — SysV IPC & Eventfd

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `ipc/shm.c` | `crates/ferrux-shm` (unwired) | Partial | PR #210 (`fb5f1cd7`, 43/43 tests across IPC wave): added `capacity`, `detach_all_for_pid`, `hash_state_into`, `check_invariants` (`Result<(), Errno>`). Kernel dep, `ferrux-mm` VMA mapping (`shmat`/`shmdt`), `shmget`/`shmctl`, and `do_exit` cleanup pending. |
| `ipc/msg.c` | `crates/ferrux-msg`, `ferrux-mqueue` (both unwired) | Partial | PR #210 (`fb5f1cd7`): `ferrux-msg` added `as_errno`, `hash_state_into`, `check_invariants`; `ferrux-mqueue` added `from_errno`, `POLLIN`/`POLLOUT`, `poll_events`, `close_process`, `hash_state_into`, `check_invariants`. Kernel dispatch, `FdTable`/`epoll` hooks, and `do_exit` cleanup pending. |
| `ipc/sem.c` | `crates/ferrux-sem` (unwired) | Partial | PR #210 (`fb5f1cd7`): added `SemSet::{key, mode, nsems}`, `SemTable::{get, hash_state_into, check_invariants}`. Kernel dispatch (`semget`/`semctl`/`semop`), `exit_process` in `do_exit`, and `check_invariants` hook pending. |
| `fs/eventfd.c` | `crates/ferrux-eventfd` (unwired) | Partial | PR #210 (`fb5f1cd7`): added `EventTable::{capacity, create_eventfd, create_signalfd, create_timerfd, eventfd_read, eventfd_write, poll_events, read_u64_bytes, write_u64_bytes}`. `FdTable` binding, syscall dispatch, and `ferrux-epoll` hook pending. |

### 7. `net/` — Sockets, `AF_UNIX`, IPv4/IPv6, TCP/UDP & Netlink

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `net/socket.c` | `crates/ferrux-net` (1,096 lines, wired) | Partial | Wired into `ferrux-kernel`; lacks full VFS `FdTable` integration and `SCM_RIGHTS`. |
| `net/unix/af_unix.c` | `crates/ferrux-net` (wired) | Partial | In-kernel stream/dgram stub; no `SCM_RIGHTS` FD passing. |
| `net/ipv4/ip_input.c`, `net/ipv6/ip6_input.c` | `crates/ferrux-tcpip` (1,845 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel` or `ferrux-net`. Pending track `net-tcpip-netlink-wiring` (`6bdf3bfa`) unmerged. |
| `net/ipv4/tcp.c`, `net/ipv4/udp.c` | `crates/ferrux-tcpip` (unwired) | Partial | Standalone crate; not wired to NIC drivers or `ferrux-kernel` sockets. Pending track `net-tcpip-netlink-wiring` (`6bdf3bfa`) unmerged. |
| `net/netlink/af_netlink.c` | `crates/ferrux-netlink` (603 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel`. Pending track `net-tcpip-netlink-wiring` (`6bdf3bfa`) unmerged. |

### 8. `block/` & Core `drivers/` (`virtio`, `tty`, `nvme`)

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `block/blk-core.c`, `block/blk-mq.c` | *(none)* | Not Started | No block-layer queue crate wired to VFS/filesystems. Pending PR #205 `drivers-virtio-nvme-blk` (`41ff601e`) unmerged. |
| `drivers/virtio/virtio.c`, `virtio_blk.c`, `virtio_net.c` | `crates/ferrux-virtio` (338 lines), `crates/ferrux-drivers-virtio` (1,757) | Partial | Standalone crates exist; not wired into `ferrux-kernel` or MMIO/DMA. Pending PR #205 (`41ff601e`) holds 61 KB `crates/ferrux-drivers-virtio/src/lib.rs` in `drivers-virtio-nvme-blk.patch`. |
| `drivers/tty/tty_io.c`, `n_tty.c`, `pty.c` | `crates/ferrux-tty`, `ferrux-pty`, `ferrux-uart` (all unwired) | Partial | PR #208 (`77aab83e`, 31/31 tests): added `ferrux-tty::device` (`CharDevice`, `ConsoleDevice`, `TtyDevice`, `poll` flags, `/dev/console` 5:1, `/dev/ptmx` 5:2, `/dev/pts/N` 136:N), `PtyMaster`/`PtySlave` adapters, and `Uart16550` impls. Gaps: `ferrux-kernel`/`ferrux-vfs` wiring, `SYS_ioctl` dispatch, and `TtySignal` delivery pending. |
| `drivers/nvme/host/core.c` | `crates/ferrux-nvme` (509 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel` or PCI/DMA. Pending PR #205 (`41ff601e`) unmerged. |

### 9. `lib/` — Kernel Primitives Ported in Root `src/`

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `lib/rbtree.c`, `lib/interval_tree.c` | `src/rbtree.rs`, `src/interval_tree.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/maple_tree.c`, `lib/xarray.c` | `src/maple.rs`, `src/xarray.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/idr.c`, `lib/bitmap.c`, `lib/sbitmap.c` | `src/idr.rs`, `src/ida.rs`, `src/bitmap.rs`, `src/sbitmap.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/list_sort.c`, `lib/sort.c`, `lib/bsearch.c`, `lib/kfifo.c` | `src/list.rs`, `src/list_sort.rs`, `src/sort.rs`, `src/bsearch.rs`, `src/kfifo.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/vsprintf.c`, `lib/string.c`, `lib/kstrtox.c`, `lib/seq_buf.c` | `src/vsprintf*.rs`, `src/string.rs`, `src/kstrtox.rs`, `src/seq_buf.rs`, `src/seq_file.rs` | Completed | Zero-unsafe ported modules with KUnit-style test vectors. |
| `lib/crypto/`, `lib/zstd/`, `lib/zlib_*`, `lib/lz4/` | `src/crc32.rs`, `src/sha256.rs`, `src/xxhash.rs`, `src/zstd*.rs`, `src/zlib_*.rs`, `src/lz4*.rs`, `src/aes*.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate (part of 162 `.rs` files in `src/`). |

## Complete `crates/` Inventory at `4a23fd24` (112 Crates)

**Core & Wired in `ferrux-kernel` (13):** `ferrux-abi`, `ferrux-elf`, `ferrux-epoll`, `ferrux-futex`, `ferrux-ipc`, `ferrux-mm`, `ferrux-net`, `ferrux-proc`, `ferrux-sched`, `ferrux-signal`, `ferrux-timer`, `ferrux-types`, `ferrux-vfs`

**Workspace Crates — Not Wired into `ferrux-kernel` (96):** `ferrux-acpi`, `ferrux-aio`, `ferrux-alsa`, `ferrux-audit`, `ferrux-bpf`, `ferrux-can`, `ferrux-cgroup`, `ferrux-clk`, `ferrux-cpufreq`, `ferrux-cpuset`, `ferrux-cred`, `ferrux-csprng`, `ferrux-devtmpfs`, `ferrux-dm`, `ferrux-dma`, `ferrux-drivers-virtio`, `ferrux-drm`, `ferrux-edac`, `ferrux-efivar`, `ferrux-evdev`, `ferrux-eventfd`, `ferrux-ext2`, `ferrux-extcon`, `ferrux-fanotify`, `ferrux-fb`, `ferrux-flock`, `ferrux-gpio`, `ferrux-hal-aarch64`, `ferrux-hal-rv64gc`, `ferrux-hal-tcb`, `ferrux-hal-x86-64`, `ferrux-hid`, `ferrux-hv`, `ferrux-hwmon`, `ferrux-i2c`, `ferrux-initramfs`, `ferrux-inotify`, `ferrux-io-uring`, `ferrux-iommu`, `ferrux-ioprio`, `ferrux-irq`, `ferrux-kernel` (root orchestrator), `ferrux-kexec`, `ferrux-keyring`, `ferrux-kmsg`, `ferrux-landlock`, `ferrux-loop`, `ferrux-mdio`, `ferrux-memfd`, `ferrux-mmc`, `ferrux-mmio`, `ferrux-mount`, `ferrux-mqueue`, `ferrux-msg`, `ferrux-netlink`, `ferrux-ns`, `ferrux-nvme`, `ferrux-nvmem`, `ferrux-pci`, `ferrux-perf`, `ferrux-pidfd`, `ferrux-pinctrl`, `ferrux-power`, `ferrux-procfs`, `ferrux-pstore`, `ferrux-ptrace`, `ferrux-pty`, `ferrux-pwm`, `ferrux-quota`, `ferrux-regulator`, `ferrux-rlimit`, `ferrux-rtc`, `ferrux-sec`, `ferrux-seccomp`, `ferrux-sem`, `ferrux-shm`, `ferrux-signalfd`, `ferrux-sim` (binary), `ferrux-smbios`, `ferrux-spi`, `ferrux-splice`, `ferrux-swap`, `ferrux-sysctl`, `ferrux-sysfs`, `ferrux-tcpip`, `ferrux-thermal`, `ferrux-timerfd`, `ferrux-tmpfs`, `ferrux-tpm`, `ferrux-tty`, `ferrux-uart`, `ferrux-usb`, `ferrux-virtio`, `ferrux-watchdog`, `ferrux-wmi`, `ferrux-xattr`

**In `crates/` but Missing from Root `Cargo.toml` Workspace Members (3):**
- Add to root `Cargo.toml` later (2): `ferrux-pcie-aer`, `ferrux-tpm-eventlog`
- Move out to userspace repo (1): `ferrux-systemdunit`
