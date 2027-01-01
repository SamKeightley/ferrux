# Ferrux — Linux Kernel Rust Rewrite Tracker

**Baseline Commit:** [09dc080c7c6e296275d622adbd8a265797575480](https://github.com/stkeights/ferrux/commit/09dc080c7c6e296275d622adbd8a265797575480) (`feat(systemdunit): add zero-allocation systemd unit file parser crate`, `2026-12-30T22:55:44Z`)
**Architecture Reference:** [Linux Kernel Rust Rewrite Map & Subsystem Comparison](https://docs.google.com/document/d/1kC7Ulv5YN-QT0MF71jlnVmcm2l1GaDxd3639H6WG1vY/edit)
**Safety Backup Branch:** `backup/pre-reset-6a5dce98` (points to pre-reset HEAD `6a5dce98c04acac55225ac6d1dd56296413eb096`, preserving history prior to removing the 404 post-`09dc080c` synthetic `ferrux-procnet*` crates).

**Scope Note:** The full `torvalds/linux` repository contains tens of thousands of source files, the vast majority of which are board-specific architecture code and vendor device drivers. This tracker deliberately scopes strictly to the real **core kernel subsystems and files** aligned with the *Linux Kernel Rust Rewrite Map & Subsystem Comparison* spec across 9 domains (`include/uapi/`, `arch/x86/`, `init/` & `kernel/`, `mm/`, `fs/`, `ipc/`, `net/`, `block/` & core `drivers/`, and `lib/`). Zero invented files and zero synthetic `/proc/net` template families are tracked here.

## Summary Status at `09dc080c`

- **Tracked Core Linux Entries:** 50
  - **Completed:** 10
  - **Partial:** 35
  - **Not Started:** 5
- **Repository Inventory at `09dc080c`:**
  - **Root `src/`:** 166 files (162 `.rs` files; 141 excluding `_tests.rs`, `_kunit_data.rs`, and `_tables.rs`)
  - **`crates/` directories:** 112 crates total (0 `ferrux-procnet*` crates)
  - **Wired into `ferrux-kernel/Cargo.toml` (13 crates):** `ferrux-types`, `ferrux-abi`, `ferrux-mm`, `ferrux-sched`, `ferrux-vfs`, `ferrux-signal`, `ferrux-ipc`, `ferrux-elf`, `ferrux-timer`, `ferrux-net`, `ferrux-futex`, `ferrux-epoll`, `ferrux-proc`
  - **Present in `crates/` but NOT in root `Cargo.toml` workspace members (3 crates):** `ferrux-pcie-aer`, `ferrux-systemdunit`, `ferrux-tpm-eventlog`
  - **Binary crate with no `src/lib.rs`:** `ferrux-sim`

## Next Real Task Queue (`rlinux-nrp` Critical Path)

1. ~~**Bind `pipe_create()` into `ferrux-vfs` (`fs/pipe.c`):**~~ **Completed** in `feat/fs-pipe-vfs-binding` (`InodeKind::Pipe`, `S_IFIFO`, `insert_pipe_pair`, `pipe_id_for_fd`, `close_fd`, `sys_pipe`, and `Read`/`Write`/`Close` dispatch in `ferrux-kernel`).
2. **Implement `fork` / `clone` and `execve` lifecycle (`kernel/fork.c`, `fs/binfmt_elf.c`):** Add address-space cloning (with CoW foundation in `ferrux-mm`), FD-table cloning, and end-to-end `execve` dispatch in `crates/ferrux-kernel` (currently 0 `fork`/`Fork` handlers and only static `parse_elf64`).
3. **Add `stat` / `getdents64` and readiness hooks (`fs/open.c`, `fs/eventpoll.c`):** Expose directory enumeration and inode metadata in `ferrux-vfs`, and hook pipes/sockets/TTYs into `ferrux-epoll` readiness notifications.
4. **Wire `ferrux-hal-tcb` and `ferrux-hal-x86-64` into a bootable target (`arch/x86/`):** Connect the existing safe Ring-B HAL crate to a real bare-metal x86_64 entry/trap/CR3 stub and runnable `ferrux-sim` deterministic harness.
5. **Wire `ferrux-tty` / `ferrux-pty` and `AF_UNIX` `SCM_RIGHTS` (`drivers/tty/`, `net/unix/`):** Connect line-disciplined TTY/PTY to `/dev/console` and add FD-passing support on `ferrux-net` Unix sockets.
6. **Wire storage & networking stack (`block/`, `drivers/virtio/`, `net/ipv4/`):** Build a minimal `blk-mq`-style queue abstraction, bind `ferrux-drivers-virtio` / `ferrux-ext2`, and integrate `ferrux-tcpip` with `ferrux-net`.
7. **Register or prune unlisted crates:** Decide whether `ferrux-pcie-aer`, `ferrux-systemdunit`, and `ferrux-tpm-eventlog` belong in root `Cargo.toml` workspace members.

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
| `arch/x86/entry/entry_64.S` | `crates/ferrux-hal-x86-64` (1,409 lines, unwired) | Partial | Safe Ring-B model exists; not wired into `ferrux-kernel` or bare-metal boot. |
| `arch/x86/kernel/cpu/common.c` (GDT/TSS) | `crates/ferrux-hal-x86-64` (unwired) | Partial | Crate exists; Ring-0 descriptor table load backend pending. |
| `arch/x86/mm/init_64.c` (paging, CR3) | `crates/ferrux-hal-x86-64` (unwired) | Partial | Page-table descriptors exist; live CR3/TLB flush backend pending. |
| `arch/x86/kernel/traps.c`, `arch/x86/kernel/idt.c` | `src/hal_tcb.rs`, `crates/ferrux-hal-tcb` (981 lines, unwired), `crates/ferrux-hal-x86-64` | Partial | `UserContext`, `HardwareSubstrate`, `HardwareEffect` defined; HAL crates not wired into `ferrux-kernel`. |
| `arch/x86/kernel/setup.c` (boot / firmware handoff) | *(none)* | Not Started | No runnable x86_64 kernel binary or QEMU boot harness. |

### 3. `init/` & `kernel/` — Process Lifecycle, Scheduling, Futex, Signals & Time

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `init/main.c` | `crates/ferrux-kernel/src/lib.rs` (1,004 lines) | Partial | `DeterministicKernel::step()` and `verify_all_invariants()` wired across 13 crates; no bare-metal `kmain`. |
| `kernel/fork.c` (`fork`/`vfork`/`clone`/`clone3`) | *(none wired)* | Not Started | Only `spawn_process` exists; 0 `fork`/`clone` handlers in `ferrux-kernel`. |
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
| `mm/vma.c`, `lib/maple_tree.c` | `src/maple.rs`, `crates/ferrux-mm` (886 lines, wired) | Partial | Maple-tree VMA tracking wired; no physical backing or hardware PTE synchronization. |
| `mm/mmap.c` (`mmap`, `brk`, `mprotect`, `munmap`) | `crates/ferrux-mm` (wired) | Partial | Virtual range ops present; only 4 `mmap` references inside `ferrux-kernel`. |
| `mm/page_alloc.c` (buddy allocator) | `crates/ferrux-mm` (wired) | Partial | Logical frame accounting only; no bare-metal physical memory map ingestion. |
| `mm/memory.c` (page faults, CoW) | *(none)* | Not Started | No CoW page-fault handler or fork page-sharing logic. |
| `mm/filemap.c`, `mm/swapfile.c` | `crates/ferrux-swap` (457 lines, unwired) | Not Started | Page cache unbuilt; `ferrux-swap` is standalone and unwired. |

### 5. `fs/` — VFS, Pipe, FD Table, Binfmt ELF, Epoll, `io_uring` & Core Procfs

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `fs/open.c`, `fs/read_write.c`, `fs/file.c` | `crates/ferrux-vfs` (1,133 lines, wired) | Partial | Lowest-slot FD table with `open`/`read`/`write`/`lseek`/`fcntl`; lacks full `stat`/`getdents64` and mount tree. |
| `fs/pipe.c` (`pipe`, `pipe2`) | `src/ipc.rs`, `crates/ferrux-ipc`, `crates/ferrux-vfs`, `crates/ferrux-kernel` | Completed | `InodeKind::Pipe` + `insert_pipe_pair`/`close_fd` wired to `sys_pipe()`, `Read`, `Write`, `Close`, `fstat` (`S_IFIFO`), and `lseek` (`ESPIPE`); EOF/`EPIPE` and `verify_all_invariants()` tested. |
| `fs/binfmt_elf.c` (`execve` ELF loader) | `src/elf64.rs`, `crates/ferrux-elf` (wired) | Partial | `parse_elf64` wired; `execve` syscall path not yet wired end-to-end in `ferrux-kernel`; no `PT_INTERP`. |
| `fs/ramfs/inode.c`, `mm/shmem.c` (`tmpfs`) | `crates/ferrux-vfs`, `ferrux-tmpfs` (1,216 lines, unwired), `ferrux-devtmpfs` (449, unwired) | Partial | Volatile RamFS wired; `ferrux-tmpfs` and `ferrux-devtmpfs` remain unwired. |
| `fs/eventpoll.c` (`epoll`) | `crates/ferrux-epoll` (992 lines, wired) | Partial | Wired into `ferrux-kernel`; lacks unified readiness notifications from pipes/sockets/TTYs. |
| `io_uring/io_uring.c` | `crates/ferrux-io-uring` (448 lines, unwired) | Partial | Standalone crate in workspace; 0 references in `ferrux-kernel`. |
| `fs/proc/` (real core: `stat`, `meminfo`, `maps`, `cmdline`, `mounts`) | `crates/ferrux-proc` (429 lines, wired), `ferrux-procfs` (1,059, unwired) | Partial | `ferrux-proc` wired; `ferrux-procfs` unwired. All post-`09dc080c` synthetic `ferrux-procnet*` crates excluded by reset. |
| `fs/ext2/`, `fs/namei.c`, `fs/namespace.c` | `crates/ferrux-ext2` (1,578 lines), `ferrux-mount` (626), `ferrux-initramfs` (771) | Partial | Standalone crates exist in workspace; none wired into `ferrux-kernel` root mount. |

### 6. `ipc/` — SysV IPC & Eventfd

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `ipc/shm.c` | `crates/ferrux-shm` (1,427 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel` or `ferrux-mm`. |
| `ipc/msg.c` | `crates/ferrux-msg` (681 lines), `ferrux-mqueue` (887) | Partial | Standalone crates; not wired into `ferrux-kernel`. |
| `ipc/sem.c` | `crates/ferrux-sem` (562 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel`. |
| `fs/eventfd.c` | `crates/ferrux-eventfd` (867 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel`. |

### 7. `net/` — Sockets, `AF_UNIX`, IPv4/IPv6, TCP/UDP & Netlink

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `net/socket.c` | `crates/ferrux-net` (1,096 lines, wired) | Partial | Wired into `ferrux-kernel`; lacks full VFS `FdTable` integration and `SCM_RIGHTS`. |
| `net/unix/af_unix.c` | `crates/ferrux-net` (wired) | Partial | In-kernel stream/dgram stub; no `SCM_RIGHTS` FD passing. |
| `net/ipv4/ip_input.c`, `net/ipv6/ip6_input.c` | `crates/ferrux-tcpip` (1,845 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel` or `ferrux-net`. |
| `net/ipv4/tcp.c`, `net/ipv4/udp.c` | `crates/ferrux-tcpip` (unwired) | Partial | Standalone crate; not wired to NIC drivers or `ferrux-kernel` sockets. |
| `net/netlink/af_netlink.c` | `crates/ferrux-netlink` (603 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel`. |

### 8. `block/` & Core `drivers/` (`virtio`, `tty`, `nvme`)

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `block/blk-core.c`, `block/blk-mq.c` | *(none)* | Not Started | No block-layer queue crate wired to VFS/filesystems. |
| `drivers/virtio/virtio.c`, `virtio_blk.c`, `virtio_net.c` | `crates/ferrux-virtio` (338 lines), `crates/ferrux-drivers-virtio` (1,757) | Partial | Standalone crates exist; not wired into `ferrux-kernel` or MMIO/DMA. |
| `drivers/tty/tty_io.c`, `n_tty.c`, `pty.c` | `crates/ferrux-tty` (974 lines), `crates/ferrux-pty` (842), `crates/ferrux-uart` (412) | Partial | Standalone crates exist; not wired into `ferrux-kernel` or `/dev/console`. |
| `drivers/nvme/host/core.c` | `crates/ferrux-nvme` (509 lines, unwired) | Partial | Standalone crate; not wired into `ferrux-kernel` or PCI/DMA. |

### 9. `lib/` — Kernel Primitives Ported in Root `src/`

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `lib/rbtree.c`, `lib/interval_tree.c` | `src/rbtree.rs`, `src/interval_tree.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/maple_tree.c`, `lib/xarray.c` | `src/maple.rs`, `src/xarray.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/idr.c`, `lib/bitmap.c`, `lib/sbitmap.c` | `src/idr.rs`, `src/ida.rs`, `src/bitmap.rs`, `src/sbitmap.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/list_sort.c`, `lib/sort.c`, `lib/bsearch.c`, `lib/kfifo.c` | `src/list.rs`, `src/list_sort.rs`, `src/sort.rs`, `src/bsearch.rs`, `src/kfifo.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/vsprintf.c`, `lib/string.c`, `lib/kstrtox.c`, `lib/seq_buf.c` | `src/vsprintf*.rs`, `src/string.rs`, `src/kstrtox.rs`, `src/seq_buf.rs`, `src/seq_file.rs` | Completed | Zero-unsafe ported modules with KUnit-style test vectors. |
| `lib/crypto/`, `lib/zstd/`, `lib/zlib_*`, `lib/lz4/` | `src/crc32.rs`, `src/sha256.rs`, `src/xxhash.rs`, `src/zstd*.rs`, `src/zlib_*.rs`, `src/lz4*.rs`, `src/aes*.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate (part of 162 `.rs` files in `src/`). |

## Complete `crates/` Inventory at `09dc080c` (112 Crates)

**Core & Wired in `ferrux-kernel` (13):** `ferrux-abi`, `ferrux-elf`, `ferrux-epoll`, `ferrux-futex`, `ferrux-ipc`, `ferrux-mm`, `ferrux-net`, `ferrux-proc`, `ferrux-sched`, `ferrux-signal`, `ferrux-timer`, `ferrux-types`, `ferrux-vfs`

**Workspace Crates — Not Wired into `ferrux-kernel` (96):** `ferrux-acpi`, `ferrux-aio`, `ferrux-alsa`, `ferrux-audit`, `ferrux-bpf`, `ferrux-can`, `ferrux-cgroup`, `ferrux-clk`, `ferrux-cpufreq`, `ferrux-cpuset`, `ferrux-cred`, `ferrux-csprng`, `ferrux-devtmpfs`, `ferrux-dm`, `ferrux-dma`, `ferrux-drivers-virtio`, `ferrux-drm`, `ferrux-edac`, `ferrux-efivar`, `ferrux-evdev`, `ferrux-eventfd`, `ferrux-ext2`, `ferrux-extcon`, `ferrux-fanotify`, `ferrux-fb`, `ferrux-flock`, `ferrux-gpio`, `ferrux-hal-aarch64`, `ferrux-hal-rv64gc`, `ferrux-hal-tcb`, `ferrux-hal-x86-64`, `ferrux-hid`, `ferrux-hv`, `ferrux-hwmon`, `ferrux-i2c`, `ferrux-initramfs`, `ferrux-inotify`, `ferrux-io-uring`, `ferrux-iommu`, `ferrux-ioprio`, `ferrux-irq`, `ferrux-kernel` (root orchestrator), `ferrux-kexec`, `ferrux-keyring`, `ferrux-kmsg`, `ferrux-landlock`, `ferrux-loop`, `ferrux-mdio`, `ferrux-memfd`, `ferrux-mmc`, `ferrux-mmio`, `ferrux-mount`, `ferrux-mqueue`, `ferrux-msg`, `ferrux-netlink`, `ferrux-ns`, `ferrux-nvme`, `ferrux-nvmem`, `ferrux-pci`, `ferrux-perf`, `ferrux-pidfd`, `ferrux-pinctrl`, `ferrux-power`, `ferrux-procfs`, `ferrux-pstore`, `ferrux-ptrace`, `ferrux-pty`, `ferrux-pwm`, `ferrux-quota`, `ferrux-regulator`, `ferrux-rlimit`, `ferrux-rtc`, `ferrux-sec`, `ferrux-seccomp`, `ferrux-sem`, `ferrux-shm`, `ferrux-signalfd`, `ferrux-sim` (binary), `ferrux-smbios`, `ferrux-spi`, `ferrux-splice`, `ferrux-swap`, `ferrux-sysctl`, `ferrux-sysfs`, `ferrux-tcpip`, `ferrux-thermal`, `ferrux-timerfd`, `ferrux-tmpfs`, `ferrux-tpm`, `ferrux-tty`, `ferrux-uart`, `ferrux-usb`, `ferrux-virtio`, `ferrux-watchdog`, `ferrux-wmi`, `ferrux-xattr`

**In `crates/` but Missing from Root `Cargo.toml` Workspace Members (3):** `ferrux-pcie-aer`, `ferrux-systemdunit`, `ferrux-tpm-eventlog`
