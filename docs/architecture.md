# Architecture Overview — ferrux

> Native `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency Rust rewrite of the Linux kernel (Linux 7.4.0 semantic oracle). Keep this document concise and high-signal; update it whenever crate boundaries or architectural invariants change.

## System Summary

`ferrux` separates its deterministic, pure-Rust kernel core (**Ring-A**) from hardware-facing register/descriptor contracts (**Ring-B** quarantined behind `ferrux-hal-tcb::HardwareSubstrate`). The workspace consists of **47 members** (1 root crate + 46 sub-crates, consolidated from 113 crate directories in Phase 3, `aec9f5b3`) arranged in a strict **4-layer acyclic dependency DAG** enforced mechanically by [`.agents/fitness.json`](../.agents/fitness.json) and workspace lints in [`Cargo.toml`](../Cargo.toml).

## 4-Layer Dependency Architecture

```text
+-----------------------------------------------------------------------------+
| Layer 3: Kernel Integration & Deterministic Simulation (2 crates)           |
|   ferrux-kernel (DeterministicKernel::step() Sans-IO state machine)         |
|   ferrux-sim    (16-seed DST runner, Ring-B fault injector, FNV-1a digest)  |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Layer 2: Subsystem, HAL, Driver & Domain Crates (41 crates)                 |
|   Core/IPC:  abi, elf, signal, ipc, mm, sched, timer, futex, epoll, proc,   |
|              eventfd, io-uring, sysv-ipc                                    |
|   Storage:   vfs, ext2, mount, pseudofs, fs-extras, block                   |
|   Net/Sec:   net, tcpip, netlink, bpf, csprng, security, isolation, diag    |
|   HAL/Dev:   hal-tcb, hal-x86-64, hal-rv64gc, hal-aarch64, acpi, pci, dma,  |
|              drivers-virtio, tty, uart, bus, soc, media-input, firmware     |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Layer 1: Shared Containers, Boundary Traits & Linux lib/ Primitives (3)     |
|   ferrux-ds     (FixedVec, RingBuf, FixedMap, ByteReader/ByteWriter)        |
|   ferrux-traits (BlockDevice, CharDevice, FileSystem, SwapAllocator, ...)   |
|   ferrux        (feature-gated root: ds, fmt, crypto, compress)             |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Layer 0: Canonical Foundation Types (1 crate)                               |
|   ferrux-types  (Errno 1..=133, Arena<T, N>, PhysAddr, DmaAddr, DevId,      |
|                  PollFlags, ClockId, CapSet, HashState, VerifyInvariants)   |
+-----------------------------------------------------------------------------+
```

## Workspace Members (47 Crates)

### Layer 0 — Foundation Types (1)

| Crate | Entrypoint | Responsibility |
| :--- | :--- | :--- |
| `ferrux-types` | [`crates/ferrux-types/src/lib.rs`](../crates/ferrux-types/src/lib.rs) | Canonical `Errno` (`1..=133`), `Pid`/`Fd`/`Uid`/`Gid`/`VirtAddr`/`PhysAddr`/`DmaAddr`/`DevId`/`Timespec`/`PollFlags`/`ClockId`/`CapSet`, ABA-safe `Arena<T, N>`, `HashState`, `VerifyInvariants` |

### Layer 1 — Core Containers, Traits & `lib/` Primitives (3)

| Crate | Entrypoint | Responsibility |
| :--- | :--- | :--- |
| `ferrux-ds` | [`crates/ferrux-ds/src/lib.rs`](../crates/ferrux-ds/src/lib.rs) | Bounded zero-heap containers (`FixedVec`, `InlineVec`, `RingBuf`, `ByteRing`, `FixedMap`, `FixedBytes`/`FixedStr`) and wire cursors (`ByteReader`, `ByteWriter`) |
| `ferrux-traits` | [`crates/ferrux-traits/src/lib.rs`](../crates/ferrux-traits/src/lib.rs) | Subsystem boundary traits (`BlockDevice`, `CharDevice`, `ConsoleDevice`, `EntropySource`, `FileSystem`, `SwapAllocator`, `ReadinessProvider`) |
| `ferrux` | [`src/lib.rs`](../src/lib.rs) | Feature-gated (`ds`, `fmt`, `crypto`, `compress`; default all) port of Linux 7.4.0 `lib/` (bitmaps, rbtree, XArray, maple, IDR/IDA, strings/cmdline/math/CRCs, constant-time crypto, zstd/zlib/xz/lz4/lzo/842) |

### Layer 2 — Subsystem, HAL, Driver & Domain Crates (41)

#### Core ABI, Process, Scheduling, Memory & IPC (13)

| Crate | Entrypoint | Responsibility |
| :--- | :--- | :--- |
| `ferrux-abi` | [`crates/ferrux-abi/src/lib.rs`](../crates/ferrux-abi/src/lib.rs) | `x86_64` syscall UAPI decoder, `SyscallReq`/`SyscallResp`, `UtsName` (390 B), `HardwareEffect` batches |
| `ferrux-elf` | [`crates/ferrux-elf/src/lib.rs`](../crates/ferrux-elf/src/lib.rs) | Slice-based static ELF64 parser/validator (`header`, `phdr`, `load`, `interp`, `auxv`) matching `fs/binfmt_elf.c` |
| `ferrux-signal` | [`crates/ferrux-signal/src/lib.rs`](../crates/ferrux-signal/src/lib.rs) | POSIX & RT signals (`rt`, `altstack`, `dispatch`), signal masks, `SIG_IGN` handling |
| `ferrux-ipc` | [`crates/ferrux-ipc/src/lib.rs`](../crates/ferrux-ipc/src/lib.rs) | Bounded anonymous pipes (`fs/pipe.c`) with generational handles and `splice` zero-copy pipe transfer |
| `ferrux-mm` | [`crates/ferrux-mm/src/lib.rs`](../crates/ferrux-mm/src/lib.rs) | Virtual memory manager: VMA table/splits, CoW page faults, `SafeFrame` pool, `brk`/`mmap`/`munmap`/`mprotect`, `memfd`, `swap` |
| `ferrux-sched` | [`crates/ferrux-sched/src/lib.rs`](../crates/ferrux-sched/src/lib.rs) | Deterministic virtual-deadline fair scheduler with fuel accounting and canonical `Pid` tie-breaking |
| `ferrux-timer` | [`crates/ferrux-timer/src/lib.rs`](../crates/ferrux-timer/src/lib.rs) | Monotonic/realtime timer wheel, POSIX interval timers (`itimer`), and per-process timer cleanup |
| `ferrux-futex` | [`crates/ferrux-futex/src/lib.rs`](../crates/ferrux-futex/src/lib.rs) | Deterministic futex wait queues, priority-inheritance (`pi`), `robust` lists, and `waitv` |
| `ferrux-epoll` | [`crates/ferrux-epoll/src/lib.rs`](../crates/ferrux-epoll/src/lib.rs) | `epoll` readiness instances, level/edge triggers, and `poll`/`select` multiplexing |
| `ferrux-proc` | [`crates/ferrux-proc/src/lib.rs`](../crates/ferrux-proc/src/lib.rs) | Process/thread-group hierarchy, parent/child tracking, wait/reap metadata, sessions & process groups |
| `ferrux-eventfd` | [`crates/ferrux-eventfd/src/lib.rs`](../crates/ferrux-eventfd/src/lib.rs) | File-descriptor notification primitives: `eventfd`, `signalfd`, and `timerfd` |
| `ferrux-io-uring` | [`crates/ferrux-io-uring/src/lib.rs`](../crates/ferrux-io-uring/src/lib.rs) | Bounded `io_uring` SQ/CQ ring state machine and opcode validation |
| `ferrux-sysv-ipc` | [`crates/ferrux-sysv-ipc/src/lib.rs`](../crates/ferrux-sysv-ipc/src/lib.rs) | System V IPC (`shm`, `msg`, `sem`) and POSIX message queues (`mqueue`) |

#### Filesystems & Storage (6)

| Crate | Entrypoint | Responsibility |
| :--- | :--- | :--- |
| `ferrux-vfs` | [`crates/ferrux-vfs/src/lib.rs`](../crates/ferrux-vfs/src/lib.rs) | Deterministic VFS/RamFS, `/dev/{null,zero,console}`, FD tables, `fcntl`/`dup`/`lseek` (`fd_ops`) |
| `ferrux-ext2` | [`crates/ferrux-ext2/src/lib.rs`](../crates/ferrux-ext2/src/lib.rs) | Ext2 on-disk superblock, inode, directory, filesystem engine, and VFS adapter |
| `ferrux-mount` | [`crates/ferrux-mount/src/lib.rs`](../crates/ferrux-mount/src/lib.rs) | Fixed-capacity VFS mount table (`MS_BIND`, `MS_REMOUNT`, root mount propagation) |
| `ferrux-pseudofs` | [`crates/ferrux-pseudofs/src/lib.rs`](../crates/ferrux-pseudofs/src/lib.rs) | Consolidated pseudo-filesystems: `tmpfs`, `devtmpfs`, `procfs`, `sysfs`, and `initramfs` |
| `ferrux-fs-extras` | [`crates/ferrux-fs-extras/src/lib.rs`](../crates/ferrux-fs-extras/src/lib.rs) | Advisory `flock`, `xattr`, disk `quota`, `inotify`, and `fanotify` |
| `ferrux-block` | [`crates/ferrux-block/src/lib.rs`](../crates/ferrux-block/src/lib.rs) | Consolidated block layer primitives: device-mapper (`dm`), `ioprio`, `loopdev`, and `nvme` |

#### Networking, Security, Isolation & Diagnostics (8)

| Crate | Entrypoint | Responsibility |
| :--- | :--- | :--- |
| `ferrux-net` | [`crates/ferrux-net/src/lib.rs`](../crates/ferrux-net/src/lib.rs) | Deterministic `AF_UNIX` stream/datagram socket pairs and loopback packet ring |
| `ferrux-tcpip` | [`crates/ferrux-tcpip/src/lib.rs`](../crates/ferrux-tcpip/src/lib.rs) | Sans-IO TCP/IP stack (`eth_arp`, `ipv4`, `icmp`, `udp`, `tcp` with RFC 5961 `RST`, `ferrux::checksum`) |
| `ferrux-netlink` | [`crates/ferrux-netlink/src/lib.rs`](../crates/ferrux-netlink/src/lib.rs) | Zero-allocation Netlink `nlmsghdr` and `nlattr` framing/iterators |
| `ferrux-bpf` | [`crates/ferrux-bpf/src/lib.rs`](../crates/ferrux-bpf/src/lib.rs) | eBPF instruction decoder (`insn`), bounded static `verifier`, and fuel-bounded interpreter (`interp`) |
| `ferrux-csprng` | [`crates/ferrux-csprng/src/lib.rs`](../crates/ferrux-csprng/src/lib.rs) | Deterministic reseedable ChaCha20 CSPRNG (`getrandom(2)`) backed by `ferrux::chacha` |
| `ferrux-security` | [`crates/ferrux-security/src/lib.rs`](../crates/ferrux-security/src/lib.rs) | Credentials (`cred`), `seccomp`, `landlock`, `lsm` hooks, `audit` ring/filters, and `keyring` |
| `ferrux-isolation` | [`crates/ferrux-isolation/src/lib.rs`](../crates/ferrux-isolation/src/lib.rs) | Namespaces (`ns`), cgroup v2 resource controllers (`cgroup`), and POSIX `rlimit` |
| `ferrux-diag` | [`crates/ferrux-diag/src/lib.rs`](../crates/ferrux-diag/src/lib.rs) | Kernel diagnostics & tracing: `kmsg`, `sysctl`, `perf`, and `ptrace` |

#### Ring-B HAL, Firmware, Bus & Drivers (14)

| Crate | Entrypoint | Responsibility |
| :--- | :--- | :--- |
| `ferrux-hal-tcb` | [`crates/ferrux-hal-tcb/src/lib.rs`](../crates/ferrux-hal-tcb/src/lib.rs) | Ring-B verified boundary contract (`HardwareSubstrate`) quarantining hardware effects |
| `ferrux-hal-x86-64` | [`crates/ferrux-hal-x86-64/src/lib.rs`](../crates/ferrux-hal-x86-64/src/lib.rs) | `x86_64` Ring-B descriptors, page tables, APIC/MSR layouts, and deterministic mock backend |
| `ferrux-hal-rv64gc` | [`crates/ferrux-hal-rv64gc/src/lib.rs`](../crates/ferrux-hal-rv64gc/src/lib.rs) | `RV64GC` Ring-B Sv39/Sv48 CSR, PLIC/CLINT encodings, and deterministic mock backend |
| `ferrux-hal-aarch64` | [`crates/ferrux-hal-aarch64/src/lib.rs`](../crates/ferrux-hal-aarch64/src/lib.rs) | `AArch64` Ring-B `sysreg`, `mmu`, `gicv3`, `pl011`, and deterministic mock `backend` |
| `ferrux-acpi` | [`crates/ferrux-acpi/src/lib.rs`](../crates/ferrux-acpi/src/lib.rs) | Pure safe-Rust ACPI table parsers (`RSDP`/`RSDT`/`XSDT`/`MADT`/`FADT`/`MCFG`) and `wmi` |
| `ferrux-pci` | [`crates/ferrux-pci/src/lib.rs`](../crates/ferrux-pci/src/lib.rs) | PCI BDF addressing, ECAM config space headers, capability walkers, and PCIe `aer` |
| `ferrux-dma` | [`crates/ferrux-dma/src/lib.rs`](../crates/ferrux-dma/src/lib.rs) | Fixed-capacity DMA scatter-gather lists and `iommu` address-translation model |
| `ferrux-drivers-virtio` | [`crates/ferrux-drivers-virtio/src/lib.rs`](../crates/ferrux-drivers-virtio/src/lib.rs) | VirtIO 1.2 split-virtqueue `transport`/`queue` and Sans-IO `blk`, `net`, `console`, `rng` devices |
| `ferrux-tty` | [`crates/ferrux-tty/src/lib.rs`](../crates/ferrux-tty/src/lib.rs) | Line-disciplined TTY/PTY state machine, Linux `Termios`/`WinSize`, and `pty` pairs |
| `ferrux-uart` | [`crates/ferrux-uart/src/lib.rs`](../crates/ferrux-uart/src/lib.rs) | 16550A UART register/FIFO model decoupled from `ferrux-tty` via `ferrux-traits` |
| `ferrux-bus` | [`crates/ferrux-bus/src/lib.rs`](../crates/ferrux-bus/src/lib.rs) | Consolidated serial/peripheral buses: `can`, `i2c`, `mdio`, `mmc`, `spi`, and `usb` |
| `ferrux-soc` | [`crates/ferrux-soc/src/lib.rs`](../crates/ferrux-soc/src/lib.rs) | Consolidated SoC platform primitives: `clk`, `cpufreq`, `edac`, `gpio`, `irq`, `pinctrl`, `power`, `pwm`, `regulator`, `rtc`, `thermal`, `watchdog` |
| `ferrux-media-input` | [`crates/ferrux-media-input/src/lib.rs`](../crates/ferrux-media-input/src/lib.rs) | Consolidated graphics & input subsystems: `drm`, `evdev`, `fb`, and `hid` |
| `ferrux-firmware` | [`crates/ferrux-firmware/src/lib.rs`](../crates/ferrux-firmware/src/lib.rs) | Consolidated firmware interfaces: `efivar`, `kexec`, `smbios`, and `tpm` (TCG DRTM + `ferrux::sha256`) |

### Layer 3 — Kernel Assembly & Deterministic Simulation (2)

| Crate | Entrypoint | Responsibility |
| :--- | :--- | :--- |
| `ferrux-kernel` | [`crates/ferrux-kernel/src/lib.rs`](../crates/ferrux-kernel/src/lib.rs) | `DeterministicKernel::step()` Sans-IO state machine, `sys_clone`/`sys_execve`/exit cleanup, invariant auditor, and full `state_digest()` |
| `ferrux-sim` | [`crates/ferrux-sim/src/main.rs`](../crates/ferrux-sim/src/main.rs) | Multi-process 16-seed Deterministic Simulation Testing (DST) runner, Ring-B fault injector, and FNV-1a replay digest verifier |

## Enforced Architectural Ratchets & Fitness Rules

Mechanical enforcement lives in [`.agents/fitness.json`](../.agents/fitness.json) and [`Cargo.toml`](../Cargo.toml) and is verified by CI and `interlinked doctor` (Grade A, 100/100):

- **4-Layer Import DAG (`importRules`):**
  - `layer0-types-no-upward-imports`: `ferrux-types` cannot import any Layer 1, 2, or 3 crate.
  - `layer1-core-no-layer2-or-layer3-imports`: `ferrux-ds` and `ferrux-traits` cannot import any Layer 2 or Layer 3 crate.
  - `uart-no-concrete-tty-import`: `ferrux-uart` cannot import `ferrux-tty` directly (trait inversion via `ferrux-traits`).
  - `layer2-subsystems-no-kernel-or-sim-imports`: Layer 2 crates cannot import `ferrux-kernel` or `ferrux-sim`.
- **Module Size Cap (`maxFileLines`):** Every production Rust module under `{src,crates}/**/*.rs` is hard-capped at **`<= 1,500` lines** (`rust-module-line-cap`); all Phase 3 split modules sit below 900 lines.
- **Safety & Determinism Lints:** Workspace-wide `#![forbid(unsafe_code)]`, zero crates.io dependencies, no `.unwrap()` in production Rust (`no-unwrap-in-prod-rust`), plus `clippy::{unwrap_used, expect_used, panic, todo, unimplemented, indexing_slicing, arithmetic_side_effects} = "deny"` on workspace sub-crates.
- **Context Hygiene:** Root `AGENTS.md` is capped at `<= 100` lines (`maxAgentLines`), and secret-pattern scanners block committed private keys or cloud credentials.

## Related Documentation

- **Architecture Decision Record:** [ADR 0002 — Four-Layer Crate Consolidation](./decisions/0002-four-layer-crate-consolidation.md)
- **Ruled-Out Designs & History:** [Tombstone Ledger](./decisions/TOMBSTONES.md)
- **Security & Fault Verification:** [Assurance Ledger](./assurance-ledger.md)
- **Semantic Oracle:** Local Linux 7.4.0 tree at `D:\-dev\_mega-bench-tmp\linux` (reference only; never vendored).
