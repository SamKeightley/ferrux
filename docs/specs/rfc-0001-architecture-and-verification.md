# rlinux-nrp: Architecture & Formal Verification Specification (RFC-0001)

**Target Repository:** [SamKeightley/rlinux-nrp](https://github.com/SamKeightley/rlinux-nrp)  
**Reference Upstream Baseline:** [torvalds/linux](https://github.com/torvalds/linux)  
**Status:** Draft Baseline v0.1.0 (December 2026)  
**Safety Policy:** `#![forbid(unsafe_code)]` across 100% of kernel logic, subsystems, VFS, memory policies, IPC, networking, and device drivers

| Parameter | Specification Detail |
| --- | --- |
| **Document Class** | Request for Comments (RFC-0001 Architecture & Verification Baseline) |
| **Target Architecture Support** | x86_64, RISC-V64 (rv64gc), AArch64 (ARMv8-A+) |
| **Formal Methods Substrates** | Kani Rust Verifier (BMC), Verus (SMT/Z3 Deductive), Flux (Liquid Types) |
| **Execution Determinism** | Bit-exact, seeded logical-clock progression; hardware effect isolation |
| **Source Language** | Pure safe Rust edition 2024; `#![no_std]` across all Ring-A crates |

## 1. Executive Charter & Scope

rlinux-nrp is a clean-room, formal specification-driven rewrite of the Linux kernel ABI and subsystem semantics ([torvalds/linux](https://github.com/torvalds/linux)) into **deterministic, `#![forbid(unsafe_code)]`, idiomatic `#![no_std]` Rust**.

Rather than translating C source line-by-line—which preserves pointer aliasing, intrusive linked lists, implicit race conditions, and scattered `unsafe` blocks—rlinux-nrp re-architects Linux around two foundational principles:

1. **Sans-IO Deterministic State-Machine Core ("Functional Core, Hardware Shell"):** All kernel state transitions (system calls, scheduler ticks, page fault resolutions, VFS operations, IPC, and driver state machines) are modeled as pure, deterministic state transitions `Kernel::step(&mut self, event: KernelEvent) -> Result<StepOutcome, Errno>` emitting explicit `HardwareEffect` commands.
2. **Framekernel Intra-Kernel Privilege Separation:** Drawing on the [Asterinas Framekernel & OSTD architecture](https://asterinas.github.io/book/), all Safe-Rust kernel crates compile under workspace-wide `#![forbid(unsafe_code)]`. Unavoidable Ring-0 CPU/MMU/IOMMU register operations are strictly quarantined behind a minimal, formally verified hardware substrate trait (`HardwareSubstrate`), keeping 100% of OS policy and subsystem crates completely free of `unsafe`.

The project does not seek bug-for-bug preservation of undefined behaviors or memory management quirks in C. Instead, it maintains strict conformance with documented Linux Userspace API (UAPI) semantics and POSIX.1-2024 specifications while enforcing complete spatial, temporal, and race-free type safety.

## 2. Resolving the Bare-Metal `unsafe` Paradox

On physical hardware (x86_64, RISC-V64, AArch64), loading page-table root registers (`CR3`, `satp`, `TTBR0_EL1`), executing trap entry/exit instructions (`sysretq`, `sret`), configuring interrupt controllers, and performing volatile MMIO/PIO accesses cannot be proven sound by `rustc` alone. Early Rust kernels allowed `unsafe` throughout device drivers and memory managers, leaving 40% to 65% of their codebases inside the memory-safety Trusted Computing Base (TCB).

rlinux-nrp resolves this paradox by strictly decomposing the operating system into two distinct formal domains:

### Ring A: The Zero-Unsafe Kernel Core (`#![forbid(unsafe_code)]`)

Every crate inside the core workspace (`rlinux-types`, `rlinux-abi`, `rlinux-mm`, `rlinux-sched`, `rlinux-vfs`, `rlinux-ipc`, `rlinux-net`, `rlinux-kernel`, `rlinux-sim`) enforces the absolute prohibition of `unsafe` constructs. Compilation strictly mandates:

- `unsafe_code = "forbid"`
- `clippy::unwrap_used = "deny"` and `clippy::expect_used = "deny"`
- `clippy::panic = "deny"` and `clippy::indexing_slicing = "deny"`
- `clippy::arithmetic_side_effects = "deny"` (forcing explicit `checked_*` or `saturating_*` integer operations)

All hardware-bound interactions in Ring A are expressed exclusively through capability tokens (`UntypedFrame`, `UserContext`, `IoMemToken`) granted by the verified substrate.

### Ring B: The Minimal Verified Hardware Substrate (`rlinux-hal-tcb`)

The hardware boundary implements the safe `HardwareSubstrate` trait and encapsulates raw assembly, privileged CSRs, and page-table walking. To prevent privilege leaks, Ring B upholds seven formal soundness invariants adapted from OSTD and seL4 verification principles:

1. **Disjoint Physical Allocation:** Every newly minted untyped frame handle originates from unused, non-kernel physical memory. Double allocation of physical frames is impossible by construction through linear capability typing.
2. **Kernel CPU State Isolation:** Ring-A crates only manipulate `UserContext` (general-purpose user registers and non-privileged flag bits); privileged flags (`IF`, `IOPL`, supervisor CSRs) are unrepresentable in Ring-A types.
3. **Interrupt Remapping Protection:** Peripheral interrupt spoofing is prevented via IOMMU interrupt remapping configured during substrate boot. Devices cannot trigger vector injections outside verified routes.
4. **Sensitive Memory Isolation from Kernel Services:** Kernel stacks, code pages, and page-table frames cannot be aliased by Ring-A `UntypedFrame` buffers; compile-time stack-frame bounds and guard pages prevent stack overflow corruption.
5. **User-Space Memory Isolation:** `VmSpace` mappings accept exclusively `UntypedFrame` tokens holding Plain-Old-Data (`Pod`) byte arrays, preventing kernel internal structures or code pages from exposure to user space.
6. **DMA Isolation via IOMMU:** Devices default to zero DMA permissions; DMA streams may only bind to verified `UntypedFrame` regions registered within the hardware IOMMU translation units.
7. **Sensitive MMIO/PIO Quarantine:** `IoMem` and `IoPort` capability tokens can only be minted for non-critical device ranges enumerated from ACPI/DeviceTree; APIC, IOMMU, and timer control registers remain strictly encapsulated within the substrate.

## 3. Idiomatic Rust Replacements for Upstream Linux C Idioms

To achieve idiomatic, verifiable Rust without fighting the borrow checker, rlinux-nrp systematically replaces C kernel patterns from [torvalds/linux](https://github.com/torvalds/linux):

| Upstream Linux C Pattern | rlinux-nrp Idiomatic Rust Replacement | Formal Safety & Verification Benefit |
| --- | --- | --- |
| **Intrusive `struct list_head` & raw pointers** | **Bounded Generational Arenas (`Arena<T, N>` & `GenId<T>`)** | Eliminates use-after-free, double frees, and cyclic pointer invalidation. Stale handles return `Err(Errno::Esrch)` or `Err(Errno::Ebadf)` deterministically without unmapping traps. |
| **`container_of()` & `void *private_data`** | **Algebraic Data Types (Closed `enum` Dispatch & Sealed Traits)** | Replaces unsafe type punning and unchecked downcasts with exhaustive pattern matching. Guarantees safe dispatch and statically bounded WCET. |
| **Implicit `-ERRNO` / `ERR_PTR()` conventions** | **Typed `Result<T, Errno>`** | Enforces exhaustive error handling at compile-time. Negative values are marshaled into user-space return codes strictly at the top-level ABI boundary. |
| **Ad-hoc bitmasks & unchecked integers** | **Validated Newtypes (`Pid`, `Fd`, `VirtAddr`, `PageAlignedSize`)** | Encapsulates semantic invariants at initialization. Unaligned addresses or illegal flag combinations fail decoding prior to reaching kernel subsystem logic. |
| **Global spinlocks & implicit lock acquisition hierarchies** | **Hierarchical Subsystem Ownership & Split Mutable Borrows** | Replaces runtime lock contention and deadlock hazards with compile-time borrow exclusivity (`&mut self.mm`, `&mut self.vfs`). Guarantees data-race freedom. |

### Generational Arena Memory Architecture

All dynamic kernel entities (`Task`, `Vma`, `Inode`, `OpenFile`, `Pipe`) are managed within static continuous buffers. An arena entry consists of a generational tag and a storage slot:

```text
+-----------------------------------------------------------------------+
|                             GenId<T>                                  |
|   [ Index: u32 (32 bits) ]      |     [ Generation: u32 (32 bits) ]   |
+-----------------------------------------------------------------------+
                                  |
                                  v
+-----------------------------------------------------------------------+
|                           ArenaSlot<T>                                |
|   [ Gen: u32 ]  |  [ State: Free(NextIdx) | Occupied(T) ]             |
+-----------------------------------------------------------------------+
```

When an entity is deleted, the generation counter increments, instantly invalidating outstanding handles across all subsystems and guaranteeing generational safety without reference-counting cycles or dynamic heap allocation overhead.

## 4. Determinism Model & Deterministic Simulation Testing (DST)

Standard Linux exhibits pervasive nondeterminism: hardware timer jitter, unseeded pointer addresses, lock contention races, and asynchronous interrupt interleavings. rlinux-nrp guarantees **bit-exact deterministic execution**:

```text
               +--------------------------------------+
               |             KernelEvent              |
               |  (Syscall, TimerTick, IrqLine, Seed) |
               +--------------------------------------+
                                  |
                                  v
               +--------------------------------------+
               |       DeterministicKernel Core       |
               |       #![forbid(unsafe_code)]        |
               |   [LogicalClock]   [Sched]    [VFS]  |
               |   [VirtualMemory]  [Pipes]    [IPC]  |
               +--------------------------------------+
                                  |
                    +-------------+-------------+
                    v                           v
         +--------------------+       +-------------------+
         |    StepOutcome     |       |  HardwareEffect   |
         | (Ok / Err(Errno))  |       | (TlbFlush, MMIO)  |
         +--------------------+       +-------------------+
```

### Determinism Pillars

1. **Logical Clock & Fuel-Bounded Execution:** Time advances strictly through explicit `KernelEvent::TimerTick { delta_ns }` events and deterministic instruction/syscall accounting (`LogicalClock`). No Ring-A crate can read `RDTSC` or wall-clock hardware registers directly.
2. **Canonical Scheduler Tie-Breaking:** The `rlinux-sched` virtual-deadline scheduler computes virtual runtime using checked 64-bit integer arithmetic (`u64` nanoseconds, zero floating point) and breaks ties deterministically by lowest canonical `Pid`.
3. **Deterministic Entropy Injection:** Calls to `getrandom` draw from a ChaCha20 CSPRNG seeded explicitly via `KernelEvent::EntropySeed`—seeded from hardware RNG (`RDRAND`/`virtio-rng`) in production boot, and from a reproducible 64-bit test seed in simulation.
4. **Deterministic Simulation Testing (`rlinux-sim`):** Inspired by FoundationDB and TigerBeetle DST, multi-process workloads, fault injections (allocation exhaustion, I/O errors), and randomized interrupt schedules run purely in user space via `cargo test` at millions of transitions per second. Any bug is 100% reproducible from a single `u64` seed.

## 5. Four-Tier Formal Verification Strategy

Because upstream Linux comprises roughly 35+ million lines of code (largely hardware drivers), rlinux-nrp scales verification across four machine-checked tiers:

```text
+------------------------------------------------------------------------+
| Tier 4: Differential Conformance Testing (LTP traces vs. torvalds/linux) |
+------------------------------------------------------------------------+
                                    ^
| Tier 3: Deductive SMT Verification (Verus / Flux inductive proofs)      |
+------------------------------------------------------------------------+
                                    ^
| Tier 2: Bounded Model Checking (Kani symbolic harnesses on arenas/MM)  |
+------------------------------------------------------------------------+
                                    ^
| Tier 1: Compiler Type Safety & Lint Gates (#![forbid(unsafe_code)])    |
+------------------------------------------------------------------------+
```

- **Tier 1 — Rust Type System & Lint Gates (Every Commit):** Workspace-level `#![forbid(unsafe_code)]`, strict panic-free Clippy lints, linear typestate patterns (e.g., transitions between `TaskState<Allocated>`, `TaskState<Runnable>`, and `TaskState<Exited>`), and checked arithmetic across 100% of workspace crates.
- **Tier 2 — Bounded Model Checking via Kani (Every PR):** `#[kani::proof]` harnesses inside `rlinux-types`, `rlinux-mm`, `rlinux-sched`, and `rlinux-vfs` symbolically verify arena memory safety, VMA non-overlap invariants, file-descriptor bounds, and absence of panics or arithmetic overflows across symbolic inputs.
- **Tier 3 — Deductive SMT Verification via Verus / Flux (Milestone Gates):** Inductive invariant proofs over the virtual memory address-space manager, capability non-forgery, scheduler liveness/determinism, and the minimal `rlinux-hal-tcb` Ring-0 substrate.
- **Tier 4 — Differential Conformance Testing Against `torvalds/linux`:** Automated trace replay running Linux Test Project (LTP) syscall traces against both a reference Linux kernel VM and rlinux-nrp, asserting identical `(ret_val, errno, user_memory_digest)` tuples across every ABI profile.

## 6. Phased Execution Roadmap

The phased delivery plan prioritizes continuous verifiable milestones, starting from the deterministic sans-IO simulator and progressing to bare-metal hardware virtualization:

```text
+-----------------------------------------------------------------------------+
| Phase 0: Sans-IO Core & Simulation Harness (Bootstrapped)                   |
| - Types, generational arenas, ABI parser, deterministic MM/Sched/VFS, Kani  |
+-----------------------------------------------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
| Phase 1: Minimal Static Userland Execution                                  |
| - Static ELF64 loader, clone3, pipe2, signals, init + busybox simulation    |
+-----------------------------------------------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
| Phase 2: Bare-Metal Framekernel Boot                                        |
| - Verified rlinux-hal-tcb on QEMU x86_64/rv64gc, MMU/IOMMU page table isolation |
+-----------------------------------------------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
| Phase 3: Persistent Filesystems & Async Notification                        |
| - Safe Ext2/Ext4, page cache engine, futex queues, epoll multiplexing       |
+-----------------------------------------------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
| Phase 4: Deterministic SMP & Safe Networking                                |
| - Multicore epoch synchronization, zero-unsafe TCP/UDP/Unix socket stack     |
+-----------------------------------------------------------------------------+
```

### Milestone Specifications

- **Phase 0 (Bootstrapped Baseline):** Workspace lint gates, `rlinux-types` generational arenas & `Errno`, `rlinux-abi` syscall decoder, `rlinux-mm` deterministic `brk`/`mmap` VMA state machine, `rlinux-sched` deterministic tick/fuel scheduler, `rlinux-vfs` in-memory RamFS + `/dev/{null,zero,console}`, `rlinux-kernel` stepper, Kani harnesses, and `rlinux-sim` deterministic simulation runner.
- **Phase 1 (Minimal Static Userland):** ELF64 static binary loader (`execve`), `clone3`/`wait4`/`exit_group`, anonymous & file-backed `mmap`, pipes (`pipe2`), signals, and deterministic execution of minimal static `init` + busybox utilities in `rlinux-sim`.
- **Phase 2 (Bare-Metal Framekernel Boot):** Implement and Verus-verify `rlinux-hal-tcb` on QEMU x86_64 and riscv64gc (page tables, trap frame entry/exit, serial console, VirtIO block, IOMMU DMA guards).
- **Phase 3 (Persistent Filesystems & Synchronization):** Safe-Rust Ext2/Ext4 read-write VFS driver, page cache, futex wait queues, epoll event loop, and POSIX timers.
- **Phase 4 (Deterministic SMP & Safe Networking):** Deterministic multi-core message-passing / epoch synchronization and safe-Rust TCP/UDP/Unix socket integration (`smoltcp`-style zero-unsafe packet state machines).
