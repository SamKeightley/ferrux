# rlinux-nrp: Repository Bootstrap & Contributor Engineering Guide

**Project Repository:** [SamKeightley/rlinux-nrp](https://github.com/SamKeightley/rlinux-nrp)  
**Upstream Reference:** [torvalds/linux](https://github.com/torvalds/linux)

## 1. Quick-Start: Initializing `SamKeightley/rlinux-nrp`

Download `rlinux-nrp-bootstrap.zip` from the Google Drive workspace and unpack it directly into a local clone of [SamKeightley/rlinux-nrp](https://github.com/SamKeightley/rlinux-nrp):

```bash
git clone https://github.com/SamKeightley/rlinux-nrp.git
cd rlinux-nrp
unzip ../rlinux-nrp-bootstrap.zip -d .

# Run full workspace unit tests & invariant checks
cargo test --workspace

# Run strict zero-unsafe & panic-free Clippy verification
cargo clippy --workspace --all-targets -- -D warnings

# Run the Deterministic Simulation Testing (DST) harness
cargo run -p rlinux-sim
```

## 2. Cargo Workspace Architecture

The bootstrap repository organizes the kernel into small, composable, `#![no_std]` crates with strict acyclic dependencies:

- `Cargo.toml` — Workspace root enforcing `unsafe_code = "forbid"` and strict panic/overflow lints across all crates.
- `crates/rlinux-types` — `#![no_std]` foundational types: Linux `Errno` definitions, strongly typed identifiers (`Pid`, `Fd`, `Uid`, `Gid`, `VirtAddr`, `LogicalTick`), and fixed-capacity generational arenas (`Arena<T, N>`, `GenId<T>`).
- `crates/rlinux-abi` — `#![no_std]` Linux x86_64 / generic UAPI syscall numbers, typed `SyscallReq` decoder, `UtsName` (`uname`), flags, and `HardwareEffect` output descriptors.
- `crates/rlinux-mm` — `#![no_std]` deterministic virtual memory manager: per-process `AddressSpace`, non-overlapping `Vma` table, safe `Pod` page pool, `sys_brk`, `sys_mmap`, and `sys_munmap`.
- `crates/rlinux-sched` — `#![no_std]` deterministic scheduler: task control blocks, fuel-bounded virtual-runtime tracking, canonical `Pid` tie-breaking, `sys_sched_yield`, `sys_getpid`, and `sys_exit`.
- `crates/rlinux-vfs` — `#![no_std]` virtual filesystem: deterministic in-memory RamFS, character special nodes (`/dev/null`, `/dev/zero`, `/dev/console`), per-process file descriptor tables, `sys_openat`, `sys_read`, `sys_write`, `sys_close`, and `sys_lseek`.
- `crates/rlinux-kernel` — `#![no_std]` top-level `DeterministicKernel` state machine uniting `sched`, `mm`, `vfs`, and `abi` behind `step(&mut self, KernelEvent)`, complete with unit tests and `#[cfg(kani)]` formal proof harnesses.
- `crates/rlinux-sim` — User-space Deterministic Simulation Testing (DST) binary that executes multi-process syscall schedules across multiple runs and asserts identical state digests (FNV-1a deterministic state hashing).
- `crates/rlinux-hal-tcb` — Safe trait contract (`HardwareSubstrate`) defining the exact boundary where future bare-metal boot code (x86_64 / riscv64) executes `HardwareEffect` commands under Verus verification.
- `.github/workflows/ci-verify.yml` — Automated GitHub Actions pipeline running tests, clippy, unsafe audits, and Kani formal verification on every push and pull request.

## 3. Mandatory Safety & Determinism Coding Rules

Every pull request to [SamKeightley/rlinux-nrp](https://github.com/SamKeightley/rlinux-nrp) must satisfy five non-negotiable invariants:

- **Zero `unsafe` in Ring-A Crates:** Never remove or weaken `#![forbid(unsafe_code)]`. If a subsystem appears to require raw pointers, redesign the data structure around `Arena<T, N>` and `GenId<T>` handles or safe byte slices (`&[u8]` / `&mut [u8]`).
- **Zero Kernel Panics on Untrusted Inputs:** `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, and direct slice indexing (`slice[i]`) are denied by Clippy. Always use `.get(i)` / `.get_mut(i)` and propagate errors via `Result<T, Errno>`.
- **Checked Arithmetic Everywhere:** Silent integer wraparound or debug-mode overflow panics are unacceptable in kernel offset, size, and VMA calculations. Always use `.checked_add()`, `.checked_sub()`, `.checked_mul()`, or `.saturating_add()`, mapping overflow on user arguments to `Err(Errno::Einval)` or `Err(Errno::Eoverflow)`.
- **Strict `#![no_std]` Purity & Bounded Memory:** Core crates must not depend on `std` or unbounded heap growth where fixed-capacity arenas or explicit page pools prevent out-of-memory denial-of-service panics.
- **No Ambient Nondeterminism:** Never introduce wall-clock reads, pointer-address hashing (`HashMap` with random `RandomState`), floating-point math, or iteration order that depends on memory addresses. Use deterministic `BTreeMap` (if `alloc` is enabled), fixed arrays, or arena slot order.

## 4. Five-Step Workflow for Rewriting a `torvalds/linux` Subsystem

When porting a syscall or subsystem from [torvalds/linux](https://github.com/torvalds/linux):

1. **Extract the UAPI Contract:** Inspect `include/uapi/linux/` and `man 2 <syscall>` in upstream Linux to document exact argument types, bitflags, edge-case `Errno` codes, and observable state mutations. Add the formal entry to `rlinux-nrp-abi-spec.json` and `crates/rlinux-abi`.
2. **Specify State Invariants First:** Before writing transition logic, write an `assert_invariants(&self) -> Result<(), InvariantError>` method on the subsystem struct (for example, verifying that no two VMAs overlap and every open FD points to a live `OpenFile` with positive reference count).
3. **Implement Pure Safe-Rust Transition:** Implement the state transition in the target subsystem crate (`rlinux-mm`, `rlinux-vfs`, `rlinux-sched`, etc.) returning `Result<(SyscallRet, EffectBatch), Errno>`.
4. **Write Kani Bounded Model Checking Harnesses:** Add a `#[cfg(kani)] #[kani::proof]` harness generating symbolic inputs via `kani::any()`, executing the transition, and asserting `state.assert_invariants().is_ok()`.
5. **Add Deterministic Simulation & Differential Tests:** Add a deterministic scenario in `rlinux-sim` and compare syscall return values and `Errno` edge cases against Linux LTP test cases.
