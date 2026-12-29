# ferrux

**Native `#![no_std]`, `#![forbid(unsafe_code)]`, Zero-Dependency Deterministic Rust Port of the Linux Kernel**

- **Project Repository:** <https://github.com/SamKeightley/ferrux>
- **Reference Upstream Oracle:** Linux 7.4.0 (`Baby Opossum Posse`, `a79543c10b2022bbe6bc557a4c2f945f3b959e9e`) at <https://github.com/torvalds/linux>

This is a clean-room rewrite of Linux kernel semantics in safe Rust. It is not a Rust-for-Linux binding layer and it does not vendor the C tree.

## Architectural Overview

`ferrux` combines a comprehensive **`#![no_std]` kernel primitives, crypto, and compression core** (`src/`) with a **Sans-IO Deterministic State-Machine Kernel** and **Framekernel Hardware Substrate boundary** (`crates/ferrux-*`):

1. **100% Safe Rust Kernel Core (`#![forbid(unsafe_code)]`):** Every crate in the workspace compiles under `unsafe_code = "forbid"` with zero crates.io dependencies. Subsystem crates in `crates/ferrux-*` additionally enforce panic-free Clippy gates (`unwrap_used = "deny"`, `indexing_slicing = "deny"`) and checked integer arithmetic (`arithmetic_side_effects = "deny"`).
2. **Linux 7.4.0 Core Primitives, Crypto & Compression (`ferrux` root crate):** 162 modules covering `errno`, 64-bit bitmaps/cpumasks/sbitmaps, arena-indexed `list_head`/`hlist`/`llist`/`rbtree`/XArray/IDR/IDA/maple-tree/interval-tree, strings/cmdline/`kstrtox`/`vsprintf`/`vsscanf`/`seq_buf`/`seq_file`, integer math/CORDIC/CRCs/xxHash/SipHash, kernel crypto (SHA-1/2/3, BLAKE2s/b, MD5, SM3, ChaCha20-Poly1305, AES modes, Curve25519, ML-DSA), and compression (842, LZO, LZ4/LZ4HC, zlib, XZ/LZMA2+BCJ, Zstd, bzip2). See [`docs/architecture.md`](./docs/architecture.md) for the full module breakdown.
3. **Bounded Generational Arenas (`Arena<T, N>` & `GenId<T>`):** Intrusive C pointers are replaced with fixed-capacity generational handles that eliminate use-after-free and lifetime aliasing while guaranteeing deterministic memory bounds.
4. **Bit-Exact Determinism & DST (`ferrux-sim`):** Time advances exclusively via explicit `KernelEvent::TimerTick` transitions (`LogicalClock`), scheduler ties break canonically by `Pid`, and full multi-process kernel state hashes deterministically (FNV-1a 64-bit digest) for Deterministic Simulation Testing.
5. **Minimal Verified Hardware Boundary (`ferrux-hal-tcb`):** Privileged CPU/MMU/IOMMU side effects are emitted as declarative `HardwareEffect` values behind the `HardwareSubstrate` trait intended for deductive SMT verification (Verus / Kani).

## Workspace Crates

| Crate | `#![no_std]` | Role |
| :--- | :---: | :--- |
| `.` (`ferrux`) | Yes | Linux 7.4.0 core data structures, bitmaps, formatting (`vsprintf`/`seq_file`), crypto, and compression (162 modules) |
| `crates/ferrux-types` | Yes | Linux `Errno`, `Pid`, `Fd`, `VirtAddr`, `Timespec`, and generational `Arena<T, N>` |
| `crates/ferrux-abi` | Yes | Linux `x86_64` syscall numbers, validated `SyscallReq` decoder, `UtsName`, `HardwareEffect` |
| `crates/ferrux-mm` | Yes | Deterministic VMA table, safe `Pod` 4 KiB page pool, `brk`, `mmap`, `munmap` |
| `crates/ferrux-sched` | Yes | Deterministic virtual-deadline / fuel scheduler with canonical `Pid` tie-breaking |
| `crates/ferrux-vfs` | Yes | Deterministic RamFS, `/dev/{null,zero,console}`, FD tables, `openat`, `read`, `write`, `close`, `lseek` |
| `crates/ferrux-hal-tcb` | Yes | Safe `HardwareSubstrate` boundary & 7 Framekernel soundness invariant contracts |
| `crates/ferrux-kernel` | Yes | Top-level `DeterministicKernel::step()` state machine, invariant auditor, Kani harnesses |
| `crates/ferrux-sim` | Host | Deterministic Simulation Testing (DST) multi-process workload & digest verifier |

## Build and Test

```bash
# Execute unit and integration tests across the root crate and all subsystem crates
cargo test --workspace

# Verify zero-unsafe, panic-free, and overflow-checked lints
cargo clippy --workspace --all-targets -- -D warnings

# Verify formatting across the entire workspace
cargo fmt --all -- --check

# Run the Deterministic Simulation Testing (DST) multi-process harness
cargo run -p ferrux-sim
```

## License

GPL-2.0-only. See [`LICENSE`](./LICENSE).
