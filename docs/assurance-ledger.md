# Assurance Ledger — ferrux

> Finite coverage record for bounded, convergent security and fault audits (`convergent-audit`). Keep this file concise: agents skip `Accepted Risk` entries and unchanged `Verified` surfaces instead of re-auditing from scratch.

## Threat Model & Severity Floor

- **Trust Boundaries:**
  - **Untrusted user/external inputs → Ring-A Kernel Core:** Syscall arguments/UAPI structs, ELF64 binaries, compressed streams (`zstd`, `zlib`, `xz`, `lz4`, `lzo`, `842`), Ext2 images, eBPF bytecode, Netlink/TCP/IP packets, ACPI/PCI/VirtIO wire payloads, and cryptographic inputs are all treated as hostile and must fail closed without panics, OOB indexing, or unchecked arithmetic.
  - **Ring-A Core ↔ Ring-B HAL Boundary:** All hardware-facing operations are quarantined behind [`ferrux-hal-tcb`](../crates/ferrux-hal-tcb/src/lib.rs) (`HardwareSubstrate` / `HardwareEffect`) so Ring-A stays deterministic and `#![forbid(unsafe_code)]`.
  - **Supply Chain & Memory Safety Floor:** Workspace-wide `unsafe_code = "forbid"`, zero crates.io dependencies, SHA-pinned CI actions, and strict Clippy denials (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`).
- **Out of Scope / Attacker Assumptions (Phase 4 Boundary):** Bare-metal bootloaders, physical DMA/MMIO hardware faults outside Ring-B mock fault injection, host compiler/CPU microarchitectural side channels beyond software constant-time/zeroization hygiene, and optional `cfg(kani)` formal proofs outside host CI.
- **Release Gate:** `0 open Blocker / High findings`, deterministic gates green (`cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, 16-seed DST parity, `interlinked doctor` Grade A `100/100`), convergence delta `= 0`.

## Attack-Surface & Invariant Coverage Matrix

| Surface / Invariant | Location | Lane | Status | Verified Commit | Notes / Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Memory safety & zero third-party deps | [`Cargo.toml`](../Cargo.toml) | Safety / Supply Chain | Verified (Tool + Test) | `aec9f5b3` | `unsafe_code = "forbid"`, empty `[dependencies]`, SHA-pinned CI (`c88b2c18`) |
| 4-layer DAG & 1,500-line module cap | [`.agents/fitness.json`](../.agents/fitness.json) | Architecture | Verified (Tool + Test) | `aec9f5b3` | 47 workspace members; all split modules `<900` lines; `interlinked doctor` Grade A (`100/100`) |
| Repo history & blame hygiene | [`.git-blame-ignore-revs`](../.git-blame-ignore-revs) | Supply Chain | Verified (Tool + Test) | `c88b2c18` | Single canonical identity (`stkeights`), `ferrux-systemdunit` purged, 2,424 dead branches pruned, `b846e47e` ignored in blame |
| ABA-safe handles & canonical `Errno` | [`crates/ferrux-types/src/arena.rs`](../crates/ferrux-types/src/arena.rs) · [`errno.rs`](../crates/ferrux-types/src/errno.rs) | Correctness / Safety | Verified (Tool + Test) | `ac5db6d5` | Generational `Arena<T, N>`, Linux `Errno` `1..=133`, `HashState`, `VerifyInvariants` |
| Constant-time crypto & key zeroization | [`src/memneq.rs`](../src/memneq.rs) · [`src/aes.rs`](../src/aes.rs) · [`src/chacha20poly1305.rs`](../src/chacha20poly1305.rs) | Crypto | Verified (Tool + Test) | `be174350` | `memzero_explicit*`, `Drop` zeroization, redacted `Debug`, constant-time `crypto_memneq`, 64B-aligned AES tables, branchless GF(2^128), AEAD/XTS/ChaCha20-Poly1305 fixes |
| Compression decoders (malformed input) | [`src/zstd.rs`](../src/zstd.rs) · [`src/zlib_inflate.rs`](../src/zlib_inflate.rs) · [`src/xz_dec.rs`](../src/xz_dec.rs) · [`src/lz4.rs`](../src/lz4.rs) · [`src/lzo.rs`](../src/lzo.rs) | Input Safety | Verified (Tool + Test) | `be174350` | All 9+ critical `zstd`/`zlib`/`xz`/`lz4`/`lzo` bounds, window, checksum, and state fixes verified against Linux 7.4.0 oracle |
| Core kernel syscall & lifecycle invariants | [`crates/ferrux-kernel/src/lib.rs`](../crates/ferrux-kernel/src/lib.rs) · [`process.rs`](../crates/ferrux-kernel/src/process.rs) | Kernel Correctness | Verified (Tool + Test) | `be174350` | Syscall fuel on errors, `UtsName` 390 B, CoW/FD `sys_clone`, MM/W^X/`SIG_IGN`/`FlushTlbRange` `sys_execve`, pipe/timer/futex exit cleanup, complete `state_digest()` |
| ELF64, MM, VFS, Ext2, epoll, `io_uring`, eBPF | [`crates/ferrux-bpf/src/verifier.rs`](../crates/ferrux-bpf/src/verifier.rs) · [`crates/ferrux-kernel/src/lib.rs`](../crates/ferrux-kernel/src/lib.rs) | Input / Isolation | Verified (Tool + Test) | `be174350` | P0 fixes across ELF/MM/VFS/mount/tmpfs/ext2/fanotify/xattr/epoll/io_uring + bounded eBPF static verifier |
| CSPRNG, TCP/IP, TPM DRTM | [`crates/ferrux-csprng/src/lib.rs`](../crates/ferrux-csprng/src/lib.rs) · [`crates/ferrux-tcpip/src/lib.rs`](../crates/ferrux-tcpip/src/lib.rs) · [`tpm/mod.rs`](../crates/ferrux-firmware/src/tpm/mod.rs) | Security / Net | Verified (Tool + Test) | `be174350` | `ferrux-csprng` via `ferrux::chacha`, `ferrux-tcpip` via `ferrux::checksum` + RFC 5961 `RST`, `ferrux-tpm` via `ferrux::sha256` + TCG DRTM |
| Ring-B HAL & driver quarantine | [`crates/ferrux-hal-tcb/src/lib.rs`](../crates/ferrux-hal-tcb/src/lib.rs) | Isolation | Verified (Tool + Test) | `be174350` | `hal-tcb`, `x86-64`, `rv64gc`, `aarch64`, `iommu`, `dma`, and VirtIO drivers quarantined behind pure Rust contracts |
| Deterministic 16-seed DST replay parity | [`crates/ferrux-sim/src/lib.rs`](../crates/ferrux-sim/src/lib.rs) | Determinism / Fault | Verified (Tool + Test) | `Phase 4` | 16 seeds × 10,000 steps (53k+ lifecycle ops: `clone`/CoW/reap, `execve`/W^X/`FlushTlbRange`, pipes, `mprotect`/partial `munmap`, futex, signals, sockets, epoll) under seeded `Eio`/`Enospc` faults; bit-identical `state_digest()` across replays |
| Adversarial deterministic parser & codec fuzzing | [`tests/adversarial_codecs.rs`](../tests/adversarial_codecs.rs) · [`src/xz_lzma2.rs`](../src/xz_lzma2.rs) | Input Safety | Verified (Tool + Test) | `Phase 4` | 500 seeded malformed inputs per parser/codec across 9 crates + 9 root decompression codecs (`0` panics); caught & fixed `Lzma2::rc_direct` `u32` wrap overflow |

> Allowed statuses: `Pending` · `Verified (Tool + Test)` · `Verified (Audit + Retraction)` · `Accepted Risk` · `Open Finding`

## Accepted Risks (Do Not Re-Report Unless Assumptions Change)

| ID | Risk Summary | Rationale / Compensating Control | Approved By & Date |
| :--- | :--- | :--- | :--- |
| `AR-001` | Host simulation vs. bare-metal execution boundary | Phase 4 targets deterministic host simulation (`ferrux-sim`) and Sans-IO Ring-B mock backends; real bare-metal boot, physical MMIO, and hardware IRQ controllers are deferred to a future bring-up phase behind [`ferrux-hal-tcb`](../crates/ferrux-hal-tcb/src/lib.rs). | `stkeights` · `2027-01-02` |
| `AR-002` | `cfg(kani)` harnesses not executed in standard host CI | Optional Kani bounded model-checking proofs (e.g., `ferrux-elf`, `ferrux-signal`, `ferrux-kernel`) require the external Kani toolchain; host CI compensates with strict Clippy safety lints (`indexing_slicing`/`arithmetic_side_effects`/`panic` denied), workspace unit/integration suites, and 16-seed DST. | `stkeights` · `2027-01-02` |
| `AR-003` | Compiler/CPU microarchitectural timing side channels | Pure `#![forbid(unsafe_code)]` Rust cannot emit inline assembly barriers or hardware AES-NI/SHA-NI instructions; software mitigations (`crypto_memneq`, branchless GF(2^128), 64B-aligned AES tables, `memzero_explicit*`, `Drop` zeroization) are enforced across [`src/lib.rs`](../src/lib.rs). | `stkeights` · `2027-01-02` |

## Audit Sign-Off History

| Date | Commit | Scope | Deterministic Gate | Confirmed Blocker/High | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `2027-01-02` | `c88b2c18` | Phase 0 (`PR #235`): Option A `git-filter-repo` history cleanup (1 identity `stkeights`, purged `ferrux-systemdunit`, 2,424 dead branches pruned), `.git-blame-ignore-revs` (`b846e47e`), `interlinked` hooks, SHA-pinned CI | Green | `0` | Approved |
| `2027-01-02` | `ac5db6d5` | Phase 1 (`PR #236`): `ferrux-types` v2, `ferrux-ds`, `ferrux-traits`, feature-gated root `ferrux`, deleted obsolete ADR-0001 root duplicates | Green | `0` | Approved |
| `2027-01-02` | `be174350` | Phase 2 (`PR #237`): P0 security, crypto, compression, core kernel (`sys_clone`/`sys_execve`/exit cleanup/`state_digest()`), ELF/MM/VFS/ext2/epoll/io_uring, CSPRNG/TCP/TPM, Ring-B HAL quarantine | Green | `0` | Approved |
| `2027-01-02` | `aec9f5b3` | Phase 3 (`PR #238`): Module splits (`<900` lines), `113→47` crate consolidation (`-9,922` LOC), `ferrux-traits` adoption, single-binary `tests/it/main.rs`, `.agents/fitness.json` 4-layer DAG, `interlinked doctor` Grade A (`100/100`), 16-seed DST parity | Green | `0` | Approved |

## Related Documentation

- [Architecture Overview](./architecture.md)
- [ADR 0002 — Four-Layer Crate Consolidation](./decisions/0002-four-layer-crate-consolidation.md)
- [Tombstone Ledger](./decisions/TOMBSTONES.md)
