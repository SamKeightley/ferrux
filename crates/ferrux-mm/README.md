# `ferrux-mm`

Deterministic, `no_std`, `#![forbid(unsafe_code)]` virtual memory and frame manager for Ferrux (`mm/memory.c`, `mm/mmap.c`, `mm/vma.c`, `mm/page_alloc.c`).

## Capabilities

- Fixed-capacity `Pod` 4 KiB frame pool (`Arena<SafeFrame, TOTAL_SAFE_PAGES>`) with per-frame reference counts (`frame_refcounts`).
- Isolated per-process `AddressSpace` with deterministic `sys_brk`, lowest-gap anonymous `sys_mmap_anon`, overflow-checked `sys_munmap`, and two-phase atomic `sys_mprotect` (with optional `MprotectPolicy::EnforceWx`).
- Copy-on-Write (CoW) `fork()` sharing via `MemoryManager::clone_space_cow`, tracking write-protected pages with `Vma::cow_mask` and exposing `is_page_cow`, `page_effective_prot`, and `page_refcount`.
- Deterministic fault resolution via `MemoryManager::handle_page_fault`:
  - `PageFaultOutcome::Resolved` — access satisfied directly.
  - `PageFaultOutcome::CowPromoted` — exclusive frame (`refcount == 1`) promoted in place without copying.
  - `PageFaultOutcome::CowCopied` — shared frame (`refcount > 1`) split into a new private frame atomically (`Errno::Enomem` leaves state unchanged).
- Safe page byte helpers (`read_page_bytes`, `write_page_bytes`), full invariant checking (`verify_invariants`), and deterministic hashing (`hash_state`).
