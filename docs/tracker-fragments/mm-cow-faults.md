# Tracker Fragment: `mm-cow-faults` (`feat/mm-cow-faults`)

Base commit: `b59dab54e5619d8628715b46249c84e14568cd1e`
Scope: `crates/ferrux-mm/`, `crates/ferrux-swap/`

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `mm/memory.c` (page faults, CoW) | `crates/ferrux-mm` | Partial | Added deterministic `clone_space_cow`, per-frame `frame_refcounts`, `Vma::cow_mask`, `handle_page_fault` (`Resolved`/`CowPromoted`/`CowCopied`), and `read_page_bytes`/`write_page_bytes`; kernel `fork()` wiring pending in `ferrux-kernel`. |
| `mm/mmap.c` (`mmap`, `brk`, `mprotect`, `munmap`) | `crates/ferrux-mm` | Partial | Added `addr + aligned_len` overflow guard in `sys_munmap` and CoW protection marking when `sys_mprotect` enables write on shared frames; full `ferrux-kernel` syscall coverage pending. |
| `mm/vma.c`, `lib/maple_tree.c` | `src/maple.rs`, `crates/ferrux-mm` | Partial | Added `cow_mask`, `is_page_cow`, and `effective_page_prot` on `Vma`; `verify_invariants` checks unused `cow_mask` bits and exact per-frame refcount agreement. |
| `mm/page_alloc.c` (buddy allocator) | `crates/ferrux-mm` | Partial | Upgraded logical frame pool accounting from strict 1-to-1 aliasing check to refcounted sharing (`alloc_frame`/`retain_frame`/`release_frame`); bare-metal physical memory map ingestion pending. |
| `mm/swapfile.c` | `crates/ferrux-swap` | Partial | Added per-slot reference counts (`dup_slot`, `slot_refcount`, `slot_meta`, `is_allocated`, decrement-to-zero `free_slot`), `SwapEntry::INVALID`, and `SwapAllocator` trait for `mm`/page-cache integration; crate remains unwired in `ferrux-kernel` and page-cache I/O backing is pending. |
