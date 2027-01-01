# `ferrux-swap`

Deterministic, `no_std`, `#![forbid(unsafe_code)]` fixed-capacity swap area manager for Ferrux (`mm/swapfile.c`).

## Capabilities

- `SwapManager` manages up to `SWAP_MAX_AREAS` swap areas with signed priority ordering (`i16`) and deterministic `area_id` tie-breaking.
- Packed `SwapEntry(u64)` encoding `(area_id, slot)` with `SwapEntry::INVALID` sentinel.
- Per-slot reference counts (`dup_slot`, `slot_refcount`, `free_slot` decrement-to-zero, `slot_meta`) matching Linux `swap_map` semantics for CoW-shared swapped pages.
- `SwapAllocator` trait abstracting slot allocation, duplication, release, and usage statistics for clean `ferrux-mm` / page-cache integration without circular dependencies.
- `verify_invariants` and `hash_state` helpers for deterministic simulation testing (DST).
