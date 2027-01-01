# ferrux-virtio

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation VirtIO split virtqueue ring model and little-endian wire codecs.

## Scope

- Maps to low-level split-ring primitives in Linux `drivers/virtio/virtio.c` (VirtIO 1.2 Section 2.7).
- Wire codecs: 16-byte `VirtqDesc` and 8-byte `VirtqUsedElem` with strict little-endian encode/decode and short-buffer `Errno::Einval` guards.
- `SplitVirtqueue<const QSIZE: usize>`: fixed-capacity descriptor/available/used rings, cycle- and bounds-checked `validate_chain`, `is_avail_empty`, `is_used_empty`, `reset`, and deterministic FNV-1a `hash_state()`.

## Current Status & Gaps

- Standalone workspace crate; not yet wired into `ferrux-kernel` or MMIO/DMA transport.
- `ferrux-drivers-virtio` maintains a separate, richer `Virtqueue<Q>` with `DmaWindow` validation and read-before-write chain ordering. Consolidating the two split-virtqueue models is recommended in a future workspace-level cleanup.

## Verification

```sh
cargo test -p ferrux-virtio
cargo clippy -p ferrux-virtio --all-targets -- -D warnings
```
