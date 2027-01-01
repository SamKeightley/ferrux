# ferrux-drivers-virtio

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation VirtIO 1.2 device contracts and Sans-IO state machines for `virtio-blk`, `virtio-net`, `virtio-rng`, and `virtio-console`.

## Scope

- Maps to core Linux `drivers/virtio/virtio.c`, `drivers/block/virtio_blk.c`, and `drivers/net/virtio_net.c` (plus `virtio-rng` and `virtio-console`).
- `VirtioLifecycle` & `FeatureNegotiation`: enforces strict VirtIO 1.2 status register transitions and `VIRTIO_F_VERSION_1` negotiation.
- `DmaAddr` / `DmaWindow` & `Virtqueue<const Q: usize>`: power-of-two ring sizing, DMA aperture checks, acyclic chain walks, and read-before-write descriptor ordering.
- Safe device traits ready for `block/blk-mq.c` and `ferrux-net` integration:
  - `BlockDevice` (implemented for `VirtioBlk<Q, SECTORS>`)
  - `NetDevice` (implemented for `VirtioNet<Q, MTU>`)

## Current Status & Gaps

- Standalone workspace crate; not yet wired into `ferrux-kernel`, `block/blk-mq.c`, or MMIO/DMA backends.
- `BlockDevice` mirrors the identical signature in `ferrux-nvme::BlockDevice`; once a neutral `ferrux-block` crate lands, both drivers can implement a single shared trait.

## Verification

```sh
cargo test -p ferrux-drivers-virtio
cargo clippy -p ferrux-drivers-virtio --all-targets -- -D warnings
```
