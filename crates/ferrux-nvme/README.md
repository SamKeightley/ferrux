# ferrux-nvme

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation NVMe 1.4+ submission/completion queue model, wire framing, and `BlockDevice` namespace wrapper.

## Scope

- Maps to core submission/completion queue framing and namespace I/O in Linux `drivers/nvme/host/core.c`.
- `NvmeSqe` (64-byte) and `NvmeCqe` (16-byte) little-endian codecs with phase tag (`P`) and status field (`SF`) helpers.
- `NvmeSqe::{read_cmd, write_cmd, flush_cmd}` builders validating non-zero `nlb` and 4 KiB-aligned `PRP1` addresses (`is_prp_aligned`).
- `NvmeQueuePair<const DEPTH: usize>`: fixed-capacity SQ/CQ rings with wraparound phase-bit inversion, CID tracking, and deterministic `hash_state()`.
- `BlockDevice` trait (matching `ferrux-drivers-virtio::BlockDevice`) and `NvmeNamespace<const DEPTH: usize, const SECTORS: usize>` driving real SQE submission/fetch/completion/CQ polling for every read, write, and flush.

## Current Status & Gaps

- Standalone workspace crate; not yet wired into `ferrux-kernel`, `block/blk-mq.c`, or PCI/DMA transport.
- `BlockDevice` can be hoisted into a shared `ferrux-block` crate once `block/blk-mq.c` lands.

## Verification

```sh
cargo test -p ferrux-nvme
cargo clippy -p ferrux-nvme --all-targets -- -D warnings
```
