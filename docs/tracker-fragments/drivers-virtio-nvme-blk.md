# Tracker Fragment: VirtIO, NVMe & Block Audit

**Branch:** `feat/drivers-virtio-nvme-blk` (base `b59dab54e5619d8628715b46249c84e14568cd1e`)
**Owned paths:** `crates/ferrux-virtio/`, `crates/ferrux-drivers-virtio/`, `crates/ferrux-nvme/`, `docs/tracker-fragments/drivers-virtio-nvme-blk.md`

## Verified Crate Status

| Linux Source | Ferrux Crate | Status | Verification |
|---|---|---|---|
| `drivers/virtio/virtio.c` | `crates/ferrux-virtio` | Partial (unwired) | `cargo test`: 7 passed, 0 failed (3 unit + 4 IT); Clippy `-D warnings`: 0 warnings |
| `drivers/virtio/virtio.c`, `virtio_blk.c`, `virtio_net.c` | `crates/ferrux-drivers-virtio` | Partial (unwired) | `cargo test`: 9 passed, 0 failed (3 unit + 6 IT); Clippy `-D warnings`: 0 warnings |
| `drivers/nvme/host/core.c` | `crates/ferrux-nvme` | Partial (unwired) | `cargo test`: 7 passed, 0 failed (3 unit + 4 IT); Clippy `-D warnings`: 0 warnings |

**Combined:** `23 passed, 0 failed, 0 ignored` (`cargo test -p ferrux-virtio -p ferrux-drivers-virtio -p ferrux-nvme`), `0` warnings under `cargo clippy --all-targets -- -D warnings`.

## Alignment Completed

- **`ferrux-virtio`**: Added `is_avail_empty()`, `is_used_empty()`, `reset()`, unit tests for zero-capacity/reset/LE wire layout, and `README.md`.
- **`ferrux-drivers-virtio`**: Added safe `#![no_std]` `#![forbid(unsafe_code)]` `BlockDevice` and `NetDevice` traits, implemented them for `VirtioBlk` and `VirtioNet`, added unit tests covering generic trait dispatch, drop accounting, reset persistence, and `DmaWindow` bounds, and added `README.md`.
- **`ferrux-nvme`**: Added `NVME_SECTOR_SIZE`, `NVME_PRP_ALIGN`, `is_prp_aligned`, `NvmeSqe::{read_cmd, write_cmd, flush_cmd}` builders, matching `BlockDevice` trait, `NvmeNamespace` wrapper driving real SQ/CQ round-trips per operation, deterministic unit tests, and `README.md`.

## Remaining Gaps

1. **`block/blk-core.c`, `block/blk-mq.c` (Not Started):** No `ferrux-block` crate or request-queue scheduler exists yet. `ferrux-drivers-virtio::BlockDevice` and `ferrux-nvme::BlockDevice` intentionally share the exact same signature so they can hoist into `ferrux-block` (or `ferrux-types`) when `blk-mq` lands.
2. **MMIO/DMA & `ferrux-kernel` Wiring:** None of the three crates are referenced by `ferrux-kernel`, `ferrux-mmio`, `ferrux-dma`, or `ferrux-pci` yet.
3. **Split-Virtqueue Duplication:** `ferrux-virtio::SplitVirtqueue` (minimal ring/codec) and `ferrux-drivers-virtio::Virtqueue` (DMA-window + read-before-write validation) overlap. Consolidating them is recommended during a workspace-level pass.
4. **Metadata Drift:** `ferrux-drivers-virtio/Cargo.toml` hardcodes `version = "0.1.0"`, `edition = "2024"`, `license = "GPL-2.0-only"`, and legacy `repository = "https://github.com/SamKeightley/ferrux"` instead of `*.workspace = true` (left untouched to avoid unrequested manifest churn).

## Read-Only Audit of 3 Unlisted `crates/` Directories

Not present in root `Cargo.toml` workspace members at `b59dab54`:

| Crate | Metadata / Deps | Real Kernel Subsystem? | Recommendation |
|---|---|---|---|
| `crates/ferrux-pcie-aer` | `version/edition/license/repository/lints.workspace = true`; depends on `ferrux-types` | Yes — PCIe Base Spec AER extended capability (`drivers/pci/pcie/aer.c`) | **Add** to root `Cargo.toml` workspace members |
| `crates/ferrux-tpm-eventlog` | `version/edition/license/repository/lints.workspace = true`; depends on `ferrux-types` | Yes — TCG Crypto Agile `TCG_PCR_EVENT2` parser (`drivers/char/tpm/eventlog/`) | **Add** to root `Cargo.toml` workspace members |
| `crates/ferrux-systemdunit` | Hardcoded `version = "0.1.0"`, `edition = "2024"`, zero deps, `[lints] workspace = true` | No — userspace systemd `.service`/`.socket`/`.timer` parser | **Move out or exclude** from kernel rewrite workspace (userspace tooling, not Linux kernel) |
