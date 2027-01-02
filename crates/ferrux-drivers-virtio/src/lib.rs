// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` VirtIO 1.2 device contracts,
//! wire-format split-virtqueue transport codecs, and Sans-IO state machines for
//! `virtio-blk`, `virtio-net`, `virtio-rng`, and `virtio-console`.
//!
//! All queues, rings, and backing buffers are statically bounded via const generics with zero
//! heap allocation and zero external crates.io dependencies.

pub mod blk;
pub mod console;
pub mod device;
pub mod net;
pub mod queue;
pub mod rng;
pub mod transport;

pub use blk::{
    BLOCK_SECTOR_SIZE, BlkReqType, VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_DISCARD, VIRTIO_BLK_F_FLUSH,
    VIRTIO_BLK_F_RO, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_S_UNSUPP, VirtioBlk,
};
pub use console::{VIRTIO_CONSOLE_F_MULTIPORT, VIRTIO_CONSOLE_F_SIZE, VirtioConsole};
pub use device::{
    DmaAddr, DmaWindow, FeatureNegotiation, FeatureSet, VIRTIO_F_RING_PACKED, VIRTIO_F_VERSION_1,
    VIRTIO_RING_F_EVENT_IDX, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DEVICE_NEEDS_RESET,
    VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK,
    VirtioDevice, VirtioDeviceKind, VirtioLifecycle, VirtioPhase,
};
pub use net::{
    NetStats, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_MAC, VIRTIO_NET_F_MTU, VIRTIO_NET_F_STATUS,
    VirtioNet, VirtioNetHdr,
};
pub use queue::{
    ChainSummary, VIRTIO_DESC_F_INDIRECT, VIRTIO_DESC_F_MASK, VIRTIO_DESC_F_NEXT,
    VIRTIO_DESC_F_WRITE, Virtqueue, VringDesc, VringUsedElem,
};
pub use rng::VirtioRng;
pub use transport::{
    SplitVirtqueue, VIRTQ_DESC_LEN, VIRTQ_USED_ELEM_LEN, VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE, VirtqDesc, VirtqUsedElem,
};
