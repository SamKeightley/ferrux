// SPDX-License-Identifier: GPL-2.0-only
//! Consolidated pseudo-filesystems (`tmpfs`, `devtmpfs`, `procfs`, `sysfs`, `initramfs`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod devtmpfs;
pub mod initramfs;
pub mod procfs;
pub mod sysfs;
pub mod tmpfs;
