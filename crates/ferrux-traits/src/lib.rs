// SPDX-License-Identifier: GPL-2.0-only
//! Layer 1b subsystem boundary traits breaking concrete cross-crate coupling.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod device;
pub mod fs;
pub mod mm;
pub mod readiness;

pub use device::{BlockDevice, CharDevice, ConsoleDevice, EntropySource};
pub use fs::{FileSystem, VfsNodeKind, VfsStat};
pub use mm::SwapAllocator;
pub use readiness::{ReadinessProvider, ReadinessSource};
