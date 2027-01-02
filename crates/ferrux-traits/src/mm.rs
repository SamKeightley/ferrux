// SPDX-License-Identifier: GPL-2.0-only
//! Memory management boundary traits (`SwapAllocator`).

use ferrux_types::Errno;

/// Decoupled swap slot allocation contract consumed by `ferrux-mm`.
pub trait SwapAllocator {
    fn alloc_slot(&mut self) -> Result<u64, Errno>;
    fn retain_slot(&mut self, slot: u64) -> Result<u16, Errno>;
    fn release_slot(&mut self, slot: u64) -> Result<u16, Errno>;
    fn refcount(&self, slot: u64) -> Result<u16, Errno>;
}
