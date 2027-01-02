// SPDX-License-Identifier: GPL-2.0-only
//! Unified character, console, block, and entropy device contracts.

use ferrux_types::{DevId, Errno, PollFlags};

/// Character device contract implemented by UARTs, TTYs, PTYs, and virtual char devices.
pub trait CharDevice {
    fn dev_id(&self) -> DevId;
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, Errno>;
    fn write(&mut self, src: &[u8]) -> Result<usize, Errno>;
    fn poll_readiness(&self) -> PollFlags;
}

/// Console sink contract decoupled from full TTY line discipline.
pub trait ConsoleDevice {
    fn write_console(&mut self, bytes: &[u8]) -> Result<usize, Errno>;
    fn flush_console(&mut self) -> Result<(), Errno>;
}

/// Decoupled sector-level block device contract (VirtIO-blk, NVMe, loop, DM, MMC).
pub trait BlockDevice {
    fn sector_size(&self) -> u32;
    fn capacity_sectors(&self) -> u64;
    fn read_sectors(&mut self, start_sector: u64, dst: &mut [u8]) -> Result<usize, Errno>;
    fn write_sectors(&mut self, start_sector: u64, src: &[u8]) -> Result<usize, Errno>;
    fn flush(&mut self) -> Result<(), Errno>;
}

/// Deterministic entropy source contract for CSPRNG seeding and hardware RNGs.
pub trait EntropySource {
    fn fill_entropy(&mut self, dst: &mut [u8]) -> Result<(), Errno>;
}
