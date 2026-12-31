//! Deterministic, zero-allocation MIPI SoundWire (`sdw_msg`) bus message and device status validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - SoundWire device-number validation (`0..=15`, broadcast `15`, unique `1..=11`),
//!   [`SdwSlaveStatus`], and [`SdwMsg`].
//! - Fixed-capacity [`SdwBus`] tracking 12 slave slots (`0..=11`) with attach/detach/alert
//!   transitions and bounded register bank reads/writes (`Errno::Enodev` for unattached slaves,
//!   `Errno::Einval` for invalid device numbers or bounds).
//! - Deterministic [`SdwBus::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Number of addressable slave slots tracked by [`SdwBus`] (`0..=11`).
pub const SDW_MAX_DEVICES: usize = 12;
/// Maximum legal 4-bit SoundWire device number.
pub const SDW_MAX_DEV_NUM: u8 = 15;
/// SoundWire broadcast device number.
pub const SDW_BROADCAST_DEV_NUM: u8 = 15;
/// Lowest unique peripheral device number.
pub const SDW_MIN_UNIQUE_DEV_NUM: u8 = 1;
/// Highest unique peripheral device number.
pub const SDW_MAX_UNIQUE_DEV_NUM: u8 = 11;

/// `SdwMsg::flags` value for a read transaction.
pub const SDW_MSG_FLAG_READ: u8 = 0x00;
/// `SdwMsg::flags` value for a write transaction.
pub const SDW_MSG_FLAG_WRITE: u8 = 0x01;

/// Default per-slave register bank size in bytes.
pub const SDW_DEFAULT_REG_BANK_SIZE: usize = 64;

/// Returns `true` if `dev_num` is in the legal 4-bit SoundWire range (`0..=15`).
#[must_use]
pub const fn is_valid_dev_num(dev_num: u8) -> bool {
    dev_num <= SDW_MAX_DEV_NUM
}

/// Returns `true` if `dev_num` is the SoundWire broadcast address (`15`).
#[must_use]
pub const fn is_broadcast_dev_num(dev_num: u8) -> bool {
    dev_num == SDW_BROADCAST_DEV_NUM
}

/// Returns `true` if `dev_num` is a unique peripheral address (`1..=11`).
#[must_use]
pub const fn is_unique_dev_num(dev_num: u8) -> bool {
    dev_num >= SDW_MIN_UNIQUE_DEV_NUM && dev_num <= SDW_MAX_UNIQUE_DEV_NUM
}

/// SoundWire peripheral attachment/alert state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum SdwSlaveStatus {
    #[default]
    Unattached = 0,
    Attached = 1,
    Alert = 2,
    Reserved = 3,
}

impl SdwSlaveStatus {
    /// Returns `true` if the slave is reachable for bus register transactions.
    #[must_use]
    pub const fn is_attached(self) -> bool {
        matches!(self, Self::Attached | Self::Alert)
    }
}

/// SoundWire register-transfer message descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SdwMsg {
    pub addr: u32,
    pub len: u16,
    pub dev_num: u8,
    pub flags: u8,
    pub page: bool,
}

impl SdwMsg {
    /// Validates device number, direction flag, non-zero length, and address overflow.
    pub const fn validate(&self) -> Result<(), Errno> {
        if !is_valid_dev_num(self.dev_num) {
            return Err(Errno::Einval);
        }
        if self.len == 0 {
            return Err(Errno::Einval);
        }
        if self.flags != SDW_MSG_FLAG_READ && self.flags != SDW_MSG_FLAG_WRITE {
            return Err(Errno::Einval);
        }
        if self.addr.checked_add(self.len as u32).is_none() {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct SdwSlave<const REG_SIZE: usize> {
    status: SdwSlaveStatus,
    regs: [u8; REG_SIZE],
}

impl<const REG_SIZE: usize> SdwSlave<REG_SIZE> {
    const fn new() -> Self {
        Self {
            status: SdwSlaveStatus::Unattached,
            regs: [0u8; REG_SIZE],
        }
    }
}

/// Fixed-capacity deterministic SoundWire bus tracking 12 slave slots (`0..=11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdwBus<const REG_SIZE: usize = SDW_DEFAULT_REG_BANK_SIZE> {
    slaves: [SdwSlave<REG_SIZE>; SDW_MAX_DEVICES],
}

impl<const REG_SIZE: usize> Default for SdwBus<REG_SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const REG_SIZE: usize> SdwBus<REG_SIZE> {
    /// Creates a new SoundWire bus with all 12 slave slots unattached and zeroed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slaves: [SdwSlave::new(); SDW_MAX_DEVICES],
        }
    }

    fn slot_index(dev_num: u8) -> Result<usize, Errno> {
        let idx = usize::from(dev_num);
        if idx >= SDW_MAX_DEVICES {
            return Err(Errno::Einval);
        }
        Ok(idx)
    }

    fn check_bounds(addr: u32, len: u16) -> Result<(usize, usize), Errno> {
        let start = usize::try_from(addr).map_err(|_| Errno::Einval)?;
        let count = usize::from(len);
        let end = start.checked_add(count).ok_or(Errno::Einval)?;
        if end > REG_SIZE {
            return Err(Errno::Einval);
        }
        Ok((start, end))
    }

    /// Returns the status of slave slot `dev_num` (`0..=11`).
    pub fn status(&self, dev_num: u8) -> Result<SdwSlaveStatus, Errno> {
        let idx = Self::slot_index(dev_num)?;
        let slave = self.slaves.get(idx).ok_or(Errno::Einval)?;
        Ok(slave.status)
    }

    /// Sets the status of slave slot `dev_num` (`0..=11`).
    pub fn set_status(&mut self, dev_num: u8, status: SdwSlaveStatus) -> Result<(), Errno> {
        let idx = Self::slot_index(dev_num)?;
        let slave = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        slave.status = status;
        Ok(())
    }

    /// Marks slave slot `dev_num` as [`SdwSlaveStatus::Attached`].
    pub fn attach(&mut self, dev_num: u8) -> Result<(), Errno> {
        self.set_status(dev_num, SdwSlaveStatus::Attached)
    }

    /// Marks slave slot `dev_num` as [`SdwSlaveStatus::Unattached`] and zeroes its register bank.
    pub fn detach(&mut self, dev_num: u8) -> Result<(), Errno> {
        let idx = Self::slot_index(dev_num)?;
        let slave = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        *slave = SdwSlave::new();
        Ok(())
    }

    /// Transitions an attached slave to [`SdwSlaveStatus::Alert`].
    pub fn raise_alert(&mut self, dev_num: u8) -> Result<(), Errno> {
        let idx = Self::slot_index(dev_num)?;
        let slave = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        if !slave.status.is_attached() {
            return Err(Errno::Enodev);
        }
        slave.status = SdwSlaveStatus::Alert;
        Ok(())
    }

    /// Clears an alert back to [`SdwSlaveStatus::Attached`].
    pub fn clear_alert(&mut self, dev_num: u8) -> Result<(), Errno> {
        let idx = Self::slot_index(dev_num)?;
        let slave = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        if !slave.status.is_attached() {
            return Err(Errno::Enodev);
        }
        slave.status = SdwSlaveStatus::Attached;
        Ok(())
    }

    /// Reads registers described by `msg` into `out`.
    pub fn read_regs(&self, msg: &SdwMsg, out: &mut [u8]) -> Result<(), Errno> {
        msg.validate()?;
        if msg.flags != SDW_MSG_FLAG_READ {
            return Err(Errno::Einval);
        }
        let idx = Self::slot_index(msg.dev_num)?;
        let (start, end) = Self::check_bounds(msg.addr, msg.len)?;
        let count = usize::from(msg.len);
        let dst = out.get_mut(..count).ok_or(Errno::Einval)?;
        let slave = self.slaves.get(idx).ok_or(Errno::Einval)?;
        if !slave.status.is_attached() {
            return Err(Errno::Enodev);
        }
        let src = slave.regs.get(start..end).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Writes registers described by `msg` from `data` (supports broadcast writes on `dev_num == 15`).
    pub fn write_regs(&mut self, msg: &SdwMsg, data: &[u8]) -> Result<(), Errno> {
        msg.validate()?;
        if msg.flags != SDW_MSG_FLAG_WRITE {
            return Err(Errno::Einval);
        }
        let (start, end) = Self::check_bounds(msg.addr, msg.len)?;
        let count = usize::from(msg.len);
        let src = data.get(..count).ok_or(Errno::Einval)?;

        if is_broadcast_dev_num(msg.dev_num) {
            for slave in &mut self.slaves {
                if slave.status.is_attached()
                    && let Some(dst) = slave.regs.get_mut(start..end)
                {
                    dst.copy_from_slice(src);
                }
            }
            return Ok(());
        }

        let idx = Self::slot_index(msg.dev_num)?;
        let slave = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        if !slave.status.is_attached() {
            return Err(Errno::Enodev);
        }
        let dst = slave.regs.get_mut(start..end).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Deterministically hashes all slave statuses and register banks into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(SDW_MAX_DEVICES as u64);
        hasher.write_u64(REG_SIZE as u64);
        for slave in &self.slaves {
            hasher.write_u32(u32::from(slave.status as u8));
            hasher.write_bytes(&slave.regs);
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the bus state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
