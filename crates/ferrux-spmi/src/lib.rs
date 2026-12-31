// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation MIPI SPMI (System Power Management Interface)
//! command framing, odd-parity helper, and simulated slave register bank for
//! Ferrux (`no_std`, zero `unsafe`).
//!
//! Provides:
//! - 4-bit slave ID (`0..=15`) validation and [`odd_parity`] helper.
//! - Command opcode constants (`EXT_WRITE`, `EXT_READ`, `EXT_WRITEL`,
//!   `EXT_READL`, `WRITE`, `READ`, `ZERO_WRITE`) and [`validate_cmd`].
//! - [`SpmiBus<REG_SIZE>`]: fixed-capacity simulated 16-slave register bank
//!   supporting `ext_read`/`ext_write` (`1..=16` bytes), `ENODEV` for
//!   unregistered slaves, and deterministic `hash_state`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum valid 4-bit SPMI slave ID.
pub const SPMI_MAX_SID: u8 = 15;
/// Number of addressable SPMI slave slots (`0..=15`).
pub const SPMI_SLAVE_COUNT: usize = 16;
/// Maximum payload length in bytes for extended SPMI read/write commands.
pub const SPMI_MAX_EXT_LEN: usize = 16;
/// Default per-slave simulated register window size in bytes.
pub const SPMI_DEFAULT_REG_SIZE: usize = 256;

/// Opcode: Extended Register Write (`EXT_WRITE`).
pub const SPMI_CMD_EXT_WRITE: u8 = 0x00;
/// Opcode: Extended Register Read (`EXT_READ`).
pub const SPMI_CMD_EXT_READ: u8 = 0x20;
/// Opcode: Extended Register Write Long (`EXT_WRITEL`).
pub const SPMI_CMD_EXT_WRITEL: u8 = 0x30;
/// Opcode: Extended Register Read Long (`EXT_READL`).
pub const SPMI_CMD_EXT_READL: u8 = 0x38;
/// Opcode: Register Write (`WRITE`).
pub const SPMI_CMD_WRITE: u8 = 0x40;
/// Opcode: Register Read (`READ`).
pub const SPMI_CMD_READ: u8 = 0x60;
/// Opcode: Register 0 Write (`ZERO_WRITE`).
pub const SPMI_CMD_ZERO_WRITE: u8 = 0x80;

/// Validates a 4-bit SPMI slave ID (`0..=15`).
pub const fn validate_sid(sid: u8) -> Result<u8, Errno> {
    if sid > SPMI_MAX_SID {
        Err(Errno::Einval)
    } else {
        Ok(sid)
    }
}

/// Computes the MIPI SPMI odd-parity bit for `word`.
///
/// Returns `1` if `word` contains an even number of set bits and `0` if odd,
/// ensuring `(word.count_ones() + u32::from(parity))` is always odd.
#[must_use]
pub const fn odd_parity(word: u32) -> u8 {
    if word.count_ones().is_multiple_of(2) {
        1
    } else {
        0
    }
}

/// Validates an SPMI command opcode, slave ID, register address, and length.
pub const fn validate_cmd(opcode: u8, sid: u8, addr: u16, len: usize) -> Result<(), Errno> {
    if sid > SPMI_MAX_SID {
        return Err(Errno::Einval);
    }
    match opcode {
        SPMI_CMD_EXT_WRITE | SPMI_CMD_EXT_READ => {
            if addr > 0x00FF || len == 0 || len > SPMI_MAX_EXT_LEN {
                return Err(Errno::Einval);
            }
        }
        SPMI_CMD_EXT_WRITEL | SPMI_CMD_EXT_READL => {
            if len == 0 || len > SPMI_MAX_EXT_LEN {
                return Err(Errno::Einval);
            }
        }
        SPMI_CMD_WRITE | SPMI_CMD_READ => {
            if addr > 0x001F || len != 1 {
                return Err(Errno::Einval);
            }
        }
        SPMI_CMD_ZERO_WRITE => {
            if addr != 0 || len != 1 {
                return Err(Errno::Einval);
            }
        }
        _ => return Err(Errno::Einval),
    }
    Ok(())
}

/// Deterministic, fixed-capacity simulated MIPI SPMI bus with 16 slave slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpmiBus<const REG_SIZE: usize = SPMI_DEFAULT_REG_SIZE> {
    slaves: [Option<[u8; REG_SIZE]>; SPMI_SLAVE_COUNT],
}

impl<const REG_SIZE: usize> Default for SpmiBus<REG_SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const REG_SIZE: usize> SpmiBus<REG_SIZE> {
    /// Creates an empty SPMI bus with no registered slaves.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slaves: [None; SPMI_SLAVE_COUNT],
        }
    }

    /// Registers a zero-initialized slave register bank at `sid` (`0..=15`).
    pub fn register_slave(&mut self, sid: u8) -> Result<(), Errno> {
        let idx = usize::from(validate_sid(sid)?);
        let slot = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = Some([0u8; REG_SIZE]);
        Ok(())
    }

    /// Unregisters the slave at `sid` (`0..=15`).
    pub fn unregister_slave(&mut self, sid: u8) -> Result<(), Errno> {
        let idx = usize::from(validate_sid(sid)?);
        let slot = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = None;
        Ok(())
    }

    /// Returns `true` if a slave is registered at `sid`.
    #[must_use]
    pub fn has_slave(&self, sid: u8) -> bool {
        let idx = usize::from(sid);
        matches!(self.slaves.get(idx), Some(Some(_)))
    }

    /// Performs a bounded extended write (`1..=16` bytes) to slave `sid` at `addr`.
    ///
    /// Returns [`Errno::Einval`] for invalid `sid`, length, or address range,
    /// and [`Errno::Enodev`] if `sid` is not registered.
    pub fn ext_write(&mut self, sid: u8, addr: u16, data: &[u8]) -> Result<(), Errno> {
        validate_cmd(SPMI_CMD_EXT_WRITEL, sid, addr, data.len())?;
        let start = usize::from(addr);
        let end = start.checked_add(data.len()).ok_or(Errno::Einval)?;
        if end > REG_SIZE {
            return Err(Errno::Einval);
        }
        let idx = usize::from(sid);
        let slot = self.slaves.get_mut(idx).ok_or(Errno::Einval)?;
        let regs = slot.as_mut().ok_or(Errno::Enodev)?;
        let dst = regs.get_mut(start..end).ok_or(Errno::Einval)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    /// Performs a bounded extended read (`1..=16` bytes) from slave `sid` at `addr`.
    ///
    /// Returns [`Errno::Einval`] for invalid `sid`, length, or address range,
    /// and [`Errno::Enodev`] if `sid` is not registered.
    pub fn ext_read(&self, sid: u8, addr: u16, out: &mut [u8]) -> Result<(), Errno> {
        validate_cmd(SPMI_CMD_EXT_READL, sid, addr, out.len())?;
        let start = usize::from(addr);
        let end = start.checked_add(out.len()).ok_or(Errno::Einval)?;
        if end > REG_SIZE {
            return Err(Errno::Einval);
        }
        let idx = usize::from(sid);
        let slot = self.slaves.get(idx).ok_or(Errno::Einval)?;
        let regs = slot.as_ref().ok_or(Errno::Enodev)?;
        let src = regs.get(start..end).ok_or(Errno::Einval)?;
        out.copy_from_slice(src);
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest of registered slave state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        for (idx, slot) in self.slaves.iter().enumerate() {
            let sid = u8::try_from(idx).unwrap_or(0);
            match slot {
                Some(regs) => {
                    h.write_u32(1);
                    h.write_u32(u32::from(sid));
                    h.write_bytes(regs);
                }
                None => {
                    h.write_u32(0);
                    h.write_u32(u32::from(sid));
                }
            }
        }
        h.finish()
    }
}
