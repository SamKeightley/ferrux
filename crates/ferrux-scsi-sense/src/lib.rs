// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Linux SCSI Sense Data fixed-format codec &
//! errno mapper (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - Standard SPC-4 response code constants (`0x70..=0x73`) and Sense Key
//!   constants (`NO_SENSE`..=`MISCOMPARE`).
//! - 18-byte fixed-format [`ScsiSenseFixed`] codec with strict response code
//!   (`0x70`/`0x71`) and buffer length validation (`Errno::Einval`).
//! - [`ScsiSenseFixed::to_errno`] mapping common SCSI sense keys to
//!   [`ferrux_types::Errno`].
//! - Deterministic [`ScsiSenseFixed::hash_state`] helper for deterministic
//!   simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed wire size of standard SPC-4 fixed-format sense data in bytes.
pub const SCSI_SENSE_FIXED_LEN: usize = 18;
/// Additional sense length field value for an 18-byte fixed sense buffer.
const FIXED_ADDITIONAL_LEN: u8 = 10;

// SPC-4 response codes.
pub const RESP_CURRENT_FIXED: u8 = 0x70;
pub const RESP_DEFERRED_FIXED: u8 = 0x71;
pub const RESP_CURRENT_DESCRIPTOR: u8 = 0x72;
pub const RESP_DEFERRED_DESCRIPTOR: u8 = 0x73;

// Bitmasks within byte 0 and byte 2 of fixed-format sense data.
const VALID_BIT: u8 = 0x80;
const RESP_CODE_MASK: u8 = 0x7f;
const FILEMARK_BIT: u8 = 0x80;
const EOM_BIT: u8 = 0x40;
const ILI_BIT: u8 = 0x20;
const SENSE_KEY_MASK: u8 = 0x0f;

// Standard SPC-4 Sense Key constants.
pub const NO_SENSE: u8 = 0x0;
pub const RECOVERED_ERROR: u8 = 0x1;
pub const NOT_READY: u8 = 0x2;
pub const MEDIUM_ERROR: u8 = 0x3;
pub const HARDWARE_ERROR: u8 = 0x4;
pub const ILLEGAL_REQUEST: u8 = 0x5;
pub const UNIT_ATTENTION: u8 = 0x6;
pub const DATA_PROTECT: u8 = 0x7;
pub const BLANK_CHECK: u8 = 0x8;
pub const ABORTED_COMMAND: u8 = 0xb;
pub const VOLUME_OVERFLOW: u8 = 0xd;
pub const MISCOMPARE: u8 = 0xe;

/// 18-byte fixed-format SCSI sense data (SPC-4 §4.5.3).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ScsiSenseFixed {
    pub response_code: u8,
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
    pub filemark: bool,
    pub eom: bool,
    pub ili: bool,
    pub valid: bool,
    pub info: u32,
}

impl ScsiSenseFixed {
    /// Validates that `response_code` is fixed-format (`0x70` or `0x71`) and
    /// `sense_key` fits within 4 bits.
    pub const fn validate(&self) -> Result<(), Errno> {
        if !matches!(self.response_code, RESP_CURRENT_FIXED | RESP_DEFERRED_FIXED) {
            return Err(Errno::Einval);
        }
        if self.sense_key > SENSE_KEY_MASK {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes this fixed-format sense block into 18 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let target = out.get_mut(..SCSI_SENSE_FIXED_LEN).ok_or(Errno::Einval)?;
        target.fill(0);

        let b0 = (if self.valid { VALID_BIT } else { 0 }) | (self.response_code & RESP_CODE_MASK);
        let b2 = (if self.filemark { FILEMARK_BIT } else { 0 })
            | (if self.eom { EOM_BIT } else { 0 })
            | (if self.ili { ILI_BIT } else { 0 })
            | (self.sense_key & SENSE_KEY_MASK);

        if let Some(slot) = target.get_mut(0) {
            *slot = b0;
        }
        if let Some(slot) = target.get_mut(2) {
            *slot = b2;
        }
        if let Some(info_slice) = target.get_mut(3..7) {
            info_slice.copy_from_slice(&self.info.to_be_bytes());
        }
        if let Some(slot) = target.get_mut(7) {
            *slot = FIXED_ADDITIONAL_LEN;
        }
        if let Some(slot) = target.get_mut(12) {
            *slot = self.asc;
        }
        if let Some(slot) = target.get_mut(13) {
            *slot = self.ascq;
        }
        Ok(SCSI_SENSE_FIXED_LEN)
    }

    /// Decodes an 18-byte fixed-format SCSI sense block from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let slice = buf.get(..SCSI_SENSE_FIXED_LEN).ok_or(Errno::Einval)?;
        let b0 = slice.first().copied().ok_or(Errno::Einval)?;
        let response_code = b0 & RESP_CODE_MASK;
        if !matches!(response_code, RESP_CURRENT_FIXED | RESP_DEFERRED_FIXED) {
            return Err(Errno::Einval);
        }
        let valid = (b0 & VALID_BIT) != 0;

        let b2 = slice.get(2).copied().ok_or(Errno::Einval)?;
        let filemark = (b2 & FILEMARK_BIT) != 0;
        let eom = (b2 & EOM_BIT) != 0;
        let ili = (b2 & ILI_BIT) != 0;
        let sense_key = b2 & SENSE_KEY_MASK;

        let info_slice = slice.get(3..7).ok_or(Errno::Einval)?;
        let mut info_bytes = [0u8; 4];
        info_bytes.copy_from_slice(info_slice);
        let info = u32::from_be_bytes(info_bytes);

        let asc = slice.get(12).copied().ok_or(Errno::Einval)?;
        let ascq = slice.get(13).copied().ok_or(Errno::Einval)?;

        Ok(Self {
            response_code,
            sense_key,
            asc,
            ascq,
            filemark,
            eom,
            ili,
            valid,
            info,
        })
    }

    /// Maps the sense key to a corresponding [`Errno`] (`None` for no error / recovered).
    #[must_use]
    pub const fn to_errno(&self) -> Option<Errno> {
        match self.sense_key {
            NO_SENSE | RECOVERED_ERROR => None,
            NOT_READY => Some(Errno::Eagain),
            MEDIUM_ERROR | HARDWARE_ERROR | ABORTED_COMMAND | MISCOMPARE => Some(Errno::Eio),
            ILLEGAL_REQUEST => Some(Errno::Einval),
            UNIT_ATTENTION => Some(Errno::Ebusy),
            DATA_PROTECT => Some(Errno::Erofs),
            BLANK_CHECK => Some(Errno::Enoent),
            VOLUME_OVERFLOW => Some(Errno::Enospc),
            _ => Some(Errno::Eio),
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest of this sense record.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(u32::from(self.response_code));
        hasher.write_u32(u32::from(self.sense_key));
        hasher.write_u32(u32::from(self.asc));
        hasher.write_u32(u32::from(self.ascq));
        let flags = u32::from(self.valid)
            | (u32::from(self.filemark) << 1)
            | (u32::from(self.eom) << 2)
            | (u32::from(self.ili) << 3);
        hasher.write_u32(flags);
        hasher.write_u32(self.info);
        hasher.finish()
    }
}
