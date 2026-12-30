// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Intel PECI (Platform Environment Control
//! Interface) command codec and CRC-8 FCS helper for Ferrux (`no_std`, zero
//! `unsafe`).
//!
//! Provides:
//! - [`crc8_peci`], [`append_fcs`], and [`verify_fcs`] (CRC-8 `poly = 0x07`,
//!   init `0x00`).
//! - Standard PECI client address range (`0x30..=0x37`), command opcodes
//!   (`PING`, `GET_DIB`, `GET_TEMP`, `RD_PKG_CFG`, `WR_PKG_CFG`, `RD_IA_MSR`),
//!   and completion codes (`PeciCompletionCode`).
//! - Bounded [`PeciCmd`] encode/decode validating address range, opcodes,
//!   write/read lengths, and CRC-8 FCS.
//! - Deterministic `hash_state` helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// CRC-8 polynomial used by Intel PECI FCS (`x^8 + x^2 + x + 1`).
pub const PECI_CRC8_POLY: u8 = 0x07;
/// Lowest valid PECI client address.
pub const PECI_ADDR_MIN: u8 = 0x30;
/// Highest valid PECI client address.
pub const PECI_ADDR_MAX: u8 = 0x37;
/// Fixed header size of [`PeciCmd`] (`addr`, `write_len`, `read_len`, `opcode`).
pub const PECI_CMD_HEADER_LEN: usize = 4;
/// Maximum payload bytes in a bounded [`PeciCmd`].
pub const PECI_MAX_WRITE_LEN: usize = 32;
/// Maximum response bytes requested by a bounded [`PeciCmd`].
pub const PECI_MAX_READ_LEN: usize = 32;

/// Command opcode: `Ping`.
pub const PECI_CMD_PING: u8 = 0x00;
/// Command opcode: `GetTemp`.
pub const PECI_CMD_GET_TEMP: u8 = 0x01;
/// Command opcode: `RdPkgConfig`.
pub const PECI_CMD_RD_PKG_CFG: u8 = 0xA1;
/// Command opcode: `WrPkgConfig`.
pub const PECI_CMD_WR_PKG_CFG: u8 = 0xA5;
/// Command opcode: `RdIAMSR`.
pub const PECI_CMD_RD_IA_MSR: u8 = 0xB1;
/// Command opcode: `GetDIB`.
pub const PECI_CMD_GET_DIB: u8 = 0xF7;

/// Completion code: command succeeded.
pub const PECI_CC_SUCCESS: u8 = 0x40;
/// Completion code: response timed out.
pub const PECI_CC_TIMEOUT: u8 = 0x80;
/// Completion code: target out of resources.
pub const PECI_CC_OUT_OF_RESOURCES: u8 = 0x81;
/// Completion code: invalid request.
pub const PECI_CC_INVALID_REQ: u8 = 0x90;
/// Completion code: parity or FCS error.
pub const PECI_CC_PARITY_ERROR: u8 = 0x91;

/// Computes the Intel PECI CRC-8 (`poly = 0x07`, init `0x00`, MSB-first).
#[must_use]
pub fn crc8_peci(bytes: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &b in bytes {
        crc ^= b;
        let mut bit = 0u8;
        while bit < 8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ PECI_CRC8_POLY;
            } else {
                crc <<= 1;
            }
            bit = bit.saturating_add(1);
        }
    }
    crc
}

/// Copies `frame` into `out` and appends the 1-byte PECI CRC-8 FCS.
///
/// Returns the total encoded length (`frame.len() + 1`), or [`Errno::Einval`]
/// if `out` is too small.
pub fn append_fcs(frame: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let total = frame.len().checked_add(1).ok_or(Errno::Einval)?;
    let dst = out.get_mut(..frame.len()).ok_or(Errno::Einval)?;
    dst.copy_from_slice(frame);
    let fcs_slot = out.get_mut(frame.len()).ok_or(Errno::Einval)?;
    *fcs_slot = crc8_peci(frame);
    Ok(total)
}

/// Verifies the trailing PECI CRC-8 FCS byte of `frame_with_fcs`.
///
/// Returns the payload slice without the FCS byte, or [`Errno::Einval`] if
/// the buffer is empty or the FCS does not match.
pub fn verify_fcs(frame_with_fcs: &[u8]) -> Result<&[u8], Errno> {
    let (fcs, payload) = frame_with_fcs.split_last().ok_or(Errno::Einval)?;
    if crc8_peci(payload) != *fcs {
        return Err(Errno::Einval);
    }
    Ok(payload)
}

/// Validates a PECI target client address (`0x30..=0x37`).
pub const fn validate_addr(addr: u8) -> Result<u8, Errno> {
    if addr < PECI_ADDR_MIN || addr > PECI_ADDR_MAX {
        Err(Errno::Einval)
    } else {
        Ok(addr)
    }
}

/// Returns `true` if `opcode` is a recognized PECI command opcode.
#[must_use]
pub const fn is_valid_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        PECI_CMD_PING
            | PECI_CMD_GET_TEMP
            | PECI_CMD_RD_PKG_CFG
            | PECI_CMD_WR_PKG_CFG
            | PECI_CMD_RD_IA_MSR
            | PECI_CMD_GET_DIB
    )
}

/// Decoded Intel PECI completion code.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PeciCompletionCode {
    /// Command passed (`0x40`).
    Success = PECI_CC_SUCCESS,
    /// Response timed out (`0x80`).
    Timeout = PECI_CC_TIMEOUT,
    /// Target out of resources (`0x81`).
    OutOfResources = PECI_CC_OUT_OF_RESOURCES,
    /// Invalid request (`0x90`).
    InvalidReq = PECI_CC_INVALID_REQ,
    /// Parity / FCS error (`0x91`).
    ParityError = PECI_CC_PARITY_ERROR,
}

impl PeciCompletionCode {
    /// Decodes a raw completion code byte.
    pub const fn from_raw(raw: u8) -> Result<Self, Errno> {
        match raw {
            PECI_CC_SUCCESS => Ok(Self::Success),
            PECI_CC_TIMEOUT => Ok(Self::Timeout),
            PECI_CC_OUT_OF_RESOURCES => Ok(Self::OutOfResources),
            PECI_CC_INVALID_REQ => Ok(Self::InvalidReq),
            PECI_CC_PARITY_ERROR => Ok(Self::ParityError),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw wire value.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        self as u8
    }

    /// Returns `true` if this completion code indicates success.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

/// Bounded, zero-allocation Intel PECI command frame.
///
/// Wire encoding: `[addr, write_len, read_len, opcode, data[..write_len], fcs]`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PeciCmd {
    /// Target client address (`0x30..=0x37`).
    pub addr: u8,
    /// Number of payload bytes following `opcode` (`0..=PECI_MAX_WRITE_LEN`).
    pub write_len: u8,
    /// Number of response bytes expected (`0..=PECI_MAX_READ_LEN`).
    pub read_len: u8,
    /// Standard PECI command opcode (`PECI_CMD_*`).
    pub opcode: u8,
    /// Inline write payload storage (first `write_len` bytes are active).
    pub data: [u8; PECI_MAX_WRITE_LEN],
}

impl PeciCmd {
    /// Constructs and validates a new [`PeciCmd`].
    pub fn new(addr: u8, opcode: u8, payload: &[u8], read_len: u8) -> Result<Self, Errno> {
        if payload.len() > PECI_MAX_WRITE_LEN {
            return Err(Errno::Einval);
        }
        let write_len = u8::try_from(payload.len()).map_err(|_| Errno::Einval)?;
        let mut data = [0u8; PECI_MAX_WRITE_LEN];
        if let Some(dst) = data.get_mut(..payload.len()) {
            dst.copy_from_slice(payload);
        }
        let cmd = Self {
            addr,
            write_len,
            read_len,
            opcode,
            data,
        };
        cmd.validate()?;
        Ok(cmd)
    }

    /// Returns the active payload slice (`data[..write_len]`).
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.data.get(..usize::from(self.write_len)).unwrap_or(&[])
    }

    /// Validates target address, opcode, and write/read length constraints.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.addr < PECI_ADDR_MIN || self.addr > PECI_ADDR_MAX {
            return Err(Errno::Einval);
        }
        if !is_valid_opcode(self.opcode) {
            return Err(Errno::Einval);
        }
        if (self.write_len as usize) > PECI_MAX_WRITE_LEN
            || (self.read_len as usize) > PECI_MAX_READ_LEN
        {
            return Err(Errno::Einval);
        }
        match self.opcode {
            PECI_CMD_PING if self.write_len != 0 || self.read_len != 0 => {
                return Err(Errno::Einval);
            }
            PECI_CMD_GET_TEMP if self.write_len != 0 || self.read_len != 2 => {
                return Err(Errno::Einval);
            }
            PECI_CMD_GET_DIB if self.write_len != 0 || self.read_len != 8 => {
                return Err(Errno::Einval);
            }
            _ => {}
        }
        Ok(())
    }

    /// Encodes the command with trailing CRC-8 FCS into `out`.
    ///
    /// Returns the total encoded length (`4 + write_len + 1`).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let wlen = usize::from(self.write_len);
        let body_len = PECI_CMD_HEADER_LEN.checked_add(wlen).ok_or(Errno::Einval)?;
        let total = body_len.checked_add(1).ok_or(Errno::Einval)?;
        if out.len() < total {
            return Err(Errno::Einval);
        }
        if let Some(slot) = out.get_mut(0) {
            *slot = self.addr;
        }
        if let Some(slot) = out.get_mut(1) {
            *slot = self.write_len;
        }
        if let Some(slot) = out.get_mut(2) {
            *slot = self.read_len;
        }
        if let Some(slot) = out.get_mut(3) {
            *slot = self.opcode;
        }
        if let Some(dst) = out.get_mut(PECI_CMD_HEADER_LEN..body_len)
            && let Some(src) = self.data.get(..wlen)
        {
            dst.copy_from_slice(src);
        }
        let body = out.get(..body_len).ok_or(Errno::Einval)?;
        let fcs = crc8_peci(body);
        let fcs_slot = out.get_mut(body_len).ok_or(Errno::Einval)?;
        *fcs_slot = fcs;
        Ok(total)
    }

    /// Decodes and validates a PECI command frame (including CRC-8 FCS) from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let body = verify_fcs(buf)?;
        if body.len() < PECI_CMD_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let addr = *body.first().ok_or(Errno::Einval)?;
        let write_len = *body.get(1).ok_or(Errno::Einval)?;
        let read_len = *body.get(2).ok_or(Errno::Einval)?;
        let opcode = *body.get(3).ok_or(Errno::Einval)?;
        let expected_body_len = PECI_CMD_HEADER_LEN
            .checked_add(usize::from(write_len))
            .ok_or(Errno::Einval)?;
        if body.len() != expected_body_len {
            return Err(Errno::Einval);
        }
        let payload = body
            .get(PECI_CMD_HEADER_LEN..expected_body_len)
            .ok_or(Errno::Einval)?;
        Self::new(addr, opcode, payload, read_len)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of this command.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(u32::from(self.addr));
        h.write_u32(u32::from(self.write_len));
        h.write_u32(u32::from(self.read_len));
        h.write_u32(u32::from(self.opcode));
        h.write_bytes(self.payload());
        h.finish()
    }
}
