//! Deterministic, zero-allocation Linux MemoryStick (`memstick`) TPC (Transfer
//! Protocol Command) and MS-Pro register header codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - Standard `MS_TPC_*` command code constants and [`is_valid_tpc`].
//! - [`MsIdReg`] (3-byte `ms_type`, `category`, `class`) and [`MsParamReg`]
//!   (1-byte `system`) encode/decode codecs.
//! - [`MsRegRw`] (4-byte `SET_RW_REG_ADRS` descriptor) validating
//!   `r_offset + r_length <= 32` and `w_offset + w_length <= 32` (`Errno::Einval`).
//! - Deterministic `hash_state` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// TPC: Read Long Data (512-byte sector).
pub const MS_TPC_READ_LONG_DATA: u8 = 0x02;
/// TPC: Read Short Data.
pub const MS_TPC_READ_SHORT_DATA: u8 = 0x03;
/// TPC: Read Register.
pub const MS_TPC_READ_REG: u8 = 0x04;
/// TPC: Get Interrupt Register.
pub const MS_TPC_GET_INT: u8 = 0x07;
/// TPC: Set Read/Write Register Address Window.
pub const MS_TPC_SET_RW_REG_ADRS: u8 = 0x08;
/// TPC: Extended Set Command (MS-Pro).
pub const MS_TPC_EX_SET_CMD: u8 = 0x09;
/// TPC: Write Register.
pub const MS_TPC_WRITE_REG: u8 = 0x0b;
/// TPC: Write Short Data.
pub const MS_TPC_WRITE_SHORT_DATA: u8 = 0x0c;
/// TPC: Write Long Data (512-byte sector).
pub const MS_TPC_WRITE_LONG_DATA: u8 = 0x0d;
/// TPC: Set Command.
pub const MS_TPC_SET_CMD: u8 = 0x0e;

/// Size of the MemoryStick register address space in bytes.
pub const MS_REG_SPACE_LEN: u8 = 32;
/// Encoded byte length of [`MsIdReg`].
pub const MS_ID_REG_LEN: usize = 3;
/// Encoded byte length of [`MsParamReg`].
pub const MS_PARAM_REG_LEN: usize = 1;
/// Encoded byte length of [`MsRegRw`].
pub const MS_REG_RW_LEN: usize = 4;

/// Returns `true` if `tpc` is a recognized MemoryStick TPC command code.
#[must_use]
pub const fn is_valid_tpc(tpc: u8) -> bool {
    matches!(
        tpc,
        MS_TPC_READ_LONG_DATA
            | MS_TPC_READ_SHORT_DATA
            | MS_TPC_READ_REG
            | MS_TPC_GET_INT
            | MS_TPC_SET_RW_REG_ADRS
            | MS_TPC_EX_SET_CMD
            | MS_TPC_WRITE_REG
            | MS_TPC_WRITE_SHORT_DATA
            | MS_TPC_WRITE_LONG_DATA
            | MS_TPC_SET_CMD
    )
}

/// MemoryStick identification register tuple (`type`, `category`, `class`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct MsIdReg {
    pub ms_type: u8,
    pub category: u8,
    pub class: u8,
}

impl MsIdReg {
    /// Constructs a new [`MsIdReg`].
    #[must_use]
    pub const fn new(ms_type: u8, category: u8, class: u8) -> Self {
        Self {
            ms_type,
            category,
            class,
        }
    }

    /// Encodes the 3-byte ID register tuple into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        let slice = dst.get_mut(0..MS_ID_REG_LEN).ok_or(Errno::Enospc)?;
        slice.copy_from_slice(&[self.ms_type, self.category, self.class]);
        Ok(MS_ID_REG_LEN)
    }

    /// Decodes a 3-byte ID register tuple from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let slice = src.get(0..MS_ID_REG_LEN).ok_or(Errno::Einval)?;
        Ok(Self {
            ms_type: *slice.first().ok_or(Errno::Einval)?,
            category: *slice.get(1).ok_or(Errno::Einval)?,
            class: *slice.get(2).ok_or(Errno::Einval)?,
        })
    }

    /// Computes a deterministic FNV-1a digest of the ID register tuple.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.ms_type, self.category, self.class]);
        hasher.finish()
    }
}

/// MemoryStick parameter register (`system`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct MsParamReg {
    pub system: u8,
}

impl MsParamReg {
    /// Constructs a new [`MsParamReg`].
    #[must_use]
    pub const fn new(system: u8) -> Self {
        Self { system }
    }

    /// Encodes the 1-byte parameter register into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        let slot = dst.first_mut().ok_or(Errno::Enospc)?;
        *slot = self.system;
        Ok(MS_PARAM_REG_LEN)
    }

    /// Decodes a 1-byte parameter register from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let &system = src.first().ok_or(Errno::Einval)?;
        Ok(Self { system })
    }

    /// Computes a deterministic FNV-1a digest of the parameter register.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.system]);
        hasher.finish()
    }
}

/// MemoryStick `SET_RW_REG_ADRS` read/write register window descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct MsRegRw {
    pub r_offset: u8,
    pub r_length: u8,
    pub w_offset: u8,
    pub w_length: u8,
}

impl MsRegRw {
    /// Constructs and validates a read/write register window descriptor.
    pub const fn new(
        r_offset: u8,
        r_length: u8,
        w_offset: u8,
        w_length: u8,
    ) -> Result<Self, Errno> {
        let rw = Self {
            r_offset,
            r_length,
            w_offset,
            w_length,
        };
        if let Err(e) = rw.validate() {
            return Err(e);
        }
        Ok(rw)
    }

    /// Validates `r_offset + r_length <= 32` and `w_offset + w_length <= 32`.
    pub const fn validate(&self) -> Result<(), Errno> {
        match self.r_offset.checked_add(self.r_length) {
            Some(end) if end <= MS_REG_SPACE_LEN => {}
            _ => return Err(Errno::Einval),
        }
        match self.w_offset.checked_add(self.w_length) {
            Some(end) if end <= MS_REG_SPACE_LEN => Ok(()),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes the 4-byte window descriptor into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let slice = dst.get_mut(0..MS_REG_RW_LEN).ok_or(Errno::Enospc)?;
        slice.copy_from_slice(&[self.r_offset, self.r_length, self.w_offset, self.w_length]);
        Ok(MS_REG_RW_LEN)
    }

    /// Decodes and validates a 4-byte window descriptor from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let slice = src.get(0..MS_REG_RW_LEN).ok_or(Errno::Einval)?;
        let rw = Self {
            r_offset: *slice.first().ok_or(Errno::Einval)?,
            r_length: *slice.get(1).ok_or(Errno::Einval)?,
            w_offset: *slice.get(2).ok_or(Errno::Einval)?,
            w_length: *slice.get(3).ok_or(Errno::Einval)?,
        };
        rw.validate()?;
        Ok(rw)
    }

    /// Computes a deterministic FNV-1a digest of the window descriptor.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.r_offset, self.r_length, self.w_offset, self.w_length]);
        hasher.finish()
    }
}