//! Deterministic, zero-allocation Linux Industrial I/O (IIO) channel descriptor
//! and scan buffer codec for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]` implementation of:
//! - [`IioChanType`] (`Voltage`, `Current`, `Temp`, `Accel`, `AnglVel`, `Magn`,
//!   `Humidity`, `Pressure`, `Light`)
//! - [`IioChanSpec`] (`chan_type`, `scan_index`, `bits`, `shift`, `signed`, `big_endian`)
//! - Strict `bits > 0`, `shift + bits <= 64`, and buffer-bounds validation
//! - Lossless LE/BE unsigned and sign-extended sample extraction ([`IioSample`])
//! - Deterministic `hash_state` helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Supported Linux Industrial I/O channel types.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IioChanType {
    Voltage = 0,
    Current = 1,
    Temp = 2,
    Accel = 3,
    AnglVel = 4,
    Magn = 5,
    Humidity = 6,
    Pressure = 7,
    Light = 8,
}

impl IioChanType {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Extracted IIO scan sample value.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum IioSample {
    Unsigned(u64),
    Signed(i64),
}

/// Channel descriptor describing how to extract a sample from a raw scan buffer.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct IioChanSpec {
    pub chan_type: IioChanType,
    pub scan_index: u8,
    pub bits: u8,
    pub shift: u8,
    pub signed: bool,
    pub big_endian: bool,
}

impl IioChanSpec {
    /// Validates `bits > 0` and `shift + bits <= 64`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.bits == 0 {
            return Err(Errno::Einval);
        }
        let total = (self.shift as u16).saturating_add(self.bits as u16);
        if total > 64 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns the minimum number of bytes required in a scan buffer (`ceil((shift + bits) / 8)`).
    pub const fn storage_bytes(&self) -> Result<usize, Errno> {
        if self.validate().is_err() {
            return Err(Errno::Einval);
        }
        let total_bits = (self.shift as usize).saturating_add(self.bits as usize);
        let rounded = total_bits.saturating_add(7);
        match rounded.checked_div(8) {
            Some(n) => Ok(n),
            None => Err(Errno::Einval),
        }
    }

    /// Reads the raw word of `storage_bytes` from `buf` in configured byte order,
    /// shifts right by `shift`, and masks to `bits` width.
    pub fn extract_unsigned(&self, buf: &[u8]) -> Result<u64, Errno> {
        let need = self.storage_bytes()?;
        let slice = buf.get(..need).ok_or(Errno::Einval)?;
        let mut word: u64 = 0;
        if self.big_endian {
            for &b in slice {
                word = (word << 8) | u64::from(b);
            }
        } else {
            for &b in slice.iter().rev() {
                word = (word << 8) | u64::from(b);
            }
        }
        let shifted = if self.shift == 0 {
            word
        } else {
            word >> u32::from(self.shift)
        };
        let mask = if self.bits == 64 {
            u64::MAX
        } else {
            (1u64 << u32::from(self.bits)).saturating_sub(1)
        };
        Ok(shifted & mask)
    }

    /// Extracts a sign-extended `i64` sample using `self.bits` as the sign-bit width.
    pub fn extract_signed(&self, buf: &[u8]) -> Result<i64, Errno> {
        let raw = self.extract_unsigned(buf)?;
        if self.bits == 64 {
            return Ok(raw.cast_signed());
        }
        let shift_amt = 64u32.saturating_sub(u32::from(self.bits));
        let extended = (raw << shift_amt).cast_signed() >> shift_amt;
        Ok(extended)
    }

    /// Extracts a sample typed according to `self.signed`.
    pub fn extract(&self, buf: &[u8]) -> Result<IioSample, Errno> {
        if self.signed {
            self.extract_signed(buf).map(IioSample::Signed)
        } else {
            self.extract_unsigned(buf).map(IioSample::Unsigned)
        }
    }

    /// Computes a deterministic 64-bit hash of the channel specification.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&[
            self.chan_type.as_u8(),
            self.scan_index,
            self.bits,
            self.shift,
            u8::from(self.signed),
            u8::from(self.big_endian),
        ]);
        h.finish()
    }
}

/// Computes a deterministic 64-bit hash across a channel spec and raw scan buffer slice.
#[must_use]
pub fn hash_state(spec: &IioChanSpec, scan_buf: &[u8]) -> u64 {
    let mut h = DeterministicHasher::new();
    h.write_u64(spec.hash_state());
    h.write_u64(scan_buf.len() as u64);
    h.write_bytes(scan_buf);
    h.finish()
}
