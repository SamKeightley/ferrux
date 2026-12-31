//! Deterministic, zero-allocation CBOR (RFC 8949) Initial-Byte / Major-Type
//! and Argument Head codec and validator (big-endian layout).
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`MajorType`] enum (`Unsigned = 0` ..= `Simple = 7`).
//! - [`CborHead`] enforcing well-formedness (rejects reserved additional info
//!   `28..=30`, rejects indefinite length on `Unsigned`/`Negative`/`Tag`).
//! - Canonical/deterministic [`CborHead::encode_head`] (shortest encoding) and
//!   [`CborHead::decode_head`] returning `(CborHead, consumed_len)`.
//! - Deterministic FNV-1a [`CborHead::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// RFC 8949 CBOR major types (upper 3 bits of initial byte).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum MajorType {
    Unsigned = 0,
    Negative = 1,
    Bytes = 2,
    Text = 3,
    Array = 4,
    Map = 5,
    Tag = 6,
    Simple = 7,
}

impl MajorType {
    /// Extracts the major type from the upper 3 bits of a byte (`0..=7`).
    pub const fn from_u8(val: u8) -> Result<Self, Errno> {
        match val {
            0 => Ok(Self::Unsigned),
            1 => Ok(Self::Negative),
            2 => Ok(Self::Bytes),
            3 => Ok(Self::Text),
            4 => Ok(Self::Array),
            5 => Ok(Self::Map),
            6 => Ok(Self::Tag),
            7 => Ok(Self::Simple),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the numeric major type code (`0..=7`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns whether indefinite-length encoding (additional info `31`) is allowed.
    #[must_use]
    pub const fn allows_indefinite(self) -> bool {
        !matches!(self, Self::Unsigned | Self::Negative | Self::Tag)
    }
}

/// Decoded CBOR data item head (initial byte + optional big-endian argument).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CborHead {
    pub major: MajorType,
    pub arg: u64,
    pub indefinite: bool,
}

impl CborHead {
    /// Validates RFC 8949 well-formedness constraints for this head.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.indefinite && !self.major.allows_indefinite() {
            return Err(Errno::Einval);
        }
        if self.indefinite && self.arg != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the head using the shortest deterministic RFC 8949 representation.
    pub fn encode_head(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let mt = self.major.as_u8() << 5;
        if self.indefinite {
            *dst.first_mut().ok_or(Errno::Enospc)? = mt | 31;
            return Ok(1);
        }
        if self.arg <= 23 {
            *dst.first_mut().ok_or(Errno::Enospc)? = mt | (self.arg as u8);
            Ok(1)
        } else if self.arg <= u64::from(u8::MAX) {
            let out = dst.get_mut(..2).ok_or(Errno::Enospc)?;
            *out.first_mut().ok_or(Errno::Enospc)? = mt | 24;
            *out.get_mut(1).ok_or(Errno::Enospc)? = self.arg as u8;
            Ok(2)
        } else if self.arg <= u64::from(u16::MAX) {
            let out = dst.get_mut(..3).ok_or(Errno::Enospc)?;
            *out.first_mut().ok_or(Errno::Enospc)? = mt | 25;
            out.get_mut(1..3)
                .ok_or(Errno::Enospc)?
                .copy_from_slice(&(self.arg as u16).to_be_bytes());
            Ok(3)
        } else if self.arg <= u64::from(u32::MAX) {
            let out = dst.get_mut(..5).ok_or(Errno::Enospc)?;
            *out.first_mut().ok_or(Errno::Enospc)? = mt | 26;
            out.get_mut(1..5)
                .ok_or(Errno::Enospc)?
                .copy_from_slice(&(self.arg as u32).to_be_bytes());
            Ok(5)
        } else {
            let out = dst.get_mut(..9).ok_or(Errno::Enospc)?;
            *out.first_mut().ok_or(Errno::Enospc)? = mt | 27;
            out.get_mut(1..9)
                .ok_or(Errno::Enospc)?
                .copy_from_slice(&self.arg.to_be_bytes());
            Ok(9)
        }
    }

    /// Decodes a CBOR head from `src`, returning `(head, consumed_len)`.
    pub fn decode_head(src: &[u8]) -> Result<(Self, usize), Errno> {
        let initial = *src.first().ok_or(Errno::Einval)?;
        let major = MajorType::from_u8(initial >> 5)?;
        let ai = initial & 0x1F;

        let (arg, indefinite, consumed) = match ai {
            0..=23 => (u64::from(ai), false, 1),
            24 => {
                let b = *src.get(1).ok_or(Errno::Einval)?;
                (u64::from(b), false, 2)
            }
            25 => {
                let s = src.get(1..3).ok_or(Errno::Einval)?;
                let mut bytes = [0u8; 2];
                bytes.copy_from_slice(s);
                (u64::from(u16::from_be_bytes(bytes)), false, 3)
            }
            26 => {
                let s = src.get(1..5).ok_or(Errno::Einval)?;
                let mut bytes = [0u8; 4];
                bytes.copy_from_slice(s);
                (u64::from(u32::from_be_bytes(bytes)), false, 5)
            }
            27 => {
                let s = src.get(1..9).ok_or(Errno::Einval)?;
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(s);
                (u64::from_be_bytes(bytes), false, 9)
            }
            31 => (0, true, 1),
            _ => return Err(Errno::Einval), // reserved 28..=30
        };

        let head = Self {
            major,
            arg,
            indefinite,
        };
        head.validate()?;
        Ok((head, consumed))
    }

    /// Computes a deterministic FNV-1a digest of this CBOR head.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.major.as_u8(), u8::from(self.indefinite)]);
        hasher.write_u64(self.arg);
        hasher.finish()
    }
}