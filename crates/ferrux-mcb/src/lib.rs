//! Deterministic, zero-allocation Linux MEN Chameleon Bus (`mcb`) descriptor
//! codec.
//!
//! Encodes and decodes the 4-byte little-endian Chameleon descriptor header
//! (`dtype`: 4 bits, `dev_id`: 10 bits, `rev`: 6 bits, `var`: 6 bits, `irq`:
//! 6 bits) and 3-word (12-byte) General Device Descriptor (`offset`, `size`),
//! enforcing `dtype == 0`, non-zero size, overflow-safe `end()`, and truncation
//! rejection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Encoded byte size of [`McbHeader`].
pub const MCB_HDR_SIZE: usize = 4;
/// Encoded byte size of [`McbGeneralDevice`] (3 x 32-bit LE words).
pub const MCB_GDD_SIZE: usize = 12;

/// Descriptor type value for a Chameleon General Device entry.
pub const MCB_DTYPE_GENERAL: u8 = 0;

/// Maximum 4-bit `dtype` value.
pub const MCB_MAX_DTYPE: u8 = 0x0F;
/// Maximum 10-bit `dev_id` value.
pub const MCB_MAX_DEV_ID: u16 = 0x03FF;
/// Maximum 6-bit `rev`, `var`, or `irq` value.
pub const MCB_MAX_FIELD6: u8 = 0x3F;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

/// 4-byte little-endian MEN Chameleon descriptor header.
///
/// Bit layout (MSB to LSB):
/// - `31..=28`: `dtype` (4 bits)
/// - `27..=18`: `dev_id` (10 bits)
/// - `17..=12`: `rev` (6 bits)
/// - `11..=6`: `var` (6 bits)
/// - `5..=0`: `irq` (6 bits)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McbHeader {
    /// Descriptor type (4 bits).
    pub dtype: u8,
    /// Chameleon device ID (10 bits).
    pub dev_id: u16,
    /// Hardware revision (6 bits).
    pub rev: u8,
    /// Hardware variant (6 bits).
    pub var: u8,
    /// Interrupt line index (6 bits).
    pub irq: u8,
}

impl McbHeader {
    /// Creates and validates a new Chameleon descriptor header.
    pub fn new(dtype: u8, dev_id: u16, rev: u8, var: u8, irq: u8) -> Result<Self, Errno> {
        let hdr = Self {
            dtype,
            dev_id,
            rev,
            var,
            irq,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Validates that every field fits within its bit width.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.dtype > MCB_MAX_DTYPE
            || self.dev_id > MCB_MAX_DEV_ID
            || self.rev > MCB_MAX_FIELD6
            || self.var > MCB_MAX_FIELD6
            || self.irq > MCB_MAX_FIELD6
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Packs the validated header fields into a 32-bit word.
    pub fn to_raw(&self) -> Result<u32, Errno> {
        self.validate()?;
        let word = (u32::from(self.dtype) << 28)
            | (u32::from(self.dev_id) << 18)
            | (u32::from(self.rev) << 12)
            | (u32::from(self.var) << 6)
            | u32::from(self.irq);
        Ok(word)
    }

    /// Unpacks a 32-bit descriptor word using exact bitfield masks.
    #[must_use]
    pub const fn from_raw(word: u32) -> Self {
        Self {
            dtype: ((word >> 28) & 0x0F) as u8,
            dev_id: ((word >> 18) & 0x03FF) as u16,
            rev: ((word >> 12) & 0x3F) as u8,
            var: ((word >> 6) & 0x3F) as u8,
            irq: (word & 0x3F) as u8,
        }
    }

    /// Encodes this header as 4 little-endian bytes into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let word = self.to_raw()?;
        let dst = out.get_mut(..MCB_HDR_SIZE).ok_or(Errno::Einval)?;
        dst.copy_from_slice(&word.to_le_bytes());
        Ok(MCB_HDR_SIZE)
    }

    /// Decodes a 4-byte little-endian header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < MCB_HDR_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self::from_raw(read_u32_le(src, 0)?))
    }

    /// Deterministic 64-bit FNV-1a hash of the descriptor header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let h = fnv1a_update(FNV_OFFSET_BASIS, &[self.dtype]);
        let h = fnv1a_update(h, &self.dev_id.to_le_bytes());
        fnv1a_update(h, &[self.rev, self.var, self.irq])
    }
}

/// 3-word (12-byte) little-endian Chameleon General Device descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McbGeneralDevice {
    /// Descriptor header (`dtype` must be [`MCB_DTYPE_GENERAL`]).
    pub hdr: McbHeader,
    /// Byte offset of the device register window within its BAR.
    pub offset: u32,
    /// Size of the device register window in bytes (must be non-zero).
    pub size: u32,
}

impl McbGeneralDevice {
    /// Constructs and validates a new General Device descriptor (`dtype = 0`).
    pub fn new(
        dev_id: u16,
        rev: u8,
        var: u8,
        irq: u8,
        offset: u32,
        size: u32,
    ) -> Result<Self, Errno> {
        let hdr = McbHeader::new(MCB_DTYPE_GENERAL, dev_id, rev, var, irq)?;
        let dev = Self { hdr, offset, size };
        dev.validate()?;
        Ok(dev)
    }

    /// Validates `dtype == MCB_DTYPE_GENERAL`, header bitfield widths,
    /// `size > 0`, and non-overflowing `offset + size`.
    pub fn validate(&self) -> Result<(), Errno> {
        self.hdr.validate()?;
        if self.hdr.dtype != MCB_DTYPE_GENERAL || self.size == 0 {
            return Err(Errno::Einval);
        }
        let _ = self.end()?;
        Ok(())
    }

    /// Returns the exclusive end offset (`offset + size`), rejecting overflow.
    pub fn end(&self) -> Result<u32, Errno> {
        self.offset.checked_add(self.size).ok_or(Errno::Einval)
    }

    /// Validates and encodes this 12-byte descriptor into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let dst = out.get_mut(..MCB_GDD_SIZE).ok_or(Errno::Einval)?;
        let w0 = self.hdr.to_raw()?.to_le_bytes();
        let w1 = self.offset.to_le_bytes();
        let w2 = self.size.to_le_bytes();
        let bytes = [
            w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2], w2[3],
        ];
        dst.copy_from_slice(&bytes);
        Ok(MCB_GDD_SIZE)
    }

    /// Decodes and validates a 12-byte little-endian General Device descriptor.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < MCB_GDD_SIZE {
            return Err(Errno::Einval);
        }
        let dev = Self {
            hdr: McbHeader::decode(src)?,
            offset: read_u32_le(src, 4)?,
            size: read_u32_le(src, 8)?,
        };
        dev.validate()?;
        Ok(dev)
    }

    /// Deterministic 64-bit FNV-1a hash of this General Device descriptor.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let h = fnv1a_update(FNV_OFFSET_BASIS, &self.hdr.hash_state().to_le_bytes());
        let h = fnv1a_update(h, &self.offset.to_le_bytes());
        fnv1a_update(h, &self.size.to_le_bytes())
    }
}
