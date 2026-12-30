//! Deterministic, zero-allocation RapidIO packet format constants and 8-byte
//! big-endian doorbell codec.
//!
//! Covers standard RapidIO `FTYPE` values, bit-packed `ftype_tt_prio`
//! encoding/decoding (`ftype` in bits `7..=4`, `tt` in bits `3..=2`, `prio` in
//! bits `1..=0`), strict `DOORBELL`/transport-type/reserved validation, and
//! deterministic FNV-1a state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// RapidIO packet FTYPE: `NREAD` (`0x2`).
pub const RIO_FTYPE_NREAD: u8 = 0x2;
/// RapidIO packet FTYPE: `NWRITE` (`0x5`).
pub const RIO_FTYPE_NWRITE: u8 = 0x5;
/// RapidIO packet FTYPE: `SWRITE` (`0x6`).
pub const RIO_FTYPE_SWRITE: u8 = 0x6;
/// RapidIO packet FTYPE: `MAINTENANCE` (`0x8`).
pub const RIO_FTYPE_MAINTENANCE: u8 = 0x8;
/// RapidIO packet FTYPE: `DOORBELL` (`0xA`).
pub const RIO_FTYPE_DOORBELL: u8 = 0xA;
/// RapidIO packet FTYPE: `MESSAGE` (`0xB`).
pub const RIO_FTYPE_MESSAGE: u8 = 0xB;
/// RapidIO packet FTYPE: `RESPONSE` (`0xD`).
pub const RIO_FTYPE_RESPONSE: u8 = 0xD;

/// Transport type: 8-bit device IDs.
pub const RIO_TT_8BIT: u8 = 0;
/// Transport type: 16-bit device IDs.
pub const RIO_TT_16BIT: u8 = 1;

/// Encoded byte size of [`RioDoorbell`].
pub const RIO_DOORBELL_SIZE: usize = 8;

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
fn read_u16_be(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_be_bytes(arr))
}

/// Typed representation of standard RapidIO packet format types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RioFtype {
    /// `NREAD` (`0x2`).
    Nread = RIO_FTYPE_NREAD,
    /// `NWRITE` (`0x5`).
    Nwrite = RIO_FTYPE_NWRITE,
    /// `SWRITE` (`0x6`).
    Swrite = RIO_FTYPE_SWRITE,
    /// `MAINTENANCE` (`0x8`).
    Maintenance = RIO_FTYPE_MAINTENANCE,
    /// `DOORBELL` (`0xA`).
    Doorbell = RIO_FTYPE_DOORBELL,
    /// `MESSAGE` (`0xB`).
    Message = RIO_FTYPE_MESSAGE,
    /// `RESPONSE` (`0xD`).
    Response = RIO_FTYPE_RESPONSE,
}

impl RioFtype {
    /// Decodes a 4-bit FTYPE code into [`RioFtype`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            RIO_FTYPE_NREAD => Some(Self::Nread),
            RIO_FTYPE_NWRITE => Some(Self::Nwrite),
            RIO_FTYPE_SWRITE => Some(Self::Swrite),
            RIO_FTYPE_MAINTENANCE => Some(Self::Maintenance),
            RIO_FTYPE_DOORBELL => Some(Self::Doorbell),
            RIO_FTYPE_MESSAGE => Some(Self::Message),
            RIO_FTYPE_RESPONSE => Some(Self::Response),
            _ => None,
        }
    }
}

/// Packs `(ftype, tt, prio)` into a single byte (`ftype` in bits `7..=4`, `tt`
/// in bits `3..=2`, `prio` in bits `1..=0`).
pub fn pack_ftype_tt_prio(ftype: u8, tt: u8, prio: u8) -> Result<u8, Errno> {
    if ftype > 0x0F || tt > 0x03 || prio > 0x03 {
        return Err(Errno::Einval);
    }
    Ok((ftype << 4) | (tt << 2) | prio)
}

/// 8-byte big-endian RapidIO doorbell packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RioDoorbell {
    /// Bit-packed field: `ftype` (bits `7..=4`), `tt` (bits `3..=2`), `prio` (bits `1..=0`).
    pub ftype_tt_prio: u8,
    /// Source device ID.
    pub src_id: u16,
    /// Destination device ID.
    pub dst_id: u16,
    /// 16-bit doorbell info payload.
    pub info: u16,
    /// Reserved byte (must be `0`).
    pub reserved: u8,
}

impl RioDoorbell {
    /// `FTYPE`: `NREAD` (`0x2`).
    pub const NREAD: u8 = RIO_FTYPE_NREAD;
    /// `FTYPE`: `NWRITE` (`0x5`).
    pub const NWRITE: u8 = RIO_FTYPE_NWRITE;
    /// `FTYPE`: `SWRITE` (`0x6`).
    pub const SWRITE: u8 = RIO_FTYPE_SWRITE;
    /// `FTYPE`: `MAINTENANCE` (`0x8`).
    pub const MAINTENANCE: u8 = RIO_FTYPE_MAINTENANCE;
    /// `FTYPE`: `DOORBELL` (`0xA`).
    pub const DOORBELL: u8 = RIO_FTYPE_DOORBELL;
    /// `FTYPE`: `MESSAGE` (`0xB`).
    pub const MESSAGE: u8 = RIO_FTYPE_MESSAGE;
    /// `FTYPE`: `RESPONSE` (`0xD`).
    pub const RESPONSE: u8 = RIO_FTYPE_RESPONSE;

    /// Constructs and validates a new RapidIO doorbell header.
    pub fn new(tt: u8, prio: u8, src_id: u16, dst_id: u16, info: u16) -> Result<Self, Errno> {
        let ftype_tt_prio = pack_ftype_tt_prio(Self::DOORBELL, tt, prio)?;
        let db = Self {
            ftype_tt_prio,
            src_id,
            dst_id,
            info,
            reserved: 0,
        };
        db.validate()?;
        Ok(db)
    }

    /// Extracts the 4-bit `ftype` field.
    #[must_use]
    pub const fn ftype(&self) -> u8 {
        self.ftype_tt_prio >> 4
    }

    /// Extracts the 2-bit transport type (`tt`) field.
    #[must_use]
    pub const fn tt(&self) -> u8 {
        (self.ftype_tt_prio >> 2) & 0x03
    }

    /// Extracts the 2-bit priority (`prio`) field.
    #[must_use]
    pub const fn prio(&self) -> u8 {
        self.ftype_tt_prio & 0x03
    }

    /// Validates `ftype == DOORBELL`, `tt` in `{0, 1}`, `reserved == 0`, and
    /// 8-bit ID bounds when `tt == 0`.
    pub fn validate(&self) -> Result<(), Errno> {
        let tt = self.tt();
        if self.ftype() != Self::DOORBELL || self.reserved != 0 || (tt != RIO_TT_8BIT && tt != RIO_TT_16BIT) {
            return Err(Errno::Einval);
        }
        if tt == RIO_TT_8BIT && (self.src_id > u16::from(u8::MAX) || self.dst_id > u16::from(u8::MAX)) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes this doorbell header into a fixed 8-byte big-endian array.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; RIO_DOORBELL_SIZE] {
        let s = self.src_id.to_be_bytes();
        let d = self.dst_id.to_be_bytes();
        let i = self.info.to_be_bytes();
        [
            self.ftype_tt_prio,
            s[0],
            s[1],
            d[0],
            d[1],
            i[0],
            i[1],
            self.reserved,
        ]
    }

    /// Validates and encodes this doorbell header into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let dst = out.get_mut(..RIO_DOORBELL_SIZE).ok_or(Errno::Einval)?;
        dst.copy_from_slice(&self.to_be_bytes());
        Ok(RIO_DOORBELL_SIZE)
    }

    /// Decodes and validates an 8-byte big-endian doorbell header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < RIO_DOORBELL_SIZE {
            return Err(Errno::Einval);
        }
        let ftype_tt_prio = *src.first().ok_or(Errno::Einval)?;
        let src_id = read_u16_be(src, 1)?;
        let dst_id = read_u16_be(src, 3)?;
        let info = read_u16_be(src, 5)?;
        let reserved = *src.get(7).ok_or(Errno::Einval)?;
        let db = Self {
            ftype_tt_prio,
            src_id,
            dst_id,
            info,
            reserved,
        };
        db.validate()?;
        Ok(db)
    }

    /// Deterministic 64-bit FNV-1a hash of the encoded doorbell header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, &self.to_be_bytes())
    }
}
