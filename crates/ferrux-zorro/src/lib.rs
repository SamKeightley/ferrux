//! Deterministic, zero-allocation Linux Zorro expansion bus ExpansionRom and ID codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - 32-bit [`ZorroId`] (`manufacturer`, `product`, `epc`) pack/unpack helpers and [`ZorroType`]
//!   matching `ERT_ZORROII` (`0xC0`) / `ERT_ZORROIII` (`0x80`).
//! - Zorro II (`64 KiB`..`8 MiB`) and Zorro III (`16 MiB`..`1 GiB`) board size decoding with
//!   flag validation (`Errno::Einval` for invalid encodings).
//! - Deterministic [`ExpansionRom::hash_state`] and [`ZorroId::hash_state`] helpers via
//!   [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Mask selecting the board bus type in `er_type`.
pub const ERT_TYPEMASK: u8 = 0xC0;
/// Zorro II board type encoding.
pub const ERT_ZORROII: u8 = 0xC0;
/// Zorro III board type encoding.
pub const ERT_ZORROIII: u8 = 0x80;
/// Mask selecting the 3-bit memory size code in `er_type`.
pub const ERT_MEMMASK: u8 = 0x07;

/// `er_flags`: board requests Zorro III memory space.
pub const ERFF_MEMSPACE: u8 = 0x80;
/// `er_flags`: board cannot be shut up.
pub const ERFF_NOSHUTUP: u8 = 0x40;
/// `er_flags`: extended size encoding flag.
pub const ERFF_EXTENDED: u8 = 0x20;
/// Legal bitmask of supported `er_flags` bits.
pub const ERFF_VALID_MASK: u8 = ERFF_MEMSPACE | ERFF_NOSHUTUP | ERFF_EXTENDED;

/// Zorro bus generation decoded from `er_type & ERT_TYPEMASK`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ZorroType {
    ZorroII = ERT_ZORROII,
    ZorroIII = ERT_ZORROIII,
}

impl ZorroType {
    /// Decodes `ZorroType` from the `er_type` byte of an ExpansionRom header.
    pub const fn from_er_type(er_type: u8) -> Result<Self, Errno> {
        match er_type & ERT_TYPEMASK {
            ERT_ZORROII => Ok(Self::ZorroII),
            ERT_ZORROIII => Ok(Self::ZorroIII),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw `ERT_*` encoding byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self as u8
    }
}

/// Decodes the Zorro II or Zorro III board size (in bytes) from `er_type & ERT_MEMMASK`.
///
/// - Zorro II (`0..=7`): `0 => 8 MiB`, `1 => 64 KiB`, `2 => 128 KiB`, `3 => 256 KiB`,
///   `4 => 512 KiB`, `5 => 1 MiB`, `6 => 2 MiB`, `7 => 4 MiB`.
/// - Zorro III (`0..=6`): `0 => 16 MiB`, `1 => 32 MiB`, `2 => 64 MiB`, `3 => 128 MiB`,
///   `4 => 256 MiB`, `5 => 512 MiB`, `6 => 1 GiB`. Code `7` returns [`Errno::Einval`].
pub const fn decode_board_size(ztype: ZorroType, size_code: u8) -> Result<u64, Errno> {
    let code = size_code & ERT_MEMMASK;
    match ztype {
        ZorroType::ZorroII => match code {
            0 => Ok(8 * 1024 * 1024),
            1 => Ok(64 * 1024),
            2 => Ok(128 * 1024),
            3 => Ok(256 * 1024),
            4 => Ok(512 * 1024),
            5 => Ok(1024 * 1024),
            6 => Ok(2 * 1024 * 1024),
            7 => Ok(4 * 1024 * 1024),
            _ => Err(Errno::Einval),
        },
        ZorroType::ZorroIII => match code {
            0 => Ok(16 * 1024 * 1024),
            1 => Ok(32 * 1024 * 1024),
            2 => Ok(64 * 1024 * 1024),
            3 => Ok(128 * 1024 * 1024),
            4 => Ok(256 * 1024 * 1024),
            5 => Ok(512 * 1024 * 1024),
            6 => Ok(1024 * 1024 * 1024),
            _ => Err(Errno::Einval),
        },
    }
}

/// 32-bit packed Zorro board identifier (`manufacturer << 16 | product << 8 | epc`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ZorroId {
    pub manufacturer: u16,
    pub product: u8,
    pub epc: u8,
}

impl ZorroId {
    /// Packs the ID into a 32-bit big-endian logical Zorro identifier.
    #[must_use]
    pub const fn pack(self) -> u32 {
        ((self.manufacturer as u32) << 16) | ((self.product as u32) << 8) | (self.epc as u32)
    }

    /// Unpacks a 32-bit Zorro identifier into its constituent fields.
    #[must_use]
    pub const fn unpack(raw: u32) -> Self {
        Self {
            manufacturer: (raw >> 16) as u16,
            product: ((raw >> 8) & 0xFF) as u8,
            epc: (raw & 0xFF) as u8,
        }
    }

    /// Hashes this identifier deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.pack());
    }
}

/// Validated Zorro ExpansionRom header descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ExpansionRom {
    pub er_type: u8,
    pub er_flags: u8,
    pub id: ZorroId,
}

impl ExpansionRom {
    /// Constructs and validates an [`ExpansionRom`] descriptor.
    pub const fn new(er_type: u8, er_flags: u8, id: ZorroId) -> Result<Self, Errno> {
        let rom = Self {
            er_type,
            er_flags,
            id,
        };
        match rom.validate() {
            Ok(()) => Ok(rom),
            Err(e) => Err(e),
        }
    }

    /// Decodes the board bus generation (`ZorroII` or `ZorroIII`).
    pub const fn zorro_type(&self) -> Result<ZorroType, Errno> {
        ZorroType::from_er_type(self.er_type)
    }

    /// Decodes the board's requested memory window size in bytes.
    pub const fn board_size(&self) -> Result<u64, Errno> {
        match self.zorro_type() {
            Ok(ztype) => decode_board_size(ztype, self.er_type),
            Err(e) => Err(e),
        }
    }

    /// Validates `er_type`, size code, and `er_flags`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if (self.er_flags & !ERFF_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        match self.board_size() {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Deterministically hashes this ExpansionRom descriptor into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.er_type));
        hasher.write_u32(u32::from(self.er_flags));
        self.id.hash_state(hasher);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the descriptor state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
