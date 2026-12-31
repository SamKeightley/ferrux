//! Deterministic, zero-allocation ARM AMBA PrimeCell Peripheral/Cell ID codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - 32-bit [`AmbaPeriphId`] (`part_number`, `designer`, `revision`, `configuration`) decoded from
//!   the four PrimeCell ID registers (`0xFE0..=0xFEC`) and [`AmbaIdMask`] wildcard matching.
//! - 32-bit [`AmbaCellId`] validating the standard ARM PrimeCell CID magic `0xB105_F00D` from
//!   registers (`0xFF0..=0xFFC`) (`Errno::Einval` on mismatch).
//! - Deterministic `hash_state` helpers via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Register offset of the first PrimeCell Peripheral ID register (`PeriphID0`).
pub const AMBA_PID_REG_BASE: u32 = 0xFE0;
/// Register offset of the first PrimeCell Cell ID register (`PCellID0`).
pub const AMBA_CID_REG_BASE: u32 = 0xFF0;
/// Standard ARM PrimeCell Cell ID magic value (`PCellID0..3` low bytes: `0D F0 05 B1`).
pub const AMBA_CID_MAGIC: u32 = 0xB105_F00D;

/// Known PL011 UART Peripheral ID (ARM designer `0x41`, part `0x011`).
pub const AMBA_ID_PL011_R1P5: u32 = 0x0024_1011;
/// Known PL061 GPIO Peripheral ID (ARM designer `0x41`, part `0x061`).
pub const AMBA_ID_PL061: u32 = 0x0004_1061;

/// Packs the low byte of four 32-bit PrimeCell ID registers into a 32-bit identifier.
#[must_use]
pub const fn pack_id_regs(regs: [u32; 4]) -> u32 {
    (regs[0] & 0xFF)
        | ((regs[1] & 0xFF) << 8)
        | ((regs[2] & 0xFF) << 16)
        | ((regs[3] & 0xFF) << 24)
}

/// Unpacks a 32-bit identifier into four 32-bit register values (low byte populated).
#[must_use]
pub const fn unpack_id_regs(raw: u32) -> [u32; 4] {
    [
        raw & 0xFF,
        (raw >> 8) & 0xFF,
        (raw >> 16) & 0xFF,
        (raw >> 24) & 0xFF,
    ]
}

/// 32-bit ARM AMBA PrimeCell Peripheral ID.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct AmbaPeriphId {
    /// 12-bit part number (bits `11..=0`).
    pub part_number: u16,
    /// 8-bit JEDEC/ARM designer code (bits `19..=12`).
    pub designer: u8,
    /// 4-bit revision nibble (bits `23..=20`).
    pub revision: u8,
    /// 8-bit configuration byte (bits `31..=24`).
    pub configuration: u8,
}

impl AmbaPeriphId {
    /// Packs the fields into a 32-bit PrimeCell Peripheral ID word.
    #[must_use]
    pub const fn pack(self) -> u32 {
        ((self.part_number as u32) & 0x0FFF)
            | ((self.designer as u32) << 12)
            | (((self.revision as u32) & 0x0F) << 20)
            | ((self.configuration as u32) << 24)
    }

    /// Unpacks a 32-bit PrimeCell Peripheral ID word.
    #[must_use]
    pub const fn unpack(raw: u32) -> Self {
        Self {
            part_number: (raw & 0x0FFF) as u16,
            designer: ((raw >> 12) & 0xFF) as u8,
            revision: ((raw >> 20) & 0x0F) as u8,
            configuration: ((raw >> 24) & 0xFF) as u8,
        }
    }

    /// Decodes a Peripheral ID from the four registers at `0xFE0..=0xFEC`.
    #[must_use]
    pub const fn from_regs(regs: [u32; 4]) -> Self {
        Self::unpack(pack_id_regs(regs))
    }

    /// Encodes this Peripheral ID into the four register values for `0xFE0..=0xFEC`.
    #[must_use]
    pub const fn to_regs(self) -> [u32; 4] {
        unpack_id_regs(self.pack())
    }

    /// Deterministically hashes this Peripheral ID into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.pack());
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this Peripheral ID.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

/// Wildcard mask matcher for ARM AMBA Peripheral IDs.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct AmbaIdMask {
    pub id: u32,
    pub mask: u32,
}

impl AmbaIdMask {
    /// Returns `true` if `periph` matches `(id & mask)`.
    #[must_use]
    pub const fn matches(self, periph: &AmbaPeriphId) -> bool {
        (periph.pack() & self.mask) == (self.id & self.mask)
    }
}

/// Validated 32-bit ARM PrimeCell Cell ID (`0xB105_F00D`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct AmbaCellId(u32);

impl AmbaCellId {
    /// Validates a raw 32-bit Cell ID against [`AMBA_CID_MAGIC`].
    pub const fn new(raw: u32) -> Result<Self, Errno> {
        if raw != AMBA_CID_MAGIC {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    /// Decodes and validates a Cell ID from the four registers at `0xFF0..=0xFFC`.
    pub const fn from_regs(regs: [u32; 4]) -> Result<Self, Errno> {
        Self::new(pack_id_regs(regs))
    }

    /// Returns the raw 32-bit Cell ID value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Deterministically hashes this Cell ID into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.0);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this Cell ID.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
