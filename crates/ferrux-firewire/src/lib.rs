#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// ITU-T CRC-16 generator polynomial used by IEEE 1212 / FireWire Config ROM.
pub const FW_CRC16_POLY: u16 = 0x1021;

/// Standard IEEE 1212 / FireWire Config ROM CSR entry keys.
pub const CSR_NODE_CAPABILITIES: u8 = 0x0C;
pub const CSR_UNIT: u8 = 0x11;
pub const CSR_SPECIFIER_ID: u8 = 0x12;
pub const CSR_VERSION: u8 = 0x13;
pub const CSR_MODEL: u8 = 0x17;
pub const CSR_VENDOR: u8 = 0x03;

/// Streaming ITU-T CRC-16 (poly `0x1021`, init `0x0000`, MSB-first).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct FwCrc16 {
    state: u16,
}

impl FwCrc16 {
    /// Creates a new CRC-16 hasher initialized to `0x0000`.
    #[must_use]
    pub const fn new() -> Self {
        Self { state: 0x0000 }
    }

    /// Feeds a single byte MSB-first into the CRC state.
    pub const fn update_byte(&mut self, byte: u8) {
        self.state ^= (byte as u16) << 8;
        let mut bit = 0u8;
        while bit < 8 {
            if (self.state & 0x8000) != 0 {
                self.state = (self.state << 1) ^ FW_CRC16_POLY;
            } else {
                self.state <<= 1;
            }
            bit = bit.saturating_add(1);
        }
    }

    /// Feeds a slice of bytes into the CRC state.
    pub const fn update_bytes(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while let Some((&b, tail)) = rest.split_first() {
            self.update_byte(b);
            rest = tail;
        }
    }

    /// Feeds a 32-bit big-endian quadlet into the CRC state.
    pub const fn update_quadlet(&mut self, quadlet: u32) {
        let be = quadlet.to_be_bytes();
        self.update_bytes(&be);
    }

    /// Returns the finalized 16-bit CRC value.
    #[must_use]
    pub const fn finish(&self) -> u16 {
        self.state
    }

    /// One-shot CRC-16 over a byte slice.
    #[must_use]
    pub const fn compute_bytes(bytes: &[u8]) -> u16 {
        let mut hasher = Self::new();
        hasher.update_bytes(bytes);
        hasher.finish()
    }

    /// One-shot CRC-16 over a slice of 32-bit big-endian quadlets.
    #[must_use]
    pub const fn compute_quadlets(quadlets: &[u32]) -> u16 {
        let mut hasher = Self::new();
        let mut rest = quadlets;
        while let Some((&q, tail)) = rest.split_first() {
            hasher.update_quadlet(q);
            rest = tail;
        }
        hasher.finish()
    }
}

/// Decoded IEEE 1212 Config ROM CSR directory entry (`key: 8 bits`, `value: 24 bits`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FwCsrEntry {
    pub key: u8,
    pub value: u32,
}

impl FwCsrEntry {
    /// Decodes a 32-bit quadlet into an 8-bit CSR key and 24-bit value.
    #[must_use]
    pub const fn decode_quadlet(quadlet: u32) -> Self {
        Self {
            key: (quadlet >> 24) as u8,
            value: quadlet & 0x00FF_FFFF,
        }
    }

    /// Encodes this CSR entry into a 32-bit quadlet, masking `value` to 24 bits.
    #[must_use]
    pub const fn encode_quadlet(&self) -> u32 {
        ((self.key as u32) << 24) | (self.value & 0x00FF_FFFF)
    }

    /// Deterministically hashes this entry.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.key]);
        hasher.write_u32(self.value & 0x00FF_FFFF);
    }
}

/// IEEE 1394 / FireWire Config ROM header quadlet (`info_len`, `crc_len`, `crc`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FwRomHeader {
    pub info_len: u8,
    pub crc_len: u8,
    pub crc: u16,
}

impl FwRomHeader {
    /// Packs the header fields into a single 32-bit big-endian quadlet value.
    #[must_use]
    pub const fn to_quadlet(&self) -> u32 {
        ((self.info_len as u32) << 24) | ((self.crc_len as u32) << 16) | (self.crc as u32)
    }

    /// Unpacks a 32-bit quadlet value into header fields.
    #[must_use]
    pub const fn from_quadlet(quadlet: u32) -> Self {
        Self {
            info_len: (quadlet >> 24) as u8,
            crc_len: ((quadlet >> 16) & 0xFF) as u8,
            crc: (quadlet & 0xFFFF) as u16,
        }
    }

    /// Validates `info_len` and `crc_len` bounds and encodes the header quadlet
    /// with CRC-16 computed over `body_quadlets`.
    pub fn encode(info_len: u8, body_quadlets: &[u32]) -> Result<Self, Errno> {
        let crc_len_usize = body_quadlets.len();
        if info_len == 0 || crc_len_usize == 0 || crc_len_usize > u8::MAX as usize {
            return Err(Errno::Einval);
        }
        if (info_len as usize) > crc_len_usize {
            return Err(Errno::Einval);
        }
        let crc = FwCrc16::compute_quadlets(body_quadlets);
        Ok(Self {
            info_len,
            crc_len: crc_len_usize as u8,
            crc,
        })
    }

    /// Decodes and validates a Config ROM quadlet slice, enforcing `info_len`/`crc_len`
    /// bounds and ITU-T CRC-16 match over the covered quadlets.
    pub fn decode(rom_quadlets: &[u32]) -> Result<Self, Errno> {
        let Some(&hdr_quadlet) = rom_quadlets.first() else {
            return Err(Errno::Einval);
        };
        let header = Self::from_quadlet(hdr_quadlet);
        if header.info_len == 0 || header.crc_len == 0 || header.info_len > header.crc_len {
            return Err(Errno::Einval);
        }
        let end = 1usize
            .checked_add(header.crc_len as usize)
            .ok_or(Errno::Einval)?;
        let covered = rom_quadlets.get(1..end).ok_or(Errno::Einval)?;
        if FwCrc16::compute_quadlets(covered) != header.crc {
            return Err(Errno::Einval);
        }
        Ok(header)
    }

    /// Deterministically hashes the header fields.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.info_len, self.crc_len]);
        hasher.write_bytes(&self.crc.to_be_bytes());
    }
}
