//! Deterministic, zero-allocation Linux Thunderbolt/USB4 configuration packet
//! header and route-string codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`TbRoute`]: 64-bit Thunderbolt Route String (up to 7 hops, 8 bits per hop,
//!   ports `1..=63` with `0` as terminator) with `depth`, `push_hop`, `pop_hop`,
//!   and `is_root`.
//! - `TB_CFG_PDF_*` packet PDF constants (`1..=11`).
//! - [`TbCfgHdr`]: 12-byte big-endian configuration packet header codec.
//! - [`crc32c_tb`]: Castagnoli CRC-32C (`0x82F6_3B78` reflected) helper.
//! - Deterministic [`TbCfgHdr::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum hop depth in a 64-bit Thunderbolt Route String.
pub const TB_MAX_DEPTH: usize = 7;
/// Maximum valid downstream port number in a hop byte (`0..=63`; `0` terminates).
pub const TB_MAX_PORT: u8 = 63;
/// Byte length of the big-endian Thunderbolt configuration packet header.
pub const TB_CFG_HDR_LEN: usize = 12;
/// Reflected Castagnoli CRC-32C generator polynomial.
pub const TB_CRC32C_POLY_REFLECTED: u32 = 0x82f6_3b78;

/// Thunderbolt config PDF: Read Request/Response.
pub const TB_CFG_PDF_READ: u8 = 1;
/// Thunderbolt config PDF: Write Request/Response.
pub const TB_CFG_PDF_WRITE: u8 = 2;
/// Thunderbolt config PDF: Notification / Error.
pub const TB_CFG_PDF_ERROR: u8 = 3;
/// Thunderbolt config PDF: Error ACK.
pub const TB_CFG_PDF_ERROR_ACK: u8 = 4;
/// Thunderbolt config PDF: Hot-Plug Event.
pub const TB_CFG_PDF_PLUG_EVENT: u8 = 5;
/// Thunderbolt config PDF: Inter-Domain Request.
pub const TB_CFG_PDF_INTER_DOMAIN_REQ: u8 = 6;
/// Thunderbolt config PDF: Inter-Domain Response.
pub const TB_CFG_PDF_INTER_DOMAIN_RESP: u8 = 7;
/// Thunderbolt config PDF: Connection Manager Override.
pub const TB_CFG_PDF_CM_OVERRIDE: u8 = 8;
/// Thunderbolt config PDF: Reset ACK.
pub const TB_CFG_PDF_RESET_ACK: u8 = 9;
/// Thunderbolt config PDF: Reset.
pub const TB_CFG_PDF_RESET: u8 = 10;
/// Thunderbolt config PDF: Hot-Plug ACK.
pub const TB_CFG_PDF_HOT_PLUG_ACK: u8 = 11;

/// Computes the reflected Castagnoli CRC-32C checksum over `data`.
#[must_use]
pub fn crc32c_tb(data: &[u8]) -> u32 {
    let mut crc: u32 = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        let mut bit = 0u8;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (TB_CRC32C_POLY_REFLECTED & mask);
            bit = bit.wrapping_add(1);
        }
    }
    !crc
}

/// 64-bit Thunderbolt/USB4 Route String supporting up to 7 hops (8 bits each).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct TbRoute(u64);

impl TbRoute {
    /// Returns the root switch route string (`0`).
    #[must_use]
    pub const fn root() -> Self {
        Self(0)
    }

    /// Validates and wraps a raw 64-bit route string.
    ///
    /// Rejects non-zero hop byte 7, port numbers `> 63`, or non-zero hops after a `0` terminator.
    pub const fn new(raw: u64) -> Result<Self, Errno> {
        if (raw >> 56) != 0 {
            return Err(Errno::Einval);
        }
        let mut seen_zero = false;
        let mut idx = 0usize;
        while idx < TB_MAX_DEPTH {
            let shift = (idx as u32).saturating_mul(8);
            let hop = ((raw >> shift) & 0xff) as u8;
            if hop == 0 {
                seen_zero = true;
            } else {
                if seen_zero || hop > TB_MAX_PORT {
                    return Err(Errno::Einval);
                }
            }
            idx = idx.saturating_add(1);
        }
        Ok(Self(raw))
    }

    /// Returns the underlying 64-bit route string value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` if this route string refers to the root switch (`0`).
    #[must_use]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }

    /// Returns the number of active hops (`0..=7`).
    #[must_use]
    pub const fn depth(self) -> usize {
        let mut d = 0usize;
        while d < TB_MAX_DEPTH {
            let shift = (d as u32).saturating_mul(8);
            let hop = ((self.0 >> shift) & 0xff) as u8;
            if hop == 0 {
                break;
            }
            d = d.saturating_add(1);
        }
        d
    }

    /// Appends a downstream hop port (`1..=63`) to the route string.
    pub const fn push_hop(&mut self, port: u8) -> Result<(), Errno> {
        if port == 0 || port > TB_MAX_PORT {
            return Err(Errno::Einval);
        }
        let d = self.depth();
        if d >= TB_MAX_DEPTH {
            return Err(Errno::Einval);
        }
        let shift = (d as u32).saturating_mul(8);
        self.0 |= (port as u64) << shift;
        Ok(())
    }

    /// Removes and returns the deepest active hop port, or `Errno::Einval` if at root.
    pub const fn pop_hop(&mut self) -> Result<u8, Errno> {
        let d = self.depth();
        if d == 0 {
            return Err(Errno::Einval);
        }
        let idx = d.saturating_sub(1);
        let shift = (idx as u32).saturating_mul(8);
        let port = ((self.0 >> shift) & 0xff) as u8;
        self.0 &= !(0xffu64 << shift);
        Ok(port)
    }
}

/// 12-byte big-endian Thunderbolt configuration packet header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct TbCfgHdr {
    pub route: TbRoute,
    pub addr_len_seq_space: u32,
}

impl TbCfgHdr {
    /// Constructs a configuration header from a validated route and raw control word.
    #[must_use]
    pub const fn new(route: TbRoute, addr_len_seq_space: u32) -> Self {
        Self {
            route,
            addr_len_seq_space,
        }
    }

    /// Packs `offset` (13b), `length` (6b), `seq` (2b), and `space` (2b) into a header.
    pub const fn from_fields(
        route: TbRoute,
        offset: u16,
        length: u8,
        seq: u8,
        space: u8,
    ) -> Result<Self, Errno> {
        if offset > 0x1fff || length > 0x3f || seq > 0x03 || space > 0x03 {
            return Err(Errno::Einval);
        }
        let word = (offset as u32)
            | ((length as u32) << 13)
            | ((seq as u32) << 27)
            | ((space as u32) << 29);
        Ok(Self {
            route,
            addr_len_seq_space: word,
        })
    }

    /// Extracts the 13-bit register offset.
    #[must_use]
    pub const fn offset(&self) -> u16 {
        (self.addr_len_seq_space & 0x1fff) as u16
    }

    /// Extracts the 6-bit dword length field.
    #[must_use]
    pub const fn length(&self) -> u8 {
        ((self.addr_len_seq_space >> 13) & 0x3f) as u8
    }

    /// Extracts the 2-bit sequence number.
    #[must_use]
    pub const fn seq(&self) -> u8 {
        ((self.addr_len_seq_space >> 27) & 0x03) as u8
    }

    /// Extracts the 2-bit config space selector.
    #[must_use]
    pub const fn space(&self) -> u8 {
        ((self.addr_len_seq_space >> 29) & 0x03) as u8
    }

    /// Encodes the 12-byte big-endian header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        let slice = dst.get_mut(0..TB_CFG_HDR_LEN).ok_or(Errno::Enospc)?;
        let route_dst = slice.get_mut(0..8).ok_or(Errno::Enospc)?;
        route_dst.copy_from_slice(&self.route.raw().to_be_bytes());
        let word_dst = slice.get_mut(8..12).ok_or(Errno::Enospc)?;
        word_dst.copy_from_slice(&self.addr_len_seq_space.to_be_bytes());
        Ok(TB_CFG_HDR_LEN)
    }

    /// Decodes and validates a 12-byte big-endian header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let slice = src.get(0..TB_CFG_HDR_LEN).ok_or(Errno::Einval)?;
        let mut route_bytes = [0u8; 8];
        route_bytes.copy_from_slice(slice.get(0..8).ok_or(Errno::Einval)?);
        let route = TbRoute::new(u64::from_be_bytes(route_bytes))?;
        let mut word_bytes = [0u8; 4];
        word_bytes.copy_from_slice(slice.get(8..12).ok_or(Errno::Einval)?);
        Ok(Self {
            route,
            addr_len_seq_space: u32::from_be_bytes(word_bytes),
        })
    }

    /// Computes a deterministic FNV-1a digest of the header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.route.raw());
        hasher.write_u32(self.addr_len_seq_space);
        hasher.finish()
    }
}
