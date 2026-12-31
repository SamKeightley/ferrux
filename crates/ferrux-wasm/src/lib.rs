//! Deterministic, zero-allocation WebAssembly Binary Format v1 Module Header
//! and Section Iterator codec and validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`WasmHeader`] 8-byte header enforcing magic `\0asm` and version `1`.
//! - Unsigned LEB128 `u32` [`encode_uleb128_u32`] / [`decode_uleb128_u32`]
//!   (max 5 bytes, rejecting overflow and truncation).
//! - [`WasmSectionId`] enum (`0..=12`) and zero-copy [`WasmSectionIter`]
//!   yielding bounds-checked [`WasmSection`] slices.
//! - Deterministic FNV-1a `hash_state()` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// WebAssembly binary magic bytes (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6D];
/// WebAssembly binary version 1 bytes (`1u32.to_le_bytes()`).
pub const WASM_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
/// Length of the WebAssembly module header in bytes.
pub const WASM_HEADER_LEN: usize = 8;

/// 8-byte WebAssembly v1 module header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WasmHeader {
    pub magic: [u8; 4],
    pub version: [u8; 4],
}

impl WasmHeader {
    /// Returns the canonical WebAssembly v1 header.
    #[must_use]
    pub const fn v1() -> Self {
        Self {
            magic: WASM_MAGIC,
            version: WASM_VERSION_1,
        }
    }

    /// Validates that `magic` is `\0asm` and `version` is `1`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != WASM_MAGIC || self.version != WASM_VERSION_1 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the validated 8-byte header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let target = dst.get_mut(..WASM_HEADER_LEN).ok_or(Errno::Enospc)?;
        target
            .get_mut(0..4)
            .ok_or(Errno::Enospc)?
            .copy_from_slice(&self.magic);
        target
            .get_mut(4..8)
            .ok_or(Errno::Enospc)?
            .copy_from_slice(&self.version);
        Ok(WASM_HEADER_LEN)
    }

    /// Decodes and validates an 8-byte WebAssembly header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let raw = src.get(..WASM_HEADER_LEN).ok_or(Errno::Einval)?;
        let mut magic = [0u8; 4];
        magic.copy_from_slice(raw.get(0..4).ok_or(Errno::Einval)?);
        let mut version = [0u8; 4];
        version.copy_from_slice(raw.get(4..8).ok_or(Errno::Einval)?);
        let hdr = Self { magic, version };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Computes a deterministic FNV-1a digest of the header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&self.magic);
        hasher.write_bytes(&self.version);
        hasher.finish()
    }
}

/// Encodes a `u32` as unsigned LEB128 (1..=5 bytes) into `dst`.
pub fn encode_uleb128_u32(mut value: u32, dst: &mut [u8]) -> Result<usize, Errno> {
    let mut pos = 0usize;
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        let slot = dst.get_mut(pos).ok_or(Errno::Enospc)?;
        *slot = byte;
        pos = pos.checked_add(1).ok_or(Errno::Eoverflow)?;
        if value == 0 {
            return Ok(pos);
        }
    }
}

/// Decodes an unsigned LEB128 `u32` (max 5 bytes), rejecting overflow and truncation.
pub fn decode_uleb128_u32(src: &[u8]) -> Result<(u32, usize), Errno> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for idx in 0..5usize {
        let byte = *src.get(idx).ok_or(Errno::Einval)?;
        if idx == 4 && byte > 0x0F {
            return Err(Errno::Eoverflow);
        }
        let low = u32::from(byte & 0x7F);
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, idx.saturating_add(1)));
        }
        shift = shift.saturating_add(7);
    }
    Err(Errno::Eoverflow)
}

/// Standard WebAssembly v1 section identifiers (`0..=12`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum WasmSectionId {
    Custom = 0,
    Type = 1,
    Import = 2,
    Function = 3,
    Table = 4,
    Memory = 5,
    Global = 6,
    Export = 7,
    Start = 8,
    Element = 9,
    Code = 10,
    Data = 11,
    DataCount = 12,
}

impl WasmSectionId {
    /// Parses a raw section ID byte into a [`WasmSectionId`].
    pub const fn from_u8(id: u8) -> Result<Self, Errno> {
        match id {
            0 => Ok(Self::Custom),
            1 => Ok(Self::Type),
            2 => Ok(Self::Import),
            3 => Ok(Self::Function),
            4 => Ok(Self::Table),
            5 => Ok(Self::Memory),
            6 => Ok(Self::Global),
            7 => Ok(Self::Export),
            8 => Ok(Self::Start),
            9 => Ok(Self::Element),
            10 => Ok(Self::Code),
            11 => Ok(Self::Data),
            12 => Ok(Self::DataCount),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw byte value of this section ID.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A borrowed, bounds-checked WebAssembly section.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WasmSection<'a> {
    pub id: WasmSectionId,
    pub payload: &'a [u8],
}

impl WasmSection<'_> {
    /// Computes a deterministic FNV-1a digest of the section ID and payload.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.id.as_u8()]);
        hasher.write_u64(self.payload.len() as u64);
        hasher.write_bytes(self.payload);
        hasher.finish()
    }
}

/// Zero-copy iterator over WebAssembly sections following a validated header.
#[derive(Debug, Copy, Clone)]
pub struct WasmSectionIter<'a> {
    remaining: &'a [u8],
    done: bool,
}

impl<'a> WasmSectionIter<'a> {
    /// Validates the 8-byte module header and returns an iterator over the sections.
    pub fn new(module: &'a [u8]) -> Result<Self, Errno> {
        let _ = WasmHeader::decode(module)?;
        let rest = module.get(WASM_HEADER_LEN..).ok_or(Errno::Einval)?;
        Ok(Self {
            remaining: rest,
            done: false,
        })
    }

    /// Creates an iterator starting directly at the first section byte.
    #[must_use]
    pub const fn from_sections_slice(sections: &'a [u8]) -> Self {
        Self {
            remaining: sections,
            done: false,
        }
    }
}

impl<'a> Iterator for WasmSectionIter<'a> {
    type Item = Result<WasmSection<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.remaining.is_empty() {
            return None;
        }
        let raw_id = match self.remaining.first() {
            Some(&b) => b,
            None => return None,
        };
        let id = match WasmSectionId::from_u8(raw_id) {
            Ok(v) => v,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let after_id = match self.remaining.get(1..) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let (size, consumed) = match decode_uleb128_u32(after_id) {
            Ok(v) => v,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let body = match after_id.get(consumed..) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let size_usize = match usize::try_from(size) {
            Ok(n) => n,
            Err(_) => {
                self.done = true;
                return Some(Err(Errno::Eoverflow));
            }
        };
        let payload = match body.get(..size_usize) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        self.remaining = body.get(size_usize..).unwrap_or(&[]);
        Some(Ok(WasmSection { id, payload }))
    }
}
