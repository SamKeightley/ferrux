//! Deterministic, zero-allocation SMBIOS / DMI table parser for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` primitives for:
//! - Validating SMBIOS 2.1 (31-byte `_SM_` / `_DMI_`, dual byte-sum checksums) and SMBIOS 3.0
//!   (24-byte `_SM3_`, byte-sum checksum) entry points.
//! - Iterating formatted SMBIOS structures ([`SmbiosIter`]) with 1-based NUL-terminated string
//!   table lookup ([`SmbiosStructure::get_string`]), rejecting truncated or unterminated tables
//!   with [`Errno::Einval`].
//! - Deterministic [`hash_state`] helper using [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// SMBIOS 2.1 entry point size in bytes.
pub const SMBIOS_V2_LEN: usize = 31;
/// SMBIOS 3.0 entry point size in bytes.
pub const SMBIOS_V3_LEN: usize = 24;
/// Minimum SMBIOS formatted structure header size (`type`, `length`, `handle`).
pub const SMBIOS_HDR_LEN: usize = 4;
/// SMBIOS Type 127 End-of-Table marker structure type.
pub const SMBIOS_TYPE_END_OF_TABLE: u8 = 127;

/// Validated SMBIOS 2.1 (32-bit) entry point.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SmbiosV2Entry {
    pub major: u8,
    pub minor: u8,
    pub max_struct_size: u16,
    pub table_len: u16,
    pub table_addr: u32,
    pub num_structs: u16,
}

impl SmbiosV2Entry {
    /// Parses and validates a 31-byte SMBIOS 2.1 `_SM_` / `_DMI_` entry point.
    pub fn parse(bytes: &[u8]) -> Result<Self, Errno> {
        let ep = bytes.get(..SMBIOS_V2_LEN).ok_or(Errno::Einval)?;
        if ep.get(0x00..0x04) != Some(b"_SM_".as_slice()) {
            return Err(Errno::Einval);
        }
        let ep_len = usize::from(*ep.get(0x05).ok_or(Errno::Einval)?);
        if ep_len < SMBIOS_V2_LEN {
            return Err(Errno::Einval);
        }
        let ep_full = bytes.get(..ep_len).ok_or(Errno::Einval)?;
        if ep.get(0x10..0x15) != Some(b"_DMI_".as_slice()) {
            return Err(Errno::Einval);
        }
        // Dual byte-sum checksums: entire `..ep_len` entry point and 15-byte intermediate DMI table.
        if byte_sum_mod256(ep_full) != 0 {
            return Err(Errno::Einval);
        }
        let dmi = ep.get(0x10..0x1F).ok_or(Errno::Einval)?;
        if byte_sum_mod256(dmi) != 0 {
            return Err(Errno::Einval);
        }

        Ok(Self {
            major: *ep.get(0x06).ok_or(Errno::Einval)?,
            minor: *ep.get(0x07).ok_or(Errno::Einval)?,
            max_struct_size: read_u16_le(ep, 0x08)?,
            table_len: read_u16_le(ep, 0x16)?,
            table_addr: read_u32_le(ep, 0x18)?,
            num_structs: read_u16_le(ep, 0x1C)?,
        })
    }
}

/// Validated SMBIOS 3.0 (64-bit) entry point.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SmbiosV3Entry {
    pub major: u8,
    pub minor: u8,
    pub docrev: u8,
    pub max_table_size: u32,
    pub table_addr: u64,
}

impl SmbiosV3Entry {
    /// Parses and validates a 24-byte SMBIOS 3.0 `_SM3_` entry point.
    pub fn parse(bytes: &[u8]) -> Result<Self, Errno> {
        let ep = bytes.get(..SMBIOS_V3_LEN).ok_or(Errno::Einval)?;
        if ep.get(0x00..0x05) != Some(b"_SM3_".as_slice()) {
            return Err(Errno::Einval);
        }
        let ep_len = usize::from(*ep.get(0x06).ok_or(Errno::Einval)?);
        if ep_len < SMBIOS_V3_LEN {
            return Err(Errno::Einval);
        }
        let ep_full = bytes.get(..ep_len).ok_or(Errno::Einval)?;
        if byte_sum_mod256(ep_full) != 0 {
            return Err(Errno::Einval);
        }

        Ok(Self {
            major: *ep.get(0x07).ok_or(Errno::Einval)?,
            minor: *ep.get(0x08).ok_or(Errno::Einval)?,
            docrev: *ep.get(0x09).ok_or(Errno::Einval)?,
            max_table_size: read_u32_le(ep, 0x0C)?,
            table_addr: read_u64_le(ep, 0x10)?,
        })
    }
}

/// Unified validated SMBIOS entry point (2.1 or 3.0).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SmbiosEntry {
    V2(SmbiosV2Entry),
    V3(SmbiosV3Entry),
}

impl SmbiosEntry {
    /// Attempts to parse either an SMBIOS 3.0 (`_SM3_`) or 2.1 (`_SM_`) entry point.
    pub fn parse(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.get(0x00..0x05) == Some(b"_SM3_".as_slice()) {
            Ok(Self::V3(SmbiosV3Entry::parse(bytes)?))
        } else {
            Ok(Self::V2(SmbiosV2Entry::parse(bytes)?))
        }
    }
}

/// Parsed SMBIOS structure containing formatted header/body and trailing string section.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SmbiosStructure<'a> {
    pub struct_type: u8,
    pub length: u8,
    pub handle: u16,
    pub formatted: &'a [u8],
    pub strings: &'a [u8],
}

impl<'a> SmbiosStructure<'a> {
    /// Looks up a 1-based NUL-terminated UTF-8 string in this structure's string table.
    ///
    /// Returns [`Errno::Einval`] for index `0` or invalid UTF-8, and [`Errno::Enoent`] if the
    /// requested index exceeds the available strings.
    pub fn get_string(&self, idx: u8) -> Result<&'a str, Errno> {
        if idx == 0 || self.strings.is_empty() {
            return Err(Errno::Einval);
        }

        let mut current_idx: u8 = 1;
        let mut start: usize = 0;

        for (i, &b) in self.strings.iter().enumerate() {
            if b == 0 {
                if current_idx == idx {
                    let raw = self.strings.get(start..i).ok_or(Errno::Einval)?;
                    return core::str::from_utf8(raw).map_err(|_| Errno::Einval);
                }
                current_idx = current_idx.saturating_add(1);
                start = i.saturating_add(1);
            }
        }

        if current_idx == idx && start < self.strings.len() {
            let raw = self.strings.get(start..).ok_or(Errno::Einval)?;
            return core::str::from_utf8(raw).map_err(|_| Errno::Einval);
        }

        Err(Errno::Enoent)
    }
}

/// Zero-allocation iterator over an SMBIOS structure table.
#[derive(Debug, Clone)]
pub struct SmbiosIter<'a> {
    table: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> SmbiosIter<'a> {
    /// Creates an iterator starting at byte offset `0` of `table`.
    #[must_use]
    pub const fn new(table: &'a [u8]) -> Self {
        Self {
            table,
            offset: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for SmbiosIter<'a> {
    type Item = Result<SmbiosStructure<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.table.len() {
            return None;
        }

        let rest = match self.table.get(self.offset..) {
            Some(r) => r,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };

        if rest.len() < SMBIOS_HDR_LEN {
            self.done = true;
            return Some(Err(Errno::Einval));
        }

        let struct_type = match rest.first() {
            Some(&v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let length = match rest.get(1) {
            Some(&v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let len_usize = usize::from(length);
        if len_usize < SMBIOS_HDR_LEN || len_usize > rest.len() {
            self.done = true;
            return Some(Err(Errno::Einval));
        }

        let handle = match read_u16_le(rest, 2) {
            Ok(h) => h,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let formatted = match rest.get(..len_usize) {
            Some(f) => f,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };

        let tail = match rest.get(len_usize..) {
            Some(t) => t,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };

        // Locate the double-NUL terminator ending the unformatted string area.
        let mut end_idx: Option<usize> = None;
        if tail.len() >= 2 {
            let mut i: usize = 0;
            while i.saturating_add(1) < tail.len() {
                let b0 = tail.get(i).copied().unwrap_or(1);
                let b1 = tail.get(i.saturating_add(1)).copied().unwrap_or(1);
                if b0 == 0 && b1 == 0 {
                    end_idx = Some(i);
                    break;
                }
                i = i.saturating_add(1);
            }
        }

        let Some(str_end) = end_idx else {
            self.done = true;
            return Some(Err(Errno::Einval));
        };

        let strings = tail.get(..str_end).unwrap_or(&[]);
        let consumed = match len_usize
            .checked_add(str_end)
            .and_then(|v| v.checked_add(2))
        {
            Some(c) => c,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        self.offset = self.offset.saturating_add(consumed);
        if struct_type == SMBIOS_TYPE_END_OF_TABLE {
            self.done = true;
        }

        Some(Ok(SmbiosStructure {
            struct_type,
            length,
            handle,
            formatted,
            strings,
        }))
    }
}

/// Hashes every parsed structure in `table` deterministically into `hasher`.
pub fn hash_state(table: &[u8], hasher: &mut DeterministicHasher) -> Result<(), Errno> {
    let mut count: u64 = 0;
    let mut body_hasher = DeterministicHasher::new();

    for item in SmbiosIter::new(table) {
        let s = item?;
        count = count.saturating_add(1);
        body_hasher.write_u32(u32::from(s.struct_type));
        body_hasher.write_u32(u32::from(s.length));
        body_hasher.write_u32(u32::from(s.handle));
        body_hasher.write_u64(s.formatted.len() as u64);
        body_hasher.write_bytes(s.formatted);
        body_hasher.write_u64(s.strings.len() as u64);
        body_hasher.write_bytes(s.strings);
    }

    hasher.write_u64(count);
    hasher.write_u64(body_hasher.finish());
    Ok(())
}

/// Convenience helper returning the FNV-1a 64-bit deterministic hash of a validated SMBIOS table.
pub fn state_hash(table: &[u8]) -> Result<u64, Errno> {
    let mut hasher = DeterministicHasher::new();
    hash_state(table, &mut hasher)?;
    Ok(hasher.finish())
}

fn byte_sum_mod256(bytes: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, Errno> {
    let b0 = *bytes.get(offset).ok_or(Errno::Einval)?;
    let b1 = *bytes
        .get(offset.checked_add(1).ok_or(Errno::Einval)?)
        .ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = bytes.get(offset..end).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
    ]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let s = bytes.get(offset..end).ok_or(Errno::Einval)?;
    Ok(u64::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
        *s.get(4).ok_or(Errno::Einval)?,
        *s.get(5).ok_or(Errno::Einval)?,
        *s.get(6).ok_or(Errno::Einval)?,
        *s.get(7).ok_or(Errno::Einval)?,
    ]))
}
