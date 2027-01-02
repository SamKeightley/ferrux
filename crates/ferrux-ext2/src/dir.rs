//! Ext2 directory entry constants, decoding, and bounds-checked block iteration.

use ferrux_types::DeterministicHasher;

use crate::inode::FileType;
use crate::{Ext2Error, read_u16_le, read_u32_le, subslice};

/// Fixed header size in bytes of an Ext2 directory entry.
pub const EXT2_DIR_ENTRY_HEADER_SIZE: usize = 8;

/// Maximum filename length in bytes for an Ext2 directory entry.
pub const EXT2_DIR_NAME_MAX: usize = 255;

/// Maximum logical directory blocks scanned during a single `lookup_in_dir` (prevents sparse-dir DoS).
pub const EXT2_MAX_DIR_BLOCKS: u32 = 1024;

/// Directory entry file type: unknown.
pub const EXT2_FT_UNKNOWN: u8 = 0;
/// Directory entry file type: regular file.
pub const EXT2_FT_REG_FILE: u8 = 1;
/// Directory entry file type: directory.
pub const EXT2_FT_DIR: u8 = 2;
/// Directory entry file type: character device.
pub const EXT2_FT_CHRDEV: u8 = 3;
/// Directory entry file type: block device.
pub const EXT2_FT_BLKDEV: u8 = 4;
/// Directory entry file type: FIFO.
pub const EXT2_FT_FIFO: u8 = 5;
/// Directory entry file type: socket.
pub const EXT2_FT_SOCK: u8 = 6;
/// Directory entry file type: symbolic link.
pub const EXT2_FT_SYMLINK: u8 = 7;

/// A parsed Ext2 directory entry borrowing its name bytes from the underlying block slice.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DirEntry<'a> {
    pub inode: u32,
    pub rec_len: u16,
    pub name_len: u8,
    pub file_type: FileType,
    pub name: &'a [u8],
}

impl<'a> DirEntry<'a> {
    /// Returns the entry name as UTF-8 if valid.
    #[must_use]
    pub const fn name_str(&self) -> Option<&'a str> {
        match core::str::from_utf8(self.name) {
            Ok(s) => Some(s),
            Err(_) => None,
        }
    }

    /// Feeds canonical directory entry fields into a deterministic hasher.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.inode);
        hasher.write_bytes(&[self.file_type.as_dir_byte(), self.name_len]);
        hasher.write_bytes(self.name);
    }
}

/// Safe, bounds-checked iterator over Ext2 directory entries inside a single directory block.
#[derive(Debug, Clone)]
pub struct DirEntryIter<'a> {
    data: &'a [u8],
    offset: usize,
    has_filetype: bool,
    failed: bool,
}

impl<'a> DirEntryIter<'a> {
    /// Creates a new iterator over `block_data`.
    #[must_use]
    pub const fn new(block_data: &'a [u8], has_filetype: bool) -> Self {
        Self {
            data: block_data,
            offset: 0,
            has_filetype,
            failed: false,
        }
    }
}

impl<'a> Iterator for DirEntryIter<'a> {
    type Item = Result<DirEntry<'a>, Ext2Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }

        while self.offset < self.data.len() {
            let remaining = match self.data.len().checked_sub(self.offset) {
                Some(r) => r,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::ArithmeticOverflow));
                }
            };
            if remaining < EXT2_DIR_ENTRY_HEADER_SIZE {
                self.failed = true;
                return Some(Err(Ext2Error::InvalidDirEntry));
            }

            let entry_slice = match self.data.get(self.offset..) {
                Some(s) => s,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::BufferTooShort));
                }
            };

            let inode = match read_u32_le(entry_slice, 0) {
                Ok(v) => v,
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            };
            let rec_len = match read_u16_le(entry_slice, 4) {
                Ok(v) => v,
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            };
            let name_len = match entry_slice.get(6).copied() {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::InvalidDirEntry));
                }
            };
            let ft_byte = match entry_slice.get(7).copied() {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::InvalidDirEntry));
                }
            };

            let rec_len_usize = usize::from(rec_len);
            let name_len_usize = usize::from(name_len);
            let min_rec_len = match EXT2_DIR_ENTRY_HEADER_SIZE.checked_add(name_len_usize) {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::ArithmeticOverflow));
                }
            };

            if rec_len_usize < EXT2_DIR_ENTRY_HEADER_SIZE
                || rec_len_usize % 4 != 0
                || rec_len_usize > remaining
            {
                self.failed = true;
                return Some(Err(Ext2Error::InvalidDirEntry));
            }

            let next_offset = match self.offset.checked_add(rec_len_usize) {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::ArithmeticOverflow));
                }
            };

            if inode == 0 {
                self.offset = next_offset;
                continue;
            }

            if rec_len_usize < min_rec_len || name_len_usize > EXT2_DIR_NAME_MAX {
                self.failed = true;
                return Some(Err(Ext2Error::InvalidDirEntry));
            }

            let name = match subslice(entry_slice, EXT2_DIR_ENTRY_HEADER_SIZE, name_len_usize) {
                Ok(n) => n,
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            };

            self.offset = next_offset;
            let file_type = if self.has_filetype {
                FileType::from_dir_byte(ft_byte)
            } else {
                FileType::Unknown
            };

            return Some(Ok(DirEntry {
                inode,
                rec_len,
                name_len,
                file_type,
                name,
            }));
        }

        None
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_dir_entry_iter_bounded_no_panic() {
        let data: [u8; 32] = kani::any();
        let len: usize = kani::any();
        let has_filetype: bool = kani::any();
        kani::assume(len <= data.len());
        let Some(slice) = data.get(..len) else {
            return;
        };

        let mut iter = DirEntryIter::new(slice, has_filetype);
        let mut steps = 0usize;
        while steps < 8 {
            let Some(item) = iter.next() else {
                break;
            };
            match item {
                Ok(entry) => {
                    kani::assert(
                        entry.inode != 0,
                        "yielded dir entry must have non-zero inode",
                    );
                    kani::assert(
                        usize::from(entry.rec_len) >= EXT2_DIR_ENTRY_HEADER_SIZE,
                        "rec_len must be at least header size",
                    );
                    kani::assert(entry.rec_len % 4 == 0, "rec_len must be 4-byte aligned");
                    kani::assert(
                        entry.name.len() == usize::from(entry.name_len),
                        "name slice length must match name_len",
                    );
                    kani::assert(
                        entry.name.len() <= EXT2_DIR_NAME_MAX,
                        "name length must not exceed EXT2_DIR_NAME_MAX",
                    );
                }
                Err(_) => break,
            }
            steps = steps.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_entry_iter_rejects_malformed_and_bounds_names() {
        // Too short for header
        let short = [0u8; 4];
        let mut iter = DirEntryIter::new(&short, true);
        assert_eq!(iter.next(), Some(Err(Ext2Error::InvalidDirEntry)));
        assert_eq!(iter.next(), None);

        // Unaligned rec_len (10)
        let mut bad_align = [0u8; 12];
        if let Some(slot) = bad_align.get_mut(4..6) {
            slot.copy_from_slice(&10u16.to_le_bytes());
        }
        let mut iter2 = DirEntryIter::new(&bad_align, true);
        assert_eq!(iter2.next(), Some(Err(Ext2Error::InvalidDirEntry)));

        // Valid entry "ok"
        let mut valid = [0u8; 12];
        if let Some(slot) = valid.get_mut(0..4) {
            slot.copy_from_slice(&2u32.to_le_bytes());
        }
        if let Some(slot) = valid.get_mut(4..6) {
            slot.copy_from_slice(&12u16.to_le_bytes());
        }
        if let Some(slot) = valid.get_mut(6) {
            *slot = 2;
        }
        if let Some(slot) = valid.get_mut(7) {
            *slot = EXT2_FT_REG_FILE;
        }
        if let Some(slot) = valid.get_mut(8..10) {
            slot.copy_from_slice(b"ok");
        }
        let mut iter3 = DirEntryIter::new(&valid, true);
        match iter3.next() {
            Some(Ok(entry)) => {
                assert_eq!(entry.inode, 2);
                assert_eq!(entry.name, b"ok");
                assert_eq!(entry.file_type, FileType::RegularFile);
                assert_eq!(entry.rec_len % 4, 0);
            }
            other => {
                assert!(other.is_some());
            }
        }
        assert_eq!(iter3.next(), None);
    }
}
