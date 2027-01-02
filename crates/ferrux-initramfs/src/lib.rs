// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Safe slice-based CPIO `newc` (`070701`) initramfs archive parser and validator.
//!
//! Parses SVR4 portable format without CRC (`070701`) archives matching Linux `init/initramfs.c`
//! layout rules without allocation, raw pointers, or `unsafe`:
//! - Strict bounds checks on the 110-byte ASCII hex header, filename, payload, and 4-byte padding.
//! - Mandatory `TRAILER!!!` termination with zero payload size.
//! - Path traversal rejection (empty paths, absolute paths, `..` components, interior NULs,
//!   missing NUL terminators, and invalid UTF-8).
//! - Metadata decoding for regular files, directories, symlinks, and special POSIX node types.
//! - Deterministic FNV-1a 64-bit archive digest via [`ferrux_types::DeterministicHasher`].
//! - `ferrux-vfs` adapter ([`vfs_adapter`]) for `FileStat` conversion, path lookup, and
//!   bounded `VfsState` population.

use core::str;

use ferrux_types::{DeterministicHasher, Errno, Gid, Uid};

pub mod vfs_adapter;
pub use vfs_adapter::PopulateReport;

/// ASCII magic prefix identifying the CPIO `newc` (SVR4 portable, no CRC) format.
pub const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";
/// Fixed byte length of a CPIO `newc` header (`6` magic bytes + `13 * 8` hex fields).
pub const CPIO_NEWC_HEADER_LEN: usize = 110;
/// Sentinel entry name terminating a CPIO archive.
pub const CPIO_TRAILER_NAME: &str = "TRAILER!!!";

/// POSIX file-type bitmask in `c_mode`.
pub const S_IFMT: u32 = 0o170_000;
/// POSIX permission/mode bitmask in `c_mode` (including setuid/setgid/sticky bits).
pub const S_PERM_MASK: u32 = 0o007_777;
/// Named pipe (FIFO).
pub const S_IFIFO: u32 = 0o010_000;
/// Character special device.
pub const S_IFCHR: u32 = 0o020_000;
/// Directory.
pub const S_IFDIR: u32 = 0o040_000;
/// Block special device.
pub const S_IFBLK: u32 = 0o060_000;
/// Regular file.
pub const S_IFREG: u32 = 0o100_000;
/// Symbolic link.
pub const S_IFLNK: u32 = 0o120_000;
/// Socket.
pub const S_IFSOCK: u32 = 0o140_000;

/// Domain-separation tag mixed into deterministic archive digests.
const DIGEST_DOMAIN_TAG: &[u8] = b"ferrux-initramfs:cpio-newc:v1";

/// Errors returned while parsing or validating a CPIO `newc` archive.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum InitramfsError {
    /// Fewer than 110 bytes remained when reading an entry header.
    TruncatedHeader,
    /// Header magic did not match `b"070701"`.
    BadMagic,
    /// One of the 8-character ASCII hexadecimal header fields contained non-hex bytes.
    InvalidHex,
    /// `c_namesize` was zero (cannot contain a trailing NUL byte).
    InvalidNameSize,
    /// The filename field was not terminated by a NUL byte at `namesize - 1`.
    MissingNulTerminator,
    /// The filename contained an interior NUL byte before `namesize - 1`.
    InteriorNul,
    /// The filename or symlink target was not valid UTF-8.
    InvalidUtf8,
    /// The filename was empty (i.e. `namesize == 1`, `b"\0"`).
    EmptyPath,
    /// The filename started with `/`.
    AbsolutePath,
    /// The filename contained a `..` traversal component.
    PathTraversal,
    /// The archive ended before the filename or file payload bytes completed.
    TruncatedEntry,
    /// The archive ended before the required 4-byte alignment padding bytes completed.
    TruncatedPadding,
    /// Computing an entry offset or aligned length overflowed `usize`.
    LengthOverflow,
    /// `c_mode & S_IFMT` did not correspond to a known POSIX file type.
    UnknownFileType,
    /// A directory entry had a non-zero `c_filesize`.
    NonEmptyDirectory,
    /// The `TRAILER!!!` entry had a non-zero payload size or non-standard structure.
    InvalidTrailer,
    /// End of input was reached without encountering a `TRAILER!!!` entry.
    MissingTrailer,
}

impl InitramfsError {
    /// Maps an [`InitramfsError`] to a deterministic Linux [`Errno`].
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::TruncatedHeader
            | Self::BadMagic
            | Self::InvalidHex
            | Self::InvalidNameSize
            | Self::MissingNulTerminator
            | Self::InteriorNul
            | Self::InvalidUtf8
            | Self::EmptyPath
            | Self::AbsolutePath
            | Self::PathTraversal
            | Self::TruncatedEntry
            | Self::TruncatedPadding
            | Self::UnknownFileType
            | Self::NonEmptyDirectory
            | Self::InvalidTrailer
            | Self::MissingTrailer => Errno::Einval,
            Self::LengthOverflow => Errno::Eoverflow,
        }
    }
}

/// Decoded POSIX entry type from `CpioHeader::mode`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EntryKind {
    File = 1,
    Directory = 2,
    Symlink = 3,
    CharDevice = 4,
    BlockDevice = 5,
    Fifo = 6,
    Socket = 7,
}

impl EntryKind {
    /// Extracts the entry kind from a raw POSIX `st_mode` value.
    pub const fn from_mode(mode: u32) -> Result<Self, InitramfsError> {
        match mode & S_IFMT {
            S_IFREG => Ok(Self::File),
            S_IFDIR => Ok(Self::Directory),
            S_IFLNK => Ok(Self::Symlink),
            S_IFCHR => Ok(Self::CharDevice),
            S_IFBLK => Ok(Self::BlockDevice),
            S_IFIFO => Ok(Self::Fifo),
            S_IFSOCK => Ok(Self::Socket),
            _ => Err(InitramfsError::UnknownFileType),
        }
    }
}

/// Parsed 110-byte CPIO `newc` (`070701`) entry header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct CpioHeader {
    pub ino: u32,
    pub mode: u32,
    pub uid: Uid,
    pub gid: Gid,
    pub nlink: u32,
    pub mtime: u32,
    pub filesize: u32,
    pub devmajor: u32,
    pub devminor: u32,
    pub rdevmajor: u32,
    pub rdevminor: u32,
    pub namesize: u32,
    pub check: u32,
}

impl CpioHeader {
    /// Decodes a single 110-byte `newc` header from the start of `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InitramfsError> {
        let hdr = bytes
            .get(..CPIO_NEWC_HEADER_LEN)
            .ok_or(InitramfsError::TruncatedHeader)?;
        let magic = hdr.get(..6).ok_or(InitramfsError::TruncatedHeader)?;
        if magic != CPIO_NEWC_MAGIC {
            return Err(InitramfsError::BadMagic);
        }

        let ino = parse_hex_u32(hdr.get(6..14).ok_or(InitramfsError::TruncatedHeader)?)?;
        let mode = parse_hex_u32(hdr.get(14..22).ok_or(InitramfsError::TruncatedHeader)?)?;
        let uid = Uid(parse_hex_u32(
            hdr.get(22..30).ok_or(InitramfsError::TruncatedHeader)?,
        )?);
        let gid = Gid(parse_hex_u32(
            hdr.get(30..38).ok_or(InitramfsError::TruncatedHeader)?,
        )?);
        let nlink = parse_hex_u32(hdr.get(38..46).ok_or(InitramfsError::TruncatedHeader)?)?;
        let mtime = parse_hex_u32(hdr.get(46..54).ok_or(InitramfsError::TruncatedHeader)?)?;
        let filesize = parse_hex_u32(hdr.get(54..62).ok_or(InitramfsError::TruncatedHeader)?)?;
        let devmajor = parse_hex_u32(hdr.get(62..70).ok_or(InitramfsError::TruncatedHeader)?)?;
        let devminor = parse_hex_u32(hdr.get(70..78).ok_or(InitramfsError::TruncatedHeader)?)?;
        let rdevmajor = parse_hex_u32(hdr.get(78..86).ok_or(InitramfsError::TruncatedHeader)?)?;
        let rdevminor = parse_hex_u32(hdr.get(86..94).ok_or(InitramfsError::TruncatedHeader)?)?;
        let namesize = parse_hex_u32(hdr.get(94..102).ok_or(InitramfsError::TruncatedHeader)?)?;
        let check = parse_hex_u32(hdr.get(102..110).ok_or(InitramfsError::TruncatedHeader)?)?;

        Ok(Self {
            ino,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            filesize,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            namesize,
            check,
        })
    }

    /// Returns the decoded POSIX entry kind.
    pub const fn kind(&self) -> Result<EntryKind, InitramfsError> {
        EntryKind::from_mode(self.mode)
    }

    /// Returns permission and special mode bits (`mode & 0o7777`).
    #[must_use]
    pub const fn permissions(&self) -> u32 {
        self.mode & S_PERM_MASK
    }
}

/// A single validated archive entry borrowing its name and payload directly from the input slice.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CpioEntry<'a> {
    pub header: CpioHeader,
    pub name: &'a str,
    pub kind: EntryKind,
    pub data: &'a [u8],
}

impl<'a> CpioEntry<'a> {
    /// Returns permission and special mode bits (`header.mode & 0o7777`).
    #[must_use]
    pub const fn permissions(&self) -> u32 {
        self.header.permissions()
    }

    /// Returns `true` if this entry is a regular file.
    #[must_use]
    pub const fn is_file(&self) -> bool {
        matches!(self.kind, EntryKind::File)
    }

    /// Returns `true` if this entry is a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        matches!(self.kind, EntryKind::Directory)
    }

    /// Returns `true` if this entry is a symbolic link.
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        matches!(self.kind, EntryKind::Symlink)
    }

    /// Returns the UTF-8 symlink target for [`EntryKind::Symlink`] entries, or `Ok(None)`
    /// for non-symlink entries.
    pub fn symlink_target(&self) -> Result<Option<&'a str>, InitramfsError> {
        if !self.is_symlink() {
            return Ok(None);
        }
        let target = str::from_utf8(self.data).map_err(|_| InitramfsError::InvalidUtf8)?;
        if target.as_bytes().contains(&0) {
            return Err(InitramfsError::InteriorNul);
        }
        Ok(Some(target))
    }
}

/// Summary statistics for a validated CPIO `newc` archive.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct ArchiveSummary {
    pub entry_count: usize,
    pub file_count: usize,
    pub dir_count: usize,
    pub symlink_count: usize,
    pub special_count: usize,
    pub total_payload_bytes: u64,
    pub consumed_bytes: usize,
    pub digest: u64,
}

/// Validated CPIO `newc` (`070701`) archive with precomputed deterministic digest.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CpioArchive<'a> {
    bytes: &'a [u8],
    entry_count: usize,
    consumed_bytes: usize,
    digest: u64,
}

impl<'a> CpioArchive<'a> {
    /// Parses and fully validates a CPIO `newc` archive slice.
    ///
    /// Stops at the mandatory `TRAILER!!!` sentinel entry (recording its aligned end offset in
    /// [`Self::consumed_bytes`]). Any trailing padding bytes after the trailer are ignored.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, InitramfsError> {
        let mut cursor = 0usize;
        let mut entry_count = 0usize;
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(DIGEST_DOMAIN_TAG);

        loop {
            let (step, next_cursor) = parse_next_step(bytes, cursor)?;
            cursor = next_cursor;

            match step {
                ParsedStep::Trailer => {
                    let count_u64 =
                        u64::try_from(entry_count).map_err(|_| InitramfsError::LengthOverflow)?;
                    hasher.write_u64(count_u64);
                    return Ok(Self {
                        bytes,
                        entry_count,
                        consumed_bytes: cursor,
                        digest: hasher.finish(),
                    });
                }
                ParsedStep::Entry(entry) => {
                    hash_entry(&mut hasher, &entry)?;
                    entry_count = entry_count
                        .checked_add(1)
                        .ok_or(InitramfsError::LengthOverflow)?;
                }
            }
        }
    }

    /// Returns the deterministic FNV-1a 64-bit digest over all validated entries and metadata.
    #[must_use]
    pub const fn digest(&self) -> u64 {
        self.digest
    }

    /// Returns the number of entries preceding `TRAILER!!!`.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Returns the number of bytes consumed through the end of the aligned `TRAILER!!!` entry.
    #[must_use]
    pub const fn consumed_bytes(&self) -> usize {
        self.consumed_bytes
    }

    /// Returns the underlying archive slice passed to [`Self::parse`].
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns a zero-allocation iterator over validated entries (excluding `TRAILER!!!`).
    #[must_use]
    pub const fn entries(&self) -> CpioEntries<'a> {
        CpioEntries {
            bytes: self.bytes,
            cursor: 0,
            done: false,
        }
    }

    /// Finds the first entry matching `path` in archive order.
    #[must_use]
    pub fn find(&self, path: &str) -> Option<CpioEntry<'a>> {
        self.entries().find(|entry| entry.name == path)
    }

    /// Computes summary counts and total payload bytes across all validated entries.
    #[must_use]
    pub fn summary(&self) -> ArchiveSummary {
        let mut summary = ArchiveSummary {
            entry_count: self.entry_count,
            consumed_bytes: self.consumed_bytes,
            digest: self.digest,
            ..ArchiveSummary::default()
        };

        for entry in self.entries() {
            match entry.kind {
                EntryKind::File => {
                    summary.file_count = summary.file_count.saturating_add(1);
                }
                EntryKind::Directory => {
                    summary.dir_count = summary.dir_count.saturating_add(1);
                }
                EntryKind::Symlink => {
                    summary.symlink_count = summary.symlink_count.saturating_add(1);
                }
                EntryKind::CharDevice
                | EntryKind::BlockDevice
                | EntryKind::Fifo
                | EntryKind::Socket => {
                    summary.special_count = summary.special_count.saturating_add(1);
                }
            }
            if let Ok(len) = u64::try_from(entry.data.len()) {
                summary.total_payload_bytes = summary.total_payload_bytes.saturating_add(len);
            }
        }

        summary
    }
}

/// Zero-allocation iterator over entries in a validated [`CpioArchive`].
#[derive(Debug, Clone)]
pub struct CpioEntries<'a> {
    bytes: &'a [u8],
    cursor: usize,
    done: bool,
}

impl<'a> Iterator for CpioEntries<'a> {
    type Item = CpioEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let Ok((step, next_cursor)) = parse_next_step(self.bytes, self.cursor) else {
            self.done = true;
            return None;
        };
        self.cursor = next_cursor;
        match step {
            ParsedStep::Trailer => {
                self.done = true;
                None
            }
            ParsedStep::Entry(entry) => Some(entry),
        }
    }
}

/// Validates a relative archive path, rejecting empty paths, leading `/`, interior NULs,
/// and `..` traversal components.
pub fn validate_path(path: &str) -> Result<&str, InitramfsError> {
    if path.is_empty() {
        return Err(InitramfsError::EmptyPath);
    }
    if path.as_bytes().contains(&0) {
        return Err(InitramfsError::InteriorNul);
    }
    if path.starts_with('/') {
        return Err(InitramfsError::AbsolutePath);
    }
    for component in path.split('/') {
        if component == ".." {
            return Err(InitramfsError::PathTraversal);
        }
    }
    Ok(path)
}

enum ParsedStep<'a> {
    Entry(CpioEntry<'a>),
    Trailer,
}

fn parse_next_step(bytes: &[u8], cursor: usize) -> Result<(ParsedStep<'_>, usize), InitramfsError> {
    let remaining = bytes.get(cursor..).ok_or(InitramfsError::MissingTrailer)?;
    if remaining.is_empty() {
        return Err(InitramfsError::MissingTrailer);
    }

    let header = CpioHeader::parse(remaining)?;
    let namesize = usize::try_from(header.namesize).map_err(|_| InitramfsError::LengthOverflow)?;
    if namesize == 0 {
        return Err(InitramfsError::InvalidNameSize);
    }

    let name_start = CPIO_NEWC_HEADER_LEN;
    let name_end = name_start
        .checked_add(namesize)
        .ok_or(InitramfsError::LengthOverflow)?;
    let raw_name = remaining
        .get(name_start..name_end)
        .ok_or(InitramfsError::TruncatedEntry)?;

    let last_byte = raw_name
        .last()
        .copied()
        .ok_or(InitramfsError::InvalidNameSize)?;
    if last_byte != 0 {
        return Err(InitramfsError::MissingNulTerminator);
    }
    let name_no_nul_len = namesize
        .checked_sub(1)
        .ok_or(InitramfsError::InvalidNameSize)?;
    let name_bytes = raw_name
        .get(..name_no_nul_len)
        .ok_or(InitramfsError::TruncatedEntry)?;
    if name_bytes.contains(&0) {
        return Err(InitramfsError::InteriorNul);
    }
    let name = str::from_utf8(name_bytes).map_err(|_| InitramfsError::InvalidUtf8)?;

    let name_pad = align4_pad(name_end)?;
    let data_start = name_end
        .checked_add(name_pad)
        .ok_or(InitramfsError::LengthOverflow)?;
    if remaining.len() < data_start {
        return Err(InitramfsError::TruncatedPadding);
    }

    let filesize = usize::try_from(header.filesize).map_err(|_| InitramfsError::LengthOverflow)?;
    let data_end = data_start
        .checked_add(filesize)
        .ok_or(InitramfsError::LengthOverflow)?;
    let data = remaining
        .get(data_start..data_end)
        .ok_or(InitramfsError::TruncatedEntry)?;

    let data_pad = align4_pad(data_end)?;
    let entry_total = data_end
        .checked_add(data_pad)
        .ok_or(InitramfsError::LengthOverflow)?;
    if remaining.len() < entry_total {
        return Err(InitramfsError::TruncatedPadding);
    }

    let next_cursor = cursor
        .checked_add(entry_total)
        .ok_or(InitramfsError::LengthOverflow)?;

    if name == CPIO_TRAILER_NAME {
        if header.filesize != 0 {
            return Err(InitramfsError::InvalidTrailer);
        }
        return Ok((ParsedStep::Trailer, next_cursor));
    }

    validate_path(name)?;
    let kind = header.kind()?;
    if matches!(kind, EntryKind::Directory) && header.filesize != 0 {
        return Err(InitramfsError::NonEmptyDirectory);
    }

    Ok((
        ParsedStep::Entry(CpioEntry {
            header,
            name,
            kind,
            data,
        }),
        next_cursor,
    ))
}

fn align4_pad(offset: usize) -> Result<usize, InitramfsError> {
    let rem = offset & 3;
    if rem == 0 {
        Ok(0)
    } else {
        4usize
            .checked_sub(rem)
            .ok_or(InitramfsError::LengthOverflow)
    }
}

fn parse_hex_u32(bytes: &[u8]) -> Result<u32, InitramfsError> {
    if bytes.len() != 8 {
        return Err(InitramfsError::InvalidHex);
    }
    let mut acc = 0u32;
    for &b in bytes {
        let nibble = match b {
            b'0'..=b'9' => u32::from(b.checked_sub(b'0').ok_or(InitramfsError::InvalidHex)?),
            b'a'..=b'f' => {
                let delta = b.checked_sub(b'a').ok_or(InitramfsError::InvalidHex)?;
                u32::from(delta)
                    .checked_add(10)
                    .ok_or(InitramfsError::InvalidHex)?
            }
            b'A'..=b'F' => {
                let delta = b.checked_sub(b'A').ok_or(InitramfsError::InvalidHex)?;
                u32::from(delta)
                    .checked_add(10)
                    .ok_or(InitramfsError::InvalidHex)?
            }
            _ => return Err(InitramfsError::InvalidHex),
        };
        let shifted = acc.checked_shl(4).ok_or(InitramfsError::LengthOverflow)?;
        acc = shifted | nibble;
    }
    Ok(acc)
}

fn hash_entry(
    hasher: &mut DeterministicHasher,
    entry: &CpioEntry<'_>,
) -> Result<(), InitramfsError> {
    let name_len = u64::try_from(entry.name.len()).map_err(|_| InitramfsError::LengthOverflow)?;
    let data_len = u64::try_from(entry.data.len()).map_err(|_| InitramfsError::LengthOverflow)?;

    hasher.write_bytes(&[entry.kind as u8]);
    hasher.write_u64(name_len);
    hasher.write_bytes(entry.name.as_bytes());
    hasher.write_u32(entry.header.ino);
    hasher.write_u32(entry.header.mode);
    hasher.write_u32(entry.header.uid.0);
    hasher.write_u32(entry.header.gid.0);
    hasher.write_u32(entry.header.nlink);
    hasher.write_u32(entry.header.mtime);
    hasher.write_u32(entry.header.devmajor);
    hasher.write_u32(entry.header.devminor);
    hasher.write_u32(entry.header.rdevmajor);
    hasher.write_u32(entry.header.rdevminor);
    hasher.write_u64(data_len);
    hasher.write_bytes(entry.data);
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_cpio_header_parse_bounded_panic_free() {
        let buf: [u8; CPIO_NEWC_HEADER_LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= CPIO_NEWC_HEADER_LEN);
        let Some(slice) = buf.get(..len) else {
            return;
        };

        let res = CpioHeader::parse(slice);
        if len < CPIO_NEWC_HEADER_LEN {
            kani::assert(
                res == Err(InitramfsError::TruncatedHeader),
                "short slice must return TruncatedHeader",
            );
            return;
        }
        match res {
            Ok(hdr) => {
                kani::assert(
                    slice.get(..6) == Some(CPIO_NEWC_MAGIC.as_slice()),
                    "parsed header must have newc magic",
                );
                kani::assert(
                    hdr.permissions() <= S_PERM_MASK,
                    "permissions must be masked to S_PERM_MASK",
                );
                let _ = hdr.kind();
            }
            Err(err) => {
                kani::assert(
                    matches!(err, InitramfsError::BadMagic | InitramfsError::InvalidHex),
                    "full-length header parse error must be BadMagic or InvalidHex",
                );
            }
        }
    }

    #[kani::proof]
    fn proof_validate_path_rejects_traversal_and_absolute() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let Some(slice) = buf.get(..len) else {
            return;
        };
        let Ok(path) = str::from_utf8(slice) else {
            return;
        };

        if let Ok(validated) = validate_path(path) {
            kani::assert(validated == path, "validated path must equal input");
            kani::assert(!validated.is_empty(), "validated path must be non-empty");
            kani::assert(
                !validated.starts_with('/'),
                "validated path must not be absolute",
            );
            kani::assert(
                !validated.as_bytes().contains(&0),
                "validated path must not contain interior NUL",
            );
            for comp in validated.split('/') {
                kani::assert(comp != "..", "validated path must not contain '..'");
            }
        }
    }

    #[kani::proof]
    fn proof_align4_pad_and_parse_hex_u32_invariants() {
        let offset: usize = kani::any();
        kani::assume(offset <= usize::MAX.saturating_sub(4));
        if let Ok(pad) = align4_pad(offset) {
            kani::assert(pad < 4, "4-byte alignment pad must be < 4");
            kani::assert(
                (offset.wrapping_add(pad)) & 3 == 0,
                "offset + pad must be 4-byte aligned",
            );
        } else {
            kani::assert(false, "align4_pad must succeed");
        }

        let hex_bytes: [u8; 8] = kani::any();
        match parse_hex_u32(&hex_bytes) {
            Ok(_) => {
                for &b in &hex_bytes {
                    kani::assert(b.is_ascii_hexdigit(), "accepted byte must be ASCII hex");
                }
            }
            Err(err) => {
                kani::assert(
                    err == InitramfsError::InvalidHex,
                    "invalid hex bytes must return InvalidHex",
                );
            }
        }
    }
}

#[cfg(test)]
mod kani_invariant_tests {
    use super::*;

    fn encode_hex_u32(val: u32) -> [u8; 8] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [b'0'; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            let shift = 28u32.saturating_sub((i as u32).saturating_mul(4));
            let nibble = ((val >> shift) & 0x0f) as usize;
            if let Some(&ch) = HEX.get(nibble) {
                *slot = ch;
            }
        }
        out
    }

    #[test]
    fn cpio_header_parse_truncated_and_bad_magic() {
        let mut buf = [b'0'; CPIO_NEWC_HEADER_LEN];
        for len in 0..CPIO_NEWC_HEADER_LEN {
            if let Some(slice) = buf.get(..len) {
                assert_eq!(
                    CpioHeader::parse(slice),
                    Err(InitramfsError::TruncatedHeader)
                );
            }
        }
        assert_eq!(CpioHeader::parse(&buf), Err(InitramfsError::BadMagic));

        if let Some(magic_slot) = buf.get_mut(..6) {
            magic_slot.copy_from_slice(CPIO_NEWC_MAGIC);
        }
        if let Some(mode_slot) = buf.get_mut(14..22) {
            mode_slot.copy_from_slice(&encode_hex_u32(S_IFREG | 0o644));
        }
        let Ok(hdr) = CpioHeader::parse(&buf) else {
            return;
        };
        assert_eq!(hdr.permissions(), 0o644);
        assert_eq!(hdr.kind(), Ok(EntryKind::File));
    }

    #[test]
    fn validate_path_invariants() {
        assert_eq!(validate_path(""), Err(InitramfsError::EmptyPath));
        assert_eq!(
            validate_path("/etc/passwd"),
            Err(InitramfsError::AbsolutePath)
        );
        assert_eq!(validate_path("a\0b"), Err(InitramfsError::InteriorNul));
        assert_eq!(validate_path(".."), Err(InitramfsError::PathTraversal));
        assert_eq!(
            validate_path("foo/../bar"),
            Err(InitramfsError::PathTraversal)
        );
        assert_eq!(validate_path("bin/init"), Ok("bin/init"));
        assert_eq!(validate_path("a..b/c"), Ok("a..b/c"));
    }

    #[test]
    fn align4_pad_and_parse_hex_u32_invariants() {
        for off in 0..32usize {
            let Ok(pad) = align4_pad(off) else {
                continue;
            };
            assert!(pad < 4);
            assert_eq!(off.wrapping_add(pad) & 3, 0);
        }
        let encoded = encode_hex_u32(0xdead_beef);
        assert_eq!(parse_hex_u32(&encoded), Ok(0xdead_beef));
        assert_eq!(parse_hex_u32(b"0000000g"), Err(InitramfsError::InvalidHex));
        assert_eq!(parse_hex_u32(b"0000"), Err(InitramfsError::InvalidHex));
    }
}
