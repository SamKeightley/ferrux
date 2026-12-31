//! Deterministic, zero-allocation POSIX `ustar` (IEEE Std 1003.1) tar archive
//! header parser, validator, and zero-copy slice iterator.
//!
//! Supports 512-byte header parsing, octal field decoding, unsigned/signed
//! header checksum verification, `ustar\0` / `00` magic and version checks,
//! typeflag decoding, `prefix`/`name` path joining, 512-byte block alignment,
//! and zero-copy archive iteration.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard tar/ustar block size in bytes.
pub const USTAR_BLOCK_SIZE: usize = 512;
/// Standard POSIX ustar magic field (bytes `257..263`).
pub const USTAR_MAGIC: [u8; 6] = *b"ustar\0";
/// Standard POSIX ustar version field (bytes `263..265`).
pub const USTAR_VERSION: [u8; 2] = *b"00";

const CHKSUM_START: usize = 148;
const CHKSUM_END: usize = 156;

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

/// POSIX ustar entry type flag (byte `156`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UstarTypeFlag {
    /// Regular file (`'0'` or `'\0'`).
    Regular,
    /// Hard link (`'1'`).
    HardLink,
    /// Symbolic link (`'2'`).
    Symlink,
    /// Character special device (`'3'`).
    CharDev,
    /// Block special device (`'4'`).
    BlockDev,
    /// Directory (`'5'`).
    Directory,
    /// FIFO special file (`'6'`).
    Fifo,
    /// Contiguous file (`'7'`).
    Contiguous,
    /// Any other / vendor-specific type flag byte.
    Other(u8),
}

impl UstarTypeFlag {
    /// Decodes the raw byte at offset `156` into a [`UstarTypeFlag`].
    #[must_use]
    pub const fn from_byte(raw: u8) -> Self {
        match raw {
            b'0' | 0 => Self::Regular,
            b'1' => Self::HardLink,
            b'2' => Self::Symlink,
            b'3' => Self::CharDev,
            b'4' => Self::BlockDev,
            b'5' => Self::Directory,
            b'6' => Self::Fifo,
            b'7' => Self::Contiguous,
            other => Self::Other(other),
        }
    }

    /// Returns the canonical wire byte for this type flag.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Regular => b'0',
            Self::HardLink => b'1',
            Self::Symlink => b'2',
            Self::CharDev => b'3',
            Self::BlockDev => b'4',
            Self::Directory => b'5',
            Self::Fifo => b'6',
            Self::Contiguous => b'7',
            Self::Other(b) => b,
        }
    }
}

/// Rounds `size` up to the next multiple of [`USTAR_BLOCK_SIZE`] (512 bytes).
///
/// Returns `Errno::Einval` on arithmetic overflow.
pub fn align_up_block(size: u64) -> Result<u64, Errno> {
    let blk = USTAR_BLOCK_SIZE as u64;
    let rem = size.checked_rem(blk).ok_or(Errno::Einval)?;
    if rem == 0 {
        return Ok(size);
    }
    let add = blk.checked_sub(rem).ok_or(Errno::Einval)?;
    size.checked_add(add).ok_or(Errno::Einval)
}

/// Trims a NUL-terminated fixed-width ustar string field at the first `\0`.
#[must_use]
pub fn trim_nul(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field.get(..end).unwrap_or(&[])
}

/// Decodes an ASCII octal ustar header field.
///
/// Leading spaces are skipped. Decoding stops at the first NUL (`0x00`) or
/// trailing space (`0x20`). An all-NUL or all-space field evaluates to `0`.
pub fn decode_octal(field: &[u8]) -> Result<u64, Errno> {
    let mut started = false;
    let mut val = 0u64;
    for &b in field {
        if b == 0 {
            break;
        }
        if b == b' ' {
            if started {
                break;
            }
            continue;
        }
        if !(b'0'..=b'7').contains(&b) {
            return Err(Errno::Einval);
        }
        started = true;
        let digit = u64::from(b.checked_sub(b'0').ok_or(Errno::Einval)?);
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    Ok(val)
}

/// Computes both `(unsigned_sum, signed_sum)` checksums for a 512-byte ustar
/// header, treating the checksum field (`148..156`) as ASCII spaces (`0x20`).
#[must_use]
pub fn compute_checksums(block: &[u8; USTAR_BLOCK_SIZE]) -> (u64, i64) {
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &b) in block.iter().enumerate() {
        let effective = if (CHKSUM_START..CHKSUM_END).contains(&idx) {
            b' '
        } else {
            b
        };
        unsigned_sum = unsigned_sum.wrapping_add(u64::from(effective));
        let as_signed = i64::from(i8::from_ne_bytes([effective]));
        signed_sum = signed_sum.wrapping_add(as_signed);
    }
    (unsigned_sum, signed_sum)
}

/// Returns `true` if `block` is at least 512 bytes long and its first 512 bytes
/// are all zero.
#[must_use]
pub fn is_zero_block(block: &[u8]) -> bool {
    let Some(first) = block.get(..USTAR_BLOCK_SIZE) else {
        return false;
    };
    first.iter().all(|&b| b == 0)
}

/// Parsed, zero-copy POSIX ustar header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UstarHeader<'a> {
    /// Entry name slice (bytes `0..100`, trimmed at first NUL).
    pub name: &'a [u8],
    /// File mode bits (octal).
    pub mode: u64,
    /// Owner user ID (octal).
    pub uid: u64,
    /// Owner group ID (octal).
    pub gid: u64,
    /// Payload size in bytes (octal).
    pub size: u64,
    /// Modification time in Unix seconds (octal).
    pub mtime: u64,
    /// Parsed header checksum value (octal).
    pub checksum: u64,
    /// Entry type flag.
    pub typeflag: UstarTypeFlag,
    /// Link target name (bytes `157..257`, trimmed at first NUL).
    pub linkname: &'a [u8],
    /// Owner user name (bytes `265..297`, trimmed at first NUL).
    pub uname: &'a [u8],
    /// Owner group name (bytes `297..329`, trimmed at first NUL).
    pub gname: &'a [u8],
    /// Device major number (octal; `0` if blank).
    pub devmajor: u64,
    /// Device minor number (octal; `0` if blank).
    pub devminor: u64,
    /// Path prefix (bytes `345..500`, trimmed at first NUL).
    pub prefix: &'a [u8],
}

impl<'a> UstarHeader<'a> {
    /// Parses and validates a 512-byte POSIX ustar header from `block`.
    ///
    /// Enforces length `>= 512`, magic `ustar\0`, version `00`, matching
    /// unsigned or signed checksum, and valid octal numeric fields.
    pub fn parse(block: &'a [u8]) -> Result<Self, Errno> {
        let raw_slice = block.get(..USTAR_BLOCK_SIZE).ok_or(Errno::Einval)?;
        let raw: &[u8; USTAR_BLOCK_SIZE] = raw_slice.try_into().map_err(|_| Errno::Einval)?;

        let magic = raw.get(257..263).ok_or(Errno::Einval)?;
        let version = raw.get(263..265).ok_or(Errno::Einval)?;
        if magic != USTAR_MAGIC || version != USTAR_VERSION {
            return Err(Errno::Einval);
        }

        let checksum = decode_octal(raw.get(CHKSUM_START..CHKSUM_END).ok_or(Errno::Einval)?)?;
        let (usum, ssum) = compute_checksums(raw);
        let checksum_signed = i64::try_from(checksum).ok();
        let checksum_ok = checksum == usum || checksum_signed == Some(ssum);
        if !checksum_ok {
            return Err(Errno::Einval);
        }

        let name = trim_nul(raw.get(0..100).ok_or(Errno::Einval)?);
        let mode = decode_octal(raw.get(100..108).ok_or(Errno::Einval)?)?;
        let uid = decode_octal(raw.get(108..116).ok_or(Errno::Einval)?)?;
        let gid = decode_octal(raw.get(116..124).ok_or(Errno::Einval)?)?;
        let size = decode_octal(raw.get(124..136).ok_or(Errno::Einval)?)?;
        let mtime = decode_octal(raw.get(136..148).ok_or(Errno::Einval)?)?;
        let typeflag = UstarTypeFlag::from_byte(*raw.get(156).ok_or(Errno::Einval)?);
        let linkname = trim_nul(raw.get(157..257).ok_or(Errno::Einval)?);
        let uname = trim_nul(raw.get(265..297).ok_or(Errno::Einval)?);
        let gname = trim_nul(raw.get(297..329).ok_or(Errno::Einval)?);
        let devmajor = decode_octal(raw.get(329..337).ok_or(Errno::Einval)?)?;
        let devminor = decode_octal(raw.get(337..345).ok_or(Errno::Einval)?)?;
        let prefix = trim_nul(raw.get(345..500).ok_or(Errno::Einval)?);

        Ok(Self {
            name,
            mode,
            uid,
            gid,
            size,
            mtime,
            checksum,
            typeflag,
            linkname,
            uname,
            gname,
            devmajor,
            devminor,
            prefix,
        })
    }

    /// Joins `prefix` and `name` with `'/'` (when `prefix` is non-empty) into
    /// `out`, returning the number of bytes written.
    pub fn join_path(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.prefix.is_empty() {
            let dst = out.get_mut(..self.name.len()).ok_or(Errno::Einval)?;
            dst.copy_from_slice(self.name);
            return Ok(self.name.len());
        }
        let total = self
            .prefix
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(self.name.len()))
            .ok_or(Errno::Einval)?;
        if out.len() < total {
            return Err(Errno::Einval);
        }
        let p_end = self.prefix.len();
        out.get_mut(..p_end)
            .ok_or(Errno::Einval)?
            .copy_from_slice(self.prefix);
        let sep = out.get_mut(p_end).ok_or(Errno::Einval)?;
        *sep = b'/';
        let n_start = p_end.checked_add(1).ok_or(Errno::Einval)?;
        out.get_mut(n_start..total)
            .ok_or(Errno::Einval)?
            .copy_from_slice(self.name);
        Ok(total)
    }

    /// Returns the payload size rounded up to a 512-byte block boundary.
    pub fn padded_size(&self) -> Result<u64, Errno> {
        align_up_block(self.size)
    }

    /// Deterministic 64-bit FNV-1a hash of the parsed header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, self.prefix);
        h = fnv1a_update(h, &[0]);
        h = fnv1a_update(h, self.name);
        h = fnv1a_update(h, &self.mode.to_le_bytes());
        h = fnv1a_update(h, &self.uid.to_le_bytes());
        h = fnv1a_update(h, &self.gid.to_le_bytes());
        h = fnv1a_update(h, &self.size.to_le_bytes());
        h = fnv1a_update(h, &self.mtime.to_le_bytes());
        fnv1a_update(h, &[self.typeflag.to_byte()])
    }
}

/// A parsed archive entry borrowing directly from the backing slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UstarEntry<'a> {
    /// Parsed 512-byte ustar header.
    pub header: UstarHeader<'a>,
    /// Entry payload bytes (`header.size` long).
    pub data: &'a [u8],
}

/// Zero-copy iterator over entries in a POSIX ustar archive slice.
#[derive(Clone, Copy, Debug)]
pub struct UstarIter<'a> {
    remaining: &'a [u8],
    done: bool,
}

impl<'a> UstarIter<'a> {
    /// Creates an iterator starting at the beginning of `archive`.
    #[must_use]
    pub const fn new(archive: &'a [u8]) -> Self {
        Self {
            remaining: archive,
            done: false,
        }
    }
}

impl<'a> Iterator for UstarIter<'a> {
    type Item = Result<UstarEntry<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.remaining.is_empty() {
            return None;
        }
        if is_zero_block(self.remaining) {
            self.done = true;
            return None;
        }
        let header = match UstarHeader::parse(self.remaining) {
            Ok(h) => h,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let after_hdr = match self.remaining.get(USTAR_BLOCK_SIZE..) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let data_len = match usize::try_from(header.size) {
            Ok(n) => n,
            Err(_) => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let padded_u64 = match header.padded_size() {
            Ok(n) => n,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let padded_len = match usize::try_from(padded_u64) {
            Ok(n) => n,
            Err(_) => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let data = match after_hdr.get(..data_len) {
            Some(d) => d,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let next_rem = match after_hdr.get(padded_len..) {
            Some(r) => r,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        self.remaining = next_rem;
        Some(Ok(UstarEntry { header, data }))
    }
}