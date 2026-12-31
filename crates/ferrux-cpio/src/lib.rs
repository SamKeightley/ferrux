//! Deterministic, zero-allocation Linux initramfs `cpio` (`newc` / `crc`) header codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Byte length of an ASCII-hex `cpio` `newc` / `crc` header.
pub const CPIO_NEWC_HDR_LEN: usize = 110;
/// Magic string for SVR4 portable format without CRC.
pub const CPIO_MAGIC_NEWC: &[u8; 6] = b"070701";
/// Magic string for SVR4 portable format with CRC.
pub const CPIO_MAGIC_CRC: &[u8; 6] = b"070702";
/// Canonical end-of-archive trailer entry name.
pub const CPIO_TRAILER_NAME: &str = "TRAILER!!!";

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv1a_byte(mut hash: u64, byte: u8) -> u64 {
    hash ^= byte as u64;
    hash.wrapping_mul(FNV_PRIME)
}

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash = fnv1a_byte(hash, b);
    }
    hash
}

/// Supported SVR4 portable `cpio` header magic variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CpioMagic {
    /// `"070701"` (`newc`, no checksum).
    Newc = 1,
    /// `"070702"` (`crc`, checksum field present).
    Crc = 2,
}

impl CpioMagic {
    /// Returns the 6-byte ASCII magic signature.
    pub const fn as_bytes(self) -> &'static [u8; 6] {
        match self {
            Self::Newc => CPIO_MAGIC_NEWC,
            Self::Crc => CPIO_MAGIC_CRC,
        }
    }

    /// Parses a 6-byte ASCII magic signature.
    pub const fn from_bytes(raw: [u8; 6]) -> Result<Self, Errno> {
        if raw[0] == b'0'
            && raw[1] == b'7'
            && raw[2] == b'0'
            && raw[3] == b'7'
            && raw[4] == b'0'
        {
            match raw[5] {
                b'1' => Ok(Self::Newc),
                b'2' => Ok(Self::Crc),
                _ => Err(Errno::Einval),
            }
        } else {
            Err(Errno::Einval)
        }
    }
}

/// Rounds `n` up to the next 4-byte boundary for `cpio` `newc` record padding.
///
/// Returns [`Errno::Einval`] on `usize` overflow.
pub const fn align4(n: usize) -> Result<usize, Errno> {
    match n.checked_add(3) {
        Some(v) => Ok(v & !3),
        None => Err(Errno::Einval),
    }
}

/// Returns `true` if `name` matches the canonical `cpio` trailer entry (`"TRAILER!!!"`).
pub fn is_trailer(name: &str) -> bool {
    name == CPIO_TRAILER_NAME
}

#[inline]
const fn hex_nibble_upper(n: u8) -> u8 {
    let v = n & 0x0f;
    if v < 10 {
        b'0'.wrapping_add(v)
    } else {
        b'A'.wrapping_add(v.wrapping_sub(10))
    }
}

#[inline]
const fn parse_hex_nibble(b: u8) -> Result<u8, Errno> {
    match b {
        b'0'..=b'9' => Ok(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Ok(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => Err(Errno::Einval),
    }
}

fn write_hex_u32(out: &mut [u8], offset: usize, value: u32) {
    let mut shift = 28u32;
    let mut i = 0usize;
    while i < 8 {
        if let Some(dst) = out.get_mut(offset.saturating_add(i)) {
            *dst = hex_nibble_upper((value >> shift) as u8);
        }
        shift = shift.saturating_sub(4);
        i = i.saturating_add(1);
    }
}

fn read_hex_u32(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let mut value = 0u32;
    let mut i = 0usize;
    while i < 8 {
        let byte = buf.get(offset.saturating_add(i)).copied().ok_or(Errno::Einval)?;
        let nibble = parse_hex_nibble(byte)? as u32;
        value = (value << 4) | nibble;
        i = i.saturating_add(1);
    }
    Ok(value)
}

/// 110-byte ASCII-hex SVR4 portable `cpio` header (`"070701"` or `"070702"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpioNewcHeader {
    /// Format magic (`"070701"` or `"070702"`).
    pub magic: CpioMagic,
    /// Inode number.
    pub ino: u32,
    /// File mode and type bits.
    pub mode: u32,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Hard link count.
    pub nlink: u32,
    /// Modification time (seconds since epoch).
    pub mtime: u32,
    /// File payload size in bytes.
    pub filesize: u32,
    /// Device major number.
    pub devmajor: u32,
    /// Device minor number.
    pub devminor: u32,
    /// Special file rdev major number.
    pub rdevmajor: u32,
    /// Special file rdev minor number.
    pub rdevminor: u32,
    /// Pathname length including trailing NUL (must be `> 0`).
    pub namesize: u32,
    /// Checksum (`0` for `newc`, byte sum for `crc`).
    pub check: u32,
}

impl CpioNewcHeader {
    /// Encodes the header into a 110-byte ASCII-hex array.
    pub fn encode(self) -> [u8; CPIO_NEWC_HDR_LEN] {
        let mut out = [0u8; CPIO_NEWC_HDR_LEN];
        for (dst, &src) in out.iter_mut().zip(self.magic.as_bytes().iter()) {
            *dst = src;
        }
        write_hex_u32(&mut out, 6, self.ino);
        write_hex_u32(&mut out, 14, self.mode);
        write_hex_u32(&mut out, 22, self.uid);
        write_hex_u32(&mut out, 30, self.gid);
        write_hex_u32(&mut out, 38, self.nlink);
        write_hex_u32(&mut out, 46, self.mtime);
        write_hex_u32(&mut out, 54, self.filesize);
        write_hex_u32(&mut out, 62, self.devmajor);
        write_hex_u32(&mut out, 70, self.devminor);
        write_hex_u32(&mut out, 78, self.rdevmajor);
        write_hex_u32(&mut out, 86, self.rdevminor);
        write_hex_u32(&mut out, 94, self.namesize);
        write_hex_u32(&mut out, 102, self.check);
        out
    }

    /// Decodes and validates a 110-byte ASCII-hex `cpio` header.
    ///
    /// Rejects wrong length, unknown magic, invalid hex digits, or `namesize == 0`
    /// with [`Errno::Einval`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != CPIO_NEWC_HDR_LEN {
            return Err(Errno::Einval);
        }
        let magic_raw = [
            bytes.first().copied().ok_or(Errno::Einval)?,
            bytes.get(1).copied().ok_or(Errno::Einval)?,
            bytes.get(2).copied().ok_or(Errno::Einval)?,
            bytes.get(3).copied().ok_or(Errno::Einval)?,
            bytes.get(4).copied().ok_or(Errno::Einval)?,
            bytes.get(5).copied().ok_or(Errno::Einval)?,
        ];
        let magic = CpioMagic::from_bytes(magic_raw)?;
        let ino = read_hex_u32(bytes, 6)?;
        let mode = read_hex_u32(bytes, 14)?;
        let uid = read_hex_u32(bytes, 22)?;
        let gid = read_hex_u32(bytes, 30)?;
        let nlink = read_hex_u32(bytes, 38)?;
        let mtime = read_hex_u32(bytes, 46)?;
        let filesize = read_hex_u32(bytes, 54)?;
        let devmajor = read_hex_u32(bytes, 62)?;
        let devminor = read_hex_u32(bytes, 70)?;
        let rdevmajor = read_hex_u32(bytes, 78)?;
        let rdevminor = read_hex_u32(bytes, 86)?;
        let namesize = read_hex_u32(bytes, 94)?;
        let check = read_hex_u32(bytes, 102)?;
        if namesize == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            magic,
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

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded header.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}
