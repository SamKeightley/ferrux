//! Deterministic, zero-allocation Dalvik Executable (DEX) 112-byte File Header codec and validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Byte length of the standard DEX file header.
pub const DEX_HEADER_LEN: usize = 112;
/// 4-byte DEX magic prefix (`"dex\n"`).
pub const DEX_MAGIC_PREFIX: [u8; 4] = *b"dex\n";
/// Standard little-endian DEX endianness tag.
pub const DEX_ENDIAN_CONSTANT: u32 = 0x1234_5678;

const ADLER_MOD: u32 = 65_521;
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Computes the standard Adler-32 checksum over `bytes`.
pub fn adler32(bytes: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = a.wrapping_add(byte as u32).rem_euclid(ADLER_MOD);
        b = b.wrapping_add(a).rem_euclid(ADLER_MOD);
    }
    (b << 16) | a
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(off.saturating_add(2)).copied().ok_or(Errno::Einval)?;
    let b3 = buf.get(off.saturating_add(3)).copied().ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_array<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], Errno> {
    let mut out = [0u8; N];
    let mut copied = 0usize;
    for (dst, &src) in out.iter_mut().zip(buf.iter().skip(off).take(N)) {
        *dst = src;
        copied = copied.saturating_add(1);
    }
    if copied != N {
        return Err(Errno::Einval);
    }
    Ok(out)
}

fn write_bytes(out: &mut [u8], off: usize, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        if let Some(dst) = out.get_mut(off.saturating_add(i)) {
            *dst = b;
        }
    }
}

fn is_valid_dex_magic(magic: &[u8; 8]) -> bool {
    magic[0] == DEX_MAGIC_PREFIX[0]
        && magic[1] == DEX_MAGIC_PREFIX[1]
        && magic[2] == DEX_MAGIC_PREFIX[2]
        && magic[3] == DEX_MAGIC_PREFIX[3]
        && magic[4].is_ascii_digit()
        && magic[5].is_ascii_digit()
        && magic[6].is_ascii_digit()
        && magic[7] == 0x00
}

/// Core 112-byte Dalvik Executable (DEX) file header (little-endian wire format).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DexHeader {
    /// 8-byte magic (`b"dex\n"` + 3 ASCII version digits + `0x00`).
    pub magic: [u8; 8],
    /// Adler-32 checksum over bytes `12..file_size`.
    pub checksum: u32,
    /// SHA-1 signature over bytes `32..file_size`.
    pub signature: [u8; 20],
    /// Total file size in bytes (must be `>= 112`).
    pub file_size: u32,
    /// Header size in bytes (must be `112`).
    pub header_size: u32,
    /// Endianness tag (must be `0x1234_5678`).
    pub endian_tag: u32,
    /// Size of the link section in bytes.
    pub link_size: u32,
    /// Offset of the link section.
    pub link_off: u32,
    /// Offset of the map list item.
    pub map_off: u32,
    /// Number of entries in the string identifiers list.
    pub string_ids_size: u32,
    /// Offset of the string identifiers list.
    pub string_ids_off: u32,
    /// Number of entries in the type identifiers list.
    pub type_ids_size: u32,
    /// Offset of the type identifiers list.
    pub type_ids_off: u32,
    /// Number of entries in the class definitions list.
    pub class_defs_size: u32,
    /// Offset of the class definitions list.
    pub class_defs_off: u32,
    /// Size of the data section in bytes.
    pub data_size: u32,
    /// Offset of the data section.
    pub data_off: u32,
}

impl DexHeader {
    /// Validates `magic`, `header_size == 112`, `endian_tag == 0x1234_5678`, and `file_size >= 112`.
    pub fn validate(&self) -> Result<(), Errno> {
        if !is_valid_dex_magic(&self.magic) {
            return Err(Errno::Einval);
        }
        if self.header_size != DEX_HEADER_LEN as u32 {
            return Err(Errno::Einval);
        }
        if self.endian_tag != DEX_ENDIAN_CONSTANT {
            return Err(Errno::Einval);
        }
        if self.file_size < DEX_HEADER_LEN as u32 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the 112-byte DEX header in little-endian layout.
    pub fn encode(&self) -> [u8; DEX_HEADER_LEN] {
        let mut out = [0u8; DEX_HEADER_LEN];
        write_bytes(&mut out, 0, &self.magic);
        write_bytes(&mut out, 8, &self.checksum.to_le_bytes());
        write_bytes(&mut out, 12, &self.signature);
        write_bytes(&mut out, 32, &self.file_size.to_le_bytes());
        write_bytes(&mut out, 36, &self.header_size.to_le_bytes());
        write_bytes(&mut out, 40, &self.endian_tag.to_le_bytes());
        write_bytes(&mut out, 44, &self.link_size.to_le_bytes());
        write_bytes(&mut out, 48, &self.link_off.to_le_bytes());
        write_bytes(&mut out, 52, &self.map_off.to_le_bytes());
        write_bytes(&mut out, 56, &self.string_ids_size.to_le_bytes());
        write_bytes(&mut out, 60, &self.string_ids_off.to_le_bytes());
        write_bytes(&mut out, 64, &self.type_ids_size.to_le_bytes());
        write_bytes(&mut out, 68, &self.type_ids_off.to_le_bytes());
        write_bytes(&mut out, 96, &self.class_defs_size.to_le_bytes());
        write_bytes(&mut out, 100, &self.class_defs_off.to_le_bytes());
        write_bytes(&mut out, 104, &self.data_size.to_le_bytes());
        write_bytes(&mut out, 108, &self.data_off.to_le_bytes());
        out
    }

    /// Decodes and validates the 112-byte DEX header from `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < DEX_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let header = Self {
            magic: read_array::<8>(bytes, 0)?,
            checksum: read_u32_le(bytes, 8)?,
            signature: read_array::<20>(bytes, 12)?,
            file_size: read_u32_le(bytes, 32)?,
            header_size: read_u32_le(bytes, 36)?,
            endian_tag: read_u32_le(bytes, 40)?,
            link_size: read_u32_le(bytes, 44)?,
            link_off: read_u32_le(bytes, 48)?,
            map_off: read_u32_le(bytes, 52)?,
            string_ids_size: read_u32_le(bytes, 56)?,
            string_ids_off: read_u32_le(bytes, 60)?,
            type_ids_size: read_u32_le(bytes, 64)?,
            type_ids_off: read_u32_le(bytes, 68)?,
            class_defs_size: read_u32_le(bytes, 96)?,
            class_defs_off: read_u32_le(bytes, 100)?,
            data_size: read_u32_le(bytes, 104)?,
            data_off: read_u32_le(bytes, 108)?,
        };
        header.validate()?;
        Ok(header)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded header.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}

/// Validates the Adler-32 checksum stored at bytes `8..12` over `image[12..file_size]`.
pub fn validate_checksum(image: &[u8]) -> Result<(), Errno> {
    let header = DexHeader::decode(image)?;
    let end = header.file_size as usize;
    if image.len() < end {
        return Err(Errno::Einval);
    }
    let payload = image.get(12..end).ok_or(Errno::Einval)?;
    if header.checksum != adler32(payload) {
        return Err(Errno::Einval);
    }
    Ok(())
}
