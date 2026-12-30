#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Byte offset of the MINIX superblock on disk.
pub const MINIX_SUPER_OFFSET: usize = 1024;

/// Known MINIX filesystem magic numbers.
pub const MINIX1_MAGIC: u16 = 0x137F;
pub const MINIX1_MAGIC2: u16 = 0x138F;
pub const MINIX2_MAGIC: u16 = 0x2468;
pub const MINIX2_MAGIC2: u16 = 0x2478;
pub const MINIX3_MAGIC: u16 = 0x4D5A;

/// Minimum valid MINIX v3 block size in bytes.
pub const MINIX_MIN_BLOCK_SIZE: u32 = 1024;
/// Maximum valid MINIX v3 block size in bytes.
pub const MINIX_MAX_BLOCK_SIZE: u32 = 65_536;
/// Canonical wire length in bytes of [`Minix3Superblock`]'s LE encoding (`4+2+2+2+2+4+4+2+4+1 = 27`).
pub const MINIX3_SUPER_LEN: usize = 27;

const FNV1A_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01B3;

const fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut rest = bytes;
    while let Some((&b, tail)) = rest.split_first() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
        rest = tail;
    }
    hash
}

/// Identified MINIX filesystem variant from a superblock magic value.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum MinixVersion {
    V1,
    V1Long,
    V2,
    V2Long,
    V3,
}

/// Classifies a 16-bit MINIX magic number, returning `None` if unrecognized.
#[must_use]
pub const fn classify_magic(magic: u16) -> Option<MinixVersion> {
    match magic {
        MINIX1_MAGIC => Some(MinixVersion::V1),
        MINIX1_MAGIC2 => Some(MinixVersion::V1Long),
        MINIX2_MAGIC => Some(MinixVersion::V2),
        MINIX2_MAGIC2 => Some(MinixVersion::V2Long),
        MINIX3_MAGIC => Some(MinixVersion::V3),
        _ => None,
    }
}

const fn is_valid_block_size(sz: u32) -> bool {
    sz >= MINIX_MIN_BLOCK_SIZE && sz <= MINIX_MAX_BLOCK_SIZE && sz.is_power_of_two()
}

fn write_slice(dst: &mut [u8], start: usize, src: &[u8]) {
    let Some(end) = start.checked_add(src.len()) else {
        return;
    };
    if let Some(target) = dst.get_mut(start..end) {
        target.copy_from_slice(src);
    }
}

fn read_u16_le(src: &[u8], start: usize) -> Option<u16> {
    let end = start.checked_add(2)?;
    let bytes: [u8; 2] = src.get(start..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(src: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = src.get(start..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Core MINIX v3 superblock fields (`blocksize` stored as `u32` to support up to 65536).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Minix3Superblock {
    pub ninodes: u32,
    pub imap_blocks: u16,
    pub zmap_blocks: u16,
    pub firstdatazone: u16,
    pub log_zone_size: u16,
    pub max_size: u32,
    pub zones: u32,
    pub magic: u16,
    pub blocksize: u32,
    pub disk_version: u8,
}

impl Default for Minix3Superblock {
    fn default() -> Self {
        Self {
            ninodes: 1024,
            imap_blocks: 1,
            zmap_blocks: 1,
            firstdatazone: 4,
            log_zone_size: 0,
            max_size: 1_048_576,
            zones: 4096,
            magic: MINIX3_MAGIC,
            blocksize: 4096,
            disk_version: 0,
        }
    }
}

impl Minix3Superblock {
    /// Validates `magic == MINIX3_MAGIC`, `blocksize` power-of-two in `1024..=65536`,
    /// `ninodes > 0`, and `zones > 0`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.magic != MINIX3_MAGIC {
            return Err(Errno::Einval);
        }
        if !is_valid_block_size(self.blocksize) {
            return Err(Errno::Einval);
        }
        if self.ninodes == 0 || self.zones == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the validated superblock into its canonical 27-byte LE layout.
    pub fn encode_le(&self) -> Result<[u8; MINIX3_SUPER_LEN], Errno> {
        self.validate()?;
        let mut out = [0u8; MINIX3_SUPER_LEN];
        write_slice(&mut out, 0, &self.ninodes.to_le_bytes());
        write_slice(&mut out, 4, &self.imap_blocks.to_le_bytes());
        write_slice(&mut out, 6, &self.zmap_blocks.to_le_bytes());
        write_slice(&mut out, 8, &self.firstdatazone.to_le_bytes());
        write_slice(&mut out, 10, &self.log_zone_size.to_le_bytes());
        write_slice(&mut out, 12, &self.max_size.to_le_bytes());
        write_slice(&mut out, 16, &self.zones.to_le_bytes());
        write_slice(&mut out, 20, &self.magic.to_le_bytes());
        write_slice(&mut out, 22, &self.blocksize.to_le_bytes());
        write_slice(&mut out, 26, &[self.disk_version]);
        Ok(out)
    }

    /// Decodes and validates a 27-byte little-endian MINIX v3 superblock.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != MINIX3_SUPER_LEN {
            return Err(Errno::Einval);
        }
        let sb = Self {
            ninodes: read_u32_le(bytes, 0).ok_or(Errno::Einval)?,
            imap_blocks: read_u16_le(bytes, 4).ok_or(Errno::Einval)?,
            zmap_blocks: read_u16_le(bytes, 6).ok_or(Errno::Einval)?,
            firstdatazone: read_u16_le(bytes, 8).ok_or(Errno::Einval)?,
            log_zone_size: read_u16_le(bytes, 10).ok_or(Errno::Einval)?,
            max_size: read_u32_le(bytes, 12).ok_or(Errno::Einval)?,
            zones: read_u32_le(bytes, 16).ok_or(Errno::Einval)?,
            magic: read_u16_le(bytes, 20).ok_or(Errno::Einval)?,
            blocksize: read_u32_le(bytes, 22).ok_or(Errno::Einval)?,
            disk_version: bytes.get(26).copied().ok_or(Errno::Einval)?,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Deterministic FNV-1a 64-bit hash over all canonical superblock fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.ninodes.to_le_bytes());
        h = fnv1a_update(h, &self.imap_blocks.to_le_bytes());
        h = fnv1a_update(h, &self.zmap_blocks.to_le_bytes());
        h = fnv1a_update(h, &self.firstdatazone.to_le_bytes());
        h = fnv1a_update(h, &self.log_zone_size.to_le_bytes());
        h = fnv1a_update(h, &self.max_size.to_le_bytes());
        h = fnv1a_update(h, &self.zones.to_le_bytes());
        h = fnv1a_update(h, &self.magic.to_le_bytes());
        h = fnv1a_update(h, &self.blocksize.to_le_bytes());
        fnv1a_update(h, &[self.disk_version])
    }
}
