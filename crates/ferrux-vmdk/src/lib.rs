//! Deterministic, zero-allocation VMware VMDK Sparse Extent Header codec and validator (LE).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// VMware VMDK sparse extent magic number (`"KDMV"` in little-endian).
pub const VMDK_SPARSE_MAGIC: u32 = 0x564D_444B;

/// Sector size in bytes used by VMDK extent headers.
pub const VMDK_SECTOR_SIZE: u64 = 512;

/// Minimum supported VMDK sparse header version.
pub const VMDK_MIN_VERSION: u32 = 1;

/// Maximum supported VMDK sparse header version.
pub const VMDK_MAX_VERSION: u32 = 3;

/// Maximum supported `grain_size` in 512-byte sectors.
pub const VMDK_MAX_GRAIN_SIZE: u64 = 65_536;

/// Minimum encoded byte length covering all core fields through `compress_algorithm` (`0x4F`).
pub const VMDK_SPARSE_HEADER_CORE_LEN: usize = 0x4F;

// Official packed little-endian `SparseExtentHeader` field offsets.
const OFF_MAGIC: usize = 0x00;
const OFF_VERSION: usize = 0x04;
const OFF_FLAGS: usize = 0x08;
const OFF_CAPACITY: usize = 0x0C;
const OFF_GRAIN_SIZE: usize = 0x14;
const OFF_DESCRIPTOR_OFFSET: usize = 0x1C;
const OFF_DESCRIPTOR_SIZE: usize = 0x24;
const OFF_NUM_GTES_PER_GT: usize = 0x2C;
const OFF_RGD_OFFSET: usize = 0x30;
const OFF_GD_OFFSET: usize = 0x38;
const OFF_OVER_HEAD: usize = 0x40;
const OFF_UNCLEAN_SHUTDOWN: usize = 0x48;
const OFF_NEWLINE_CHECKS: usize = 0x49;
const OFF_COMPRESS_ALGO: usize = 0x4D;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Core fields of a VMware VMDK `SparseExtentHeader` (little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmdkSparseHeader {
    /// Magic number (`VMDK_SPARSE_MAGIC`).
    pub magic_number: u32,
    /// Extent header format version (`1..=3`).
    pub version: u32,
    /// Feature flags.
    pub flags: u32,
    /// Extent capacity in 512-byte sectors (`> 0`).
    pub capacity: u64,
    /// Grain size in 512-byte sectors (power of 2 in `1..=65536`).
    pub grain_size: u64,
    /// Embedded descriptor offset in sectors.
    pub descriptor_offset: u64,
    /// Embedded descriptor size in sectors.
    pub descriptor_size: u64,
    /// Number of grain table entries per grain table (power of 2, typically `512`).
    pub num_gtes_per_gt: u32,
    /// Redundant grain directory offset in sectors.
    pub rgd_offset: u64,
    /// Primary grain directory offset in sectors.
    pub gd_offset: u64,
    /// Metadata overhead size in sectors.
    pub over_head: u64,
    /// Non-zero if the extent was not cleanly closed.
    pub unclean_shutdown: u8,
    /// Compression algorithm (`0` = none, `1` = deflate).
    pub compress_algorithm: u16,
}

fn read_u8(buf: &[u8], offset: usize) -> Result<u8, Errno> {
    buf.get(offset).copied().ok_or(Errno::Einval)
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(bytes))
}

fn write_bytes(buf: &mut [u8], offset: usize, data: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(data.len()).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(offset..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(data);
    Ok(())
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

impl VmdkSparseHeader {
    /// Validate core VMDK sparse extent header invariants.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic_number != VMDK_SPARSE_MAGIC {
            return Err(Errno::Einval);
        }
        if !(VMDK_MIN_VERSION..=VMDK_MAX_VERSION).contains(&self.version) {
            return Err(Errno::Einval);
        }
        if self.capacity == 0 {
            return Err(Errno::Einval);
        }
        if !self.grain_size.is_power_of_two() || self.grain_size > VMDK_MAX_GRAIN_SIZE {
            return Err(Errno::Einval);
        }
        if !self.num_gtes_per_gt.is_power_of_two() {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Return the extent capacity in bytes (`capacity * 512`), rejecting overflow.
    pub fn capacity_bytes(&self) -> Result<u64, Errno> {
        self.capacity
            .checked_mul(VMDK_SECTOR_SIZE)
            .ok_or(Errno::Einval)
    }

    /// Decode and validate a VMDK sparse extent header from a little-endian byte slice.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < VMDK_SPARSE_HEADER_CORE_LEN {
            return Err(Errno::Einval);
        }
        let hdr = Self {
            magic_number: read_u32_le(buf, OFF_MAGIC)?,
            version: read_u32_le(buf, OFF_VERSION)?,
            flags: read_u32_le(buf, OFF_FLAGS)?,
            capacity: read_u64_le(buf, OFF_CAPACITY)?,
            grain_size: read_u64_le(buf, OFF_GRAIN_SIZE)?,
            descriptor_offset: read_u64_le(buf, OFF_DESCRIPTOR_OFFSET)?,
            descriptor_size: read_u64_le(buf, OFF_DESCRIPTOR_SIZE)?,
            num_gtes_per_gt: read_u32_le(buf, OFF_NUM_GTES_PER_GT)?,
            rgd_offset: read_u64_le(buf, OFF_RGD_OFFSET)?,
            gd_offset: read_u64_le(buf, OFF_GD_OFFSET)?,
            over_head: read_u64_le(buf, OFF_OVER_HEAD)?,
            unclean_shutdown: read_u8(buf, OFF_UNCLEAN_SHUTDOWN)?,
            compress_algorithm: read_u16_le(buf, OFF_COMPRESS_ALGO)?,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Validate and encode the core VMDK sparse extent header into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Errno> {
        self.validate()?;
        if out.len() < VMDK_SPARSE_HEADER_CORE_LEN {
            return Err(Errno::Einval);
        }
        write_bytes(out, OFF_MAGIC, &self.magic_number.to_le_bytes())?;
        write_bytes(out, OFF_VERSION, &self.version.to_le_bytes())?;
        write_bytes(out, OFF_FLAGS, &self.flags.to_le_bytes())?;
        write_bytes(out, OFF_CAPACITY, &self.capacity.to_le_bytes())?;
        write_bytes(out, OFF_GRAIN_SIZE, &self.grain_size.to_le_bytes())?;
        write_bytes(
            out,
            OFF_DESCRIPTOR_OFFSET,
            &self.descriptor_offset.to_le_bytes(),
        )?;
        write_bytes(
            out,
            OFF_DESCRIPTOR_SIZE,
            &self.descriptor_size.to_le_bytes(),
        )?;
        write_bytes(
            out,
            OFF_NUM_GTES_PER_GT,
            &self.num_gtes_per_gt.to_le_bytes(),
        )?;
        write_bytes(out, OFF_RGD_OFFSET, &self.rgd_offset.to_le_bytes())?;
        write_bytes(out, OFF_GD_OFFSET, &self.gd_offset.to_le_bytes())?;
        write_bytes(out, OFF_OVER_HEAD, &self.over_head.to_le_bytes())?;
        write_bytes(out, OFF_UNCLEAN_SHUTDOWN, &[self.unclean_shutdown])?;
        write_bytes(out, OFF_NEWLINE_CHECKS, b"\n \r\n")?;
        write_bytes(
            out,
            OFF_COMPRESS_ALGO,
            &self.compress_algorithm.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Compute a deterministic 64-bit FNV-1a hash across all core header fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.magic_number.to_le_bytes());
        h = fnv1a_update(h, &self.version.to_le_bytes());
        h = fnv1a_update(h, &self.flags.to_le_bytes());
        h = fnv1a_update(h, &self.capacity.to_le_bytes());
        h = fnv1a_update(h, &self.grain_size.to_le_bytes());
        h = fnv1a_update(h, &self.descriptor_offset.to_le_bytes());
        h = fnv1a_update(h, &self.descriptor_size.to_le_bytes());
        h = fnv1a_update(h, &self.num_gtes_per_gt.to_le_bytes());
        h = fnv1a_update(h, &self.rgd_offset.to_le_bytes());
        h = fnv1a_update(h, &self.gd_offset.to_le_bytes());
        h = fnv1a_update(h, &self.over_head.to_le_bytes());
        h = fnv1a_update(h, &[self.unclean_shutdown]);
        h = fnv1a_update(h, &self.compress_algorithm.to_le_bytes());
        h
    }
}
