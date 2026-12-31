#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Linux dm-verity 8-byte superblock signature.
pub const DM_VERITY_SIGNATURE: [u8; 8] = *b"verity\0\0";

/// Supported dm-verity superblock version.
pub const DM_VERITY_VERSION: u32 = 1;

/// Hash type for ChromeOS-compatible dm-verity layout.
pub const DM_VERITY_HASH_TYPE_CHROMEOS: u32 = 0;

/// Hash type for standard (normal) dm-verity layout.
pub const DM_VERITY_HASH_TYPE_NORMAL: u32 = 1;

/// Minimum allowed data/hash block size in bytes.
pub const DM_VERITY_MIN_BLOCK_SIZE: u32 = 512;

/// Maximum allowed data/hash block size in bytes.
pub const DM_VERITY_MAX_BLOCK_SIZE: u32 = 65536;

/// Maximum allowed salt size in bytes.
pub const DM_VERITY_MAX_SALT_SIZE: u16 = 256;

/// Encoded byte length of the Linux dm-verity superblock.
pub const DM_VERITY_SUPERBLOCK_SIZE: usize = 512;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}

fn read_fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Errno> {
    let end = offset.checked_add(N).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    slice.try_into().map_err(|_| Errno::Einval)
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(())
}

fn is_valid_block_size(size: u32) -> bool {
    size.is_power_of_two()
        && (DM_VERITY_MIN_BLOCK_SIZE..=DM_VERITY_MAX_BLOCK_SIZE).contains(&size)
}

/// Linux dm-verity 512-byte little-endian superblock.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DmVeritySuperblock {
    pub signature: [u8; 8],
    pub version: u32,
    pub hash_type: u32,
    pub uuid: [u8; 16],
    pub algorithm: [u8; 32],
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub data_blocks: u64,
    pub salt_size: u16,
    pub salt: [u8; 256],
}

impl DmVeritySuperblock {
    /// Validates signature, version, hash type, block sizes, block count, and salt size.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.signature != DM_VERITY_SIGNATURE {
            return Err(Errno::Einval);
        }
        if self.version != DM_VERITY_VERSION {
            return Err(Errno::Einval);
        }
        if self.hash_type != DM_VERITY_HASH_TYPE_CHROMEOS
            && self.hash_type != DM_VERITY_HASH_TYPE_NORMAL
        {
            return Err(Errno::Einval);
        }
        if !is_valid_block_size(self.data_block_size)
            || !is_valid_block_size(self.hash_block_size)
        {
            return Err(Errno::Einval);
        }
        if self.data_blocks == 0 {
            return Err(Errno::Einval);
        }
        if self.salt_size > DM_VERITY_MAX_SALT_SIZE {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns the hash algorithm name bytes trimmed at the first NUL byte.
    #[must_use]
    pub fn algorithm_name(&self) -> &[u8] {
        let len = self
            .algorithm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.algorithm.len());
        self.algorithm.get(0..len).unwrap_or(&[])
    }

    /// Validates invariants and encodes the superblock into 512 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; DM_VERITY_SUPERBLOCK_SIZE], Errno> {
        self.validate()?;
        let mut out = [0u8; DM_VERITY_SUPERBLOCK_SIZE];
        write_slice(&mut out, 0, &self.signature)?;
        write_slice(&mut out, 8, &self.version.to_le_bytes())?;
        write_slice(&mut out, 12, &self.hash_type.to_le_bytes())?;
        write_slice(&mut out, 16, &self.uuid)?;
        write_slice(&mut out, 32, &self.algorithm)?;
        write_slice(&mut out, 64, &self.data_block_size.to_le_bytes())?;
        write_slice(&mut out, 68, &self.hash_block_size.to_le_bytes())?;
        write_slice(&mut out, 72, &self.data_blocks.to_le_bytes())?;
        write_slice(&mut out, 80, &self.salt_size.to_le_bytes())?;
        // bytes 82..88 are pad1 (zeroed)
        write_slice(&mut out, 88, &self.salt)?;
        // bytes 344..512 are pad2 (zeroed)
        Ok(out)
    }

    /// Decodes a 512-byte little-endian dm-verity superblock and validates invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes
            .get(0..DM_VERITY_SUPERBLOCK_SIZE)
            .ok_or(Errno::Einval)?;
        let sb = Self {
            signature: read_fixed::<8>(slice, 0)?,
            version: read_u32_le(slice, 8)?,
            hash_type: read_u32_le(slice, 12)?,
            uuid: read_fixed::<16>(slice, 16)?,
            algorithm: read_fixed::<32>(slice, 32)?,
            data_block_size: read_u32_le(slice, 64)?,
            hash_block_size: read_u32_le(slice, 68)?,
            data_blocks: read_u64_le(slice, 72)?,
            salt_size: read_u16_le(slice, 80)?,
            salt: read_fixed::<256>(slice, 88)?,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all superblock fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.signature);
        h = fnv1a_update(h, &self.version.to_le_bytes());
        h = fnv1a_update(h, &self.hash_type.to_le_bytes());
        h = fnv1a_update(h, &self.uuid);
        h = fnv1a_update(h, &self.algorithm);
        h = fnv1a_update(h, &self.data_block_size.to_le_bytes());
        h = fnv1a_update(h, &self.hash_block_size.to_le_bytes());
        h = fnv1a_update(h, &self.data_blocks.to_le_bytes());
        h = fnv1a_update(h, &self.salt_size.to_le_bytes());
        h = fnv1a_update(h, &self.salt);
        h
    }
}
