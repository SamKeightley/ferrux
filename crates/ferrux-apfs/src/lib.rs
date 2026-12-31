//! Deterministic, zero-allocation Apple APFS Container Superblock (`"NXSB"`) core codec and validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Minimum encoded byte length covering the core `nx_superblock_t` fields.
pub const APFS_NX_LEN: usize = 104;
/// APFS container superblock magic (`"NXSB"` in little-endian).
pub const APFS_NX_MAGIC: u32 = 0x4253_584E;

/// Minimum allowed container block size (4 KiB).
pub const APFS_MIN_BLOCK_SIZE: u32 = 4096;
/// Maximum allowed container block size (64 KiB).
pub const APFS_MAX_BLOCK_SIZE: u32 = 65_536;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;
const FLETCHER_MOD: u64 = u32::MAX as u64;

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Computes the APFS 64-bit Fletcher checksum over little-endian 32-bit words.
pub fn fletcher64(bytes: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    for chunk in bytes.chunks(4) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let b3 = chunk.get(3).copied().unwrap_or(0);
        let word = u32::from_le_bytes([b0, b1, b2, b3]) as u64;
        sum1 = sum1.wrapping_add(word).rem_euclid(FLETCHER_MOD);
        sum2 = sum2.wrapping_add(sum1).rem_euclid(FLETCHER_MOD);
    }
    let check1 = FLETCHER_MOD.wrapping_sub(sum1.wrapping_add(sum2).rem_euclid(FLETCHER_MOD));
    let check2 = FLETCHER_MOD.wrapping_sub(sum1.wrapping_add(check1).rem_euclid(FLETCHER_MOD));
    (check2 << 32) | check1
}

/// Verifies the stored 64-bit Fletcher checksum at bytes `0..8` against bytes `8..`.
pub fn verify_checksum(bytes: &[u8]) -> Result<(), Errno> {
    if bytes.len() < 8 {
        return Err(Errno::Einval);
    }
    let stored = read_u64_le(bytes, 0)?;
    let tail = bytes.get(8..).ok_or(Errno::Einval)?;
    if stored != fletcher64(tail) {
        return Err(Errno::Einval);
    }
    Ok(())
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(off.saturating_add(2)).copied().ok_or(Errno::Einval)?;
    let b3 = buf.get(off.saturating_add(3)).copied().ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, Errno> {
    let lo = read_u32_le(buf, off)?;
    let hi = read_u32_le(buf, off.saturating_add(4))?;
    Ok(((hi as u64) << 32) | (lo as u64))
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

/// Core Apple APFS Container Superblock (`nx_superblock_t`, little-endian wire format).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApfsNxSuperblock {
    /// Stored Fletcher-64 checksum covering bytes `8..len`.
    pub cksum: u64,
    /// Object identifier (`o_oid`).
    pub oid: u64,
    /// Transaction identifier (`o_xid`).
    pub xid: u64,
    /// Object type and flags (`o_type`).
    pub obj_type: u32,
    /// Object subtype (`o_subtype`).
    pub obj_subtype: u32,
    /// Container magic (`0x4253_584E`, `"NXSB"`).
    pub nx_magic: u32,
    /// Container block size in bytes (power of 2 in `4096..=65536`).
    pub nx_block_size: u32,
    /// Total number of blocks in the container (must be `> 0`).
    pub nx_block_count: u64,
    /// Optional feature flags.
    pub nx_features: u64,
    /// Read-only compatible feature flags.
    pub nx_readonly_compatible_features: u64,
    /// Incompatible feature flags.
    pub nx_incompatible_features: u64,
    /// Container UUID.
    pub nx_uuid: [u8; 16],
    /// Next unused object identifier.
    pub nx_next_oid: u64,
    /// Next unused transaction identifier.
    pub nx_next_xid: u64,
}

impl ApfsNxSuperblock {
    /// Validates `nx_magic`, `nx_block_size`, and `nx_block_count`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.nx_magic != APFS_NX_MAGIC {
            return Err(Errno::Einval);
        }
        if self.nx_block_size < APFS_MIN_BLOCK_SIZE
            || self.nx_block_size > APFS_MAX_BLOCK_SIZE
            || !self.nx_block_size.is_power_of_two()
        {
            return Err(Errno::Einval);
        }
        if self.nx_block_count == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the core superblock fields into a 104-byte little-endian buffer
    /// with a freshly computed Fletcher-64 checksum at bytes `0..8`.
    pub fn encode(&self) -> [u8; APFS_NX_LEN] {
        let mut out = [0u8; APFS_NX_LEN];
        write_bytes(&mut out, 8, &self.oid.to_le_bytes());
        write_bytes(&mut out, 16, &self.xid.to_le_bytes());
        write_bytes(&mut out, 24, &self.obj_type.to_le_bytes());
        write_bytes(&mut out, 28, &self.obj_subtype.to_le_bytes());
        write_bytes(&mut out, 32, &self.nx_magic.to_le_bytes());
        write_bytes(&mut out, 36, &self.nx_block_size.to_le_bytes());
        write_bytes(&mut out, 40, &self.nx_block_count.to_le_bytes());
        write_bytes(&mut out, 48, &self.nx_features.to_le_bytes());
        write_bytes(
            &mut out,
            56,
            &self.nx_readonly_compatible_features.to_le_bytes(),
        );
        write_bytes(&mut out, 64, &self.nx_incompatible_features.to_le_bytes());
        write_bytes(&mut out, 72, &self.nx_uuid);
        write_bytes(&mut out, 88, &self.nx_next_oid.to_le_bytes());
        write_bytes(&mut out, 96, &self.nx_next_xid.to_le_bytes());
        let sum = match out.get(8..) {
            Some(tail) => fletcher64(tail),
            None => 0,
        };
        write_bytes(&mut out, 0, &sum.to_le_bytes());
        out
    }

    /// Decodes and validates an APFS container superblock from a little-endian buffer
    /// (`>= 104` bytes), verifying the Fletcher-64 checksum over bytes `8..len`.
    ///
    /// Returns [`Errno::Einval`] on truncation, checksum mismatch, magic mismatch,
    /// invalid block size, or zero `nx_block_count`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < APFS_NX_LEN {
            return Err(Errno::Einval);
        }
        verify_checksum(bytes)?;
        let sb = Self {
            cksum: read_u64_le(bytes, 0)?,
            oid: read_u64_le(bytes, 8)?,
            xid: read_u64_le(bytes, 16)?,
            obj_type: read_u32_le(bytes, 24)?,
            obj_subtype: read_u32_le(bytes, 28)?,
            nx_magic: read_u32_le(bytes, 32)?,
            nx_block_size: read_u32_le(bytes, 36)?,
            nx_block_count: read_u64_le(bytes, 40)?,
            nx_features: read_u64_le(bytes, 48)?,
            nx_readonly_compatible_features: read_u64_le(bytes, 56)?,
            nx_incompatible_features: read_u64_le(bytes, 64)?,
            nx_uuid: read_array::<16>(bytes, 72)?,
            nx_next_oid: read_u64_le(bytes, 88)?,
            nx_next_xid: read_u64_le(bytes, 96)?,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded superblock.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}
