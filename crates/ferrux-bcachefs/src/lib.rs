//! Deterministic, zero-allocation bcachefs superblock header (`struct bch_sb`) codec and validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Byte offset of the primary bcachefs superblock from the start of the device.
pub const BCH_SB_OFFSET: usize = 4096;
/// Encoded byte length covering the core `struct bch_sb` fields.
pub const BCH_SB_LEN: usize = 208;
/// bcachefs 16-byte superblock magic UUID (`c68573f6-4e1a-45ca-8265-f57f48ba6d81`).
pub const BCH_SB_MAGIC: [u8; 16] = [
    0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca, 0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba, 0x6d, 0x81,
];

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

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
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

/// Core bcachefs superblock header (`struct bch_sb`, little-endian wire format).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BchSuperblock {
    /// Stored checksum bytes (`bch_csum`).
    pub csum: [u8; 16],
    /// Superblock format version (must be `> 0`).
    pub version: u16,
    /// Minimum compatible superblock version.
    pub version_min: u16,
    /// Magic UUID (`BCH_SB_MAGIC`).
    pub magic: [u8; 16],
    /// Internal filesystem UUID.
    pub uuid: [u8; 16],
    /// User-visible filesystem UUID.
    pub user_uuid: [u8; 16],
    /// Filesystem label (32 bytes, NUL-padded).
    pub label: [u8; 32],
    /// Sector offset of this superblock copy.
    pub offset: u64,
    /// Monotonic superblock sequence number.
    pub seq: u64,
    /// Filesystem block size in 512-byte sectors (must be `> 0`).
    pub block_size: u16,
    /// Index of this device in the filesystem (must be `< nr_devices`).
    pub dev_idx: u8,
    /// Total number of devices in the filesystem (must be `> 0`).
    pub nr_devices: u8,
    /// Length of variable superblock sections in 64-bit words.
    pub u64s: u32,
    /// Low 64 bits of timestamp base.
    pub time_base_lo: u64,
    /// High 32 bits of timestamp base.
    pub time_base_hi: u32,
    /// Superblock feature/state flag words.
    pub flags: [u64; 8],
}

impl BchSuperblock {
    /// Validates `magic`, `version`, `block_size`, `nr_devices`, and `dev_idx < nr_devices`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != BCH_SB_MAGIC {
            return Err(Errno::Einval);
        }
        if self.version == 0 || self.block_size == 0 || self.nr_devices == 0 {
            return Err(Errno::Einval);
        }
        if self.dev_idx >= self.nr_devices {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the core superblock header into a 208-byte little-endian buffer.
    pub fn encode(&self) -> [u8; BCH_SB_LEN] {
        let mut out = [0u8; BCH_SB_LEN];
        write_bytes(&mut out, 0, &self.csum);
        write_bytes(&mut out, 16, &self.version.to_le_bytes());
        write_bytes(&mut out, 18, &self.version_min.to_le_bytes());
        write_bytes(&mut out, 24, &self.magic);
        write_bytes(&mut out, 40, &self.uuid);
        write_bytes(&mut out, 56, &self.user_uuid);
        write_bytes(&mut out, 72, &self.label);
        write_bytes(&mut out, 104, &self.offset.to_le_bytes());
        write_bytes(&mut out, 112, &self.seq.to_le_bytes());
        write_bytes(&mut out, 120, &self.block_size.to_le_bytes());
        write_bytes(&mut out, 122, &[self.dev_idx, self.nr_devices]);
        write_bytes(&mut out, 124, &self.u64s.to_le_bytes());
        write_bytes(&mut out, 128, &self.time_base_lo.to_le_bytes());
        write_bytes(&mut out, 136, &self.time_base_hi.to_le_bytes());
        for (i, &flag) in self.flags.iter().enumerate() {
            let off = 144usize.saturating_add(i.saturating_mul(8));
            write_bytes(&mut out, off, &flag.to_le_bytes());
        }
        out
    }

    /// Decodes and validates a bcachefs superblock header from a little-endian buffer
    /// (`>= 208` bytes).
    ///
    /// Returns [`Errno::Einval`] on truncation, magic mismatch, zero `version`/`block_size`/
    /// `nr_devices`, or `dev_idx >= nr_devices`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < BCH_SB_LEN {
            return Err(Errno::Einval);
        }
        let mut flags = [0u64; 8];
        for (i, slot) in flags.iter_mut().enumerate() {
            let off = 144usize.saturating_add(i.saturating_mul(8));
            *slot = read_u64_le(bytes, off)?;
        }
        let sb = Self {
            csum: read_array::<16>(bytes, 0)?,
            version: read_u16_le(bytes, 16)?,
            version_min: read_u16_le(bytes, 18)?,
            magic: read_array::<16>(bytes, 24)?,
            uuid: read_array::<16>(bytes, 40)?,
            user_uuid: read_array::<16>(bytes, 56)?,
            label: read_array::<32>(bytes, 72)?,
            offset: read_u64_le(bytes, 104)?,
            seq: read_u64_le(bytes, 112)?,
            block_size: read_u16_le(bytes, 120)?,
            dev_idx: bytes.get(122).copied().ok_or(Errno::Einval)?,
            nr_devices: bytes.get(123).copied().ok_or(Errno::Einval)?,
            u64s: read_u32_le(bytes, 124)?,
            time_base_lo: read_u64_le(bytes, 128)?,
            time_base_hi: read_u32_le(bytes, 136)?,
            flags,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded superblock.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}
