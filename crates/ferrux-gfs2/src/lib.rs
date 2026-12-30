//! Deterministic, zero-allocation Linux GFS2 superblock and metadata header codec (big-endian).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// GFS2 metadata header magic number (`0x0116_1970`, big-endian on disk).
pub const GFS2_MAGIC: u32 = 0x0116_1970;

/// Metadata type for a GFS2 superblock.
pub const GFS2_METATYPE_SB: u32 = 1;

/// Format identifier for a GFS2 superblock metadata header.
pub const GFS2_FORMAT_SB: u32 = 100;

/// Supported GFS2 filesystem format version 1801.
pub const GFS2_FORMAT_FS_1801: u32 = 1801;

/// Supported GFS2 filesystem format version 1802.
pub const GFS2_FORMAT_FS_1802: u32 = 1802;

/// Required GFS2 multihost format version.
pub const GFS2_FORMAT_MULTI: u32 = 1900;

/// Minimum supported GFS2 block size (`512` bytes).
pub const GFS2_MIN_BSIZE: u32 = 512;

/// Maximum supported GFS2 block size (`4096` bytes).
pub const GFS2_MAX_BSIZE: u32 = 4096;

/// Size of `sb_lockproto` and `sb_locktable` fields in bytes.
pub const GFS2_LOCKNAME_LEN: usize = 64;

/// Size of `sb_uuid` field in bytes.
pub const GFS2_UUID_LEN: usize = 16;

/// Encoded byte length of `Gfs2MetaHeader` (`24` bytes).
pub const GFS2_META_HEADER_LEN: usize = 24;

/// Encoded byte length of the compact big-endian `Gfs2Superblock` core layout (`0xC8`).
pub const GFS2_SUPERBLOCK_CORE_LEN: usize = 0xC8;

// Gfs2MetaHeader big-endian offsets (24 bytes).
const MH_OFF_MAGIC: usize = 0x00;
const MH_OFF_TYPE: usize = 0x04;
const MH_OFF_GENERATION: usize = 0x08;
const MH_OFF_FORMAT: usize = 0x10;
const MH_OFF_JID: usize = 0x14;

// Gfs2Superblock core big-endian offsets (200 bytes).
const SB_OFF_FS_FORMAT: usize = 0x18;
const SB_OFF_MULTIHOST_FORMAT: usize = 0x1C;
const SB_OFF_BSIZE: usize = 0x20;
const SB_OFF_BSIZE_SHIFT: usize = 0x24;
const SB_OFF_MASTER_DIR_NO: usize = 0x28;
const SB_OFF_ROOT_DIR_NO: usize = 0x30;
const SB_OFF_LOCKPROTO: usize = 0x38;
const SB_OFF_LOCKTABLE: usize = 0x78;
const SB_OFF_UUID: usize = 0xB8;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// 24-byte big-endian GFS2 metadata header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gfs2MetaHeader {
    /// Magic number (`GFS2_MAGIC`).
    pub mh_magic: u32,
    /// Metadata block type (`GFS2_METATYPE_SB` for superblocks).
    pub mh_type: u32,
    /// Metadata format version (`GFS2_FORMAT_SB` for superblocks).
    pub mh_format: u32,
    /// Journal ID (or header reserved field).
    pub mh_jid: u32,
}

/// Core fields of a GFS2 superblock in big-endian layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gfs2Superblock {
    /// Common 24-byte metadata header.
    pub mh_header: Gfs2MetaHeader,
    /// Filesystem format version (`1801` or `1802`).
    pub sb_fs_format: u32,
    /// Multihost format version (`1900`).
    pub sb_multihost_format: u32,
    /// Block size in bytes (power of 2 in `512..=4096`).
    pub sb_bsize: u32,
    /// Block size bit shift (`sb_bsize.trailing_zeros()`).
    pub sb_bsize_shift: u32,
    /// Master directory inode number (`no_addr`).
    pub sb_master_dir_no: u64,
    /// Root directory inode number (`no_addr`).
    pub sb_root_dir_no: u64,
    /// Locking protocol name.
    pub sb_lockproto: [u8; GFS2_LOCKNAME_LEN],
    /// Locking table name.
    pub sb_locktable: [u8; GFS2_LOCKNAME_LEN],
    /// 128-bit filesystem UUID.
    pub sb_uuid: [u8; GFS2_UUID_LEN],
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64_be(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_be_bytes(bytes))
}

fn write_bytes(buf: &mut [u8], offset: usize, data: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(data.len()).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(offset..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(data);
    Ok(())
}

fn read_fixed<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], Errno> {
    let end = offset.checked_add(N).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    slice.try_into().map_err(|_| Errno::Einval)
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

impl Gfs2MetaHeader {
    /// Validate the metadata header magic number.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.mh_magic != GFS2_MAGIC {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Decode and validate a 24-byte big-endian metadata header.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < GFS2_META_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let hdr = Self {
            mh_magic: read_u32_be(buf, MH_OFF_MAGIC)?,
            mh_type: read_u32_be(buf, MH_OFF_TYPE)?,
            mh_format: read_u32_be(buf, MH_OFF_FORMAT)?,
            mh_jid: read_u32_be(buf, MH_OFF_JID)?,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Validate and encode the 24-byte big-endian metadata header into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Errno> {
        self.validate()?;
        if out.len() < GFS2_META_HEADER_LEN {
            return Err(Errno::Einval);
        }
        write_bytes(out, MH_OFF_MAGIC, &self.mh_magic.to_be_bytes())?;
        write_bytes(out, MH_OFF_TYPE, &self.mh_type.to_be_bytes())?;
        write_bytes(out, MH_OFF_GENERATION, &0u64.to_be_bytes())?;
        write_bytes(out, MH_OFF_FORMAT, &self.mh_format.to_be_bytes())?;
        write_bytes(out, MH_OFF_JID, &self.mh_jid.to_be_bytes())?;
        Ok(())
    }

    /// Compute a deterministic 64-bit FNV-1a hash of the metadata header fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.mh_magic.to_be_bytes());
        h = fnv1a_update(h, &self.mh_type.to_be_bytes());
        h = fnv1a_update(h, &self.mh_format.to_be_bytes());
        h = fnv1a_update(h, &self.mh_jid.to_be_bytes());
        h
    }
}

impl Gfs2Superblock {
    /// Validate core GFS2 superblock invariants.
    pub fn validate(&self) -> Result<(), Errno> {
        self.mh_header.validate()?;
        if self.sb_fs_format != GFS2_FORMAT_FS_1801 && self.sb_fs_format != GFS2_FORMAT_FS_1802 {
            return Err(Errno::Einval);
        }
        if self.sb_multihost_format != GFS2_FORMAT_MULTI {
            return Err(Errno::Einval);
        }
        if !self.sb_bsize.is_power_of_two()
            || !(GFS2_MIN_BSIZE..=GFS2_MAX_BSIZE).contains(&self.sb_bsize)
        {
            return Err(Errno::Einval);
        }
        if self.sb_bsize_shift != self.sb_bsize.trailing_zeros() {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Decode and validate a core GFS2 superblock from a big-endian byte slice.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < GFS2_SUPERBLOCK_CORE_LEN {
            return Err(Errno::Einval);
        }
        let sb = Self {
            mh_header: Gfs2MetaHeader::decode(buf)?,
            sb_fs_format: read_u32_be(buf, SB_OFF_FS_FORMAT)?,
            sb_multihost_format: read_u32_be(buf, SB_OFF_MULTIHOST_FORMAT)?,
            sb_bsize: read_u32_be(buf, SB_OFF_BSIZE)?,
            sb_bsize_shift: read_u32_be(buf, SB_OFF_BSIZE_SHIFT)?,
            sb_master_dir_no: read_u64_be(buf, SB_OFF_MASTER_DIR_NO)?,
            sb_root_dir_no: read_u64_be(buf, SB_OFF_ROOT_DIR_NO)?,
            sb_lockproto: read_fixed(buf, SB_OFF_LOCKPROTO)?,
            sb_locktable: read_fixed(buf, SB_OFF_LOCKTABLE)?,
            sb_uuid: read_fixed(buf, SB_OFF_UUID)?,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Validate and encode the core GFS2 superblock into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Errno> {
        self.validate()?;
        if out.len() < GFS2_SUPERBLOCK_CORE_LEN {
            return Err(Errno::Einval);
        }
        self.mh_header.encode(out)?;
        write_bytes(out, SB_OFF_FS_FORMAT, &self.sb_fs_format.to_be_bytes())?;
        write_bytes(
            out,
            SB_OFF_MULTIHOST_FORMAT,
            &self.sb_multihost_format.to_be_bytes(),
        )?;
        write_bytes(out, SB_OFF_BSIZE, &self.sb_bsize.to_be_bytes())?;
        write_bytes(out, SB_OFF_BSIZE_SHIFT, &self.sb_bsize_shift.to_be_bytes())?;
        write_bytes(
            out,
            SB_OFF_MASTER_DIR_NO,
            &self.sb_master_dir_no.to_be_bytes(),
        )?;
        write_bytes(out, SB_OFF_ROOT_DIR_NO, &self.sb_root_dir_no.to_be_bytes())?;
        write_bytes(out, SB_OFF_LOCKPROTO, &self.sb_lockproto)?;
        write_bytes(out, SB_OFF_LOCKTABLE, &self.sb_locktable)?;
        write_bytes(out, SB_OFF_UUID, &self.sb_uuid)?;
        Ok(())
    }

    /// Compute a deterministic 64-bit FNV-1a hash across all core superblock fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.mh_header.mh_magic.to_be_bytes());
        h = fnv1a_update(h, &self.mh_header.mh_type.to_be_bytes());
        h = fnv1a_update(h, &self.mh_header.mh_format.to_be_bytes());
        h = fnv1a_update(h, &self.mh_header.mh_jid.to_be_bytes());
        h = fnv1a_update(h, &self.sb_fs_format.to_be_bytes());
        h = fnv1a_update(h, &self.sb_multihost_format.to_be_bytes());
        h = fnv1a_update(h, &self.sb_bsize.to_be_bytes());
        h = fnv1a_update(h, &self.sb_bsize_shift.to_be_bytes());
        h = fnv1a_update(h, &self.sb_master_dir_no.to_be_bytes());
        h = fnv1a_update(h, &self.sb_root_dir_no.to_be_bytes());
        h = fnv1a_update(h, &self.sb_lockproto);
        h = fnv1a_update(h, &self.sb_locktable);
        h = fnv1a_update(h, &self.sb_uuid);
        h
    }
}
