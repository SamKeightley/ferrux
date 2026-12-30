#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// ECMA-167 Descriptor Tag encoded size in bytes.
pub const UDF_TAG_SIZE: usize = 16;

/// ECMA-167 `extent_ad` encoded size in bytes.
pub const UDF_EXTENT_AD_SIZE: usize = 8;

/// Anchor Volume Descriptor Pointer header + main/reserve extent size in bytes.
pub const UDF_AVDP_SIZE: usize = 32;

/// Primary Volume Descriptor tag ID (ECMA-167 3/10.1).
pub const TAG_PRIMARY_VOLUME_DESCRIPTOR: u16 = 1;
/// Anchor Volume Descriptor Pointer tag ID (ECMA-167 3/10.2).
pub const TAG_ANCHOR_VDP: u16 = 2;
/// Volume Descriptor Pointer tag ID (ECMA-167 3/10.3).
pub const TAG_VOLUME_DESCRIPTOR_POINTER: u16 = 3;
/// Implementation Use Volume Descriptor tag ID (ECMA-167 3/10.4).
pub const TAG_IMPLEMENTATION_USE_VD: u16 = 4;
/// Partition Descriptor tag ID (ECMA-167 3/10.5).
pub const TAG_PARTITION_DESCRIPTOR: u16 = 5;
/// Logical Volume Descriptor tag ID (ECMA-167 3/10.6).
pub const TAG_LOGICAL_VOLUME_DESCRIPTOR: u16 = 6;
/// Terminating Descriptor tag ID (ECMA-167 3/10.9).
pub const TAG_TERMINATING_DESCRIPTOR: u16 = 8;

/// Named alias constants matching ECMA-167 descriptor tag identifiers.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum UdfTagId {
    PrimaryVolumeDescriptor = TAG_PRIMARY_VOLUME_DESCRIPTOR,
    AnchorVdp = TAG_ANCHOR_VDP,
    VolumeDescriptorPointer = TAG_VOLUME_DESCRIPTOR_POINTER,
    ImplementationUseVd = TAG_IMPLEMENTATION_USE_VD,
    PartitionDescriptor = TAG_PARTITION_DESCRIPTOR,
    LogicalVolumeDescriptor = TAG_LOGICAL_VOLUME_DESCRIPTOR,
    TerminatingDescriptor = TAG_TERMINATING_DESCRIPTOR,
}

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

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(())
}

/// Computes the ECMA-167 Descriptor Tag modulo-256 checksum over bytes `0..4` and `5..16`.
#[must_use]
pub fn udf_tag_checksum(tag_bytes: &[u8; UDF_TAG_SIZE]) -> u8 {
    let mut sum: u8 = 0;
    if let Some(head) = tag_bytes.get(0..4) {
        for &b in head {
            sum = sum.wrapping_add(b);
        }
    }
    if let Some(tail) = tag_bytes.get(5..UDF_TAG_SIZE) {
        for &b in tail {
            sum = sum.wrapping_add(b);
        }
    }
    sum
}

/// Computes the ITU-T CRC-16 (polynomial `0x1021`, initial value `0x0000`) used in UDF descriptors.
#[must_use]
pub fn udf_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        let mut bit = 0u8;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            bit = bit.wrapping_add(1);
        }
    }
    crc
}

/// ECMA-167 16-byte Descriptor Tag.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UdfTag {
    pub tag_id: u16,
    pub desc_version: u16,
    pub tag_checksum: u8,
    pub tag_serial: u16,
    pub desc_crc: u16,
    pub desc_crc_len: u16,
    pub tag_location: u32,
}

impl UdfTag {
    /// Encodes the tag into 16 little-endian bytes, recomputing `tag_checksum`.
    #[must_use]
    pub fn encode(&self) -> [u8; UDF_TAG_SIZE] {
        let mut out = [0u8; UDF_TAG_SIZE];
        let _ = write_slice(&mut out, 0, &self.tag_id.to_le_bytes());
        let _ = write_slice(&mut out, 2, &self.desc_version.to_le_bytes());
        // byte 4 is checksum, byte 5 is reserved (0)
        let _ = write_slice(&mut out, 6, &self.tag_serial.to_le_bytes());
        let _ = write_slice(&mut out, 8, &self.desc_crc.to_le_bytes());
        let _ = write_slice(&mut out, 10, &self.desc_crc_len.to_le_bytes());
        let _ = write_slice(&mut out, 12, &self.tag_location.to_le_bytes());
        let checksum = udf_tag_checksum(&out);
        if let Some(slot) = out.get_mut(4) {
            *slot = checksum;
        }
        out
    }

    /// Decodes a 16-byte descriptor tag and validates its modulo-256 checksum.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..UDF_TAG_SIZE).ok_or(Errno::Einval)?;
        let raw: [u8; UDF_TAG_SIZE] = slice.try_into().map_err(|_| Errno::Einval)?;
        let stored_checksum = raw.get(4).copied().ok_or(Errno::Einval)?;
        let expected_checksum = udf_tag_checksum(&raw);
        if stored_checksum != expected_checksum {
            return Err(Errno::Einval);
        }

        Ok(Self {
            tag_id: read_u16_le(&raw, 0)?,
            desc_version: read_u16_le(&raw, 2)?,
            tag_checksum: stored_checksum,
            tag_serial: read_u16_le(&raw, 6)?,
            desc_crc: read_u16_le(&raw, 8)?,
            desc_crc_len: read_u16_le(&raw, 10)?,
            tag_location: read_u32_le(&raw, 12)?,
        })
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the tag fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.tag_id.to_le_bytes());
        h = fnv1a_update(h, &self.desc_version.to_le_bytes());
        h = fnv1a_update(h, &[self.tag_checksum]);
        h = fnv1a_update(h, &self.tag_serial.to_le_bytes());
        h = fnv1a_update(h, &self.desc_crc.to_le_bytes());
        h = fnv1a_update(h, &self.desc_crc_len.to_le_bytes());
        h = fnv1a_update(h, &self.tag_location.to_le_bytes());
        h
    }
}

/// ECMA-167 short extent descriptor (`extent_ad`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ExtentAd {
    pub length: u32,
    pub location: u32,
}

impl ExtentAd {
    /// Encodes the extent descriptor into 8 little-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; UDF_EXTENT_AD_SIZE] {
        let mut out = [0u8; UDF_EXTENT_AD_SIZE];
        let _ = write_slice(&mut out, 0, &self.length.to_le_bytes());
        let _ = write_slice(&mut out, 4, &self.location.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian extent descriptor.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..UDF_EXTENT_AD_SIZE).ok_or(Errno::Einval)?;
        Ok(Self {
            length: read_u32_le(slice, 0)?,
            location: read_u32_le(slice, 4)?,
        })
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the extent descriptor.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.length.to_le_bytes());
        h = fnv1a_update(h, &self.location.to_le_bytes());
        h
    }
}

/// ECMA-167 Anchor Volume Descriptor Pointer (AVDP) core header and VDS extents.
///
/// Consists of the 16-byte `UdfTag` (`tag_id == 2`), followed by the 8-byte main
/// Volume Descriptor Sequence `ExtentAd` and 8-byte reserve `ExtentAd` (32 bytes total).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UdfAnchorVdp {
    pub tag: UdfTag,
    pub main_vds: ExtentAd,
    pub reserve_vds: ExtentAd,
}

impl UdfAnchorVdp {
    /// Encodes the AVDP into 32 bytes, enforcing `tag_id == TAG_ANCHOR_VDP`, computing
    /// `desc_crc` over the 16-byte extent payload, and updating `tag_checksum`.
    pub fn encode(&self) -> Result<[u8; UDF_AVDP_SIZE], Errno> {
        if self.tag.tag_id != TAG_ANCHOR_VDP {
            return Err(Errno::Einval);
        }

        let mut out = [0u8; UDF_AVDP_SIZE];
        let main_bytes = self.main_vds.encode();
        let reserve_bytes = self.reserve_vds.encode();
        write_slice(&mut out, UDF_TAG_SIZE, &main_bytes)?;
        let reserve_off = UDF_TAG_SIZE
            .checked_add(UDF_EXTENT_AD_SIZE)
            .ok_or(Errno::Einval)?;
        write_slice(&mut out, reserve_off, &reserve_bytes)?;

        let payload = out.get(UDF_TAG_SIZE..UDF_AVDP_SIZE).ok_or(Errno::Einval)?;
        let crc = udf_crc16(payload);
        let mut tag = self.tag;
        tag.desc_crc = crc;
        tag.desc_crc_len = 16;
        let tag_bytes = tag.encode();
        write_slice(&mut out, 0, &tag_bytes)?;
        Ok(out)
    }

    /// Decodes an AVDP from bytes, enforcing `tag_id == TAG_ANCHOR_VDP`, valid tag
    /// checksum, and valid descriptor CRC when `desc_crc_len > 0`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..UDF_AVDP_SIZE).ok_or(Errno::Einval)?;
        let tag = UdfTag::decode(slice)?;
        if tag.tag_id != TAG_ANCHOR_VDP {
            return Err(Errno::Einval);
        }

        let crc_len = usize::from(tag.desc_crc_len);
        if crc_len > 0 {
            let crc_end = UDF_TAG_SIZE.checked_add(crc_len).ok_or(Errno::Einval)?;
            let payload = bytes.get(UDF_TAG_SIZE..crc_end).ok_or(Errno::Einval)?;
            if udf_crc16(payload) != tag.desc_crc {
                return Err(Errno::Einval);
            }
        }

        let main_slice = slice
            .get(UDF_TAG_SIZE..UDF_TAG_SIZE.saturating_add(UDF_EXTENT_AD_SIZE))
            .ok_or(Errno::Einval)?;
        let reserve_off = UDF_TAG_SIZE
            .checked_add(UDF_EXTENT_AD_SIZE)
            .ok_or(Errno::Einval)?;
        let reserve_slice = slice.get(reserve_off..UDF_AVDP_SIZE).ok_or(Errno::Einval)?;

        Ok(Self {
            tag,
            main_vds: ExtentAd::decode(main_slice)?,
            reserve_vds: ExtentAd::decode(reserve_slice)?,
        })
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the AVDP state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.tag.hash_state().to_le_bytes());
        h = fnv1a_update(h, &self.main_vds.hash_state().to_le_bytes());
        h = fnv1a_update(h, &self.reserve_vds.hash_state().to_le_bytes());
        h
    }
}
