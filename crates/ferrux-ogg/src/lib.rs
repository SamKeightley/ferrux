//! Deterministic, zero-allocation Ogg (RFC 3533) page header and CRC-32 codec (LE).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Ogg page capture pattern (`b"OggS"`).
pub const OGG_CAPTURE_PATTERN: [u8; 4] = *b"OggS";

/// Supported Ogg stream structure version (`0`).
pub const OGG_VERSION: u8 = 0;

/// Fixed prefix length of an Ogg page header before the segment table (`27` bytes).
pub const OGG_BASE_HEADER_LEN: usize = 27;

/// Maximum number of lacing entries in an Ogg page segment table.
pub const OGG_MAX_SEGMENTS: usize = 255;

/// Byte offset of the 4-byte LE CRC-32 checksum inside an Ogg page.
pub const OGG_CRC_OFFSET: usize = 22;

/// Header type flag: page contains data of a packet continued from previous page.
pub const CONTINUATION: u8 = 0x01;

/// Header type flag: first page of a logical bitstream (beginning of stream).
pub const BOS: u8 = 0x02;

/// Header type flag: last page of a logical bitstream (end of stream).
pub const EOS: u8 = 0x04;

/// Ogg CRC-32 generator polynomial (MSB-first, direct).
pub const OGG_CRC32_POLY: u32 = 0x04C1_1DB7;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Parsed RFC 3533 Ogg page header (27-byte fixed prefix + up to 255-byte lacing table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OggPageHeader {
    /// Capture pattern (`b"OggS"`).
    pub capture_pattern: [u8; 4],
    /// Stream structure version (`0`).
    pub version: u8,
    /// Header type bitmask (`CONTINUATION | BOS | EOS`).
    pub header_type: u8,
    /// Absolute granule position (LE `u64`).
    pub granule_position: u64,
    /// Unique serial number identifying the logical bitstream.
    pub bitstream_serial_number: u32,
    /// Monotonically increasing page sequence number.
    pub page_sequence_number: u32,
    /// CRC-32 checksum of the entire page with bytes `22..26` zeroed.
    pub crc_checksum: u32,
    /// Number of valid entries in `segment_table`.
    pub page_segments: u8,
    /// Lacing value table (first `page_segments` bytes are active).
    pub segment_table: [u8; OGG_MAX_SEGMENTS],
}

fn read_u8(buf: &[u8], offset: usize) -> Result<u8, Errno> {
    buf.get(offset).copied().ok_or(Errno::Einval)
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

fn crc32_byte(mut crc: u32, byte: u8) -> u32 {
    crc ^= u32::from(byte) << 24;
    for _ in 0..8 {
        if (crc & 0x8000_0000) != 0 {
            crc = (crc << 1) ^ OGG_CRC32_POLY;
        } else {
            crc <<= 1;
        }
    }
    crc
}

/// Update an Ogg CRC-32 checksum (MSB-first, polynomial `0x04C1_1DB7`, init `0`, no xorout).
pub fn ogg_crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = crc32_byte(crc, b);
    }
    crc
}

/// Compute the Ogg CRC-32 checksum over `data`.
pub fn ogg_crc32(data: &[u8]) -> u32 {
    ogg_crc32_update(0, data)
}

/// Compute the Ogg page CRC-32 treating checksum bytes `22..26` as zero.
pub fn compute_page_crc(page: &[u8]) -> Result<u32, Errno> {
    let crc_end = OGG_CRC_OFFSET.checked_add(4).ok_or(Errno::Einval)?;
    let head = page.get(..OGG_CRC_OFFSET).ok_or(Errno::Einval)?;
    let tail = page.get(crc_end..).ok_or(Errno::Einval)?;
    let mut crc = ogg_crc32_update(0, head);
    crc = ogg_crc32_update(crc, &[0u8; 4]);
    Ok(ogg_crc32_update(crc, tail))
}

/// Verify that `page` matches its stored LE CRC-32 at bytes `22..26`.
pub fn verify_page_crc(page: &[u8]) -> Result<bool, Errno> {
    let stored = read_u32_le(page, OGG_CRC_OFFSET)?;
    let computed = compute_page_crc(page)?;
    Ok(stored == computed)
}

impl OggPageHeader {
    /// Validate capture pattern and stream structure version.
    pub const fn validate(&self) -> Result<(), Errno> {
        let cap = self.capture_pattern;
        if cap[0] != OGG_CAPTURE_PATTERN[0]
            || cap[1] != OGG_CAPTURE_PATTERN[1]
            || cap[2] != OGG_CAPTURE_PATTERN[2]
            || cap[3] != OGG_CAPTURE_PATTERN[3]
        {
            return Err(Errno::Einval);
        }
        if self.version != OGG_VERSION {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Return the active portion of the segment table (`0..page_segments`).
    pub fn segments(&self) -> &[u8] {
        let count = usize::from(self.page_segments);
        self.segment_table.get(..count).unwrap_or(&[])
    }

    /// Sum the active lacing values to obtain the page payload length in bytes.
    pub fn payload_len(&self) -> Result<usize, Errno> {
        let mut total: usize = 0;
        for &seg in self.segments() {
            total = total.checked_add(usize::from(seg)).ok_or(Errno::Einval)?;
        }
        Ok(total)
    }

    /// Total encoded header length (`27 + page_segments`).
    pub fn header_len(&self) -> Result<usize, Errno> {
        OGG_BASE_HEADER_LEN
            .checked_add(usize::from(self.page_segments))
            .ok_or(Errno::Einval)
    }

    /// Decode and validate an Ogg page header, returning `(header, consumed_bytes)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Errno> {
        if buf.len() < OGG_BASE_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let cap_slice = buf.get(0..4).ok_or(Errno::Einval)?;
        let capture_pattern: [u8; 4] = cap_slice.try_into().map_err(|_| Errno::Einval)?;
        let version = read_u8(buf, 4)?;
        let header_type = read_u8(buf, 5)?;
        let granule_position = read_u64_le(buf, 6)?;
        let bitstream_serial_number = read_u32_le(buf, 14)?;
        let page_sequence_number = read_u32_le(buf, 18)?;
        let crc_checksum = read_u32_le(buf, OGG_CRC_OFFSET)?;
        let page_segments = read_u8(buf, 26)?;

        let seg_count = usize::from(page_segments);
        let seg_end = OGG_BASE_HEADER_LEN
            .checked_add(seg_count)
            .ok_or(Errno::Einval)?;
        let seg_slice = buf.get(OGG_BASE_HEADER_LEN..seg_end).ok_or(Errno::Einval)?;
        let mut segment_table = [0u8; OGG_MAX_SEGMENTS];
        if let Some(dst) = segment_table.get_mut(..seg_count) {
            dst.copy_from_slice(seg_slice);
        }

        let hdr = Self {
            capture_pattern,
            version,
            header_type,
            granule_position,
            bitstream_serial_number,
            page_sequence_number,
            crc_checksum,
            page_segments,
            segment_table,
        };
        hdr.validate()?;
        Ok((hdr, seg_end))
    }

    /// Validate and encode this Ogg page header into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let total = self.header_len()?;
        if out.len() < total {
            return Err(Errno::Einval);
        }
        write_bytes(out, 0, &self.capture_pattern)?;
        write_bytes(out, 4, &[self.version, self.header_type])?;
        write_bytes(out, 6, &self.granule_position.to_le_bytes())?;
        write_bytes(out, 14, &self.bitstream_serial_number.to_le_bytes())?;
        write_bytes(out, 18, &self.page_sequence_number.to_le_bytes())?;
        write_bytes(out, OGG_CRC_OFFSET, &self.crc_checksum.to_le_bytes())?;
        write_bytes(out, 26, &[self.page_segments])?;
        write_bytes(out, OGG_BASE_HEADER_LEN, self.segments())?;
        Ok(total)
    }

    /// Compute a deterministic 64-bit FNV-1a hash of the header fields and active segment table.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.capture_pattern);
        h = fnv1a_update(h, &[self.version, self.header_type]);
        h = fnv1a_update(h, &self.granule_position.to_le_bytes());
        h = fnv1a_update(h, &self.bitstream_serial_number.to_le_bytes());
        h = fnv1a_update(h, &self.page_sequence_number.to_le_bytes());
        h = fnv1a_update(h, &self.crc_checksum.to_le_bytes());
        h = fnv1a_update(h, &[self.page_segments]);
        h = fnv1a_update(h, self.segments());
        h
    }
}
