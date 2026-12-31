//! Deterministic, zero-allocation RFC 1952 GZIP member header and trailer codec and validator.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// GZIP identification byte 1 (`0x1F`).
pub const GZIP_ID1: u8 = 0x1F;

/// GZIP identification byte 2 (`0x8B`).
pub const GZIP_ID2: u8 = 0x8B;

/// GZIP compression method: deflate (`8`).
pub const GZIP_CM_DEFLATE: u8 = 8;

/// Fixed base header size in bytes.
pub const GZIP_MIN_HEADER_LEN: usize = 10;

/// GZIP trailer size in bytes (`crc32` + `isize`).
pub const GZIP_TRAILER_LEN: usize = 8;

/// Flag: payload is probably ASCII text.
pub const FTEXT: u8 = 0x01;

/// Flag: 16-bit header CRC is present.
pub const FHCRC: u8 = 0x02;

/// Flag: optional extra field is present.
pub const FEXTRA: u8 = 0x04;

/// Flag: zero-terminated original filename is present.
pub const FNAME: u8 = 0x08;

/// Flag: zero-terminated comment is present.
pub const FCOMMENT: u8 = 0x10;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Parsed RFC 1952 GZIP member header (zero-copy borrowed slices).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GzipHeader<'a> {
    /// Header flags (`FLG`).
    pub flags: u8,
    /// Modification time (`MTIME`, Unix timestamp LE).
    pub mtime: u32,
    /// Extra compression flags (`XFL`).
    pub xfl: u8,
    /// Operating system identifier (`OS`).
    pub os: u8,
    /// Optional `FEXTRA` payload bytes.
    pub extra: Option<&'a [u8]>,
    /// Optional `FNAME` bytes (excluding terminating NUL).
    pub fname: Option<&'a [u8]>,
    /// Optional `FCOMMENT` bytes (excluding terminating NUL).
    pub fcomment: Option<&'a [u8]>,
    /// Optional 16-bit `FHCRC` header checksum (LE).
    pub hcrc: Option<u16>,
}

/// 8-byte RFC 1952 GZIP member trailer (little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GzipTrailer {
    /// CRC-32 of the uncompressed data.
    pub crc32: u32,
    /// Size of the uncompressed data modulo `2^32`.
    pub isize: u32,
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

fn read_cstr<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], Errno> {
    let rest = buf.get(*pos..).ok_or(Errno::Einval)?;
    let nul_rel = rest.iter().position(|&b| b == 0).ok_or(Errno::Einval)?;
    let data = rest.get(..nul_rel).ok_or(Errno::Einval)?;
    let step = nul_rel.checked_add(1).ok_or(Errno::Einval)?;
    *pos = pos.checked_add(step).ok_or(Errno::Einval)?;
    Ok(data)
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

impl<'a> GzipHeader<'a> {
    /// Parse and validate an RFC 1952 GZIP member header, returning `(header, consumed_bytes)`.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, usize), Errno> {
        if buf.len() < GZIP_MIN_HEADER_LEN {
            return Err(Errno::Einval);
        }
        if read_u8(buf, 0)? != GZIP_ID1 || read_u8(buf, 1)? != GZIP_ID2 {
            return Err(Errno::Einval);
        }
        if read_u8(buf, 2)? != GZIP_CM_DEFLATE {
            return Err(Errno::Einval);
        }
        let flags = read_u8(buf, 3)?;
        let mtime = read_u32_le(buf, 4)?;
        let xfl = read_u8(buf, 8)?;
        let os = read_u8(buf, 9)?;
        let mut pos = GZIP_MIN_HEADER_LEN;

        let extra = if (flags & FEXTRA) != 0 {
            let xlen = usize::from(read_u16_le(buf, pos)?);
            pos = pos.checked_add(2).ok_or(Errno::Einval)?;
            let end = pos.checked_add(xlen).ok_or(Errno::Einval)?;
            let slice = buf.get(pos..end).ok_or(Errno::Einval)?;
            pos = end;
            Some(slice)
        } else {
            None
        };

        let fname = if (flags & FNAME) != 0 {
            Some(read_cstr(buf, &mut pos)?)
        } else {
            None
        };

        let fcomment = if (flags & FCOMMENT) != 0 {
            Some(read_cstr(buf, &mut pos)?)
        } else {
            None
        };

        let hcrc = if (flags & FHCRC) != 0 {
            let val = read_u16_le(buf, pos)?;
            pos = pos.checked_add(2).ok_or(Errno::Einval)?;
            Some(val)
        } else {
            None
        };

        Ok((
            Self {
                flags,
                mtime,
                xfl,
                os,
                extra,
                fname,
                fcomment,
                hcrc,
            },
            pos,
        ))
    }

    /// Compute a deterministic 64-bit FNV-1a hash across the parsed header fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &[GZIP_ID1, GZIP_ID2, GZIP_CM_DEFLATE, self.flags]);
        h = fnv1a_update(h, &self.mtime.to_le_bytes());
        h = fnv1a_update(h, &[self.xfl, self.os]);
        if let Some(extra) = self.extra {
            h = fnv1a_update(h, &[1]);
            h = fnv1a_update(h, extra);
        } else {
            h = fnv1a_update(h, &[0]);
        }
        if let Some(fname) = self.fname {
            h = fnv1a_update(h, &[1]);
            h = fnv1a_update(h, fname);
        } else {
            h = fnv1a_update(h, &[0]);
        }
        if let Some(fcomment) = self.fcomment {
            h = fnv1a_update(h, &[1]);
            h = fnv1a_update(h, fcomment);
        } else {
            h = fnv1a_update(h, &[0]);
        }
        if let Some(hcrc) = self.hcrc {
            h = fnv1a_update(h, &[1]);
            h = fnv1a_update(h, &hcrc.to_le_bytes());
        } else {
            h = fnv1a_update(h, &[0]);
        }
        h
    }
}

impl GzipTrailer {
    /// Decode an 8-byte little-endian GZIP trailer.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < GZIP_TRAILER_LEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            crc32: read_u32_le(buf, 0)?,
            isize: read_u32_le(buf, 4)?,
        })
    }

    /// Encode this trailer into an 8-byte little-endian buffer.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Errno> {
        if out.len() < GZIP_TRAILER_LEN {
            return Err(Errno::Einval);
        }
        write_bytes(out, 0, &self.crc32.to_le_bytes())?;
        write_bytes(out, 4, &self.isize.to_le_bytes())?;
        Ok(())
    }

    /// Compute a deterministic 64-bit FNV-1a hash of the trailer fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.crc32.to_le_bytes());
        h = fnv1a_update(h, &self.isize.to_le_bytes());
        h
    }
}
