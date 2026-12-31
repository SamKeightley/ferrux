#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Mach-O 64-bit little-endian magic value.
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;

/// Encoded byte length of `MachHeader64`.
pub const MACH_HEADER_64_SIZE: usize = 32;

/// Encoded byte length of `LoadCommandHeader`.
pub const LOAD_COMMAND_HEADER_SIZE: usize = 8;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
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

/// 32-byte little-endian Mach-O 64-bit file header (`mach_header_64`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MachHeader64 {
    pub magic: u32,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl MachHeader64 {
    /// Validates magic (`MH_MAGIC_64`) and that `reserved == 0`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != MH_MAGIC_64 || self.reserved != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes the overflow-safe byte offset where the load commands section ends
    /// (`MACH_HEADER_64_SIZE + sizeofcmds`).
    pub fn total_commands_end(&self) -> Result<usize, Errno> {
        let size = usize::try_from(self.sizeofcmds).map_err(|_| Errno::Einval)?;
        MACH_HEADER_64_SIZE.checked_add(size).ok_or(Errno::Einval)
    }

    /// Validates invariants and encodes the header into 32 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; MACH_HEADER_64_SIZE], Errno> {
        self.validate()?;
        let mut out = [0u8; MACH_HEADER_64_SIZE];
        write_slice(&mut out, 0, &self.magic.to_le_bytes())?;
        write_slice(&mut out, 4, &self.cputype.to_le_bytes())?;
        write_slice(&mut out, 8, &self.cpusubtype.to_le_bytes())?;
        write_slice(&mut out, 12, &self.filetype.to_le_bytes())?;
        write_slice(&mut out, 16, &self.ncmds.to_le_bytes())?;
        write_slice(&mut out, 20, &self.sizeofcmds.to_le_bytes())?;
        write_slice(&mut out, 24, &self.flags.to_le_bytes())?;
        write_slice(&mut out, 28, &self.reserved.to_le_bytes())?;
        Ok(out)
    }

    /// Decodes a 32-byte little-endian `MachHeader64` and validates invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..MACH_HEADER_64_SIZE).ok_or(Errno::Einval)?;
        let header = Self {
            magic: read_u32_le(slice, 0)?,
            cputype: read_u32_le(slice, 4)?,
            cpusubtype: read_u32_le(slice, 8)?,
            filetype: read_u32_le(slice, 12)?,
            ncmds: read_u32_le(slice, 16)?,
            sizeofcmds: read_u32_le(slice, 20)?,
            flags: read_u32_le(slice, 24)?,
            reserved: read_u32_le(slice, 28)?,
        };
        header.validate()?;
        Ok(header)
    }

    /// Creates a zero-copy iterator over the load commands following this header in `image`.
    pub fn load_commands<'a>(&self, image: &'a [u8]) -> Result<LoadCommandIter<'a>, Errno> {
        let end = self.total_commands_end()?;
        let cmds_bytes = image.get(MACH_HEADER_64_SIZE..end).ok_or(Errno::Einval)?;
        Ok(LoadCommandIter {
            bytes: cmds_bytes,
            offset: 0,
            remaining: self.ncmds,
        })
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.magic.to_le_bytes());
        h = fnv1a_update(h, &self.cputype.to_le_bytes());
        h = fnv1a_update(h, &self.cpusubtype.to_le_bytes());
        h = fnv1a_update(h, &self.filetype.to_le_bytes());
        h = fnv1a_update(h, &self.ncmds.to_le_bytes());
        h = fnv1a_update(h, &self.sizeofcmds.to_le_bytes());
        h = fnv1a_update(h, &self.flags.to_le_bytes());
        h = fnv1a_update(h, &self.reserved.to_le_bytes());
        h
    }
}

/// 8-byte little-endian Mach-O load command header (`load_command`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct LoadCommandHeader {
    pub cmd: u32,
    pub cmdsize: u32,
}

impl LoadCommandHeader {
    /// Validates that `cmdsize >= 8` and is 4-byte aligned.
    pub fn validate(&self) -> Result<(), Errno> {
        let min_size = u32::try_from(LOAD_COMMAND_HEADER_SIZE).map_err(|_| Errno::Einval)?;
        if self.cmdsize < min_size || (self.cmdsize & 3) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Validates invariants and encodes the command header into 8 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; LOAD_COMMAND_HEADER_SIZE], Errno> {
        self.validate()?;
        let mut out = [0u8; LOAD_COMMAND_HEADER_SIZE];
        write_slice(&mut out, 0, &self.cmd.to_le_bytes())?;
        write_slice(&mut out, 4, &self.cmdsize.to_le_bytes())?;
        Ok(out)
    }

    /// Decodes an 8-byte little-endian `LoadCommandHeader` and validates invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes
            .get(0..LOAD_COMMAND_HEADER_SIZE)
            .ok_or(Errno::Einval)?;
        let header = Self {
            cmd: read_u32_le(slice, 0)?,
            cmdsize: read_u32_le(slice, 4)?,
        };
        header.validate()?;
        Ok(header)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the command header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.cmd.to_le_bytes());
        h = fnv1a_update(h, &self.cmdsize.to_le_bytes());
        h
    }
}

/// Zero-copy iterator yielding `(LoadCommandHeader, payload)` pairs, where `payload`
/// is the slice immediately following the 8-byte `LoadCommandHeader`.
#[derive(Debug, Copy, Clone)]
pub struct LoadCommandIter<'a> {
    bytes: &'a [u8],
    offset: usize,
    remaining: u32,
}

impl<'a> LoadCommandIter<'a> {
    /// Constructs a new iterator over raw load command bytes for `ncmds` commands.
    #[must_use]
    pub fn new(bytes: &'a [u8], ncmds: u32) -> Self {
        Self {
            bytes,
            offset: 0,
            remaining: ncmds,
        }
    }
}

impl<'a> Iterator for LoadCommandIter<'a> {
    type Item = Result<(LoadCommandHeader, &'a [u8]), Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let tail = match self.bytes.get(self.offset..) {
            Some(t) => t,
            None => {
                self.remaining = 0;
                return Some(Err(Errno::Einval));
            }
        };
        let hdr = match LoadCommandHeader::decode(tail) {
            Ok(h) => h,
            Err(e) => {
                self.remaining = 0;
                return Some(Err(e));
            }
        };
        let cmdsize = match usize::try_from(hdr.cmdsize) {
            Ok(s) => s,
            Err(_) => {
                self.remaining = 0;
                return Some(Err(Errno::Einval));
            }
        };
        let cmd_end = match self.offset.checked_add(cmdsize) {
            Some(e) => e,
            None => {
                self.remaining = 0;
                return Some(Err(Errno::Einval));
            }
        };
        let payload_start = match self.offset.checked_add(LOAD_COMMAND_HEADER_SIZE) {
            Some(s) => s,
            None => {
                self.remaining = 0;
                return Some(Err(Errno::Einval));
            }
        };
        let payload = match self.bytes.get(payload_start..cmd_end) {
            Some(p) => p,
            None => {
                self.remaining = 0;
                return Some(Err(Errno::Einval));
            }
        };

        self.offset = cmd_end;
        self.remaining = self.remaining.saturating_sub(1);
        Some(Ok((hdr, payload)))
    }
}
