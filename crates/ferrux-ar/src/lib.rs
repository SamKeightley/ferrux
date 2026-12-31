#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// UNIX `ar` archive global magic header (8 bytes: `"!<arch>\n"`).
pub const AR_GLOBAL_MAGIC: [u8; 8] = *b"!<arch>\n";

/// Encoded byte length of a UNIX `ar` member header.
pub const AR_MEMBER_HEADER_SIZE: usize = 60;

/// Member header terminator bytes (``"`\n"``).
pub const AR_MEMBER_TERMINATOR: [u8; 2] = [0x60, 0x0A];

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(())
}

fn parse_ascii_radix(field: &[u8], radix: u32) -> Result<u64, Errno> {
    let mut end = field.len();
    while end > 0 {
        let prev = end.saturating_sub(1);
        match field.get(prev) {
            Some(&b' ') => end = prev,
            _ => break,
        }
    }
    let trimmed = field.get(0..end).ok_or(Errno::Einval)?;
    if trimmed.is_empty() {
        return Err(Errno::Einval);
    }

    let radix_u64 = u64::from(radix);
    let mut value: u64 = 0;
    for &b in trimmed {
        let digit = if b.is_ascii_digit() {
            u32::from(b.saturating_sub(b'0'))
        } else {
            return Err(Errno::Einval);
        };
        if digit >= radix {
            return Err(Errno::Einval);
        }
        value = value
            .checked_mul(radix_u64)
            .and_then(|v| v.checked_add(u64::from(digit)))
            .ok_or(Errno::Einval)?;
    }
    Ok(value)
}

fn format_ascii_radix(mut value: u64, radix: u64, out: &mut [u8]) -> Result<(), Errno> {
    if out.is_empty() {
        return Err(Errno::Einval);
    }
    for slot in out.iter_mut() {
        *slot = b' ';
    }

    let mut tmp = [0u8; 24];
    let mut count: usize = 0;
    if value == 0 {
        let slot = tmp.get_mut(0).ok_or(Errno::Einval)?;
        *slot = b'0';
        count = 1;
    } else {
        while value > 0 {
            let rem = value.checked_rem(radix).ok_or(Errno::Einval)?;
            let digit = u8::try_from(rem).map_err(|_| Errno::Einval)?;
            let slot = tmp.get_mut(count).ok_or(Errno::Einval)?;
            *slot = b'0'.checked_add(digit).ok_or(Errno::Einval)?;
            count = count.checked_add(1).ok_or(Errno::Einval)?;
            value = value.checked_div(radix).ok_or(Errno::Einval)?;
        }
    }

    if count > out.len() {
        return Err(Errno::Einval);
    }
    for i in 0..count {
        let src_idx = count.saturating_sub(1).saturating_sub(i);
        let ch = tmp.get(src_idx).copied().ok_or(Errno::Einval)?;
        let dst_slot = out.get_mut(i).ok_or(Errno::Einval)?;
        *dst_slot = ch;
    }
    Ok(())
}

/// Validates that `bytes` starts with the 8-byte `"!<arch>\n"` global archive magic.
pub fn check_global_magic(bytes: &[u8]) -> Result<(), Errno> {
    let head = bytes.get(0..AR_GLOBAL_MAGIC.len()).ok_or(Errno::Einval)?;
    if head != AR_GLOBAL_MAGIC.as_slice() {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Aligns a member byte size up to an even-byte boundary (overflow-safe).
pub fn align2(size: u64) -> Result<u64, Errno> {
    if (size & 1) == 0 {
        Ok(size)
    } else {
        size.checked_add(1).ok_or(Errno::Einval)
    }
}

/// UNIX `ar` 60-byte ASCII member header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ArMemberHeader {
    pub name: [u8; 16],
    pub mtime: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub size: u64,
}

impl ArMemberHeader {
    /// Returns `name` with trailing ASCII spaces trimmed.
    #[must_use]
    pub fn name_trimmed(&self) -> &[u8] {
        let mut end = self.name.len();
        while end > 0 {
            let prev = end.saturating_sub(1);
            match self.name.get(prev) {
                Some(&b' ') => end = prev,
                _ => break,
            }
        }
        self.name.get(0..end).unwrap_or(&[])
    }

    /// Encodes the member header into 60 ASCII bytes with trailing `[0x60, 0x0A]`.
    pub fn encode(&self) -> Result<[u8; AR_MEMBER_HEADER_SIZE], Errno> {
        let mut out = [b' '; AR_MEMBER_HEADER_SIZE];
        write_slice(&mut out, 0, &self.name)?;
        format_ascii_radix(self.mtime, 10, out.get_mut(16..28).ok_or(Errno::Einval)?)?;
        format_ascii_radix(
            u64::from(self.uid),
            10,
            out.get_mut(28..34).ok_or(Errno::Einval)?,
        )?;
        format_ascii_radix(
            u64::from(self.gid),
            10,
            out.get_mut(34..40).ok_or(Errno::Einval)?,
        )?;
        format_ascii_radix(
            u64::from(self.mode),
            8,
            out.get_mut(40..48).ok_or(Errno::Einval)?,
        )?;
        format_ascii_radix(self.size, 10, out.get_mut(48..58).ok_or(Errno::Einval)?)?;
        write_slice(&mut out, 58, &AR_MEMBER_TERMINATOR)?;
        Ok(out)
    }

    /// Decodes a 60-byte ASCII member header, validating decimal/octal fields and terminator.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes
            .get(0..AR_MEMBER_HEADER_SIZE)
            .ok_or(Errno::Einval)?;
        let term = slice.get(58..60).ok_or(Errno::Einval)?;
        if term != AR_MEMBER_TERMINATOR.as_slice() {
            return Err(Errno::Einval);
        }

        let name: [u8; 16] = slice
            .get(0..16)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let mtime = parse_ascii_radix(slice.get(16..28).ok_or(Errno::Einval)?, 10)?;
        let uid_u64 = parse_ascii_radix(slice.get(28..34).ok_or(Errno::Einval)?, 10)?;
        let gid_u64 = parse_ascii_radix(slice.get(34..40).ok_or(Errno::Einval)?, 10)?;
        let mode_u64 = parse_ascii_radix(slice.get(40..48).ok_or(Errno::Einval)?, 8)?;
        let size = parse_ascii_radix(slice.get(48..58).ok_or(Errno::Einval)?, 10)?;

        Ok(Self {
            name,
            mtime,
            uid: u32::try_from(uid_u64).map_err(|_| Errno::Einval)?,
            gid: u32::try_from(gid_u64).map_err(|_| Errno::Einval)?,
            mode: u32::try_from(mode_u64).map_err(|_| Errno::Einval)?,
            size,
        })
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all member header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.name);
        h = fnv1a_update(h, &self.mtime.to_le_bytes());
        h = fnv1a_update(h, &self.uid.to_le_bytes());
        h = fnv1a_update(h, &self.gid.to_le_bytes());
        h = fnv1a_update(h, &self.mode.to_le_bytes());
        h = fnv1a_update(h, &self.size.to_le_bytes());
        h
    }
}
