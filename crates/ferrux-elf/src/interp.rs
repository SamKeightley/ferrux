// SPDX-License-Identifier: GPL-2.0-only

//! `PT_INTERP` program interpreter path metadata and validation.

use ferrux_types::Errno;

use crate::phdr::RawPhdr;

/// Maximum permitted `PT_INTERP` byte length including trailing NUL (`PATH_MAX`).
pub const MAX_INTERP_LEN: usize = 4096;

/// Metadata extracted from a `PT_INTERP` program header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterpSegment {
    pub file_offset: usize,
    pub filesz: usize,
}

impl InterpSegment {
    /// Returns the raw interpreter bytes (including the trailing NUL) from `image_bytes`.
    pub fn as_bytes(self, image_bytes: &[u8]) -> Result<&[u8], Errno> {
        let end = self
            .file_offset
            .checked_add(self.filesz)
            .ok_or(Errno::Enoexec)?;
        image_bytes.get(self.file_offset..end).ok_or(Errno::Enoexec)
    }

    /// Returns the interpreter path bytes with the trailing NUL removed.
    pub fn as_path_bytes(self, image_bytes: &[u8]) -> Result<&[u8], Errno> {
        let raw = self.as_bytes(image_bytes)?;
        match raw.strip_suffix(&[0]) {
            Some(path) => Ok(path),
            None => Err(Errno::Enoexec),
        }
    }
}

pub(crate) fn parse_interp_segment(bytes: &[u8], raw: &RawPhdr) -> Result<InterpSegment, Errno> {
    if raw.p_filesz < 2 || raw.p_filesz > MAX_INTERP_LEN {
        return Err(Errno::Enoexec);
    }
    let file_end = raw
        .p_offset
        .checked_add(raw.p_filesz)
        .ok_or(Errno::Enoexec)?;
    let interp_bytes = bytes.get(raw.p_offset..file_end).ok_or(Errno::Enoexec)?;
    let Some((&0, prefix)) = interp_bytes.split_last() else {
        return Err(Errno::Enoexec);
    };
    if prefix.contains(&0) {
        return Err(Errno::Enoexec);
    }
    Ok(InterpSegment {
        file_offset: raw.p_offset,
        filesz: raw.p_filesz,
    })
}
