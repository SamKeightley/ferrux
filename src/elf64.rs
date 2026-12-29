// SPDX-License-Identifier: GPL-2.0-only
//! Safe slice-based static ELF64 loader matching `fs/binfmt_elf.c` validation rules.
//!
//! Parses ELF64 little-endian executables without raw pointer casts or `unsafe`.
//! Rejects malformed headers, unsupported architectures, and overflowing `PT_LOAD`
//! segments with `ENOEXEC`.

use crate::errno::Errno;
use crate::uapi::{PAGE_SIZE, ProtFlags, VirtAddr};

/// ELF magic bytes `\x7fELF`.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `ELFCLASS64`.
pub const ELFCLASS64: u8 = 2;
/// `ELFDATA2LSB` (little-endian).
pub const ELFDATA2LSB: u8 = 1;
/// `ET_EXEC` executable object.
pub const ET_EXEC: u16 = 2;
/// `ET_DYN` position-independent executable.
pub const ET_DYN: u16 = 3;
/// `EM_X86_64`.
pub const EM_X86_64: u16 = 62;
/// `PT_LOAD` loadable program segment.
pub const PT_LOAD: u32 = 1;
/// `PF_X` executable segment flag.
pub const PF_X: u32 = 0x1;
/// `PF_W` writable segment flag.
pub const PF_W: u32 = 0x2;
/// `PF_R` readable segment flag.
pub const PF_R: u32 = 0x4;

/// Maximum `PT_LOAD` segments accepted for a single static image.
pub const MAX_LOAD_SEGMENTS: usize = 8;

/// Validated loadable ELF64 segment descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadSegment {
    pub vaddr: VirtAddr,
    pub memsz: u64,
    pub file_offset: usize,
    pub filesz: usize,
    pub prot: ProtFlags,
}

/// Validated static ELF64 image ready to be mapped into an address space.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Elf64Image {
    pub entry: VirtAddr,
    pub segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS],
    pub segment_count: usize,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, Errno> {
    let slice = bytes
        .get(off..off.checked_add(2).ok_or(Errno::Noexec)?)
        .ok_or(Errno::Noexec)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Noexec)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, Errno> {
    let slice = bytes
        .get(off..off.checked_add(4).ok_or(Errno::Noexec)?)
        .ok_or(Errno::Noexec)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Noexec)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, Errno> {
    let slice = bytes
        .get(off..off.checked_add(8).ok_or(Errno::Noexec)?)
        .ok_or(Errno::Noexec)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Noexec)?;
    Ok(u64::from_le_bytes(arr))
}

/// Parse and validate a static little-endian `x86_64` ELF64 binary.
pub fn parse_elf64(bytes: &[u8]) -> Result<Elf64Image, Errno> {
    if bytes.len() < 64 {
        return Err(Errno::Noexec);
    }
    if bytes.get(0..4) != Some(&ELF_MAGIC) {
        return Err(Errno::Noexec);
    }
    if bytes.get(4) != Some(&ELFCLASS64) || bytes.get(5) != Some(&ELFDATA2LSB) {
        return Err(Errno::Noexec);
    }

    let e_type = read_u16_le(bytes, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(Errno::Noexec);
    }
    let e_machine = read_u16_le(bytes, 18)?;
    if e_machine != EM_X86_64 {
        return Err(Errno::Noexec);
    }

    let e_entry = read_u64_le(bytes, 24)?;
    let e_phoff = usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| Errno::Noexec)?;
    let e_phentsize = usize::from(read_u16_le(bytes, 54)?);
    let e_phnum = usize::from(read_u16_le(bytes, 56)?);

    if e_phentsize < 56 || e_phnum == 0 {
        return Err(Errno::Noexec);
    }

    let mut segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS] = [None; MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;

    for idx in 0..e_phnum {
        let off = idx
            .checked_mul(e_phentsize)
            .and_then(|o| e_phoff.checked_add(o))
            .ok_or(Errno::Noexec)?;
        let p_type = read_u32_le(bytes, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        if segment_count >= MAX_LOAD_SEGMENTS {
            return Err(Errno::Noexec);
        }

        let p_flags = read_u32_le(bytes, off.checked_add(4).ok_or(Errno::Noexec)?)?;
        let p_offset = usize::try_from(read_u64_le(
            bytes,
            off.checked_add(8).ok_or(Errno::Noexec)?,
        )?)
        .map_err(|_| Errno::Noexec)?;
        let p_vaddr = read_u64_le(bytes, off.checked_add(16).ok_or(Errno::Noexec)?)?;
        let p_filesz_u64 = read_u64_le(bytes, off.checked_add(32).ok_or(Errno::Noexec)?)?;
        let p_memsz = read_u64_le(bytes, off.checked_add(40).ok_or(Errno::Noexec)?)?;

        if p_filesz_u64 > p_memsz || p_memsz == 0 {
            return Err(Errno::Noexec);
        }
        let p_filesz = usize::try_from(p_filesz_u64).map_err(|_| Errno::Noexec)?;
        let file_end = p_offset.checked_add(p_filesz).ok_or(Errno::Noexec)?;
        if file_end > bytes.len() {
            return Err(Errno::Noexec);
        }
        let vaddr = VirtAddr(p_vaddr);
        if !vaddr.is_page_aligned() {
            let _ = vaddr.checked_add(p_memsz).ok_or(Errno::Noexec)?;
        }
        if vaddr.checked_add(p_memsz).is_none() || p_memsz > PAGE_SIZE.saturating_mul(65_536) {
            return Err(Errno::Noexec);
        }

        let prot = ProtFlags {
            read: (p_flags & PF_R) != 0,
            write: (p_flags & PF_W) != 0,
            exec: (p_flags & PF_X) != 0,
        };
        if let Some(slot) = segments.get_mut(segment_count) {
            *slot = Some(LoadSegment {
                vaddr,
                memsz: p_memsz,
                file_offset: p_offset,
                filesz: p_filesz,
                prot,
            });
            segment_count = segment_count.saturating_add(1);
        }
    }

    if segment_count == 0 {
        return Err(Errno::Noexec);
    }

    Ok(Elf64Image {
        entry: VirtAddr(e_entry),
        segments,
        segment_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64() -> [u8; 128] {
        let mut buf = [0u8; 128];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());

        // PT_LOAD header at offset 64
        buf[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[68..72].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        buf[72..80].copy_from_slice(&120u64.to_le_bytes());
        buf[80..88].copy_from_slice(&0x401000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&8u64.to_le_bytes());
        buf[104..112].copy_from_slice(&4096u64.to_le_bytes());
        buf
    }

    #[test]
    fn parse_elf64_accepts_valid_static_image_and_rejects_bad_magic() {
        let buf = minimal_elf64();
        let img = parse_elf64(&buf);
        assert!(img.is_ok());
        if let Ok(parsed) = img {
            assert_eq!(parsed.entry, VirtAddr(0x401000));
            assert_eq!(parsed.segment_count, 1);
            assert!(parsed.segments[0].is_some());
        }

        let mut bad = buf;
        bad[0] = 0x00;
        assert_eq!(parse_elf64(&bad), Err(Errno::Noexec));
    }
}
