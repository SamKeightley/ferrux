// SPDX-License-Identifier: GPL-2.0-only

//! ELF64 program header descriptors, protection flags, and segment validation.

use ferrux_types::{Errno, PAGE_MASK, PAGE_SIZE, VirtAddr};

use crate::header::{TASK_SIZE, read_u32_le, read_u64_le};

/// `PT_LOAD` loadable program segment.
pub const PT_LOAD: u32 = 1;
/// `PT_INTERP` program interpreter path segment.
pub const PT_INTERP: u32 = 3;
/// `PT_PHDR` program header table location segment.
pub const PT_PHDR: u32 = 6;
/// `PT_TLS` thread-local storage template segment.
pub const PT_TLS: u32 = 7;
/// `PT_GNU_STACK` stack protection flags segment.
pub const PT_GNU_STACK: u32 = 0x6474_e551;
/// `PF_X` executable segment flag.
pub const PF_X: u32 = 0x1;
/// `PF_W` writable segment flag.
pub const PF_W: u32 = 0x2;
/// `PF_R` readable segment flag.
pub const PF_R: u32 = 0x4;

/// Maximum `PT_LOAD` segments accepted for a single static image.
pub const MAX_LOAD_SEGMENTS: usize = 8;
/// Maximum permitted `p_memsz` for a single `PT_LOAD` segment (256 MiB).
pub const MAX_SEGMENT_MEMSZ: u64 = PAGE_SIZE.saturating_mul(65_536);

/// Memory protection flags decoded from an ELF64 program header (`p_flags`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProtFlags {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl ProtFlags {
    /// Decodes ELF64 `PF_R`, `PF_W`, and `PF_X` bits into `ProtFlags`.
    #[must_use]
    pub const fn from_elf_flags(p_flags: u32) -> Self {
        Self {
            read: (p_flags & PF_R) != 0,
            write: (p_flags & PF_W) != 0,
            exec: (p_flags & PF_X) != 0,
        }
    }

    /// Returns `true` if the segment violates W^X (both writable and executable).
    #[must_use]
    pub const fn is_wx(self) -> bool {
        self.write && self.exec
    }
}

/// Validated loadable ELF64 segment descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadSegment {
    pub vaddr: VirtAddr,
    pub memsz: u64,
    pub file_offset: usize,
    pub filesz: usize,
    pub align: u64,
    pub prot: ProtFlags,
}

impl LoadSegment {
    /// Returns the exclusive virtual end address (`vaddr + memsz`), or `None` on overflow.
    #[must_use]
    pub const fn end_vaddr(self) -> Option<VirtAddr> {
        self.vaddr.checked_add(self.memsz)
    }

    /// Returns `true` if `addr` lies within `[vaddr, vaddr + memsz)`.
    #[must_use]
    pub const fn contains_vaddr(self, addr: VirtAddr) -> bool {
        match self.end_vaddr() {
            Some(end) => addr.0 >= self.vaddr.0 && addr.0 < end.0,
            None => false,
        }
    }

    /// Returns `true` if this segment's virtual range overlaps `other`.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        match (self.end_vaddr(), other.end_vaddr()) {
            (Some(self_end), Some(other_end)) => {
                self.vaddr.0 < other_end.0 && other.vaddr.0 < self_end.0
            }
            _ => true,
        }
    }

    /// Returns `true` if the page-rounded `[align_down(vaddr), align_up(vaddr + memsz))`
    /// mappings of `self` and `other` overlap (preventing mixed-permission / W^X page aliasing).
    #[must_use]
    pub const fn overlaps_pages(self, other: Self) -> bool {
        let (Some(a_end), Some(b_end)) = (self.end_vaddr(), other.end_vaddr()) else {
            return true;
        };
        let (Some(a_page_end), Some(b_page_end)) = (a_end.align_up_page(), b_end.align_up_page())
        else {
            return true;
        };
        let a_page_start = self.vaddr.0 & !PAGE_MASK;
        let b_page_start = other.vaddr.0 & !PAGE_MASK;
        a_page_start < b_page_end.0 && b_page_start < a_page_end.0
    }
}

/// Metadata extracted from a `PT_TLS` program header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsSegment {
    pub vaddr: VirtAddr,
    pub file_offset: usize,
    pub filesz: usize,
    pub memsz: u64,
    pub align: u64,
}

impl TlsSegment {
    /// Returns the exclusive virtual end address (`vaddr + memsz`), or `None` on overflow.
    #[must_use]
    pub const fn end_vaddr(self) -> Option<VirtAddr> {
        self.vaddr.checked_add(self.memsz)
    }
}

/// Metadata extracted from a `PT_PHDR` program header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhdrSegment {
    pub vaddr: VirtAddr,
    pub file_offset: usize,
    pub filesz: usize,
    pub memsz: u64,
    pub align: u64,
}

impl PhdrSegment {
    /// Returns the exclusive virtual end address (`vaddr + memsz`), or `None` on overflow.
    #[must_use]
    pub const fn end_vaddr(self) -> Option<VirtAddr> {
        self.vaddr.checked_add(self.memsz)
    }
}

/// Metadata extracted from a `PT_GNU_STACK` program header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GnuStackSegment {
    pub prot: ProtFlags,
}

impl GnuStackSegment {
    /// Returns `true` if `PT_GNU_STACK` requests an executable stack (`PF_X`).
    #[must_use]
    pub const fn is_executable(self) -> bool {
        self.prot.exec
    }
}

pub(crate) struct RawPhdr {
    pub(crate) p_type: u32,
    pub(crate) p_flags: u32,
    pub(crate) p_offset_u64: u64,
    pub(crate) p_offset: usize,
    pub(crate) p_vaddr: u64,
    pub(crate) p_filesz_u64: u64,
    pub(crate) p_filesz: usize,
    pub(crate) p_memsz: u64,
    pub(crate) p_align: u64,
}

pub(crate) fn read_phdr(bytes: &[u8], off: usize) -> Result<RawPhdr, Errno> {
    let p_type = read_u32_le(bytes, off)?;
    let p_flags = read_u32_le(bytes, off.checked_add(4).ok_or(Errno::Enoexec)?)?;
    let p_offset_u64 = read_u64_le(bytes, off.checked_add(8).ok_or(Errno::Enoexec)?)?;
    let p_offset = usize::try_from(p_offset_u64).map_err(|_| Errno::Enoexec)?;
    let p_vaddr = read_u64_le(bytes, off.checked_add(16).ok_or(Errno::Enoexec)?)?;
    let p_filesz_u64 = read_u64_le(bytes, off.checked_add(32).ok_or(Errno::Enoexec)?)?;
    let p_filesz = usize::try_from(p_filesz_u64).map_err(|_| Errno::Enoexec)?;
    let p_memsz = read_u64_le(bytes, off.checked_add(40).ok_or(Errno::Enoexec)?)?;
    let p_align = read_u64_le(bytes, off.checked_add(48).ok_or(Errno::Enoexec)?)?;
    Ok(RawPhdr {
        p_type,
        p_flags,
        p_offset_u64,
        p_offset,
        p_vaddr,
        p_filesz_u64,
        p_filesz,
        p_memsz,
        p_align,
    })
}

pub(crate) fn check_segment_alignment(
    vaddr: VirtAddr,
    p_offset: u64,
    p_align: u64,
) -> Result<(), Errno> {
    if p_align == 0 {
        if !vaddr.is_page_aligned() {
            return Err(Errno::Enoexec);
        }
        return Ok(());
    }
    if p_align == 1 {
        if (vaddr.0 & PAGE_MASK) != (p_offset & PAGE_MASK) {
            return Err(Errno::Enoexec);
        }
        return Ok(());
    }
    if !p_align.is_power_of_two() {
        return Err(Errno::Enoexec);
    }
    let mask = p_align.checked_sub(1).ok_or(Errno::Enoexec)? | PAGE_MASK;
    if (vaddr.0 & mask) != (p_offset & mask) {
        return Err(Errno::Enoexec);
    }
    Ok(())
}

pub(crate) fn parse_load_segment(bytes: &[u8], raw: &RawPhdr) -> Result<LoadSegment, Errno> {
    if raw.p_filesz_u64 > raw.p_memsz || raw.p_memsz == 0 {
        return Err(Errno::Enoexec);
    }
    if raw.p_memsz > MAX_SEGMENT_MEMSZ {
        return Err(Errno::Enoexec);
    }

    let file_end = raw
        .p_offset
        .checked_add(raw.p_filesz)
        .ok_or(Errno::Enoexec)?;
    if file_end > bytes.len() {
        return Err(Errno::Enoexec);
    }

    let vaddr = VirtAddr(raw.p_vaddr);
    if vaddr.0 == 0 {
        return Err(Errno::Enoexec);
    }
    let end_vaddr = vaddr.checked_add(raw.p_memsz).ok_or(Errno::Enoexec)?;
    let page_end = end_vaddr.align_up_page().ok_or(Errno::Enoexec)?;
    if page_end.0 > TASK_SIZE {
        return Err(Errno::Enoexec);
    }

    check_segment_alignment(vaddr, raw.p_offset_u64, raw.p_align)?;

    let prot = ProtFlags::from_elf_flags(raw.p_flags);
    if prot.is_wx() {
        return Err(Errno::Enoexec);
    }

    Ok(LoadSegment {
        vaddr,
        memsz: raw.p_memsz,
        file_offset: raw.p_offset,
        filesz: raw.p_filesz,
        align: raw.p_align,
        prot,
    })
}

pub(crate) fn parse_tls_segment(bytes: &[u8], raw: &RawPhdr) -> Result<TlsSegment, Errno> {
    if raw.p_filesz_u64 > raw.p_memsz {
        return Err(Errno::Enoexec);
    }
    let file_end = raw
        .p_offset
        .checked_add(raw.p_filesz)
        .ok_or(Errno::Enoexec)?;
    if file_end > bytes.len() {
        return Err(Errno::Enoexec);
    }
    let vaddr = VirtAddr(raw.p_vaddr);
    if vaddr.checked_add(raw.p_memsz).is_none() {
        return Err(Errno::Enoexec);
    }
    if raw.p_align != 0 && !raw.p_align.is_power_of_two() {
        return Err(Errno::Enoexec);
    }
    Ok(TlsSegment {
        vaddr,
        file_offset: raw.p_offset,
        filesz: raw.p_filesz,
        memsz: raw.p_memsz,
        align: raw.p_align,
    })
}

pub(crate) fn parse_phdr_segment(bytes: &[u8], raw: &RawPhdr) -> Result<PhdrSegment, Errno> {
    if raw.p_filesz_u64 > raw.p_memsz {
        return Err(Errno::Enoexec);
    }
    let file_end = raw
        .p_offset
        .checked_add(raw.p_filesz)
        .ok_or(Errno::Enoexec)?;
    if file_end > bytes.len() {
        return Err(Errno::Enoexec);
    }
    let vaddr = VirtAddr(raw.p_vaddr);
    if vaddr.checked_add(raw.p_memsz).is_none() {
        return Err(Errno::Enoexec);
    }
    if raw.p_align != 0 && !raw.p_align.is_power_of_two() {
        return Err(Errno::Enoexec);
    }
    Ok(PhdrSegment {
        vaddr,
        file_offset: raw.p_offset,
        filesz: raw.p_filesz,
        memsz: raw.p_memsz,
        align: raw.p_align,
    })
}
