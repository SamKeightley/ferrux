// SPDX-License-Identifier: GPL-2.0-only

//! ELF64 image representation and top-level parser entry points.

use ferrux_types::{Errno, VirtAddr};

use crate::auxv::{AuxvBuilder, AuxvContext};
use crate::header::{ElfArch, parse_ehdr};
use crate::interp::{InterpSegment, parse_interp_segment};
use crate::phdr::{
    GnuStackSegment, LoadSegment, MAX_LOAD_SEGMENTS, PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_PHDR,
    PT_TLS, PhdrSegment, ProtFlags, TlsSegment, parse_load_segment, parse_phdr_segment,
    parse_tls_segment, read_phdr,
};

/// Validated static ELF64 image ready to be mapped into an address space.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Elf64Image {
    pub arch: ElfArch,
    pub elf_type: u16,
    pub entry: VirtAddr,
    pub phdr_offset: usize,
    pub phdr_entry_size: usize,
    pub phdr_count: usize,
    pub segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS],
    pub segment_count: usize,
    pub tls: Option<TlsSegment>,
    pub interp: Option<InterpSegment>,
    pub phdr: Option<PhdrSegment>,
    pub gnu_stack: Option<GnuStackSegment>,
}

impl Elf64Image {
    /// Iterates over the validated `PT_LOAD` segments in program-header order.
    pub fn iter_segments(&self) -> impl Iterator<Item = LoadSegment> + '_ {
        self.segments.iter().filter_map(|slot| *slot)
    }

    /// Returns `true` if any segment violates W^X.
    #[must_use]
    pub fn has_wx_segment(&self) -> bool {
        self.iter_segments().any(|seg| seg.prot.is_wx())
    }

    /// Returns `true` if `entry` lies inside an executable `PT_LOAD` segment.
    #[must_use]
    pub fn entry_is_executable(&self) -> bool {
        self.iter_segments()
            .any(|seg| seg.prot.exec && seg.contains_vaddr(self.entry))
    }

    /// Returns `true` if `PT_GNU_STACK` explicitly requests an executable stack.
    #[must_use]
    pub fn has_executable_stack(&self) -> bool {
        self.gnu_stack.is_some_and(GnuStackSegment::is_executable)
    }

    /// Computes the virtual address of the program header table using `load_bias`.
    ///
    /// Uses `PT_PHDR` when present; otherwise falls back to locating the `PT_LOAD`
    /// segment that covers the file offset range of the program header table.
    #[must_use]
    pub fn phdr_vaddr(&self, load_bias: u64) -> Option<VirtAddr> {
        if let Some(phdr) = self.phdr {
            return phdr.vaddr.checked_add(load_bias);
        }
        let pht_size = self.phdr_entry_size.checked_mul(self.phdr_count)?;
        let pht_end = self.phdr_offset.checked_add(pht_size)?;
        for seg in self.iter_segments() {
            let seg_file_end = seg.file_offset.checked_add(seg.filesz)?;
            if self.phdr_offset >= seg.file_offset && pht_end <= seg_file_end {
                let delta = u64::try_from(self.phdr_offset.checked_sub(seg.file_offset)?).ok()?;
                return seg.vaddr.checked_add(delta)?.checked_add(load_bias);
            }
        }
        None
    }

    /// Constructs a standard Linux auxiliary vector for this image.
    pub fn build_auxv(&self, ctx: &AuxvContext) -> Result<AuxvBuilder, Errno> {
        AuxvBuilder::from_image(self, ctx)
    }
}

/// Parse and validate a static little-endian `x86_64` ELF64 binary.
///
/// Enforces:
/// - ELF magic, 64-bit class, little-endian data encoding, `ET_EXEC`/`ET_DYN`, and `EM_X86_64`
/// - Program header table bounds and `e_phentsize >= 56`
/// - `PT_LOAD` file bounds, `p_filesz <= p_memsz`, `p_memsz > 0`, and `p_memsz <= MAX_SEGMENT_MEMSZ`
/// - Overflow-safe `p_vaddr + p_memsz`
/// - Segment alignment (`p_align` power-of-two and `p_vaddr % p_align == p_offset % p_align`, or
///   page-aligned `p_vaddr` when `p_align == 0`)
/// - Non-overlapping virtual address ranges across `PT_LOAD` segments
/// - Strict W^X rejection (`PF_W | PF_X` is rejected)
/// - Entry point contained within an executable `PT_LOAD` segment
/// - Metadata extraction for `PT_TLS`, `PT_INTERP`, `PT_PHDR`, and `PT_GNU_STACK`
pub fn parse_elf64(bytes: &[u8]) -> Result<Elf64Image, Errno> {
    parse_elf64_for_arch(bytes, ElfArch::X86_64)
}

/// Parse and validate a little-endian ELF64 binary for the specified [`ElfArch`].
///
/// Applies the same bounds, alignment, overlap, W^X, and entry-point checks as
/// [`parse_elf64`], while matching `e_machine` against `expected_arch`.
pub fn parse_elf64_for_arch(bytes: &[u8], expected_arch: ElfArch) -> Result<Elf64Image, Errno> {
    let ehdr = parse_ehdr(bytes, expected_arch)?;

    let mut segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS] = [None; MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;
    let mut tls: Option<TlsSegment> = None;
    let mut interp: Option<InterpSegment> = None;
    let mut phdr: Option<PhdrSegment> = None;
    let mut gnu_stack: Option<GnuStackSegment> = None;

    for idx in 0..ehdr.e_phnum {
        let off = idx
            .checked_mul(ehdr.e_phentsize)
            .and_then(|o| ehdr.e_phoff.checked_add(o))
            .ok_or(Errno::Enoexec)?;
        let raw = read_phdr(bytes, off)?;

        match raw.p_type {
            PT_LOAD => {
                if segment_count >= MAX_LOAD_SEGMENTS {
                    return Err(Errno::Enoexec);
                }
                let candidate = parse_load_segment(bytes, &raw)?;
                for existing in segments.iter().flatten() {
                    if candidate.overlaps_pages(*existing) {
                        return Err(Errno::Enoexec);
                    }
                }
                if let Some(slot) = segments.get_mut(segment_count) {
                    *slot = Some(candidate);
                    segment_count = segment_count.saturating_add(1);
                }
            }
            PT_TLS => {
                if tls.is_some() {
                    return Err(Errno::Enoexec);
                }
                tls = Some(parse_tls_segment(bytes, &raw)?);
            }
            PT_INTERP => {
                if interp.is_some() {
                    return Err(Errno::Enoexec);
                }
                interp = Some(parse_interp_segment(bytes, &raw)?);
            }
            PT_PHDR => {
                if phdr.is_some() {
                    return Err(Errno::Enoexec);
                }
                phdr = Some(parse_phdr_segment(bytes, &raw)?);
            }
            PT_GNU_STACK => {
                if gnu_stack.is_some() {
                    return Err(Errno::Enoexec);
                }
                gnu_stack = Some(GnuStackSegment {
                    prot: ProtFlags::from_elf_flags(raw.p_flags),
                });
            }
            _ => {}
        }
    }

    if segment_count == 0 {
        return Err(Errno::Enoexec);
    }

    let image = Elf64Image {
        arch: expected_arch,
        elf_type: ehdr.e_type,
        entry: VirtAddr(ehdr.e_entry),
        phdr_offset: ehdr.e_phoff,
        phdr_entry_size: ehdr.e_phentsize,
        phdr_count: ehdr.e_phnum,
        segments,
        segment_count,
        tls,
        interp,
        phdr,
        gnu_stack,
    };

    if !image.entry_is_executable() {
        return Err(Errno::Enoexec);
    }

    Ok(image)
}
