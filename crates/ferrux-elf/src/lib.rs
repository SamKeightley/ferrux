// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Safe slice-based static ELF64 loader and validator matching `fs/binfmt_elf.c` rules.
//!
//! Parses ELF64 little-endian `x86_64` executables without raw pointer casts or `unsafe`.
//! Rejects malformed headers, unsupported architectures, overflowing or overlapping `PT_LOAD`
//! segments, misaligned segments, W^X violations, and entry points outside executable segments
//! with [`Errno::Enoexec`].

use ferrux_types::{Errno, PAGE_SIZE, VirtAddr};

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

/// Size of an ELF64 file header (`Elf64_Ehdr`) in bytes.
pub const ELF64_HEADER_SIZE: usize = 64;
/// Minimum size of an ELF64 program header (`Elf64_Phdr`) in bytes.
pub const ELF64_PHDR_MIN_SIZE: usize = 56;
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
}

/// Validated static ELF64 image ready to be mapped into an address space.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Elf64Image {
    pub entry: VirtAddr,
    pub segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS],
    pub segment_count: usize,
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
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, Errno> {
    let end = off.checked_add(2).ok_or(Errno::Enoexec)?;
    let slice = bytes.get(off..end).ok_or(Errno::Enoexec)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Enoexec)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Enoexec)?;
    let slice = bytes.get(off..end).ok_or(Errno::Enoexec)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Enoexec)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, Errno> {
    let end = off.checked_add(8).ok_or(Errno::Enoexec)?;
    let slice = bytes.get(off..end).ok_or(Errno::Enoexec)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Enoexec)?;
    Ok(u64::from_le_bytes(arr))
}

fn check_segment_alignment(vaddr: VirtAddr, p_offset: u64, p_align: u64) -> Result<(), Errno> {
    if p_align == 0 {
        if !vaddr.is_page_aligned() {
            return Err(Errno::Enoexec);
        }
        return Ok(());
    }
    if p_align == 1 {
        return Ok(());
    }
    if !p_align.is_power_of_two() {
        return Err(Errno::Enoexec);
    }
    let mask = p_align.checked_sub(1).ok_or(Errno::Enoexec)?;
    if (vaddr.0 & mask) != (p_offset & mask) {
        return Err(Errno::Enoexec);
    }
    Ok(())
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
pub fn parse_elf64(bytes: &[u8]) -> Result<Elf64Image, Errno> {
    if bytes.len() < ELF64_HEADER_SIZE {
        return Err(Errno::Enoexec);
    }
    if bytes.get(0..4) != Some(&ELF_MAGIC) {
        return Err(Errno::Enoexec);
    }
    if bytes.get(4) != Some(&ELFCLASS64) || bytes.get(5) != Some(&ELFDATA2LSB) {
        return Err(Errno::Enoexec);
    }

    let e_type = read_u16_le(bytes, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(Errno::Enoexec);
    }
    let e_machine = read_u16_le(bytes, 18)?;
    if e_machine != EM_X86_64 {
        return Err(Errno::Enoexec);
    }

    let e_entry = read_u64_le(bytes, 24)?;
    let e_phoff = usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| Errno::Enoexec)?;
    let e_phentsize = usize::from(read_u16_le(bytes, 54)?);
    let e_phnum = usize::from(read_u16_le(bytes, 56)?);

    if e_phentsize < ELF64_PHDR_MIN_SIZE || e_phnum == 0 {
        return Err(Errno::Enoexec);
    }

    let pht_size = e_phnum.checked_mul(e_phentsize).ok_or(Errno::Enoexec)?;
    let pht_end = e_phoff.checked_add(pht_size).ok_or(Errno::Enoexec)?;
    if pht_end > bytes.len() {
        return Err(Errno::Enoexec);
    }

    let mut segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS] = [None; MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;

    for idx in 0..e_phnum {
        let off = idx
            .checked_mul(e_phentsize)
            .and_then(|o| e_phoff.checked_add(o))
            .ok_or(Errno::Enoexec)?;
        let p_type = read_u32_le(bytes, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        if segment_count >= MAX_LOAD_SEGMENTS {
            return Err(Errno::Enoexec);
        }

        let p_flags = read_u32_le(bytes, off.checked_add(4).ok_or(Errno::Enoexec)?)?;
        let p_offset_u64 = read_u64_le(bytes, off.checked_add(8).ok_or(Errno::Enoexec)?)?;
        let p_offset = usize::try_from(p_offset_u64).map_err(|_| Errno::Enoexec)?;
        let p_vaddr = read_u64_le(bytes, off.checked_add(16).ok_or(Errno::Enoexec)?)?;
        let p_filesz_u64 = read_u64_le(bytes, off.checked_add(32).ok_or(Errno::Enoexec)?)?;
        let p_memsz = read_u64_le(bytes, off.checked_add(40).ok_or(Errno::Enoexec)?)?;
        let p_align = read_u64_le(bytes, off.checked_add(48).ok_or(Errno::Enoexec)?)?;

        if p_filesz_u64 > p_memsz || p_memsz == 0 {
            return Err(Errno::Enoexec);
        }
        if p_memsz > MAX_SEGMENT_MEMSZ {
            return Err(Errno::Enoexec);
        }

        let p_filesz = usize::try_from(p_filesz_u64).map_err(|_| Errno::Enoexec)?;
        let file_end = p_offset.checked_add(p_filesz).ok_or(Errno::Enoexec)?;
        if file_end > bytes.len() {
            return Err(Errno::Enoexec);
        }

        let vaddr = VirtAddr(p_vaddr);
        if vaddr.checked_add(p_memsz).is_none() {
            return Err(Errno::Enoexec);
        }

        check_segment_alignment(vaddr, p_offset_u64, p_align)?;

        let prot = ProtFlags::from_elf_flags(p_flags);
        if prot.is_wx() {
            return Err(Errno::Enoexec);
        }

        let candidate = LoadSegment {
            vaddr,
            memsz: p_memsz,
            file_offset: p_offset,
            filesz: p_filesz,
            align: p_align,
            prot,
        };

        for existing in segments.iter().flatten() {
            if candidate.overlaps(*existing) {
                return Err(Errno::Enoexec);
            }
        }

        if let Some(slot) = segments.get_mut(segment_count) {
            *slot = Some(candidate);
            segment_count = segment_count.saturating_add(1);
        }
    }

    if segment_count == 0 {
        return Err(Errno::Enoexec);
    }

    let image = Elf64Image {
        entry: VirtAddr(e_entry),
        segments,
        segment_count,
    };

    if !image.entry_is_executable() {
        return Err(Errno::Enoexec);
    }

    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    struct PhdrSpec {
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    }

    fn write_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
        let Some(end) = off.checked_add(src.len()) else {
            return;
        };
        if let Some(dst) = buf.get_mut(off..end) {
            dst.copy_from_slice(src);
        }
    }

    fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
        write_bytes(buf, off, &val.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
        write_bytes(buf, off, &val.to_le_bytes());
    }

    fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
        write_bytes(buf, off, &val.to_le_bytes());
    }

    fn write_phdr(buf: &mut [u8], phdr_off: usize, spec: PhdrSpec) {
        write_u32_le(buf, phdr_off, spec.p_type);
        if let Some(o) = phdr_off.checked_add(4) {
            write_u32_le(buf, o, spec.p_flags);
        }
        if let Some(o) = phdr_off.checked_add(8) {
            write_u64_le(buf, o, spec.p_offset);
        }
        if let Some(o) = phdr_off.checked_add(16) {
            write_u64_le(buf, o, spec.p_vaddr);
        }
        if let Some(o) = phdr_off.checked_add(32) {
            write_u64_le(buf, o, spec.p_filesz);
        }
        if let Some(o) = phdr_off.checked_add(40) {
            write_u64_le(buf, o, spec.p_memsz);
        }
        if let Some(o) = phdr_off.checked_add(48) {
            write_u64_le(buf, o, spec.p_align);
        }
    }

    fn write_ehdr(buf: &mut [u8], e_type: u16, e_machine: u16, e_entry: u64, e_phnum: u16) {
        write_bytes(buf, 0, &ELF_MAGIC);
        write_bytes(buf, 4, &[ELFCLASS64, ELFDATA2LSB]);
        write_u16_le(buf, 16, e_type);
        write_u16_le(buf, 18, e_machine);
        write_u64_le(buf, 24, e_entry);
        write_u64_le(buf, 32, 64);
        write_u16_le(buf, 54, 56);
        write_u16_le(buf, 56, e_phnum);
    }

    fn valid_elf64() -> [u8; 4096] {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 1);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        buf
    }

    #[test]
    fn accepts_valid_static_and_pie_images() {
        let buf = valid_elf64();
        let parsed = parse_elf64(&buf);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_eq!(img.entry, VirtAddr(0x401000));
            assert_eq!(img.segment_count, 1);
            assert!(img.entry_is_executable());
            assert!(!img.has_wx_segment());
            let first = img.segments.first().copied().flatten();
            assert!(first.is_some());
            if let Some(seg) = first {
                assert_eq!(seg.vaddr, VirtAddr(0x401000));
                assert_eq!(seg.memsz, 4096);
                assert_eq!(seg.file_offset, 0);
                assert_eq!(seg.filesz, 16);
                assert_eq!(seg.align, PAGE_SIZE);
                assert!(seg.prot.read);
                assert!(!seg.prot.write);
                assert!(seg.prot.exec);
            }
        }

        let mut pie = buf;
        write_u16_le(&mut pie, 16, ET_DYN);
        assert!(parse_elf64(&pie).is_ok());
    }

    #[test]
    fn accepts_multiple_non_overlapping_segments() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401080, 2);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 256,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0x402000,
                p_filesz: 128,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        let parsed = parse_elf64(&buf);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_eq!(img.segment_count, 2);
            assert!(!img.has_wx_segment());
        }
    }

    #[test]
    fn rejects_bad_magic_and_truncated_header() {
        let mut bad = valid_elf64();
        write_bytes(&mut bad, 0, &[0x00]);
        assert_eq!(parse_elf64(&bad), Err(Errno::Enoexec));

        let short = [0u8; 63];
        assert_eq!(parse_elf64(&short), Err(Errno::Enoexec));
        assert_eq!(parse_elf64(&[]), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_wrong_class_endian_type_and_machine() {
        let mut bad_class = valid_elf64();
        write_bytes(&mut bad_class, 4, &[1]); // ELFCLASS32
        assert_eq!(parse_elf64(&bad_class), Err(Errno::Enoexec));

        let mut bad_endian = valid_elf64();
        write_bytes(&mut bad_endian, 5, &[2]); // ELFDATA2MSB
        assert_eq!(parse_elf64(&bad_endian), Err(Errno::Enoexec));

        let mut bad_type = valid_elf64();
        write_u16_le(&mut bad_type, 16, 1); // ET_REL
        assert_eq!(parse_elf64(&bad_type), Err(Errno::Enoexec));

        let mut bad_machine = valid_elf64();
        write_u16_le(&mut bad_machine, 18, 183); // EM_AARCH64
        assert_eq!(parse_elf64(&bad_machine), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_overflowing_and_out_of_bounds_segments() {
        // p_vaddr + p_memsz overflows u64
        let mut vaddr_overflow = valid_elf64();
        write_ehdr(&mut vaddr_overflow, ET_EXEC, EM_X86_64, u64::MAX, 1);
        write_phdr(
            &mut vaddr_overflow,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: u64::MAX.saturating_sub(0x0fff),
                p_filesz: 16,
                p_memsz: 0x2000,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&vaddr_overflow), Err(Errno::Enoexec));

        // p_offset + p_filesz exceeds file length
        let mut file_oob = valid_elf64();
        write_phdr(
            &mut file_oob,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 4096,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&file_oob), Err(Errno::Enoexec));

        // p_filesz > p_memsz
        let mut filesz_gt_memsz = valid_elf64();
        write_phdr(
            &mut filesz_gt_memsz,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 2048,
                p_memsz: 1024,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&filesz_gt_memsz), Err(Errno::Enoexec));

        // p_memsz exceeds MAX_SEGMENT_MEMSZ
        let mut huge = valid_elf64();
        write_phdr(
            &mut huge,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: MAX_SEGMENT_MEMSZ.saturating_add(PAGE_SIZE),
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&huge), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_overlapping_segments() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 2);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 0x2000,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0x402000,
                p_filesz: 16,
                p_memsz: 0x1000,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_misaligned_segments() {
        // Non-power-of-two p_align
        let mut non_pow2 = valid_elf64();
        write_phdr(
            &mut non_pow2,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: 3000,
            },
        );
        assert_eq!(parse_elf64(&non_pow2), Err(Errno::Enoexec));

        // Incongruent p_vaddr % p_align != p_offset % p_align
        let mut incongruent = valid_elf64();
        write_phdr(
            &mut incongruent,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 128,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&incongruent), Err(Errno::Enoexec));

        // Unaligned p_vaddr with p_align == 0
        let mut unaligned_zero = valid_elf64();
        write_ehdr(&mut unaligned_zero, ET_EXEC, EM_X86_64, 0x401080, 1);
        write_phdr(
            &mut unaligned_zero,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401080,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: 0,
            },
        );
        assert_eq!(parse_elf64(&unaligned_zero), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_wx_segments_and_reports_helper() {
        assert!(!ProtFlags::from_elf_flags(PF_R | PF_X).is_wx());
        assert!(!ProtFlags::from_elf_flags(PF_R | PF_W).is_wx());
        assert!(ProtFlags::from_elf_flags(PF_W | PF_X).is_wx());
        assert!(ProtFlags::from_elf_flags(PF_R | PF_W | PF_X).is_wx());

        let mut wx = valid_elf64();
        write_phdr(
            &mut wx,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&wx), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_entry_outside_executable_segment() {
        // Entry outside all segments
        let mut outside = valid_elf64();
        write_ehdr(&mut outside, ET_EXEC, EM_X86_64, 0x500000, 1);
        assert_eq!(parse_elf64(&outside), Err(Errno::Enoexec));

        // Entry inside RW-only segment
        let mut rw_entry = [0u8; 4096];
        write_ehdr(&mut rw_entry, ET_EXEC, EM_X86_64, 0x402010, 2);
        write_phdr(
            &mut rw_entry,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut rw_entry,
            120,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0x402000,
                p_filesz: 32,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&rw_entry), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_zero_and_excess_load_segments() {
        // Zero PT_LOAD segments (only PT_NOTE = 4)
        let mut zero_load = [0u8; 4096];
        write_ehdr(&mut zero_load, ET_EXEC, EM_X86_64, 0x401000, 1);
        write_phdr(
            &mut zero_load,
            64,
            PhdrSpec {
                p_type: 4,
                p_flags: PF_R,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: 4096,
                p_align: PAGE_SIZE,
            },
        );
        assert_eq!(parse_elf64(&zero_load), Err(Errno::Enoexec));

        // Exceeds MAX_LOAD_SEGMENTS (9 PT_LOAD headers)
        let mut too_many = [0u8; 4096];
        write_ehdr(&mut too_many, ET_EXEC, EM_X86_64, 0x401000, 9);
        for idx in 0..9usize {
            let phdr_off = idx.saturating_mul(56).saturating_add(64);
            let vaddr = u64::try_from(idx)
                .unwrap_or(0)
                .saturating_mul(PAGE_SIZE)
                .saturating_add(0x401000);
            write_phdr(
                &mut too_many,
                phdr_off,
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: 0,
                    p_vaddr: vaddr,
                    p_filesz: 16,
                    p_memsz: PAGE_SIZE,
                    p_align: PAGE_SIZE,
                },
            );
        }
        assert_eq!(parse_elf64(&too_many), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_truncated_program_header_table() {
        let mut buf = [0u8; 64];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 1);
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));
    }

    #[test]
    fn validates_bss_zero_fill_boundary() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 2);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 64,
                p_memsz: 64,
                p_align: PAGE_SIZE,
            },
        );
        // Writable data + zero-filled BSS tail (p_filesz < p_memsz).
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0x402000,
                p_filesz: 128,
                p_memsz: PAGE_SIZE.saturating_mul(2),
                p_align: PAGE_SIZE,
            },
        );

        let parsed = parse_elf64(&buf);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_eq!(img.segment_count, 2);
            let data = img.segments.get(1).copied().flatten();
            assert!(data.is_some());
            if let Some(seg) = data {
                assert_eq!(seg.filesz, 128);
                assert_eq!(seg.memsz, PAGE_SIZE.saturating_mul(2));
                assert_eq!(seg.end_vaddr(), Some(VirtAddr(0x404000)));
                assert!(seg.contains_vaddr(VirtAddr(0x40207f))); // last file-backed byte
                assert!(seg.contains_vaddr(VirtAddr(0x402080))); // first BSS zero-fill byte
                assert!(seg.contains_vaddr(VirtAddr(0x403fff))); // last BSS byte
                assert!(!seg.contains_vaddr(VirtAddr(0x404000))); // exclusive end
            }
        }
    }

    #[test]
    fn accepts_zero_align_when_vaddr_page_aligned() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 1);
        // When p_align == 0, validation requires page-aligned p_vaddr regardless of p_offset.
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 128,
                p_vaddr: 0x401000,
                p_filesz: 16,
                p_memsz: PAGE_SIZE,
                p_align: 0,
            },
        );

        let parsed = parse_elf64(&buf);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            let first = img.segments.first().copied().flatten();
            assert!(first.is_some());
            if let Some(seg) = first {
                assert_eq!(seg.align, 0);
                assert_eq!(seg.file_offset, 128);
                assert!(seg.vaddr.is_page_aligned());
            }
        }

        // Unaligned p_vaddr with p_align == 0 must still fail.
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401080, 1);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 128,
                p_vaddr: 0x401080,
                p_filesz: 16,
                p_memsz: PAGE_SIZE,
                p_align: 0,
            },
        );
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));
    }

    #[test]
    fn validates_et_dyn_relocatable_entry_check() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_DYN, EM_X86_64, 0x1040, 2);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 256,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0x2000,
                p_filesz: 64,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );

        let parsed = parse_elf64(&buf);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_eq!(img.entry, VirtAddr(0x1040));
            assert!(img.entry_is_executable());
        }

        // Entry pointing into non-executable RW segment must be rejected.
        write_ehdr(&mut buf, ET_DYN, EM_X86_64, 0x2010, 2);
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));

        // Entry outside every segment must be rejected.
        write_ehdr(&mut buf, ET_DYN, EM_X86_64, 0x3000, 2);
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));
    }

    #[test]
    fn enforces_multi_segment_wx_separation() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 2);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 128,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0x402000,
                p_filesz: 64,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );

        let parsed = parse_elf64(&buf);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_eq!(img.segment_count, 2);
            assert!(!img.has_wx_segment());
            assert!(img.entry_is_executable());

            let code = img.segments.first().copied().flatten();
            let data = img.segments.get(1).copied().flatten();
            assert!(code.is_some() && data.is_some());
            if let (Some(c), Some(d)) = (code, data) {
                assert!(c.prot.read && !c.prot.write && c.prot.exec);
                assert!(d.prot.read && d.prot.write && !d.prot.exec);
                assert!(!c.prot.is_wx());
                assert!(!d.prot.is_wx());
                assert!(!c.overlaps(d));
            }
        }
    }
}
