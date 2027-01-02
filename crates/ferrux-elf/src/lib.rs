// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Safe slice-based static ELF64 loader and validator matching `fs/binfmt_elf.c` rules.
//!
//! Parses ELF64 little-endian executables without raw pointer casts or `unsafe`.
//! [`parse_elf64`] enforces `EM_X86_64`, while [`parse_elf64_for_arch`] accepts
//! [`ElfArch::X86_64`], [`ElfArch::AArch64`], and [`ElfArch::RiscV64`].
//! Rejects malformed headers, unsupported architectures, overflowing or overlapping `PT_LOAD`
//! segments, misaligned segments, W^X violations, and entry points outside executable segments
//! with [`Errno::Enoexec`]. Extracts metadata for `PT_TLS`, `PT_INTERP`, `PT_PHDR`, and
//! `PT_GNU_STACK`, and provides `no_std` auxiliary vector (`AT_*`) builder types.

use ferrux_types::{Errno, PAGE_MASK, PAGE_SIZE, VirtAddr};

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
/// `EM_AARCH64`.
pub const EM_AARCH64: u16 = 183;
/// `EM_RISCV`.
pub const EM_RISCV: u16 = 243;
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

/// `AT_NULL` end of auxiliary vector.
pub const AT_NULL: u64 = 0;
/// `AT_PHDR` virtual address of program headers for the executable.
pub const AT_PHDR: u64 = 3;
/// `AT_PHENT` size of one program header entry.
pub const AT_PHENT: u64 = 4;
/// `AT_PHNUM` number of program headers.
pub const AT_PHNUM: u64 = 5;
/// `AT_PAGESZ` system page size in bytes.
pub const AT_PAGESZ: u64 = 6;
/// `AT_BASE` base address of the interpreter (0 if static).
pub const AT_BASE: u64 = 7;
/// `AT_FLAGS` architecture flags.
pub const AT_FLAGS: u64 = 8;
/// `AT_ENTRY` entry point of the executable.
pub const AT_ENTRY: u64 = 9;
/// `AT_UID` real user ID.
pub const AT_UID: u64 = 11;
/// `AT_EUID` effective user ID.
pub const AT_EUID: u64 = 12;
/// `AT_GID` real group ID.
pub const AT_GID: u64 = 13;
/// `AT_EGID` effective group ID.
pub const AT_EGID: u64 = 14;
/// `AT_SECURE` secure mode boolean (0 or 1).
pub const AT_SECURE: u64 = 23;
/// `AT_RANDOM` address of 16 random bytes.
pub const AT_RANDOM: u64 = 25;
/// `AT_EXECFN` address of the executable filename string.
pub const AT_EXECFN: u64 = 31;

/// Size of an ELF64 file header (`Elf64_Ehdr`) in bytes.
pub const ELF64_HEADER_SIZE: usize = 64;
/// Exact size of an ELF64 program header (`Elf64_Phdr`) in bytes.
pub const ELF64_PHDR_MIN_SIZE: usize = 56;
/// Maximum permitted `PT_INTERP` byte length including trailing NUL (`PATH_MAX`).
pub const MAX_INTERP_LEN: usize = 4096;
/// Canonical x86_64 user-space upper bound (`TASK_SIZE`).
pub const TASK_SIZE: u64 = VirtAddr::USER_CANONICAL_MAX;
/// Maximum `PT_LOAD` segments accepted for a single static image.
pub const MAX_LOAD_SEGMENTS: usize = 8;
/// Maximum permitted `p_memsz` for a single `PT_LOAD` segment (256 MiB).
pub const MAX_SEGMENT_MEMSZ: u64 = PAGE_SIZE.saturating_mul(65_536);
/// Maximum number of entries (including terminating `AT_NULL`) in an [`AuxvBuilder`].
pub const MAX_AUXV_ENTRIES: usize = 32;

/// Supported ELF64 target instruction set architectures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ElfArch {
    X86_64,
    AArch64,
    RiscV64,
}

impl ElfArch {
    /// Returns the ELF `e_machine` value corresponding to this architecture.
    #[must_use]
    pub const fn to_e_machine(self) -> u16 {
        match self {
            Self::X86_64 => EM_X86_64,
            Self::AArch64 => EM_AARCH64,
            Self::RiscV64 => EM_RISCV,
        }
    }

    /// Decodes an ELF `e_machine` value into a supported [`ElfArch`].
    #[must_use]
    pub const fn from_e_machine(e_machine: u16) -> Option<Self> {
        match e_machine {
            EM_X86_64 => Some(Self::X86_64),
            EM_AARCH64 => Some(Self::AArch64),
            EM_RISCV => Some(Self::RiscV64),
            _ => None,
        }
    }
}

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

/// Single Linux ELF auxiliary vector (`Elf64_auxv_t`) entry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuxvEntry {
    pub key: u64,
    pub val: u64,
}

impl AuxvEntry {
    /// Creates a new auxiliary vector entry.
    #[must_use]
    pub const fn new(key: u64, val: u64) -> Self {
        Self { key, val }
    }

    /// Returns the terminating `AT_NULL` entry.
    #[must_use]
    pub const fn null() -> Self {
        Self {
            key: AT_NULL,
            val: 0,
        }
    }
}

/// Runtime parameters supplied when building an auxiliary vector for an [`Elf64Image`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuxvContext {
    pub load_bias: u64,
    pub interp_base: Option<VirtAddr>,
    pub page_size: u64,
    pub random_addr: Option<VirtAddr>,
    pub execfn_addr: Option<VirtAddr>,
    pub uid: u64,
    pub euid: u64,
    pub gid: u64,
    pub egid: u64,
    pub secure: bool,
}

impl Default for AuxvContext {
    fn default() -> Self {
        Self {
            load_bias: 0,
            interp_base: None,
            page_size: PAGE_SIZE,
            random_addr: None,
            execfn_addr: None,
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            secure: false,
        }
    }
}

/// Fixed-capacity, `no_std` builder for deterministic ELF64 auxiliary vectors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuxvBuilder {
    entries: [AuxvEntry; MAX_AUXV_ENTRIES],
    len: usize,
}

impl Default for AuxvBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl AuxvBuilder {
    /// Creates an empty [`AuxvBuilder`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [AuxvEntry::null(); MAX_AUXV_ENTRIES],
            len: 0,
        }
    }

    /// Appends an entry, reserving one slot for the terminating `AT_NULL` entry.
    pub fn push(&mut self, key: u64, val: u64) -> Result<&mut Self, Errno> {
        let limit = if key == AT_NULL {
            MAX_AUXV_ENTRIES
        } else {
            MAX_AUXV_ENTRIES.saturating_sub(1)
        };
        if self.len >= limit {
            return Err(Errno::E2big);
        }
        let slot = self.entries.get_mut(self.len).ok_or(Errno::E2big)?;
        *slot = AuxvEntry::new(key, val);
        self.len = self.len.saturating_add(1);
        Ok(self)
    }

    /// Appends the terminating `AT_NULL` entry if not already present.
    pub fn finish(mut self) -> Result<Self, Errno> {
        let already_terminated = self
            .len
            .checked_sub(1)
            .and_then(|idx| self.entries.get(idx))
            .is_some_and(|entry| entry.key == AT_NULL);
        if !already_terminated {
            self.push(AT_NULL, 0)?;
        }
        Ok(self)
    }

    /// Returns the populated auxiliary vector entries in order.
    #[must_use]
    pub fn as_slice(&self) -> &[AuxvEntry] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of populated entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries have been added.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Looks up the first entry matching `key`.
    #[must_use]
    pub fn get(&self, key: u64) -> Option<u64> {
        self.as_slice()
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.val)
    }

    /// Builds a standard Linux auxiliary vector for `image` using `ctx`.
    pub fn from_image(image: &Elf64Image, ctx: &AuxvContext) -> Result<Self, Errno> {
        let phdr_vaddr = image.phdr_vaddr(ctx.load_bias).map_or(0, |addr| addr.0);
        let entry_vaddr = image
            .entry
            .checked_add(ctx.load_bias)
            .ok_or(Errno::Eoverflow)?
            .0;
        let base = ctx.interp_base.map_or(0, |addr| addr.0);
        let phent = u64::try_from(image.phdr_entry_size).map_err(|_| Errno::Eoverflow)?;
        let phnum = u64::try_from(image.phdr_count).map_err(|_| Errno::Eoverflow)?;

        let mut builder = Self::new();
        builder.push(AT_PHDR, phdr_vaddr)?;
        builder.push(AT_PHENT, phent)?;
        builder.push(AT_PHNUM, phnum)?;
        builder.push(AT_PAGESZ, ctx.page_size)?;
        builder.push(AT_BASE, base)?;
        builder.push(AT_FLAGS, 0)?;
        builder.push(AT_ENTRY, entry_vaddr)?;
        builder.push(AT_UID, ctx.uid)?;
        builder.push(AT_EUID, ctx.euid)?;
        builder.push(AT_GID, ctx.gid)?;
        builder.push(AT_EGID, ctx.egid)?;
        builder.push(AT_SECURE, u64::from(ctx.secure))?;
        if let Some(random_addr) = ctx.random_addr {
            builder.push(AT_RANDOM, random_addr.0)?;
        }
        if let Some(execfn_addr) = ctx.execfn_addr {
            builder.push(AT_EXECFN, execfn_addr.0)?;
        }
        builder.finish()
    }
}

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

struct RawPhdr {
    p_type: u32,
    p_flags: u32,
    p_offset_u64: u64,
    p_offset: usize,
    p_vaddr: u64,
    p_filesz_u64: u64,
    p_filesz: usize,
    p_memsz: u64,
    p_align: u64,
}

fn read_phdr(bytes: &[u8], off: usize) -> Result<RawPhdr, Errno> {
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

fn parse_load_segment(bytes: &[u8], raw: &RawPhdr) -> Result<LoadSegment, Errno> {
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

fn parse_tls_segment(bytes: &[u8], raw: &RawPhdr) -> Result<TlsSegment, Errno> {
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

fn parse_interp_segment(bytes: &[u8], raw: &RawPhdr) -> Result<InterpSegment, Errno> {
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

fn parse_phdr_segment(bytes: &[u8], raw: &RawPhdr) -> Result<PhdrSegment, Errno> {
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
    if e_machine != expected_arch.to_e_machine() {
        return Err(Errno::Enoexec);
    }

    let e_entry = read_u64_le(bytes, 24)?;
    let e_phoff = usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| Errno::Enoexec)?;
    let e_phentsize = usize::from(read_u16_le(bytes, 54)?);
    let e_phnum = usize::from(read_u16_le(bytes, 56)?);

    if e_phentsize != ELF64_PHDR_MIN_SIZE || e_phnum == 0 {
        return Err(Errno::Enoexec);
    }
    if e_entry == 0 || e_entry >= TASK_SIZE {
        return Err(Errno::Enoexec);
    }

    let pht_size = e_phnum.checked_mul(e_phentsize).ok_or(Errno::Enoexec)?;
    let pht_end = e_phoff.checked_add(pht_size).ok_or(Errno::Enoexec)?;
    if pht_end > bytes.len() {
        return Err(Errno::Enoexec);
    }

    let mut segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS] = [None; MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;
    let mut tls: Option<TlsSegment> = None;
    let mut interp: Option<InterpSegment> = None;
    let mut phdr: Option<PhdrSegment> = None;
    let mut gnu_stack: Option<GnuStackSegment> = None;

    for idx in 0..e_phnum {
        let off = idx
            .checked_mul(e_phentsize)
            .and_then(|o| e_phoff.checked_add(o))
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
        elf_type: e_type,
        entry: VirtAddr(e_entry),
        phdr_offset: e_phoff,
        phdr_entry_size: e_phentsize,
        phdr_count: e_phnum,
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

    #[test]
    fn elf_arch_roundtrip_and_unknown_machine() {
        assert_eq!(EM_AARCH64, 183);
        assert_eq!(EM_RISCV, 243);
        assert_eq!(ElfArch::from_e_machine(EM_X86_64), Some(ElfArch::X86_64));
        assert_eq!(ElfArch::from_e_machine(EM_AARCH64), Some(ElfArch::AArch64));
        assert_eq!(ElfArch::from_e_machine(EM_RISCV), Some(ElfArch::RiscV64));
        assert_eq!(ElfArch::from_e_machine(40), None);
        assert_eq!(ElfArch::X86_64.to_e_machine(), EM_X86_64);
        assert_eq!(ElfArch::AArch64.to_e_machine(), EM_AARCH64);
        assert_eq!(ElfArch::RiscV64.to_e_machine(), EM_RISCV);
    }

    #[test]
    fn parse_elf64_for_arch_accepts_aarch64_and_riscv64() {
        let mut aarch64 = valid_elf64();
        write_u16_le(&mut aarch64, 18, EM_AARCH64);
        assert_eq!(parse_elf64(&aarch64), Err(Errno::Enoexec));
        let parsed_arm = parse_elf64_for_arch(&aarch64, ElfArch::AArch64);
        assert!(parsed_arm.is_ok());
        if let Ok(img) = parsed_arm {
            assert_eq!(img.arch, ElfArch::AArch64);
            assert_eq!(img.entry, VirtAddr(0x401000));
        }

        let mut riscv = valid_elf64();
        write_u16_le(&mut riscv, 18, EM_RISCV);
        assert_eq!(parse_elf64(&riscv), Err(Errno::Enoexec));
        let parsed_rv = parse_elf64_for_arch(&riscv, ElfArch::RiscV64);
        assert!(parsed_rv.is_ok());
        if let Ok(img) = parsed_rv {
            assert_eq!(img.arch, ElfArch::RiscV64);
            assert_eq!(img.entry, VirtAddr(0x401000));
        }
    }

    #[test]
    fn parse_elf64_for_arch_rejects_mismatched_arch() {
        let x86 = valid_elf64();
        assert_eq!(
            parse_elf64_for_arch(&x86, ElfArch::AArch64),
            Err(Errno::Enoexec)
        );
        assert_eq!(
            parse_elf64_for_arch(&x86, ElfArch::RiscV64),
            Err(Errno::Enoexec)
        );
    }

    #[test]
    fn extracts_pt_tls_pt_interp_pt_phdr_and_pt_gnu_stack() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_DYN, EM_RISCV, 0x1040, 5);
        let interp_str = b"/lib/ld-linux-riscv64-lp64d.so.1\0";
        write_bytes(&mut buf, 512, interp_str);

        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_PHDR,
                p_flags: PF_R,
                p_offset: 64,
                p_vaddr: 0x1040,
                p_filesz: 280,
                p_memsz: 280,
                p_align: 8,
            },
        );
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: 512,
                p_vaddr: 0x1200,
                p_filesz: u64::try_from(interp_str.len()).unwrap_or(0),
                p_memsz: u64::try_from(interp_str.len()).unwrap_or(0),
                p_align: 1,
            },
        );
        write_phdr(
            &mut buf,
            176,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 1024,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut buf,
            232,
            PhdrSpec {
                p_type: PT_TLS,
                p_flags: PF_R,
                p_offset: 768,
                p_vaddr: 0x1300,
                p_filesz: 32,
                p_memsz: 96,
                p_align: 16,
            },
        );
        write_phdr(
            &mut buf,
            288,
            PhdrSpec {
                p_type: PT_GNU_STACK,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 16,
            },
        );

        let parsed = parse_elf64_for_arch(&buf, ElfArch::RiscV64);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_eq!(img.elf_type, ET_DYN);
            assert_eq!(img.phdr_offset, 64);
            assert_eq!(img.phdr_entry_size, 56);
            assert_eq!(img.phdr_count, 5);
            assert!(!img.has_executable_stack());

            assert_eq!(
                img.phdr,
                Some(PhdrSegment {
                    vaddr: VirtAddr(0x1040),
                    file_offset: 64,
                    filesz: 280,
                    memsz: 280,
                    align: 8,
                })
            );
            assert_eq!(
                img.tls,
                Some(TlsSegment {
                    vaddr: VirtAddr(0x1300),
                    file_offset: 768,
                    filesz: 32,
                    memsz: 96,
                    align: 16,
                })
            );
            assert_eq!(
                img.tls.and_then(TlsSegment::end_vaddr),
                Some(VirtAddr(0x1360))
            );
            assert!(img.interp.is_some());
            if let Some(interp) = img.interp {
                assert_eq!(interp.as_bytes(&buf), Ok(&interp_str[..]));
                assert_eq!(
                    interp.as_path_bytes(&buf),
                    Ok(&b"/lib/ld-linux-riscv64-lp64d.so.1"[..])
                );
            }
            assert_eq!(
                img.gnu_stack,
                Some(GnuStackSegment {
                    prot: ProtFlags::from_elf_flags(PF_R | PF_W),
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_pt_tls_and_duplicate_metadata_headers() {
        // PT_TLS with filesz > memsz
        let mut bad_tls = [0u8; 4096];
        write_ehdr(&mut bad_tls, ET_EXEC, EM_AARCH64, 0x401000, 2);
        write_phdr(
            &mut bad_tls,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 256,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut bad_tls,
            120,
            PhdrSpec {
                p_type: PT_TLS,
                p_flags: PF_R,
                p_offset: 0,
                p_vaddr: 0x401100,
                p_filesz: 128,
                p_memsz: 64,
                p_align: 8,
            },
        );
        assert_eq!(
            parse_elf64_for_arch(&bad_tls, ElfArch::AArch64),
            Err(Errno::Enoexec)
        );

        // Duplicate PT_TLS
        let mut dup_tls = [0u8; 4096];
        write_ehdr(&mut dup_tls, ET_EXEC, EM_AARCH64, 0x401000, 3);
        write_phdr(
            &mut dup_tls,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 256,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );
        let tls_spec = PhdrSpec {
            p_type: PT_TLS,
            p_flags: PF_R,
            p_offset: 0,
            p_vaddr: 0x401100,
            p_filesz: 16,
            p_memsz: 32,
            p_align: 8,
        };
        write_phdr(&mut dup_tls, 120, tls_spec);
        write_phdr(&mut dup_tls, 176, tls_spec);
        assert_eq!(
            parse_elf64_for_arch(&dup_tls, ElfArch::AArch64),
            Err(Errno::Enoexec)
        );
    }

    #[test]
    fn rejects_invalid_pt_interp_missing_nul_or_oob() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 2);
        write_bytes(&mut buf, 512, b"/lib/ld.so");
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 256,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: 512,
                p_vaddr: 0,
                p_filesz: 10,
                p_memsz: 10,
                p_align: 1,
            },
        );
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));

        // Out-of-bounds PT_INTERP
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: 4090,
                p_vaddr: 0,
                p_filesz: 16,
                p_memsz: 16,
                p_align: 1,
            },
        );
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));
    }

    #[test]
    fn rejects_invalid_pt_phdr_and_reports_exec_stack() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_EXEC, EM_X86_64, 0x401000, 3);
        write_phdr(
            &mut buf,
            64,
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x401000,
                p_filesz: 256,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        );
        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_PHDR,
                p_flags: PF_R,
                p_offset: 64,
                p_vaddr: 0x401040,
                p_filesz: 168,
                p_memsz: 168,
                p_align: 3, // non-power-of-two
            },
        );
        write_phdr(
            &mut buf,
            176,
            PhdrSpec {
                p_type: PT_GNU_STACK,
                p_flags: PF_R | PF_W | PF_X,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 16,
            },
        );
        assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));

        write_phdr(
            &mut buf,
            120,
            PhdrSpec {
                p_type: PT_PHDR,
                p_flags: PF_R,
                p_offset: 64,
                p_vaddr: 0x401040,
                p_filesz: 168,
                p_memsz: 168,
                p_align: 8,
            },
        );
        let parsed = parse_elf64(&buf);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert!(img.has_executable_stack());
        }
    }

    #[test]
    fn builds_auxv_from_image_and_computes_phdr_vaddr_fallback() {
        let mut buf = [0u8; 4096];
        write_ehdr(&mut buf, ET_DYN, EM_AARCH64, 0x1040, 1);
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
        let parsed = parse_elf64_for_arch(&buf, ElfArch::AArch64);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_eq!(img.phdr_vaddr(0x5555_0000), Some(VirtAddr(0x5555_1040)));
            let ctx = AuxvContext {
                load_bias: 0x5555_0000,
                interp_base: Some(VirtAddr(0x7fff_0000)),
                page_size: PAGE_SIZE,
                random_addr: Some(VirtAddr(0x7fff_f000)),
                execfn_addr: Some(VirtAddr(0x7fff_f020)),
                uid: 1000,
                euid: 1000,
                gid: 1000,
                egid: 1000,
                secure: true,
            };
            let auxv_res = img.build_auxv(&ctx);
            assert!(auxv_res.is_ok());
            if let Ok(auxv) = auxv_res {
                assert_eq!(auxv.get(AT_PHDR), Some(0x5555_1040));
                assert_eq!(auxv.get(AT_PHENT), Some(56));
                assert_eq!(auxv.get(AT_PHNUM), Some(1));
                assert_eq!(auxv.get(AT_PAGESZ), Some(PAGE_SIZE));
                assert_eq!(auxv.get(AT_BASE), Some(0x7fff_0000));
                assert_eq!(auxv.get(AT_ENTRY), Some(0x5555_1040));
                assert_eq!(auxv.get(AT_UID), Some(1000));
                assert_eq!(auxv.get(AT_SECURE), Some(1));
                assert_eq!(auxv.get(AT_RANDOM), Some(0x7fff_f000));
                assert_eq!(auxv.get(AT_EXECFN), Some(0x7fff_f020));
                assert_eq!(auxv.as_slice().last(), Some(&AuxvEntry::null()));
            }
        }
    }

    #[test]
    fn auxv_builder_capacity_and_finish_semantics() {
        let mut builder = AuxvBuilder::new();
        assert!(builder.is_empty());
        for i in 0..MAX_AUXV_ENTRIES.saturating_sub(1) {
            let v = u64::try_from(i).unwrap_or(0);
            assert!(builder.push(AT_FLAGS, v).is_ok());
        }
        assert_eq!(builder.push(AT_FLAGS, 999).err(), Some(Errno::E2big));
        let finished = builder.finish();
        assert!(finished.is_ok());
        if let Ok(auxv) = finished {
            assert_eq!(auxv.len(), MAX_AUXV_ENTRIES);
            assert_eq!(auxv.as_slice().last(), Some(&AuxvEntry::null()));
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_elf_arch_and_prot_flags_invariants() {
        let e_machine: u16 = kani::any();
        match ElfArch::from_e_machine(e_machine) {
            Some(arch) => {
                kani::assert(
                    arch.to_e_machine() == e_machine,
                    "ElfArch round-trip must preserve e_machine",
                );
            }
            None => {
                kani::assert(
                    e_machine != EM_X86_64 && e_machine != EM_AARCH64 && e_machine != EM_RISCV,
                    "supported e_machine values must decode",
                );
            }
        }

        let p_flags: u32 = kani::any();
        let prot = ProtFlags::from_elf_flags(p_flags);
        kani::assert(prot.read == ((p_flags & PF_R) != 0), "PF_R decode mismatch");
        kani::assert(
            prot.write == ((p_flags & PF_W) != 0),
            "PF_W decode mismatch",
        );
        kani::assert(prot.exec == ((p_flags & PF_X) != 0), "PF_X decode mismatch");
        kani::assert(
            prot.is_wx() == (prot.write && prot.exec),
            "W^X predicate must equal write && exec",
        );
    }

    #[kani::proof]
    fn proof_segment_bounds_and_overlap_symmetry() {
        let a = LoadSegment {
            vaddr: VirtAddr(kani::any()),
            memsz: kani::any(),
            file_offset: kani::any(),
            filesz: kani::any(),
            align: kani::any(),
            prot: ProtFlags::from_elf_flags(kani::any()),
        };
        let b = LoadSegment {
            vaddr: VirtAddr(kani::any()),
            memsz: kani::any(),
            file_offset: kani::any(),
            filesz: kani::any(),
            align: kani::any(),
            prot: ProtFlags::from_elf_flags(kani::any()),
        };

        let expected_end = a.vaddr.0.checked_add(a.memsz).map(VirtAddr);
        kani::assert(
            a.end_vaddr() == expected_end,
            "LoadSegment end_vaddr mismatch",
        );

        let probe = VirtAddr(kani::any());
        match expected_end {
            Some(end) => {
                kani::assert(
                    a.contains_vaddr(probe) == (probe.0 >= a.vaddr.0 && probe.0 < end.0),
                    "contains_vaddr must match half-open range",
                );
                if a.memsz > 0 {
                    kani::assert(a.overlaps(a), "non-empty segment must overlap itself");
                }
            }
            None => {
                kani::assert(
                    !a.contains_vaddr(probe),
                    "overflowing segment must never contain any address",
                );
                kani::assert(
                    a.overlaps(b),
                    "overflowing segment must conservatively report overlap",
                );
            }
        }

        kani::assert(
            a.overlaps(b) == b.overlaps(a),
            "LoadSegment::overlaps must be symmetric",
        );

        let tls = TlsSegment {
            vaddr: VirtAddr(kani::any()),
            file_offset: kani::any(),
            filesz: kani::any(),
            memsz: kani::any(),
            align: kani::any(),
        };
        kani::assert(
            tls.end_vaddr() == tls.vaddr.0.checked_add(tls.memsz).map(VirtAddr),
            "TlsSegment end_vaddr mismatch",
        );

        let phdr = PhdrSegment {
            vaddr: VirtAddr(kani::any()),
            file_offset: kani::any(),
            filesz: kani::any(),
            memsz: kani::any(),
            align: kani::any(),
        };
        kani::assert(
            phdr.end_vaddr() == phdr.vaddr.0.checked_add(phdr.memsz).map(VirtAddr),
            "PhdrSegment end_vaddr mismatch",
        );
    }

    #[kani::proof]
    fn proof_check_segment_alignment_panic_free() {
        let vaddr = VirtAddr(kani::any());
        let p_offset: u64 = kani::any();
        let p_align: u64 = kani::any();

        let res = check_segment_alignment(vaddr, p_offset, p_align);
        if p_align == 0 {
            kani::assert(
                res.is_ok() == vaddr.is_page_aligned(),
                "p_align == 0 must require page alignment",
            );
        } else if p_align == 1 {
            kani::assert(
                res.is_ok() == ((vaddr.0 & PAGE_MASK) == (p_offset & PAGE_MASK)),
                "p_align == 1 must require page congruence",
            );
        } else if !p_align.is_power_of_two() {
            kani::assert(
                res == Err(Errno::Enoexec),
                "non-power-of-two p_align must return Enoexec",
            );
        } else {
            let mask = (p_align - 1) | PAGE_MASK;
            let expected = (vaddr.0 & mask) == (p_offset & mask);
            kani::assert(
                res.is_ok() == expected,
                "power-of-two p_align must match page-congruent low bits",
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_parse_elf64_header_and_segment_bounds() {
        let buf: [u8; ELF64_HEADER_SIZE + ELF64_PHDR_MIN_SIZE] = kani::any();
        let arch = match kani::any::<u8>() % 3 {
            0 => ElfArch::X86_64,
            1 => ElfArch::AArch64,
            _ => ElfArch::RiscV64,
        };

        if let Ok(img) = parse_elf64_for_arch(&buf, arch) {
            kani::assert(img.arch == arch, "parsed arch must match expected_arch");
            kani::assert(
                img.segment_count >= 1 && img.segment_count <= MAX_LOAD_SEGMENTS,
                "segment_count must be within 1..=MAX_LOAD_SEGMENTS",
            );
            kani::assert(!img.has_wx_segment(), "accepted image must obey W^X");
            kani::assert(
                img.entry_is_executable(),
                "accepted image entry must lie in executable segment",
            );

            for i in 0..MAX_LOAD_SEGMENTS {
                if let Some(seg) = img.segments[i] {
                    kani::assert(seg.memsz > 0, "PT_LOAD memsz must be positive");
                    kani::assert(
                        seg.memsz <= MAX_SEGMENT_MEMSZ,
                        "PT_LOAD memsz must respect MAX_SEGMENT_MEMSZ",
                    );
                    kani::assert(
                        (seg.filesz as u64) <= seg.memsz,
                        "PT_LOAD filesz must not exceed memsz",
                    );
                    kani::assert(
                        seg.file_offset
                            .checked_add(seg.filesz)
                            .is_some_and(|end| end <= buf.len()),
                        "PT_LOAD file bytes must stay in buffer bounds",
                    );
                    kani::assert(
                        seg.end_vaddr().is_some(),
                        "PT_LOAD vaddr range must not overflow",
                    );
                    kani::assert(!seg.prot.is_wx(), "PT_LOAD must not be W+X");

                    for j in (i + 1)..MAX_LOAD_SEGMENTS {
                        if let Some(other) = img.segments[j] {
                            kani::assert(
                                !seg.overlaps(other),
                                "accepted PT_LOAD segments must not overlap",
                            );
                        }
                    }
                }
            }

            if let Some(interp) = img.interp {
                kani::assert(
                    interp.as_path_bytes(&buf).is_ok(),
                    "accepted PT_INTERP must yield valid NUL-terminated path",
                );
            }
        }
    }

    #[kani::proof]
    fn proof_parse_elf64_short_header_rejected() {
        let buf = [0u8; ELF64_HEADER_SIZE];
        let len: usize = kani::any();
        kani::assume(len < ELF64_HEADER_SIZE);
        let res = parse_elf64(&buf[..len]);
        kani::assert(
            res == Err(Errno::Enoexec),
            "inputs shorter than ELF64 header must return Enoexec",
        );
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_auxv_builder_bounds_and_termination() {
        let mut builder = AuxvBuilder::new();
        kani::assert(builder.is_empty(), "new AuxvBuilder must be empty");

        let count: usize = kani::any();
        kani::assume(count <= MAX_AUXV_ENTRIES);

        let mut expected_len = 0usize;
        for _ in 0..count {
            let key: u64 = kani::any();
            let val: u64 = kani::any();
            let res = builder.push(key, val);
            let limit = if key == AT_NULL {
                MAX_AUXV_ENTRIES
            } else {
                MAX_AUXV_ENTRIES - 1
            };
            if expected_len >= limit {
                kani::assert(
                    res == Err(Errno::E2big),
                    "push past reserved capacity must return E2big",
                );
            } else {
                kani::assert(res.is_ok(), "push within capacity must succeed");
                expected_len += 1;
            }
            kani::assert(
                builder.len() == expected_len,
                "AuxvBuilder len must track accepted pushes",
            );
            kani::assert(
                builder.len() <= MAX_AUXV_ENTRIES,
                "AuxvBuilder len must never exceed MAX_AUXV_ENTRIES",
            );
        }

        let finished = builder.finish();
        kani::assert(
            finished.is_ok(),
            "finish must succeed when AT_NULL slot is reserved",
        );
        if let Ok(auxv) = finished {
            kani::assert(
                auxv.len() <= MAX_AUXV_ENTRIES,
                "finished auxv len must not exceed MAX_AUXV_ENTRIES",
            );
            kani::assert(
                auxv.as_slice().len() == auxv.len(),
                "as_slice length must equal len()",
            );
            kani::assert(
                auxv.as_slice().last() == Some(&AuxvEntry::null()),
                "finished auxv must terminate with AT_NULL",
            );
        }
    }
}
