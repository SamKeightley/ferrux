// SPDX-License-Identifier: GPL-2.0-only

//! ELF64 file header constants, architecture identifiers, and header decoding.

use ferrux_types::{Errno, VirtAddr};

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

/// Size of an ELF64 file header (`Elf64_Ehdr`) in bytes.
pub const ELF64_HEADER_SIZE: usize = 64;
/// Exact size of an ELF64 program header (`Elf64_Phdr`) in bytes.
pub const ELF64_PHDR_MIN_SIZE: usize = 56;
/// Canonical x86_64 user-space upper bound (`TASK_SIZE`).
pub const TASK_SIZE: u64 = VirtAddr::USER_CANONICAL_MAX;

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

pub(crate) struct ParsedEhdr {
    pub(crate) e_type: u16,
    pub(crate) e_entry: u64,
    pub(crate) e_phoff: usize,
    pub(crate) e_phentsize: usize,
    pub(crate) e_phnum: usize,
}

pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, Errno> {
    let end = off.checked_add(2).ok_or(Errno::Enoexec)?;
    let slice = bytes.get(off..end).ok_or(Errno::Enoexec)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Enoexec)?;
    Ok(u16::from_le_bytes(arr))
}

pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Enoexec)?;
    let slice = bytes.get(off..end).ok_or(Errno::Enoexec)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Enoexec)?;
    Ok(u32::from_le_bytes(arr))
}

pub(crate) fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, Errno> {
    let end = off.checked_add(8).ok_or(Errno::Enoexec)?;
    let slice = bytes.get(off..end).ok_or(Errno::Enoexec)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Enoexec)?;
    Ok(u64::from_le_bytes(arr))
}

pub(crate) fn parse_ehdr(bytes: &[u8], expected_arch: ElfArch) -> Result<ParsedEhdr, Errno> {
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

    Ok(ParsedEhdr {
        e_type,
        e_entry,
        e_phoff,
        e_phentsize,
        e_phnum,
    })
}
