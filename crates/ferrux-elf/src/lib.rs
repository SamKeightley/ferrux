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
//! with [`ferrux_types::Errno::Enoexec`]. Extracts metadata for `PT_TLS`, `PT_INTERP`, `PT_PHDR`,
//! and `PT_GNU_STACK`, and provides `no_std` auxiliary vector (`AT_*`) builder types.

mod auxv;
mod header;
mod interp;
#[cfg(kani)]
mod kani_proofs;
mod load;
mod phdr;
#[cfg(test)]
mod tests;

pub use crate::auxv::{
    AT_BASE, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_NULL, AT_PAGESZ, AT_PHDR,
    AT_PHENT, AT_PHNUM, AT_RANDOM, AT_SECURE, AT_UID, AuxvBuilder, AuxvContext, AuxvEntry,
    MAX_AUXV_ENTRIES,
};
pub use crate::header::{
    ELF_MAGIC, ELF64_HEADER_SIZE, ELF64_PHDR_MIN_SIZE, ELFCLASS64, ELFDATA2LSB, EM_AARCH64,
    EM_RISCV, EM_X86_64, ET_DYN, ET_EXEC, ElfArch, TASK_SIZE,
};
pub use crate::interp::{InterpSegment, MAX_INTERP_LEN};
pub use crate::load::{Elf64Image, parse_elf64, parse_elf64_for_arch};
pub use crate::phdr::{
    GnuStackSegment, LoadSegment, MAX_LOAD_SEGMENTS, MAX_SEGMENT_MEMSZ, PF_R, PF_W, PF_X,
    PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_PHDR, PT_TLS, PhdrSegment, ProtFlags, TlsSegment,
};
