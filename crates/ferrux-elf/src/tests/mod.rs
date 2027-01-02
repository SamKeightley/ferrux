// SPDX-License-Identifier: GPL-2.0-only

use ferrux_types::PAGE_SIZE;

use crate::{ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_X86_64, ET_EXEC, PF_R, PF_X, PT_LOAD};

mod load;
mod metadata;

#[derive(Clone, Copy)]
pub(super) struct PhdrSpec {
    pub(super) p_type: u32,
    pub(super) p_flags: u32,
    pub(super) p_offset: u64,
    pub(super) p_vaddr: u64,
    pub(super) p_filesz: u64,
    pub(super) p_memsz: u64,
    pub(super) p_align: u64,
}

pub(super) fn write_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
    let Some(end) = off.checked_add(src.len()) else {
        return;
    };
    if let Some(dst) = buf.get_mut(off..end) {
        dst.copy_from_slice(src);
    }
}

pub(super) fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    write_bytes(buf, off, &val.to_le_bytes());
}

pub(super) fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    write_bytes(buf, off, &val.to_le_bytes());
}

pub(super) fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    write_bytes(buf, off, &val.to_le_bytes());
}

pub(super) fn write_phdr(buf: &mut [u8], phdr_off: usize, spec: PhdrSpec) {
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

pub(super) fn write_ehdr(buf: &mut [u8], e_type: u16, e_machine: u16, e_entry: u64, e_phnum: u16) {
    write_bytes(buf, 0, &ELF_MAGIC);
    write_bytes(buf, 4, &[ELFCLASS64, ELFDATA2LSB]);
    write_u16_le(buf, 16, e_type);
    write_u16_le(buf, 18, e_machine);
    write_u64_le(buf, 24, e_entry);
    write_u64_le(buf, 32, 64);
    write_u16_le(buf, 54, 56);
    write_u16_le(buf, 56, e_phnum);
}

pub(super) fn valid_elf64() -> [u8; 4096] {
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
