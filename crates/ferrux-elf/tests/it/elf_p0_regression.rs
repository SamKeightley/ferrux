// SPDX-License-Identifier: GPL-2.0-only

use ferrux_elf::{
    ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_X86_64, ET_EXEC, MAX_INTERP_LEN, PF_R, PF_W, PF_X,
    PT_INTERP, PT_LOAD, TASK_SIZE, parse_elf64,
};
use ferrux_types::{Errno, PAGE_SIZE};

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
    if let Some(end) = off.checked_add(src.len())
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(src);
    }
}

fn write_phdr(buf: &mut [u8], off: usize, spec: PhdrSpec) {
    write_bytes(buf, off, &spec.p_type.to_le_bytes());
    write_bytes(buf, off.saturating_add(4), &spec.p_flags.to_le_bytes());
    write_bytes(buf, off.saturating_add(8), &spec.p_offset.to_le_bytes());
    write_bytes(buf, off.saturating_add(16), &spec.p_vaddr.to_le_bytes());
    write_bytes(buf, off.saturating_add(32), &spec.p_filesz.to_le_bytes());
    write_bytes(buf, off.saturating_add(40), &spec.p_memsz.to_le_bytes());
    write_bytes(buf, off.saturating_add(48), &spec.p_align.to_le_bytes());
}

fn write_ehdr(buf: &mut [u8], e_entry: u64, e_phentsize: u16, e_phnum: u16) {
    write_bytes(buf, 0, &ELF_MAGIC);
    write_bytes(buf, 4, &[ELFCLASS64, ELFDATA2LSB]);
    write_bytes(buf, 16, &ET_EXEC.to_le_bytes());
    write_bytes(buf, 18, &EM_X86_64.to_le_bytes());
    write_bytes(buf, 24, &e_entry.to_le_bytes());
    write_bytes(buf, 32, &64u64.to_le_bytes());
    write_bytes(buf, 54, &e_phentsize.to_le_bytes());
    write_bytes(buf, 56, &e_phnum.to_le_bytes());
}

#[test]
fn rejects_page_rounded_pt_load_overlap_for_wx_isolation() {
    let mut buf = [0u8; 4096];
    write_ehdr(&mut buf, 0x401000, 56, 2);
    // Two byte-disjoint segments sharing the same 4 KiB page 0x401000..0x402000.
    write_phdr(
        &mut buf,
        64,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x401000,
            p_filesz: 0x200,
            p_memsz: 0x200,
            p_align: PAGE_SIZE,
        },
    );
    write_phdr(
        &mut buf,
        120,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_W,
            p_offset: 0x200,
            p_vaddr: 0x401200,
            p_filesz: 0x200,
            p_memsz: 0x200,
            p_align: PAGE_SIZE,
        },
    );
    assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));
}

#[test]
fn enforces_canonical_task_size_and_nonzero_vaddr_bounds() {
    // Non-zero VA check (p_vaddr == 0 rejected).
    let mut zero_va = [0u8; 4096];
    write_ehdr(&mut zero_va, 0x10, 56, 1);
    write_phdr(
        &mut zero_va,
        64,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0,
            p_filesz: 64,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        },
    );
    assert_eq!(parse_elf64(&zero_va), Err(Errno::Enoexec));

    // Upper bound above TASK_SIZE (higher-half kernel VA rejected).
    let mut kernel_va = [0u8; 4096];
    write_ehdr(&mut kernel_va, 0xFFFF_8000_0000_1000, 56, 1);
    write_phdr(
        &mut kernel_va,
        64,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0xFFFF_8000_0000_1000,
            p_filesz: 64,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        },
    );
    assert_eq!(parse_elf64(&kernel_va), Err(Errno::Enoexec));

    // Segment crossing TASK_SIZE boundary rejected.
    let mut crossing = [0u8; 4096];
    let vaddr = TASK_SIZE;
    write_ehdr(&mut crossing, vaddr, 56, 1);
    write_phdr(
        &mut crossing,
        64,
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
    assert_eq!(parse_elf64(&crossing), Err(Errno::Enoexec));
}

#[test]
fn rejects_e_phentsize_other_than_56() {
    let mut buf = [0u8; 4096];
    write_ehdr(&mut buf, 0x401000, 64, 1);
    write_phdr(
        &mut buf,
        64,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x401000,
            p_filesz: 16,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        },
    );
    assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));
}

#[test]
fn validates_pt_interp_length_bounds_and_interior_nul() {
    let mut buf = vec![0u8; 8192];
    write_ehdr(&mut buf, 0x401000, 56, 2);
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

    // Length 1 (just NUL) -> rejected.
    write_bytes(&mut buf, 512, b"\0");
    write_phdr(
        &mut buf,
        120,
        PhdrSpec {
            p_type: PT_INTERP,
            p_flags: PF_R,
            p_offset: 512,
            p_vaddr: 0,
            p_filesz: 1,
            p_memsz: 1,
            p_align: 1,
        },
    );
    assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));

    // Interior NUL -> rejected.
    let bad_interp = b"/lib/ld\0evil\0";
    write_bytes(&mut buf, 512, bad_interp);
    write_phdr(
        &mut buf,
        120,
        PhdrSpec {
            p_type: PT_INTERP,
            p_flags: PF_R,
            p_offset: 512,
            p_vaddr: 0,
            p_filesz: u64::try_from(bad_interp.len()).unwrap_or(0),
            p_memsz: u64::try_from(bad_interp.len()).unwrap_or(0),
            p_align: 1,
        },
    );
    assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));

    // Exceeding 4096 bytes -> rejected.
    let oversized_len = MAX_INTERP_LEN.saturating_add(1);
    for b in buf
        .iter_mut()
        .skip(512)
        .take(oversized_len.saturating_sub(1))
    {
        *b = b'a';
    }
    if let Some(slot) = buf.get_mut(512usize.saturating_add(oversized_len.saturating_sub(1))) {
        *slot = 0;
    }
    write_phdr(
        &mut buf,
        120,
        PhdrSpec {
            p_type: PT_INTERP,
            p_flags: PF_R,
            p_offset: 512,
            p_vaddr: 0,
            p_filesz: u64::try_from(oversized_len).unwrap_or(0),
            p_memsz: u64::try_from(oversized_len).unwrap_or(0),
            p_align: 1,
        },
    );
    assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));

    // Valid length 2 ("a\0") -> accepted.
    write_bytes(&mut buf, 512, b"a\0");
    write_phdr(
        &mut buf,
        120,
        PhdrSpec {
            p_type: PT_INTERP,
            p_flags: PF_R,
            p_offset: 512,
            p_vaddr: 0,
            p_filesz: 2,
            p_memsz: 2,
            p_align: 1,
        },
    );
    assert!(parse_elf64(&buf).is_ok());
}

#[test]
fn enforces_page_congruent_p_align_even_for_small_alignments() {
    // p_align == 16: vaddr % 16 == offset % 16, but NOT page-congruent (0x401000 % 4096 != 0x10 % 4096).
    let mut buf = [0u8; 4096];
    write_ehdr(&mut buf, 0x401000, 56, 1);
    write_phdr(
        &mut buf,
        64,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0x10,
            p_vaddr: 0x401000,
            p_filesz: 16,
            p_memsz: PAGE_SIZE,
            p_align: 16,
        },
    );
    assert_eq!(parse_elf64(&buf), Err(Errno::Enoexec));

    // Page-congruent offset (0x100 % 4096 == 0x401100 % 4096) passes.
    write_ehdr(&mut buf, 0x401100, 56, 1);
    write_phdr(
        &mut buf,
        64,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0x100,
            p_vaddr: 0x401100,
            p_filesz: 16,
            p_memsz: 256,
            p_align: 16,
        },
    );
    assert!(parse_elf64(&buf).is_ok());
}
