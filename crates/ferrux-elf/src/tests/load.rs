// SPDX-License-Identifier: GPL-2.0-only

use ferrux_types::{Errno, PAGE_SIZE, VirtAddr};

use super::{PhdrSpec, valid_elf64, write_bytes, write_ehdr, write_phdr, write_u16_le};
use crate::{
    EM_X86_64, ET_DYN, ET_EXEC, MAX_SEGMENT_MEMSZ, PF_R, PF_W, PF_X, PT_LOAD, ProtFlags,
    parse_elf64,
};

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
