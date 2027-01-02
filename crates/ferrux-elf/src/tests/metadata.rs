// SPDX-License-Identifier: GPL-2.0-only

use ferrux_types::{Errno, PAGE_SIZE, VirtAddr};

use super::{PhdrSpec, valid_elf64, write_bytes, write_ehdr, write_phdr, write_u16_le};
use crate::{
    AT_BASE, AT_ENTRY, AT_EXECFN, AT_FLAGS, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_RANDOM,
    AT_SECURE, AT_UID, AuxvBuilder, AuxvContext, AuxvEntry, EM_AARCH64, EM_RISCV, EM_X86_64,
    ET_DYN, ET_EXEC, ElfArch, GnuStackSegment, MAX_AUXV_ENTRIES, PF_R, PF_W, PF_X, PT_GNU_STACK,
    PT_INTERP, PT_LOAD, PT_PHDR, PT_TLS, PhdrSegment, ProtFlags, TlsSegment, parse_elf64,
    parse_elf64_for_arch,
};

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
