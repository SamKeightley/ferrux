// SPDX-License-Identifier: GPL-2.0-only

//! Kani bounded model-checking proofs for `ferrux-elf`.

use ferrux_types::{Errno, PAGE_MASK, VirtAddr};

use crate::phdr::check_segment_alignment;
use crate::*;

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
