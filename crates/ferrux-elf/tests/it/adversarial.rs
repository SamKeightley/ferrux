// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_elf::{
    ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_AARCH64, EM_RISCV, EM_X86_64, ET_DYN, ET_EXEC, ElfArch,
    MAX_LOAD_SEGMENTS, PF_R, PF_W, PF_X, PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_PHDR, PT_TLS,
    parse_elf64, parse_elf64_for_arch,
};
use ferrux_types::PAGE_SIZE;

const CASES: usize = 500;

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let val = self.next_u64();
        let b = u64::try_from(bound).unwrap_or(u64::MAX);
        let rem = val.checked_rem(b).unwrap_or(0);
        usize::try_from(rem).unwrap_or(0)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn mutate_bytes(&mut self, buf: &mut Vec<u8>) {
        let mode = self.next_u64() & 7;
        match mode {
            0..=2 => {
                // Targeted byte flips / boundary byte injection.
                let ops = (self.next_usize(12)).saturating_add(1);
                for _ in 0..ops {
                    if buf.is_empty() {
                        break;
                    }
                    let idx = self.next_usize(buf.len());
                    let val = match self.next_u64() & 7 {
                        0 => 0x00,
                        1 => 0xFF,
                        2 => 0x7F,
                        3 => 0x80,
                        _ => self.next_byte(),
                    };
                    if let Some(slot) = buf.get_mut(idx) {
                        if (self.next_u64() & 1) == 0 {
                            *slot ^= val;
                        } else {
                            *slot = val;
                        }
                    }
                }
            }
            3..=4 => {
                // Truncation at arbitrary offset.
                let new_len = self.next_usize(buf.len().saturating_add(1));
                buf.truncate(new_len);
            }
            5 => {
                // Overwrite a 4-byte or 8-byte aligned header/phdr field with boundary integers.
                if buf.len() >= 8 {
                    let off = self.next_usize(buf.len().saturating_sub(7));
                    let edge: u64 = match self.next_u64() & 7 {
                        0 => 0,
                        1 => 1,
                        2 => PAGE_SIZE,
                        3 => u64::from(u32::MAX),
                        4 => u64::MAX,
                        5 => 0x0000_7FFF_FFFF_F000,
                        6 => 0xFFFF_8000_0000_0000,
                        _ => self.next_u64(),
                    };
                    if let Some(dst) = buf.get_mut(off..off.saturating_add(8)) {
                        dst.copy_from_slice(&edge.to_le_bytes());
                    }
                }
            }
            6 => {
                // Append trailing garbage.
                let extra = self.next_usize(128).saturating_add(1);
                for _ in 0..extra {
                    buf.push(self.next_byte());
                }
            }
            _ => {
                // Pure random buffer of size 0..=512.
                let len = self.next_usize(513);
                buf.clear();
                buf.reserve(len);
                for _ in 0..len {
                    buf.push(self.next_byte());
                }
            }
        }
    }
}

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

fn build_valid_seed(machine: u16, elf_type: u16, overlap_load: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let phnum: u16 = 6;
    write_bytes(&mut buf, 0, &ELF_MAGIC);
    write_bytes(&mut buf, 4, &[ELFCLASS64, ELFDATA2LSB, 1, 0]);
    write_bytes(&mut buf, 16, &elf_type.to_le_bytes());
    write_bytes(&mut buf, 18, &machine.to_le_bytes());
    write_bytes(&mut buf, 20, &1u32.to_le_bytes());
    write_bytes(&mut buf, 24, &0x0040_1000u64.to_le_bytes());
    write_bytes(&mut buf, 32, &64u64.to_le_bytes());
    write_bytes(&mut buf, 54, &56u16.to_le_bytes());
    write_bytes(&mut buf, 56, &phnum.to_le_bytes());

    // Phdr 0: PT_PHDR
    write_phdr(
        &mut buf,
        64,
        PhdrSpec {
            p_type: PT_PHDR,
            p_flags: PF_R,
            p_offset: 64,
            p_vaddr: 0x0040_1040,
            p_filesz: 336,
            p_memsz: 336,
            p_align: 8,
        },
    );
    // Phdr 1: PT_INTERP
    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    write_bytes(&mut buf, 512, interp);
    write_phdr(
        &mut buf,
        120,
        PhdrSpec {
            p_type: PT_INTERP,
            p_flags: PF_R,
            p_offset: 512,
            p_vaddr: 0x0040_1200,
            p_filesz: u64::try_from(interp.len()).unwrap_or(0),
            p_memsz: u64::try_from(interp.len()).unwrap_or(0),
            p_align: 1,
        },
    );
    // Phdr 2: PT_LOAD (RX code)
    write_phdr(
        &mut buf,
        176,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_1000,
            p_filesz: 1024,
            p_memsz: 1024,
            p_align: PAGE_SIZE,
        },
    );
    // Phdr 3: PT_LOAD (RW data, optionally overlapping Phdr 2)
    write_phdr(
        &mut buf,
        232,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_W,
            p_offset: if overlap_load { 512 } else { 2048 },
            p_vaddr: if overlap_load {
                0x0040_1200
            } else {
                0x0040_3800
            },
            p_filesz: 512,
            p_memsz: 1024,
            p_align: PAGE_SIZE,
        },
    );
    // Phdr 4: PT_TLS
    write_phdr(
        &mut buf,
        288,
        PhdrSpec {
            p_type: PT_TLS,
            p_flags: PF_R,
            p_offset: 2048,
            p_vaddr: 0x0040_3800,
            p_filesz: 64,
            p_memsz: 128,
            p_align: 16,
        },
    );
    // Phdr 5: PT_GNU_STACK
    write_phdr(
        &mut buf,
        344,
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
    buf
}

fn assert_image_invariants(img: &ferrux_elf::Elf64Image) {
    assert!(img.segment_count <= MAX_LOAD_SEGMENTS);
    assert!(img.segment_count >= 1);
    assert!(!img.has_wx_segment());
    assert!(img.entry_is_executable());
    assert_eq!(img.iter_segments().count(), img.segment_count);
}

#[test]
fn adversarial_elf64_mutations_never_panic_and_preserve_invariants() {
    let seeds = [
        build_valid_seed(EM_X86_64, ET_EXEC, false),
        build_valid_seed(EM_X86_64, ET_DYN, true),
        build_valid_seed(EM_AARCH64, ET_EXEC, false),
        build_valid_seed(EM_RISCV, ET_DYN, false),
    ];

    // Sanity check valid seeds parse cleanly and overlapping seed is rejected.
    if let Some(s0) = seeds.first() {
        let parsed = parse_elf64(s0);
        assert!(parsed.is_ok());
        if let Ok(img) = parsed {
            assert_image_invariants(&img);
        }
    }
    if let Some(s1) = seeds.get(1) {
        assert!(parse_elf64(s1).is_err());
    }

    let mut rng = XorShift64::new(0xE1F6_4000_0000_4B01);
    for case in 0..CASES {
        let seed_idx = case & 3;
        let mut buf = seeds.get(seed_idx).cloned().unwrap_or_default();
        rng.mutate_bytes(&mut buf);

        if let Ok(img) = parse_elf64(&buf) {
            assert_eq!(img.arch, ElfArch::X86_64);
            assert_image_invariants(&img);
        }

        for arch in [ElfArch::X86_64, ElfArch::AArch64, ElfArch::RiscV64] {
            if let Ok(img) = parse_elf64_for_arch(&buf, arch) {
                assert_eq!(img.arch, arch);
                assert_image_invariants(&img);
            }
        }
    }
}
