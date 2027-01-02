// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_bpf::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ARSH, BPF_DIV, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE,
    BPF_JLT, BPF_JNE, BPF_JSET, BPF_JSGE, BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_LSH, BPF_MOD, BPF_MOV,
    BPF_MUL, BPF_NEG, BPF_OR, BPF_RSH, BPF_SUB, BPF_XOR, BpfInsn, BpfVm, FRAME_POINTER_REG,
    InsnSize, MAX_INSNS, decode_program, verify_program,
};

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
}

fn synth_random_validish_insn(rng: &mut XorShift64, idx: usize, total: usize) -> BpfInsn {
    const ALU_OPS: [u8; 13] = [
        BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV, BPF_OR, BPF_AND, BPF_LSH, BPF_RSH, BPF_NEG, BPF_MOD,
        BPF_XOR, BPF_MOV, BPF_ARSH,
    ];
    const JMP_OPS: [u8; 11] = [
        BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET, BPF_JNE, BPF_JSGT, BPF_JSGE, BPF_JLT, BPF_JLE,
        BPF_JSLT, BPF_JSLE,
    ];
    const SIZES: [InsnSize; 4] = [
        InsnSize::Byte,
        InsnSize::Half,
        InsnSize::Word,
        InsnSize::DoubleWord,
    ];

    let dst = (rng.next_u64() & 7) as u8; // R0..R7
    let src = (rng.next_u64() & 7) as u8;
    let imm = rng.next_u64() as i32;
    let rem_insns = total.saturating_sub(idx.saturating_add(1));

    match rng.next_u64() & 7 {
        0 | 1 => {
            let op = ALU_OPS
                .get(rng.next_usize(ALU_OPS.len()))
                .copied()
                .unwrap_or(BPF_MOV);
            if (rng.next_u64() & 1) == 0 {
                BpfInsn::alu64_imm(op, dst, imm)
            } else {
                BpfInsn::alu32_imm(op, dst, imm)
            }
        }
        2 => {
            let op = ALU_OPS
                .get(rng.next_usize(ALU_OPS.len()))
                .copied()
                .unwrap_or(BPF_ADD);
            if (rng.next_u64() & 1) == 0 {
                BpfInsn::alu64_reg(op, dst, src)
            } else {
                BpfInsn::alu32_reg(op, dst, src)
            }
        }
        3 => {
            let sz = SIZES
                .get(rng.next_usize(SIZES.len()))
                .copied()
                .unwrap_or(InsnSize::DoubleWord);
            let slot =
                ((rng.next_usize(64).saturating_add(1).saturating_mul(8)) as i16).wrapping_neg();
            BpfInsn::stx_mem(sz, FRAME_POINTER_REG, dst, slot)
        }
        4 => {
            let sz = SIZES
                .get(rng.next_usize(SIZES.len()))
                .copied()
                .unwrap_or(InsnSize::DoubleWord);
            let slot =
                ((rng.next_usize(64).saturating_add(1).saturating_mul(8)) as i16).wrapping_neg();
            BpfInsn::ldx_mem(sz, dst, FRAME_POINTER_REG, slot)
        }
        5 => {
            let op = JMP_OPS
                .get(rng.next_usize(JMP_OPS.len()))
                .copied()
                .unwrap_or(BPF_JEQ);
            let off =
                i16::try_from(rng.next_usize(rem_insns.min(16).saturating_add(1))).unwrap_or(0);
            if (rng.next_u64() & 1) == 0 {
                BpfInsn::jmp_imm(op, dst, imm, off)
            } else {
                BpfInsn::jmp_reg(op, dst, src, off)
            }
        }
        6 => {
            let off =
                i16::try_from(rng.next_usize(rem_insns.min(16).saturating_add(1))).unwrap_or(0);
            BpfInsn::ja(off)
        }
        _ => {
            // Raw random instruction encoding.
            let opcode = match rng.next_u64() & 3 {
                0 => BPF_ALU64 | (rng.next_byte() & 0xF8),
                1 => BPF_ALU | (rng.next_byte() & 0xF8),
                _ => rng.next_byte(),
            };
            BpfInsn::new(
                opcode,
                rng.next_byte() & 0x0F,
                rng.next_byte() & 0x0F,
                rng.next_u64() as i16,
                imm,
            )
        }
    }
}

#[test]
fn adversarial_ebpf_decode_verify_and_execute_never_panic() {
    let mut rng = XorShift64::new(0xE89F_0000_0000_4B05);
    let mut decoded_buf = [BpfInsn::exit(); MAX_INSNS];
    let mut vm = BpfVm::new();
    let mut verified_and_ran = 0usize;

    for case in 0..CASES {
        // Phase A: Raw byte stream decoding (arbitrary lengths, including unaligned/empty/oversized).
        let raw_len = if (case & 15) == 0 {
            0
        } else if (case & 15) == 1 {
            rng.next_usize(23)
        } else {
            rng.next_usize(128).saturating_mul(8)
        };
        let mut raw = Vec::with_capacity(raw_len);
        for _ in 0..raw_len {
            raw.push(rng.next_byte());
        }
        if let Ok(count) = decode_program(&raw, &mut decoded_buf)
            && let Some(prog) = decoded_buf.get(..count)
            && let Ok(verified) = verify_program(prog)
        {
            vm.reset(rng.next_u64(), 256);
            let _ = vm.run(&verified);
            assert_eq!(vm.verify_invariants(), Ok(()));
            verified_and_ran = verified_and_ran.saturating_add(1);
        }

        // Phase B: Synthesized eBPF instruction programs (mix of valid-ish and adversarial).
        let len = rng.next_usize(24).saturating_add(2);
        let mut prog = Vec::with_capacity(len);
        // Seed R0 on half the cases so many programs pass static verification and execute!
        if (case & 1) == 0 {
            prog.push(BpfInsn::alu64_imm(BPF_MOV, 0, rng.next_u64() as i32));
        }
        while prog.len() < len.saturating_sub(1) {
            let idx = prog.len();
            prog.push(synth_random_validish_insn(&mut rng, idx, len));
        }
        if (case & 7) == 7 {
            prog.push(synth_random_validish_insn(
                &mut rng,
                len.saturating_sub(1),
                len,
            ));
        } else {
            prog.push(BpfInsn::exit());
        }

        // Round-trip encode -> decode -> verify -> execute with bounded fuel.
        let mut encoded = Vec::with_capacity(prog.len().saturating_mul(8));
        for insn in &prog {
            encoded.extend_from_slice(&insn.encode());
        }
        let _ = decode_program(&encoded, &mut decoded_buf);

        if let Ok(verified) = verify_program(&prog) {
            let scratch_arg = rng.next_u64();
            vm.reset(scratch_arg, 256);
            let _ = vm.run(&verified);
            assert_eq!(vm.verify_invariants(), Ok(()));
            verified_and_ran = verified_and_ran.saturating_add(1);
        }
    }

    assert!(
        verified_and_ran > 0,
        "at least one synthesized program should pass verification and exercise BpfVm::run"
    );
}
