// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_security::seccomp::{
    BPF_ADD, BPF_ALU, BPF_AND, BPF_DIV, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K,
    BPF_LSH, BPF_MEMWORDS, BPF_MOD, BPF_MUL, BPF_NEG, BPF_OR, BPF_RET, BPF_RSH, BPF_ST, BPF_STX,
    BPF_SUB, BPF_X, BPF_XOR, BpfInsn, MAX_FILTER_INSNS, OFFSET_ARCH, OFFSET_ARGS, OFFSET_IP_HI,
    OFFSET_IP_LO, OFFSET_NR, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS,
    SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SeccompAction,
    SeccompData, SeccompFilter, SeccompStack,
};

const CASES: usize = 500;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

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
}

fn synth_cbpf_insn(rng: &mut XorShift64, idx: usize, total: usize) -> BpfInsn {
    const ALU_OPS: [u16; 11] = [
        BPF_ADD, BPF_SUB, BPF_MUL, BPF_DIV, BPF_OR, BPF_AND, BPF_LSH, BPF_RSH, BPF_NEG, BPF_MOD,
        BPF_XOR,
    ];
    const JMP_OPS: [u16; 4] = [BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET];
    const OFFSETS: [u32; 6] = [
        OFFSET_NR,
        OFFSET_ARCH,
        OFFSET_IP_LO,
        OFFSET_IP_HI,
        OFFSET_ARGS,
        60,
    ];
    const RET_ACTIONS: [u32; 7] = [
        SECCOMP_RET_ALLOW,
        SECCOMP_RET_LOG,
        SECCOMP_RET_TRACE | 1,
        SECCOMP_RET_ERRNO | 13,
        SECCOMP_RET_TRAP,
        SECCOMP_RET_KILL_THREAD,
        SECCOMP_RET_KILL_PROCESS,
    ];

    let rem = total.saturating_sub(idx.saturating_add(1));
    match rng.next_u64() & 7 {
        0 => {
            let off = OFFSETS
                .get(rng.next_usize(OFFSETS.len()))
                .copied()
                .unwrap_or(OFFSET_NR);
            BpfInsn::ld_abs_w(off)
        }
        1 => {
            let k = rng.next_u64() as u32;
            if (rng.next_u64() & 1) == 0 {
                BpfInsn::ld_imm(k)
            } else {
                BpfInsn::ldx_imm(k)
            }
        }
        2 => {
            let op = ALU_OPS
                .get(rng.next_usize(ALU_OPS.len()))
                .copied()
                .unwrap_or(BPF_ADD);
            if (rng.next_u64() & 1) == 0 {
                BpfInsn::alu_k(op, rng.next_u64() as u32)
            } else {
                BpfInsn {
                    code: BPF_ALU | op | BPF_X,
                    jt: 0,
                    jf: 0,
                    k: 0,
                }
            }
        }
        3 => {
            let op = JMP_OPS
                .get(rng.next_usize(JMP_OPS.len()))
                .copied()
                .unwrap_or(BPF_JEQ);
            let max_skip = u8::try_from(rem.min(8)).unwrap_or(0);
            let jt =
                u8::try_from(rng.next_usize(usize::from(max_skip).saturating_add(1))).unwrap_or(0);
            let jf =
                u8::try_from(rng.next_usize(usize::from(max_skip).saturating_add(1))).unwrap_or(0);
            BpfInsn {
                code: BPF_JMP | op | BPF_K,
                jt,
                jf,
                k: rng.next_u64() as u32,
            }
        }
        4 => {
            let slot = u32::try_from(rng.next_usize(BPF_MEMWORDS.saturating_add(2))).unwrap_or(0);
            let code = if (rng.next_u64() & 1) == 0 {
                BPF_ST
            } else {
                BPF_STX
            };
            BpfInsn {
                code,
                jt: 0,
                jf: 0,
                k: slot,
            }
        }
        5 => {
            let raw = RET_ACTIONS
                .get(rng.next_usize(RET_ACTIONS.len()))
                .copied()
                .unwrap_or(SECCOMP_RET_KILL_PROCESS);
            BpfInsn::ret_k(raw)
        }
        6 => BpfInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: rng.next_u64() as u32,
        },
        _ => {
            // Completely arbitrary raw classic-BPF instruction.
            BpfInsn {
                code: (rng.next_u64() & 0xFFFF) as u16,
                jt: (rng.next_u64() & 0xFF) as u8,
                jf: (rng.next_u64() & 0xFF) as u8,
                k: rng.next_u64() as u32,
            }
        }
    }
}

#[test]
fn adversarial_seccomp_cbpf_validation_and_fail_closed_eval_never_panic() {
    let mut rng = XorShift64::new(0x5ECC_0000_0000_4B06);
    let mut stack = SeccompStack::new();
    let mut validated_count = 0usize;

    for case in 0..CASES {
        let prog_len = match case & 15 {
            0 => 0,
            1 => MAX_FILTER_INSNS.saturating_add(2),
            _ => rng.next_usize(20).saturating_add(1),
        };
        let mut insns = Vec::with_capacity(prog_len);
        for idx in 0..prog_len {
            if idx.saturating_add(1) == prog_len && (case & 3) != 3 {
                let raw = match rng.next_u64() & 3 {
                    0 => SECCOMP_RET_ALLOW,
                    1 => SECCOMP_RET_ERRNO | 1,
                    2 => SECCOMP_RET_KILL_THREAD,
                    _ => rng.next_u64() as u32,
                };
                insns.push(BpfInsn::ret_k(raw));
            } else {
                insns.push(synth_cbpf_insn(&mut rng, idx, prog_len));
            }
        }

        let mut data = SeccompData::new((rng.next_u64() & 0x1FF) as i32, AUDIT_ARCH_X86_64);
        data.args = [
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        ];

        if let Ok(filter) = SeccompFilter::from_slice(&insns) {
            validated_count = validated_count.saturating_add(1);
            let eval_res = filter.evaluate(&data);
            let fc_action = filter.evaluate_fail_closed(&data);
            if eval_res.is_err() {
                assert_eq!(fc_action, SeccompAction::KillProcess);
            }

            if stack.push_filter(filter).is_err() {
                stack = SeccompStack::new();
                let _ = stack.push_filter(filter);
            }
            assert!(stack.verify_invariants());
            let stack_res = stack.evaluate(&data);
            let stack_fc = stack.evaluate_fail_closed(&data);
            if stack_res.is_err() {
                assert_eq!(stack_fc, SeccompAction::KillProcess);
            }
        }
    }

    assert!(stack.verify_invariants());
    assert!(
        validated_count > 0,
        "at least one synthesized seccomp filter should pass validation"
    );
}
