mod adversarial;

use ferrux_bpf::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ARSH, BPF_DIV, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE,
    BPF_JLT, BPF_JNE, BPF_JSET, BPF_JSGE, BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_LSH, BPF_MOD, BPF_MOV,
    BPF_MUL, BPF_NEG, BPF_OR, BPF_RSH, BPF_SUB, BPF_XOR, BpfError, BpfInsn, BpfVm, DecodedInsn,
    FRAME_POINTER_REG, InsnSize, MAX_INSNS, OperandSrc, STACK_SIZE, decode_program, verify_program,
};
use ferrux_types::DeterministicHasher;

fn hash_vm(vm: &BpfVm) -> u64 {
    let mut h = DeterministicHasher::new();
    vm.hash_state(&mut h);
    h.finish()
}

#[test]
fn decode_encode_round_trip() {
    let prog = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 42),
        BpfInsn::alu64_reg(BPF_ADD, 0, 1),
        BpfInsn::alu32_imm(BPF_XOR, 0, 0x00ff),
        BpfInsn::stx_mem(InsnSize::DoubleWord, FRAME_POINTER_REG, 0, -8),
        BpfInsn::ldx_mem(InsnSize::DoubleWord, 2, FRAME_POINTER_REG, -8),
        BpfInsn::jmp_imm(BPF_JEQ, 2, 0, 1),
        BpfInsn::ja(0),
        BpfInsn::exit(),
    ];

    let mut raw = [0u8; 64];
    for (i, insn) in prog.iter().enumerate() {
        let enc = insn.encode();
        raw.get_mut(i * 8..(i + 1) * 8)
            .unwrap()
            .copy_from_slice(&enc);
    }

    let mut decoded = [BpfInsn::exit(); 16];
    let count = decode_program(&raw, &mut decoded).unwrap();
    assert_eq!(count, prog.len());
    assert_eq!(decoded.get(..count), Some(prog.as_slice()));
    assert_eq!(
        decoded[0].decode().unwrap(),
        DecodedInsn::Alu {
            is_64: true,
            op: ferrux_bpf::AluOp::Mov,
            dst: 0,
            src: OperandSrc::Imm(42),
        }
    );
}

#[test]
fn decode_rejects_bad_inputs() {
    let mut out = [BpfInsn::exit(); 4];
    assert_eq!(decode_program(&[], &mut out), Err(BpfError::EmptyProgram));
    assert_eq!(
        decode_program(&[0u8; 7], &mut out),
        Err(BpfError::TruncatedInstruction)
    );

    let bad_reg = BpfInsn::new(BPF_ALU64 | BPF_MOV, 11, 0, 0, 1).encode();
    assert_eq!(
        BpfInsn::from_bytes(bad_reg),
        Err(BpfError::InvalidRegister(11))
    );

    let bad_src_reg = BpfInsn::new(BPF_ALU64 | BPF_MOV, 0, 12, 0, 0).encode();
    assert_eq!(
        BpfInsn::from_bytes(bad_src_reg),
        Err(BpfError::InvalidRegister(12))
    );

    let bad_op = BpfInsn::new(BPF_ALU | 0xf0, 0, 0, 0, 0).encode();
    assert_eq!(
        BpfInsn::from_bytes(bad_op),
        Err(BpfError::InvalidOpcode(BPF_ALU | 0xf0))
    );

    let bad_class = BpfInsn::new(0x06, 0, 0, 0, 0).encode();
    assert_eq!(
        BpfInsn::from_bytes(bad_class),
        Err(BpfError::InvalidOpcode(0x06))
    );
}

#[test]
fn verifier_rejects_backward_and_oob_jumps() {
    let backward = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::ja(-1),
        BpfInsn::exit(),
    ];
    assert!(matches!(
        verify_program(&backward),
        Err(BpfError::BackwardJump { pc: 1, target: 1 })
    ));

    let oob = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::ja(5),
        BpfInsn::exit(),
    ];
    assert!(matches!(
        verify_program(&oob),
        Err(BpfError::JumpOutOfBounds { pc: 1, target: 7 })
    ));
}

#[test]
fn verifier_rejects_div_and_mod_by_zero() {
    let imm_div = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 10),
        BpfInsn::alu64_imm(BPF_DIV, 0, 0),
        BpfInsn::exit(),
    ];
    assert_eq!(verify_program(&imm_div), Err(BpfError::DivByZero { pc: 1 }));

    let imm_mod = [
        BpfInsn::alu32_imm(BPF_MOV, 0, 10),
        BpfInsn::alu32_imm(BPF_MOD, 0, 0),
        BpfInsn::exit(),
    ];
    assert_eq!(verify_program(&imm_mod), Err(BpfError::DivByZero { pc: 1 }));

    let reg_div_zero = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 10),
        BpfInsn::alu64_imm(BPF_MOV, 2, 0),
        BpfInsn::alu64_reg(BPF_DIV, 0, 2),
        BpfInsn::exit(),
    ];
    assert_eq!(
        verify_program(&reg_div_zero),
        Err(BpfError::DivByZero { pc: 2 })
    );
}

#[test]
fn verifier_rejects_uninit_regs_and_fp_write() {
    let uninit_exit = [BpfInsn::exit()];
    assert_eq!(
        verify_program(&uninit_exit),
        Err(BpfError::UninitializedRegister { pc: 0, reg: 0 })
    );

    let uninit_src = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::alu64_reg(BPF_ADD, 0, 3),
        BpfInsn::exit(),
    ];
    assert_eq!(
        verify_program(&uninit_src),
        Err(BpfError::UninitializedRegister { pc: 1, reg: 3 })
    );

    let write_fp = [
        BpfInsn::alu64_imm(BPF_MOV, FRAME_POINTER_REG, 0),
        BpfInsn::alu64_imm(BPF_MOV, 0, 0),
        BpfInsn::exit(),
    ];
    assert_eq!(
        verify_program(&write_fp),
        Err(BpfError::WriteToFramePointer { pc: 0 })
    );
}

#[test]
fn verifier_rejects_oob_and_uninit_stack() {
    let oob_high = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::stx_mem(InsnSize::Byte, FRAME_POINTER_REG, 0, 0),
        BpfInsn::exit(),
    ];
    assert!(matches!(
        verify_program(&oob_high),
        Err(BpfError::StackOutOfBounds { pc: 1, .. })
    ));

    let oob_low = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::stx_mem(
            InsnSize::Word,
            FRAME_POINTER_REG,
            0,
            -(STACK_SIZE as i16) - 1,
        ),
        BpfInsn::exit(),
    ];
    assert!(matches!(
        verify_program(&oob_low),
        Err(BpfError::StackOutOfBounds { pc: 1, .. })
    ));

    let uninit_stack = [
        BpfInsn::ldx_mem(InsnSize::DoubleWord, 0, FRAME_POINTER_REG, -8),
        BpfInsn::exit(),
    ];
    assert!(matches!(
        verify_program(&uninit_stack),
        Err(BpfError::UninitializedStackRead {
            pc: 0,
            offset: 504,
            width: 8
        })
    ));

    let bad_base = [BpfInsn::ldx_mem(InsnSize::Word, 0, 1, 0), BpfInsn::exit()];
    assert_eq!(
        verify_program(&bad_base),
        Err(BpfError::InvalidMemoryAccess { pc: 0, reg: 1 })
    );
}

#[test]
fn verifier_rejects_missing_exit_and_oversized_program() {
    let fallthrough = [BpfInsn::alu64_imm(BPF_MOV, 0, 7)];
    assert_eq!(verify_program(&fallthrough), Err(BpfError::MissingExit));

    let huge = [BpfInsn::exit(); MAX_INSNS + 1];
    assert_eq!(verify_program(&huge), Err(BpfError::ProgramTooLarge));
    assert_eq!(verify_program(&[]), Err(BpfError::EmptyProgram));
}

#[test]
fn interpreter_alu64_and_alu32_zero_extend() {
    let prog = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 100),
        BpfInsn::alu64_imm(BPF_ADD, 0, 23),
        BpfInsn::alu64_imm(BPF_SUB, 0, 3),
        BpfInsn::alu64_imm(BPF_MUL, 0, 2),
        BpfInsn::alu64_imm(BPF_DIV, 0, 5),
        BpfInsn::alu64_imm(BPF_MOD, 0, 17),
        BpfInsn::alu64_imm(BPF_OR, 0, 0x10),
        BpfInsn::alu64_imm(BPF_AND, 0, 0x1f),
        BpfInsn::alu64_imm(BPF_XOR, 0, 0x05),
        BpfInsn::alu64_imm(BPF_LSH, 0, 2),
        BpfInsn::alu64_imm(BPF_RSH, 0, 1),
        BpfInsn::exit(),
    ];
    let verified = verify_program(&prog).unwrap();
    let mut vm = BpfVm::new();
    let ret = vm.run(&verified).unwrap();
    // 100 + 23 - 3 = 120; *2 = 240; /5 = 48; %17 = 14; |16 = 30; &31 = 30; ^5 = 27; <<2 = 108; >>1 = 54
    assert_eq!(ret, 54);
    assert_eq!(vm.verify_invariants(), Ok(()));

    // ALU32 clears upper 32 bits of destination register.
    let alu32 = [
        BpfInsn::alu64_imm(BPF_MOV, 0, -1),
        BpfInsn::alu32_imm(BPF_MOV, 0, -1),
        BpfInsn::alu64_imm(BPF_ARSH, 0, 1),
        BpfInsn::alu32_imm(BPF_NEG, 0, 0),
        BpfInsn::exit(),
    ];
    let v32 = verify_program(&alu32).unwrap();
    vm.reset(0, 64);
    let r32 = vm.run(&v32).unwrap();
    // MOV64 -1 -> 0xffff_ffff_ffff_ffff
    // MOV32 -1 -> 0x0000_0000_ffff_ffff
    // ARSH64 1 -> 0x0000_0000_7fff_ffff
    // NEG32    -> 0x0000_0000_8000_0001
    assert_eq!(r32, 0x8000_0001);
}

#[test]
fn interpreter_branches_and_stack_widths() {
    let prog = [
        BpfInsn::alu64_imm(BPF_MOV, 2, 0x1234_5678_u32 as i32),
        BpfInsn::stx_mem(InsnSize::DoubleWord, FRAME_POINTER_REG, 2, -8),
        BpfInsn::ldx_mem(InsnSize::Byte, 3, FRAME_POINTER_REG, -8),
        BpfInsn::ldx_mem(InsnSize::Half, 4, FRAME_POINTER_REG, -8),
        BpfInsn::ldx_mem(InsnSize::Word, 5, FRAME_POINTER_REG, -8),
        BpfInsn::stx_mem(InsnSize::Byte, FRAME_POINTER_REG, 3, -(STACK_SIZE as i16)),
        BpfInsn::ldx_mem(InsnSize::Byte, 6, FRAME_POINTER_REG, -(STACK_SIZE as i16)),
        BpfInsn::jmp_imm(BPF_JNE, 1, 0, 2),
        BpfInsn::alu64_reg(BPF_MOV, 0, 4),
        BpfInsn::ja(1),
        BpfInsn::alu64_reg(BPF_MOV, 0, 5),
        BpfInsn::jmp_reg(BPF_JGT, 6, 3, 1),
        BpfInsn::jmp_imm(BPF_JGE, 6, 0x78, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 999),
        BpfInsn::jmp_imm(BPF_JSET, 3, 0x08, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 888),
        BpfInsn::jmp_imm(BPF_JLT, 3, 0x79, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 777),
        BpfInsn::jmp_imm(BPF_JLE, 3, 0x78, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 666),
        BpfInsn::jmp_imm(BPF_JSGT, 1, -1, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 555),
        BpfInsn::jmp_imm(BPF_JSGE, 1, 0, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 444),
        BpfInsn::jmp_imm(BPF_JSLT, 1, 100, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 333),
        BpfInsn::jmp_imm(BPF_JSLE, 1, 10, 1),
        BpfInsn::alu64_imm(BPF_MOV, 0, 222),
        BpfInsn::exit(),
    ];
    let verified = verify_program(&prog).unwrap();

    let mut vm1 = BpfVm::new();
    vm1.reset(0, 128);
    assert_eq!(vm1.run(&verified).unwrap(), 0x5678);
    assert_eq!(vm1.reg(6), Some(0x78));

    let mut vm2 = BpfVm::new();
    vm2.reset(1, 128);
    assert_eq!(vm2.run(&verified).unwrap(), 0x1234_5678);
    assert_eq!(vm2.verify_invariants(), Ok(()));
}

#[test]
fn interpreter_fuel_exhaustion_and_determinism() {
    let prog = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::alu64_imm(BPF_ADD, 0, 2),
        BpfInsn::alu64_imm(BPF_ADD, 0, 3),
        BpfInsn::exit(),
    ];
    let verified = verify_program(&prog).unwrap();

    let mut exhausted = BpfVm::new();
    exhausted.reset(0, 2);
    assert_eq!(exhausted.run(&verified), Err(BpfError::OutOfFuel));
    assert_eq!(exhausted.verify_invariants(), Ok(()));

    let mut a = BpfVm::new();
    a.reset(7, 100);
    assert_eq!(a.run(&verified).unwrap(), 6);

    let mut b = BpfVm::new();
    b.reset(7, 100);
    assert_eq!(b.run(&verified).unwrap(), 6);

    let mut c = BpfVm::new();
    c.reset(8, 100);
    assert_eq!(c.run(&verified).unwrap(), 6);

    assert_eq!(hash_vm(&a), hash_vm(&b));
    assert_ne!(hash_vm(&a), hash_vm(&c));
}

#[test]
fn interpreter_runtime_div_and_mod_by_zero_follow_linux_isa() {
    // Unknown runtime argument R1 = 0 passes static verifier; per Linux eBPF ISA,
    // x / 0 == 0 and x % 0 == x without panicking.
    let div64 = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 42),
        BpfInsn::alu64_reg(BPF_DIV, 0, 1),
        BpfInsn::exit(),
    ];
    let verified = verify_program(&div64).unwrap();
    let mut vm = BpfVm::new();
    vm.reset(0, 32);
    assert_eq!(vm.run(&verified), Ok(0));
    assert_eq!(vm.verify_invariants(), Ok(()));

    let mod64 = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 42),
        BpfInsn::alu64_reg(BPF_MOD, 0, 1),
        BpfInsn::exit(),
    ];
    let v_mod64 = verify_program(&mod64).unwrap();
    vm.reset(0, 32);
    assert_eq!(vm.run(&v_mod64), Ok(42));

    // ALU32: R1 = 1 << 32 has low 32 bits == 0; runtime ALU32 DIV yields 0, MOD yields low32(dst).
    let div32 = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 99),
        BpfInsn::alu32_reg(BPF_DIV, 0, 1),
        BpfInsn::exit(),
    ];
    let v_div32 = verify_program(&div32).unwrap();
    vm.reset(1u64 << 32, 32);
    assert_eq!(vm.run(&v_div32), Ok(0));

    let mod32 = [
        BpfInsn::alu64_imm(BPF_MOV, 0, -1), // 0xffff_ffff_ffff_ffff
        BpfInsn::alu32_reg(BPF_MOD, 0, 1),
        BpfInsn::exit(),
    ];
    let v_mod32 = verify_program(&mod32).unwrap();
    vm.reset(1u64 << 32, 32);
    assert_eq!(vm.run(&v_mod32), Ok(u64::from(u32::MAX)));
}

#[test]
fn verifier_catches_alu32_low32_zero_dead_code_and_nonzero_alu_off() {
    // ALU32 divisor with upper bits set (1 << 32) has low 32 bits == 0 -> caught statically!
    let alu32_zero = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 100),
        BpfInsn::alu64_imm(BPF_MOV, 2, 1),
        BpfInsn::alu64_imm(BPF_LSH, 2, 32),
        BpfInsn::alu32_reg(BPF_DIV, 0, 2),
        BpfInsn::exit(),
    ];
    assert_eq!(
        verify_program(&alu32_zero),
        Err(BpfError::DivByZero { pc: 3 })
    );

    // Dead code containing malformed opcode or bad register must be rejected upfront.
    let dead_bad_reg = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::ja(1),
        BpfInsn::new(BPF_ALU64 | BPF_MOV, 15, 0, 0, 0), // unreachable but malformed
        BpfInsn::exit(),
    ];
    assert_eq!(
        verify_program(&dead_bad_reg),
        Err(BpfError::InvalidRegister(15))
    );

    let dead_backward = [
        BpfInsn::alu64_imm(BPF_MOV, 0, 1),
        BpfInsn::ja(1),
        BpfInsn::ja(-1), // unreachable backward jump
        BpfInsn::exit(),
    ];
    assert!(matches!(
        verify_program(&dead_backward),
        Err(BpfError::BackwardJump { pc: 2, target: 2 })
    ));

    // Non-zero `off` field on ALU / ALU64 instructions must be rejected.
    let nonzero_off_alu64 = BpfInsn::new(BPF_ALU64 | BPF_ADD, 0, 0, 1, 5);
    assert_eq!(
        nonzero_off_alu64.decode(),
        Err(BpfError::InvalidOpcode(BPF_ALU64 | BPF_ADD))
    );
    let nonzero_off_alu32 = BpfInsn::new(BPF_ALU | BPF_DIV, 0, 0, 1, 2);
    assert_eq!(
        verify_program(&[
            BpfInsn::alu64_imm(BPF_MOV, 0, 10),
            nonzero_off_alu32,
            BpfInsn::exit(),
        ]),
        Err(BpfError::InvalidOpcode(BPF_ALU | BPF_DIV))
    );
}
