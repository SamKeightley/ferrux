//! Deterministic eBPF instruction decoder, bounded static verifier, and fuel-bounded interpreter.
//!
//! Designed for `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap execution with strict
//! workspace lint compliance: no panics, no unchecked indexing, and no unchecked arithmetic.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod insn;
mod interp;
mod verifier;

pub use insn::{
    AluOp, BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ARSH, BPF_B, BPF_CLASS_MASK, BPF_DIV, BPF_DW,
    BPF_EXIT, BPF_H, BPF_JA, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JNE,
    BPF_JSET, BPF_JSGE, BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_K, BPF_LDX, BPF_LSH, BPF_MEM, BPF_MOD,
    BPF_MODE_MASK, BPF_MOV, BPF_MUL, BPF_NEG, BPF_OP_MASK, BPF_OR, BPF_RSH, BPF_SIZE_MASK,
    BPF_SRC_MASK, BPF_STX, BPF_SUB, BPF_W, BPF_X, BPF_XOR, BpfError, BpfInsn, DEFAULT_FUEL,
    DecodedInsn, FRAME_POINTER_REG, INSN_SIZE, InsnSize, JmpOp, MAX_INSNS, NUM_REGS, OperandSrc,
    STACK_SIZE, decode_program,
};
pub use interp::BpfVm;
pub use verifier::{VerifiedProgram, verify_program};
