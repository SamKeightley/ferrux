//! Deterministic eBPF instruction decoder, bounded static verifier, and fuel-bounded interpreter.
//!
//! Designed for `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap execution with strict
//! workspace lint compliance: no panics, no unchecked indexing, and no unchecked arithmetic.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Encoded byte size of a standard eBPF instruction.
pub const INSN_SIZE: usize = 8;
/// Total number of architectural eBPF registers (`R0`..=`R10`).
pub const NUM_REGS: usize = 11;
/// Read-only frame pointer register index (`R10`).
pub const FRAME_POINTER_REG: u8 = 10;
/// Size of the eBPF VM stack in bytes.
pub const STACK_SIZE: usize = 512;
/// Maximum number of instructions accepted by the bounded static verifier.
pub const MAX_INSNS: usize = 256;
/// Default instruction execution fuel budget.
pub const DEFAULT_FUEL: u64 = 1024;

// Instruction classes (bits 2..0 of opcode).
pub const BPF_CLASS_MASK: u8 = 0x07;
pub const BPF_LDX: u8 = 0x01;
pub const BPF_STX: u8 = 0x03;
pub const BPF_ALU: u8 = 0x04;
pub const BPF_JMP: u8 = 0x05;
pub const BPF_ALU64: u8 = 0x07;

// Source operand bit (bit 3 of opcode).
pub const BPF_SRC_MASK: u8 = 0x08;
pub const BPF_K: u8 = 0x00;
pub const BPF_X: u8 = 0x08;

// ALU / ALU64 operation codes (bits 7..4 of opcode).
pub const BPF_OP_MASK: u8 = 0xf0;
pub const BPF_ADD: u8 = 0x00;
pub const BPF_SUB: u8 = 0x10;
pub const BPF_MUL: u8 = 0x20;
pub const BPF_DIV: u8 = 0x30;
pub const BPF_OR: u8 = 0x40;
pub const BPF_AND: u8 = 0x50;
pub const BPF_LSH: u8 = 0x60;
pub const BPF_RSH: u8 = 0x70;
pub const BPF_NEG: u8 = 0x80;
pub const BPF_MOD: u8 = 0x90;
pub const BPF_XOR: u8 = 0xa0;
pub const BPF_MOV: u8 = 0xb0;
pub const BPF_ARSH: u8 = 0xc0;

// JMP operation codes (bits 7..4 of opcode).
pub const BPF_JA: u8 = 0x00;
pub const BPF_JEQ: u8 = 0x10;
pub const BPF_JGT: u8 = 0x20;
pub const BPF_JGE: u8 = 0x30;
pub const BPF_JSET: u8 = 0x40;
pub const BPF_JNE: u8 = 0x50;
pub const BPF_JSGT: u8 = 0x60;
pub const BPF_JSGE: u8 = 0x70;
pub const BPF_EXIT: u8 = 0x90;
pub const BPF_JLT: u8 = 0xa0;
pub const BPF_JLE: u8 = 0xb0;
pub const BPF_JSLT: u8 = 0xc0;
pub const BPF_JSLE: u8 = 0xd0;

// Memory size codes (bits 4..3 of LDX/STX opcode).
pub const BPF_SIZE_MASK: u8 = 0x18;
pub const BPF_W: u8 = 0x00;
pub const BPF_H: u8 = 0x08;
pub const BPF_B: u8 = 0x10;
pub const BPF_DW: u8 = 0x18;

// Memory mode codes (bits 7..5 of LDX/STX opcode).
pub const BPF_MODE_MASK: u8 = 0xe0;
pub const BPF_MEM: u8 = 0x60;

/// Errors returned by decoding, static verification, or VM execution.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum BpfError {
    /// Byte slice length is not a multiple of [`INSN_SIZE`].
    TruncatedInstruction,
    /// Program contains zero instructions.
    EmptyProgram,
    /// Program exceeds [`MAX_INSNS`] or the caller-provided output buffer.
    ProgramTooLarge,
    /// Opcode class, operation, mode, or size is unsupported or invalid.
    InvalidOpcode(u8),
    /// Register index is outside `R0`..=`R10`.
    InvalidRegister(u8),
    /// Jump target is backward or self-referential (`target <= pc`).
    BackwardJump { pc: usize, target: isize },
    /// Jump target is outside `0..insns.len()`.
    JumpOutOfBounds { pc: usize, target: isize },
    /// Division or modulo by zero detected statically or at runtime.
    DivByZero { pc: usize },
    /// Instruction reads a register that is not initialized on all reaching paths.
    UninitializedRegister { pc: usize, reg: u8 },
    /// Instruction attempts to modify the read-only frame pointer `R10`.
    WriteToFramePointer { pc: usize },
    /// Memory load/store uses a base register that is not a valid stack pointer.
    InvalidMemoryAccess { pc: usize, reg: u8 },
    /// Memory load/store accesses bytes outside the 512-byte stack.
    StackOutOfBounds {
        pc: usize,
        offset: isize,
        width: usize,
    },
    /// Stack load reads bytes that were not previously initialized on all reaching paths.
    UninitializedStackRead {
        pc: usize,
        offset: usize,
        width: usize,
    },
    /// Program can fall through the final instruction without executing `EXIT`.
    MissingExit,
    /// VM exhausted its instruction execution fuel budget.
    OutOfFuel,
    /// Interpreter tried to execute after reaching a halted state.
    ProgramHalted,
}

impl BpfError {
    /// Maps a [`BpfError`] to a canonical Linux [`Errno`].
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::ProgramTooLarge => Errno::E2big,
            Self::StackOutOfBounds { .. }
            | Self::InvalidMemoryAccess { .. }
            | Self::UninitializedStackRead { .. } => Errno::Efault,
            Self::OutOfFuel => Errno::Eagain,
            Self::DivByZero { .. } => Errno::Erange,
            Self::TruncatedInstruction
            | Self::EmptyProgram
            | Self::InvalidOpcode(_)
            | Self::InvalidRegister(_)
            | Self::BackwardJump { .. }
            | Self::JumpOutOfBounds { .. }
            | Self::UninitializedRegister { .. }
            | Self::WriteToFramePointer { .. }
            | Self::MissingExit
            | Self::ProgramHalted => Errno::Einval,
        }
    }
}

/// Memory access width for `LDX`/`STX` instructions.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum InsnSize {
    Byte,
    Half,
    Word,
    DoubleWord,
}

impl InsnSize {
    #[must_use]
    pub const fn width_bytes(self) -> usize {
        match self {
            Self::Byte => 1,
            Self::Half => 2,
            Self::Word => 4,
            Self::DoubleWord => 8,
        }
    }

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Byte => BPF_B,
            Self::Half => BPF_H,
            Self::Word => BPF_W,
            Self::DoubleWord => BPF_DW,
        }
    }

    const fn from_opcode(opcode: u8) -> Self {
        match opcode & BPF_SIZE_MASK {
            BPF_B => Self::Byte,
            BPF_H => Self::Half,
            BPF_W => Self::Word,
            _ => Self::DoubleWord,
        }
    }
}

/// Decoded `ALU` / `ALU64` operation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum AluOp {
    Add,
    Sub,
    Mul,
    Div,
    Or,
    And,
    Lsh,
    Rsh,
    Neg,
    Mod,
    Xor,
    Mov,
    Arsh,
}

impl AluOp {
    const fn from_opcode(opcode: u8) -> Result<Self, BpfError> {
        match opcode & BPF_OP_MASK {
            BPF_ADD => Ok(Self::Add),
            BPF_SUB => Ok(Self::Sub),
            BPF_MUL => Ok(Self::Mul),
            BPF_DIV => Ok(Self::Div),
            BPF_OR => Ok(Self::Or),
            BPF_AND => Ok(Self::And),
            BPF_LSH => Ok(Self::Lsh),
            BPF_RSH => Ok(Self::Rsh),
            BPF_NEG => Ok(Self::Neg),
            BPF_MOD => Ok(Self::Mod),
            BPF_XOR => Ok(Self::Xor),
            BPF_MOV => Ok(Self::Mov),
            BPF_ARSH => Ok(Self::Arsh),
            _ => Err(BpfError::InvalidOpcode(opcode)),
        }
    }
}

/// Decoded `JMP` comparison operation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum JmpOp {
    Jeq,
    Jgt,
    Jge,
    Jset,
    Jne,
    Jsgt,
    Jsge,
    Jlt,
    Jle,
    Jslt,
    Jsle,
}

impl JmpOp {
    const fn from_opcode(opcode: u8) -> Result<Self, BpfError> {
        match opcode & BPF_OP_MASK {
            BPF_JEQ => Ok(Self::Jeq),
            BPF_JGT => Ok(Self::Jgt),
            BPF_JGE => Ok(Self::Jge),
            BPF_JSET => Ok(Self::Jset),
            BPF_JNE => Ok(Self::Jne),
            BPF_JSGT => Ok(Self::Jsgt),
            BPF_JSGE => Ok(Self::Jsge),
            BPF_JLT => Ok(Self::Jlt),
            BPF_JLE => Ok(Self::Jle),
            BPF_JSLT => Ok(Self::Jslt),
            BPF_JSLE => Ok(Self::Jsle),
            _ => Err(BpfError::InvalidOpcode(opcode)),
        }
    }
}

/// Operand source for `ALU`/`ALU64`/`JMP` instructions.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum OperandSrc {
    Imm(i32),
    Reg(u8),
}

/// Strongly-typed decoded representation of a single eBPF instruction.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum DecodedInsn {
    Alu {
        is_64: bool,
        op: AluOp,
        dst: u8,
        src: OperandSrc,
    },
    Ja {
        off: i16,
    },
    Jmp {
        op: JmpOp,
        dst: u8,
        src: OperandSrc,
        off: i16,
    },
    LdxMem {
        size: InsnSize,
        dst: u8,
        src: u8,
        off: i16,
    },
    StxMem {
        size: InsnSize,
        dst: u8,
        src: u8,
        off: i16,
    },
    Exit,
}

/// Raw 8-byte little-endian eBPF instruction.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct BpfInsn {
    pub opcode: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    /// Constructs a raw instruction.
    #[must_use]
    pub const fn new(opcode: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            opcode,
            dst,
            src,
            off,
            imm,
        }
    }

    /// Constructs an `ALU64` immediate instruction (`BPF_ALU64 | BPF_K | op`).
    #[must_use]
    pub const fn alu64_imm(op: u8, dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU64 | BPF_K | op, dst, 0, 0, imm)
    }

    /// Constructs an `ALU64` register instruction (`BPF_ALU64 | BPF_X | op`).
    #[must_use]
    pub const fn alu64_reg(op: u8, dst: u8, src: u8) -> Self {
        Self::new(BPF_ALU64 | BPF_X | op, dst, src, 0, 0)
    }

    /// Constructs a 32-bit `ALU` immediate instruction (`BPF_ALU | BPF_K | op`).
    #[must_use]
    pub const fn alu32_imm(op: u8, dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU | BPF_K | op, dst, 0, 0, imm)
    }

    /// Constructs a 32-bit `ALU` register instruction (`BPF_ALU | BPF_X | op`).
    #[must_use]
    pub const fn alu32_reg(op: u8, dst: u8, src: u8) -> Self {
        Self::new(BPF_ALU | BPF_X | op, dst, src, 0, 0)
    }

    /// Constructs an unconditional jump (`BPF_JMP | BPF_JA`).
    #[must_use]
    pub const fn ja(off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JA, 0, 0, off, 0)
    }

    /// Constructs a conditional immediate jump (`BPF_JMP | BPF_K | op`).
    #[must_use]
    pub const fn jmp_imm(op: u8, dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_K | op, dst, 0, off, imm)
    }

    /// Constructs a conditional register jump (`BPF_JMP | BPF_X | op`).
    #[must_use]
    pub const fn jmp_reg(op: u8, dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_X | op, dst, src, off, 0)
    }

    /// Constructs a memory load `dst = *(size *)(src + off)`.
    #[must_use]
    pub const fn ldx_mem(size: InsnSize, dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_LDX | BPF_MEM | size.code(), dst, src, off, 0)
    }

    /// Constructs a memory store `*(size *)(dst + off) = src`.
    #[must_use]
    pub const fn stx_mem(size: InsnSize, dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_STX | BPF_MEM | size.code(), dst, src, off, 0)
    }

    /// Constructs an `EXIT` instruction.
    #[must_use]
    pub const fn exit() -> Self {
        Self::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
    }

    /// Encodes this instruction into its 8-byte little-endian binary form.
    #[must_use]
    pub const fn encode(self) -> [u8; INSN_SIZE] {
        let regs = (self.dst & 0x0f) | ((self.src & 0x0f) << 4);
        let off = self.off.to_le_bytes();
        let imm = self.imm.to_le_bytes();
        [
            self.opcode,
            regs,
            off[0],
            off[1],
            imm[0],
            imm[1],
            imm[2],
            imm[3],
        ]
    }

    /// Decodes a raw 8-byte little-endian instruction and validates its register fields and opcode.
    pub const fn from_bytes(bytes: [u8; INSN_SIZE]) -> Result<Self, BpfError> {
        let opcode = bytes[0];
        let regs = bytes[1];
        let dst = regs & 0x0f;
        let src = (regs >> 4) & 0x0f;
        let off = i16::from_le_bytes([bytes[2], bytes[3]]);
        let imm = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let insn = Self {
            opcode,
            dst,
            src,
            off,
            imm,
        };
        match insn.decode() {
            Ok(_) => Ok(insn),
            Err(e) => Err(e),
        }
    }

    /// Decodes and validates this instruction into a [`DecodedInsn`].
    pub const fn decode(self) -> Result<DecodedInsn, BpfError> {
        if self.dst > FRAME_POINTER_REG {
            return Err(BpfError::InvalidRegister(self.dst));
        }
        if self.src > FRAME_POINTER_REG {
            return Err(BpfError::InvalidRegister(self.src));
        }

        let class = self.opcode & BPF_CLASS_MASK;
        match class {
            BPF_ALU | BPF_ALU64 => {
                if self.off != 0 {
                    return Err(BpfError::InvalidOpcode(self.opcode));
                }
                let is_64 = class == BPF_ALU64;
                let op = match AluOp::from_opcode(self.opcode) {
                    Ok(op) => op,
                    Err(e) => return Err(e),
                };
                let src = if (self.opcode & BPF_SRC_MASK) == BPF_X {
                    OperandSrc::Reg(self.src)
                } else {
                    OperandSrc::Imm(self.imm)
                };
                Ok(DecodedInsn::Alu {
                    is_64,
                    op,
                    dst: self.dst,
                    src,
                })
            }
            BPF_JMP => self.decode_jmp(),
            BPF_LDX => {
                if (self.opcode & BPF_MODE_MASK) != BPF_MEM {
                    return Err(BpfError::InvalidOpcode(self.opcode));
                }
                Ok(DecodedInsn::LdxMem {
                    size: InsnSize::from_opcode(self.opcode),
                    dst: self.dst,
                    src: self.src,
                    off: self.off,
                })
            }
            BPF_STX => {
                if (self.opcode & BPF_MODE_MASK) != BPF_MEM {
                    return Err(BpfError::InvalidOpcode(self.opcode));
                }
                Ok(DecodedInsn::StxMem {
                    size: InsnSize::from_opcode(self.opcode),
                    dst: self.dst,
                    src: self.src,
                    off: self.off,
                })
            }
            _ => Err(BpfError::InvalidOpcode(self.opcode)),
        }
    }

    const fn decode_jmp(self) -> Result<DecodedInsn, BpfError> {
        let op_bits = self.opcode & BPF_OP_MASK;
        if op_bits == BPF_EXIT {
            return Ok(DecodedInsn::Exit);
        }
        if op_bits == BPF_JA {
            if (self.opcode & BPF_SRC_MASK) != BPF_K {
                return Err(BpfError::InvalidOpcode(self.opcode));
            }
            return Ok(DecodedInsn::Ja { off: self.off });
        }
        let op = match JmpOp::from_opcode(self.opcode) {
            Ok(op) => op,
            Err(e) => return Err(e),
        };
        let src = if (self.opcode & BPF_SRC_MASK) == BPF_X {
            OperandSrc::Reg(self.src)
        } else {
            OperandSrc::Imm(self.imm)
        };
        Ok(DecodedInsn::Jmp {
            op,
            dst: self.dst,
            src,
            off: self.off,
        })
    }

    /// Feeds this instruction into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.encode());
    }
}

/// Decodes a byte slice of encoded eBPF instructions into a caller-provided fixed array.
///
/// Returns the number of decoded instructions on success.
pub fn decode_program<const N: usize>(
    bytes: &[u8],
    out: &mut [BpfInsn; N],
) -> Result<usize, BpfError> {
    if bytes.is_empty() {
        return Err(BpfError::EmptyProgram);
    }
    if bytes.len().checked_rem(INSN_SIZE) != Some(0) {
        return Err(BpfError::TruncatedInstruction);
    }
    let count = bytes
        .len()
        .checked_div(INSN_SIZE)
        .ok_or(BpfError::TruncatedInstruction)?;
    if count > N || count > MAX_INSNS {
        return Err(BpfError::ProgramTooLarge);
    }

    let mut rest = bytes;
    let mut idx = 0usize;
    while idx < count {
        let (chunk, tail) = rest
            .split_at_checked(INSN_SIZE)
            .ok_or(BpfError::TruncatedInstruction)?;
        let raw = [
            *chunk.first().ok_or(BpfError::TruncatedInstruction)?,
            *chunk.get(1).ok_or(BpfError::TruncatedInstruction)?,
            *chunk.get(2).ok_or(BpfError::TruncatedInstruction)?,
            *chunk.get(3).ok_or(BpfError::TruncatedInstruction)?,
            *chunk.get(4).ok_or(BpfError::TruncatedInstruction)?,
            *chunk.get(5).ok_or(BpfError::TruncatedInstruction)?,
            *chunk.get(6).ok_or(BpfError::TruncatedInstruction)?,
            *chunk.get(7).ok_or(BpfError::TruncatedInstruction)?,
        ];
        let insn = BpfInsn::from_bytes(raw)?;
        let slot = out.get_mut(idx).ok_or(BpfError::ProgramTooLarge)?;
        *slot = insn;
        rest = tail;
        idx = idx.checked_add(1).ok_or(BpfError::ProgramTooLarge)?;
    }

    Ok(count)
}

/// Abstract register state tracked by the bounded static verifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum RegState {
    Uninit,
    StackPtr(usize),
    KnownScalar(u64),
    UnknownScalar,
}

impl RegState {
    const fn is_init(self) -> bool {
        !matches!(self, Self::Uninit)
    }

    const fn is_known_zero(self, is_64: bool) -> bool {
        match self {
            Self::KnownScalar(v) => {
                if is_64 {
                    v == 0
                } else {
                    (v as u32) == 0
                }
            }
            _ => false,
        }
    }

    const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::StackPtr(a), Self::StackPtr(b)) if a == b => Self::StackPtr(a),
            (Self::KnownScalar(a), Self::KnownScalar(b)) if a == b => Self::KnownScalar(a),
            (Self::Uninit, _) | (_, Self::Uninit) => Self::Uninit,
            _ => Self::UnknownScalar,
        }
    }
}

/// Abstract VM state at a single program counter during single-pass DAG verification.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct VerifierState {
    regs: [RegState; NUM_REGS],
    stack_init: [u64; 8],
}

impl VerifierState {
    const fn entry() -> Self {
        Self {
            regs: [
                RegState::Uninit,
                RegState::UnknownScalar,
                RegState::Uninit,
                RegState::Uninit,
                RegState::Uninit,
                RegState::Uninit,
                RegState::Uninit,
                RegState::Uninit,
                RegState::Uninit,
                RegState::Uninit,
                RegState::StackPtr(STACK_SIZE),
            ],
            stack_init: [0; 8],
        }
    }

    fn merge_from(&mut self, other: &Self) {
        let mut i = 0usize;
        while i < NUM_REGS {
            if let (Some(dst), Some(src)) = (self.regs.get_mut(i), other.regs.get(i)) {
                *dst = dst.merge(*src);
            }
            i = i.saturating_add(1);
        }
        let mut w = 0usize;
        while w < 8 {
            if let (Some(dst), Some(src)) = (self.stack_init.get_mut(w), other.stack_init.get(w)) {
                *dst &= *src;
            }
            w = w.saturating_add(1);
        }
    }

    fn get_reg(&self, reg: u8) -> Result<RegState, BpfError> {
        self.regs
            .get(usize::from(reg))
            .copied()
            .ok_or(BpfError::InvalidRegister(reg))
    }

    fn set_reg(&mut self, pc: usize, reg: u8, val: RegState) -> Result<(), BpfError> {
        if reg == FRAME_POINTER_REG {
            return Err(BpfError::WriteToFramePointer { pc });
        }
        let slot = self
            .regs
            .get_mut(usize::from(reg))
            .ok_or(BpfError::InvalidRegister(reg))?;
        *slot = val;
        Ok(())
    }

    fn is_stack_byte_init(&self, offset: usize) -> bool {
        let Some(word_idx) = offset.checked_div(64) else {
            return false;
        };
        let Some(bit_idx) = offset.checked_rem(64) else {
            return false;
        };
        let Some(word) = self.stack_init.get(word_idx) else {
            return false;
        };
        let mask = 1u64.wrapping_shl(bit_idx as u32);
        (*word & mask) != 0
    }

    fn mark_stack_byte_init(&mut self, offset: usize) {
        let Some(word_idx) = offset.checked_div(64) else {
            return;
        };
        let Some(bit_idx) = offset.checked_rem(64) else {
            return;
        };
        if let Some(word) = self.stack_init.get_mut(word_idx) {
            let mask = 1u64.wrapping_shl(bit_idx as u32);
            *word |= mask;
        }
    }

    fn check_stack_read(&self, pc: usize, offset: usize, width: usize) -> Result<(), BpfError> {
        let mut i = 0usize;
        while i < width {
            let byte_off = offset.checked_add(i).ok_or(BpfError::StackOutOfBounds {
                pc,
                offset: isize::MAX,
                width,
            })?;
            if !self.is_stack_byte_init(byte_off) {
                return Err(BpfError::UninitializedStackRead { pc, offset, width });
            }
            i = i.saturating_add(1);
        }
        Ok(())
    }

    fn mark_stack_write(&mut self, offset: usize, width: usize) {
        let mut i = 0usize;
        while i < width {
            if let Some(byte_off) = offset.checked_add(i) {
                self.mark_stack_byte_init(byte_off);
            }
            i = i.saturating_add(1);
        }
    }
}

/// Computes a checked stack offset from a base pointer offset and signed instruction offset.
fn checked_stack_offset(pc: usize, base: usize, off: i16, width: usize) -> Result<usize, BpfError> {
    let base_isize = isize::try_from(base).map_err(|_| BpfError::StackOutOfBounds {
        pc,
        offset: isize::MAX,
        width,
    })?;
    let target = base_isize
        .checked_add(isize::from(off))
        .ok_or(BpfError::StackOutOfBounds {
            pc,
            offset: base_isize,
            width,
        })?;
    let max_isize = isize::try_from(STACK_SIZE).map_err(|_| BpfError::StackOutOfBounds {
        pc,
        offset: target,
        width,
    })?;
    let width_isize = isize::try_from(width).map_err(|_| BpfError::StackOutOfBounds {
        pc,
        offset: target,
        width,
    })?;
    let end = target
        .checked_add(width_isize)
        .ok_or(BpfError::StackOutOfBounds {
            pc,
            offset: target,
            width,
        })?;
    if target < 0 || end > max_isize {
        return Err(BpfError::StackOutOfBounds {
            pc,
            offset: target,
            width,
        });
    }
    usize::try_from(target).map_err(|_| BpfError::StackOutOfBounds {
        pc,
        offset: target,
        width,
    })
}

/// Computes a forward-only jump target `pc + 1 + off` and verifies bounds and acyclicity.
fn checked_forward_target(pc: usize, off: i16, len: usize) -> Result<usize, BpfError> {
    let pc_isize = isize::try_from(pc).map_err(|_| BpfError::JumpOutOfBounds {
        pc,
        target: isize::MAX,
    })?;
    let fallthrough = pc_isize.checked_add(1).ok_or(BpfError::JumpOutOfBounds {
        pc,
        target: isize::MAX,
    })?;
    let target = fallthrough
        .checked_add(isize::from(off))
        .ok_or(BpfError::JumpOutOfBounds {
            pc,
            target: isize::MAX,
        })?;
    if target <= pc_isize {
        return Err(BpfError::BackwardJump { pc, target });
    }
    let len_isize = isize::try_from(len).map_err(|_| BpfError::JumpOutOfBounds { pc, target })?;
    if target >= len_isize {
        return Err(BpfError::JumpOutOfBounds { pc, target });
    }
    usize::try_from(target).map_err(|_| BpfError::JumpOutOfBounds { pc, target })
}

/// Propagates `src` state into `states[target]` (setting it if unvisited, or merging).
fn propagate_state(
    states: &mut [Option<VerifierState>; MAX_INSNS],
    target: usize,
    src: VerifierState,
) -> Result<(), BpfError> {
    let slot = states.get_mut(target).ok_or(BpfError::MissingExit)?;
    match slot {
        Some(existing) => existing.merge_from(&src),
        None => *slot = Some(src),
    }
    Ok(())
}

/// Evaluates the abstract register result of an `ALU`/`ALU64` instruction for static verification.
fn eval_abstract_alu(
    pc: usize,
    is_64: bool,
    op: AluOp,
    dst_state: RegState,
    src_state: RegState,
) -> Result<RegState, BpfError> {
    if !matches!(op, AluOp::Mov) && !dst_state.is_init() {
        return Err(BpfError::UninitializedRegister { pc, reg: 0 });
    }
    if matches!(op, AluOp::Div | AluOp::Mod) && src_state.is_known_zero(is_64) {
        return Err(BpfError::DivByZero { pc });
    }
    match (op, dst_state, src_state) {
        (AluOp::Mov, _, RegState::KnownScalar(v)) => Ok(RegState::KnownScalar(if is_64 {
            v
        } else {
            u64::from(v as u32)
        })),
        (AluOp::Mov, _, RegState::StackPtr(off)) if is_64 => Ok(RegState::StackPtr(off)),
        (AluOp::Mov, _, RegState::UnknownScalar) => Ok(RegState::UnknownScalar),
        (AluOp::Mov, _, RegState::StackPtr(_)) => Ok(RegState::UnknownScalar),
        (AluOp::Neg, RegState::KnownScalar(a), _) => {
            let res = if is_64 {
                a.wrapping_neg()
            } else {
                u64::from((a as u32).wrapping_neg())
            };
            Ok(RegState::KnownScalar(res))
        }
        (AluOp::Xor, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = a ^ b;
            Ok(RegState::KnownScalar(if is_64 {
                res
            } else {
                u64::from(res as u32)
            }))
        }
        (AluOp::Or, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = a | b;
            Ok(RegState::KnownScalar(if is_64 {
                res
            } else {
                u64::from(res as u32)
            }))
        }
        (AluOp::And, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = a & b;
            Ok(RegState::KnownScalar(if is_64 {
                res
            } else {
                u64::from(res as u32)
            }))
        }
        (AluOp::Lsh, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = if is_64 {
                a.wrapping_shl((b & 63) as u32)
            } else {
                u64::from((a as u32).wrapping_shl((b as u32) & 31))
            };
            Ok(RegState::KnownScalar(res))
        }
        (AluOp::Rsh, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = if is_64 {
                a.wrapping_shr((b & 63) as u32)
            } else {
                u64::from((a as u32).wrapping_shr((b as u32) & 31))
            };
            Ok(RegState::KnownScalar(res))
        }
        (AluOp::Add, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = a.wrapping_add(b);
            Ok(RegState::KnownScalar(if is_64 {
                res
            } else {
                u64::from(res as u32)
            }))
        }
        (AluOp::Sub, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = a.wrapping_sub(b);
            Ok(RegState::KnownScalar(if is_64 {
                res
            } else {
                u64::from(res as u32)
            }))
        }
        (AluOp::Mul, RegState::KnownScalar(a), RegState::KnownScalar(b)) => {
            let res = a.wrapping_mul(b);
            Ok(RegState::KnownScalar(if is_64 {
                res
            } else {
                u64::from(res as u32)
            }))
        }
        _ => Ok(RegState::UnknownScalar),
    }
}

/// Checks one instruction in the verifier pass and propagates successor states.
fn verify_single_insn(
    pc: usize,
    insn: BpfInsn,
    len: usize,
    mut state: VerifierState,
    states: &mut [Option<VerifierState>; MAX_INSNS],
) -> Result<(), BpfError> {
    let decoded = insn.decode()?;
    match decoded {
        DecodedInsn::Alu {
            is_64,
            op,
            dst,
            src,
        } => {
            let dst_state = state.get_reg(dst)?;
            if !matches!(op, AluOp::Mov) && !dst_state.is_init() {
                return Err(BpfError::UninitializedRegister { pc, reg: dst });
            }
            let src_state = match (op, src) {
                (AluOp::Neg, _) => dst_state,
                (_, OperandSrc::Imm(imm)) => RegState::KnownScalar(imm as i64 as u64),
                (_, OperandSrc::Reg(r)) => {
                    let s = state.get_reg(r)?;
                    if !s.is_init() {
                        return Err(BpfError::UninitializedRegister { pc, reg: r });
                    }
                    s
                }
            };
            let result = eval_abstract_alu(pc, is_64, op, dst_state, src_state)?;
            state.set_reg(pc, dst, result)?;
            let next = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
            if next >= len {
                return Err(BpfError::MissingExit);
            }
            propagate_state(states, next, state)
        }
        DecodedInsn::Ja { off } => {
            let target = checked_forward_target(pc, off, len)?;
            propagate_state(states, target, state)
        }
        DecodedInsn::Jmp {
            op: _,
            dst,
            src,
            off,
        } => {
            if !state.get_reg(dst)?.is_init() {
                return Err(BpfError::UninitializedRegister { pc, reg: dst });
            }
            if let OperandSrc::Reg(r) = src
                && !state.get_reg(r)?.is_init()
            {
                return Err(BpfError::UninitializedRegister { pc, reg: r });
            }
            let target = checked_forward_target(pc, off, len)?;
            let next = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
            if next >= len {
                return Err(BpfError::MissingExit);
            }
            propagate_state(states, target, state)?;
            propagate_state(states, next, state)
        }
        DecodedInsn::LdxMem {
            size,
            dst,
            src,
            off,
        } => {
            let base = match state.get_reg(src)? {
                RegState::StackPtr(offset) => offset,
                RegState::Uninit => return Err(BpfError::UninitializedRegister { pc, reg: src }),
                _ => return Err(BpfError::InvalidMemoryAccess { pc, reg: src }),
            };
            let width = size.width_bytes();
            let byte_off = checked_stack_offset(pc, base, off, width)?;
            state.check_stack_read(pc, byte_off, width)?;
            state.set_reg(pc, dst, RegState::UnknownScalar)?;
            let next = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
            if next >= len {
                return Err(BpfError::MissingExit);
            }
            propagate_state(states, next, state)
        }
        DecodedInsn::StxMem {
            size,
            dst,
            src,
            off,
        } => {
            let base = match state.get_reg(dst)? {
                RegState::StackPtr(offset) => offset,
                RegState::Uninit => return Err(BpfError::UninitializedRegister { pc, reg: dst }),
                _ => return Err(BpfError::InvalidMemoryAccess { pc, reg: dst }),
            };
            if !state.get_reg(src)?.is_init() {
                return Err(BpfError::UninitializedRegister { pc, reg: src });
            }
            let width = size.width_bytes();
            let byte_off = checked_stack_offset(pc, base, off, width)?;
            state.mark_stack_write(byte_off, width);
            let next = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
            if next >= len {
                return Err(BpfError::MissingExit);
            }
            propagate_state(states, next, state)
        }
        DecodedInsn::Exit => {
            if !state.get_reg(0)?.is_init() {
                return Err(BpfError::UninitializedRegister { pc, reg: 0 });
            }
            Ok(())
        }
    }
}

/// Token certifying that a slice of eBPF instructions passed bounded static verification.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct VerifiedProgram<'a> {
    insns: &'a [BpfInsn],
}

impl<'a> VerifiedProgram<'a> {
    /// Returns the verified instruction slice.
    #[must_use]
    pub const fn insns(&self) -> &'a [BpfInsn] {
        self.insns
    }

    /// Returns the number of instructions in this program.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.insns.len()
    }

    /// Returns `true` if the program contains no instructions (never true for verified programs).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Feeds all instructions of this program into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.insns.len() as u64);
        for insn in self.insns {
            insn.hash_state(hasher);
        }
    }
}

/// Runs the bounded single-pass DAG static verifier on `insns`.
///
/// Enforces:
/// - non-empty program length `<= MAX_INSNS`
/// - valid instruction encoding and register indices (`R0`..=`R10`)
/// - strictly forward control flow (no backward or self jumps, no OOB jumps)
/// - no division or modulo by statically-zero immediates or registers
/// - no reads of uninitialized registers or uninitialized stack bytes
/// - no writes to read-only frame pointer `R10`
/// - all stack loads/stores stay within the 512-byte stack
/// - every reachable path ends at an `EXIT` instruction with `R0` initialized
pub fn verify_program(insns: &[BpfInsn]) -> Result<VerifiedProgram<'_>, BpfError> {
    if insns.is_empty() {
        return Err(BpfError::EmptyProgram);
    }
    if insns.len() > MAX_INSNS {
        return Err(BpfError::ProgramTooLarge);
    }

    let len = insns.len();
    // Upfront structural validation of every instruction (including unreachable dead code)
    // so malformed opcodes, bad registers, non-zero ALU offsets, invalid jumps, or static
    // immediate zero divisors can never slip through unverified.
    let mut scan_pc = 0usize;
    while scan_pc < len {
        let insn = insns.get(scan_pc).copied().ok_or(BpfError::MissingExit)?;
        let decoded = insn.decode()?;
        match decoded {
            DecodedInsn::Ja { off } | DecodedInsn::Jmp { off, .. } => {
                let _ = checked_forward_target(scan_pc, off, len)?;
            }
            DecodedInsn::Alu {
                op: AluOp::Div | AluOp::Mod,
                src: OperandSrc::Imm(0),
                ..
            } => {
                return Err(BpfError::DivByZero { pc: scan_pc });
            }
            _ => {}
        }
        scan_pc = scan_pc.checked_add(1).ok_or(BpfError::ProgramTooLarge)?;
    }

    let mut states: [Option<VerifierState>; MAX_INSNS] = [None; MAX_INSNS];
    if let Some(first) = states.first_mut() {
        *first = Some(VerifierState::entry());
    }

    let mut pc = 0usize;
    while pc < len {
        let maybe_state = states.get(pc).copied().flatten();
        if let Some(state) = maybe_state {
            let insn = insns.get(pc).copied().ok_or(BpfError::MissingExit)?;
            verify_single_insn(pc, insn, len, state, &mut states)?;
        }
        pc = pc.checked_add(1).ok_or(BpfError::ProgramTooLarge)?;
    }

    Ok(VerifiedProgram { insns })
}

/// Executes a single `ALU`/`ALU64` operation deterministically.
///
/// Matches Linux eBPF ISA (RFC 9669): runtime division by zero yields `0`, and
/// runtime modulo by zero yields the dividend (`dst_val` for 64-bit, zero-extended
/// low 32 bits for ALU32), without panicking.
fn exec_alu(
    _pc: usize,
    is_64: bool,
    op: AluOp,
    dst_val: u64,
    src_val: u64,
) -> Result<u64, BpfError> {
    if is_64 {
        let res = match op {
            AluOp::Add => dst_val.wrapping_add(src_val),
            AluOp::Sub => dst_val.wrapping_sub(src_val),
            AluOp::Mul => dst_val.wrapping_mul(src_val),
            AluOp::Div => dst_val.checked_div(src_val).unwrap_or(0),
            AluOp::Or => dst_val | src_val,
            AluOp::And => dst_val & src_val,
            AluOp::Lsh => dst_val.wrapping_shl((src_val & 63) as u32),
            AluOp::Rsh => dst_val.wrapping_shr((src_val & 63) as u32),
            AluOp::Neg => dst_val.wrapping_neg(),
            AluOp::Mod => dst_val.checked_rem(src_val).unwrap_or(dst_val),
            AluOp::Xor => dst_val ^ src_val,
            AluOp::Mov => src_val,
            AluOp::Arsh => ((dst_val as i64).wrapping_shr((src_val & 63) as u32)) as u64,
        };
        Ok(res)
    } else {
        let d = dst_val as u32;
        let s = src_val as u32;
        let res = match op {
            AluOp::Add => d.wrapping_add(s),
            AluOp::Sub => d.wrapping_sub(s),
            AluOp::Mul => d.wrapping_mul(s),
            AluOp::Div => d.checked_div(s).unwrap_or(0),
            AluOp::Or => d | s,
            AluOp::And => d & s,
            AluOp::Lsh => d.wrapping_shl(s & 31),
            AluOp::Rsh => d.wrapping_shr(s & 31),
            AluOp::Neg => d.wrapping_neg(),
            AluOp::Mod => d.checked_rem(s).unwrap_or(d),
            AluOp::Xor => d ^ s,
            AluOp::Mov => s,
            AluOp::Arsh => ((d as i32).wrapping_shr(s & 31)) as u32,
        };
        Ok(u64::from(res))
    }
}

/// Evaluates a conditional `JMP` predicate on 64-bit operands.
const fn eval_jmp(op: JmpOp, dst_val: u64, src_val: u64) -> bool {
    match op {
        JmpOp::Jeq => dst_val == src_val,
        JmpOp::Jgt => dst_val > src_val,
        JmpOp::Jge => dst_val >= src_val,
        JmpOp::Jset => (dst_val & src_val) != 0,
        JmpOp::Jne => dst_val != src_val,
        JmpOp::Jsgt => (dst_val as i64) > (src_val as i64),
        JmpOp::Jsge => (dst_val as i64) >= (src_val as i64),
        JmpOp::Jlt => dst_val < src_val,
        JmpOp::Jle => dst_val <= src_val,
        JmpOp::Jslt => (dst_val as i64) < (src_val as i64),
        JmpOp::Jsle => (dst_val as i64) <= (src_val as i64),
    }
}

/// Deterministic, fuel-bounded eBPF interpreter with `R0`..=`R10` and a 512-byte stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfVm {
    regs: [u64; NUM_REGS],
    stack: [u8; STACK_SIZE],
    pc: usize,
    fuel: u64,
    halted: bool,
    exit_code: Option<u64>,
}

impl Default for BpfVm {
    fn default() -> Self {
        Self::new()
    }
}

impl BpfVm {
    /// Creates a fresh VM with `R10` pointing to the top of the 512-byte stack and [`DEFAULT_FUEL`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            regs: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, STACK_SIZE as u64],
            stack: [0u8; STACK_SIZE],
            pc: 0,
            fuel: DEFAULT_FUEL,
            halted: false,
            exit_code: None,
        }
    }

    /// Resets VM state for a new execution with context argument `r1_arg` and `fuel` budget.
    pub fn reset(&mut self, r1_arg: u64, fuel: u64) {
        self.regs = [0u64; NUM_REGS];
        if let Some(r1) = self.regs.get_mut(1) {
            *r1 = r1_arg;
        }
        if let Some(r10) = self.regs.get_mut(FRAME_POINTER_REG as usize) {
            *r10 = STACK_SIZE as u64;
        }
        self.stack = [0u8; STACK_SIZE];
        self.pc = 0;
        self.fuel = fuel;
        self.halted = false;
        self.exit_code = None;
    }

    /// Returns the value of register `reg` (`0..=10`), or `None` if out of range.
    #[must_use]
    pub fn reg(&self, reg: u8) -> Option<u64> {
        self.regs.get(usize::from(reg)).copied()
    }

    /// Returns the remaining instruction fuel.
    #[must_use]
    pub const fn fuel(&self) -> u64 {
        self.fuel
    }

    /// Returns the current program counter.
    #[must_use]
    pub const fn pc(&self) -> usize {
        self.pc
    }

    /// Returns `true` if the VM has executed an `EXIT` instruction.
    #[must_use]
    pub const fn is_halted(&self) -> bool {
        self.halted
    }

    /// Returns the exit code (`R0` at `EXIT`) if halted.
    #[must_use]
    pub const fn exit_code(&self) -> Option<u64> {
        self.exit_code
    }

    /// Returns a read-only view of the 512-byte stack.
    #[must_use]
    pub const fn stack(&self) -> &[u8; STACK_SIZE] {
        &self.stack
    }

    /// Runs a verified program to completion within the current fuel budget, returning `R0`.
    pub fn run(&mut self, program: &VerifiedProgram<'_>) -> Result<u64, BpfError> {
        while !self.halted {
            self.step(program)?;
        }
        self.exit_code.ok_or(BpfError::MissingExit)
    }

    /// Executes a single instruction of a verified program, decrementing fuel by 1.
    pub fn step(&mut self, program: &VerifiedProgram<'_>) -> Result<Option<u64>, BpfError> {
        if self.halted {
            return Err(BpfError::ProgramHalted);
        }
        let next_fuel = self.fuel.checked_sub(1).ok_or(BpfError::OutOfFuel)?;
        self.fuel = next_fuel;

        let pc = self.pc;
        let insn = program
            .insns()
            .get(pc)
            .copied()
            .ok_or(BpfError::MissingExit)?;
        let decoded = insn.decode()?;

        match decoded {
            DecodedInsn::Alu {
                is_64,
                op,
                dst,
                src,
            } => {
                if dst == FRAME_POINTER_REG {
                    return Err(BpfError::WriteToFramePointer { pc });
                }
                let dst_val = self.read_reg(dst)?;
                let src_val = match src {
                    OperandSrc::Imm(imm) => imm as i64 as u64,
                    OperandSrc::Reg(r) => self.read_reg(r)?,
                };
                let res = exec_alu(pc, is_64, op, dst_val, src_val)?;
                self.write_reg(pc, dst, res)?;
                self.pc = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
                Ok(None)
            }
            DecodedInsn::Ja { off } => {
                self.pc = checked_forward_target(pc, off, program.len())?;
                Ok(None)
            }
            DecodedInsn::Jmp { op, dst, src, off } => {
                let dst_val = self.read_reg(dst)?;
                let src_val = match src {
                    OperandSrc::Imm(imm) => imm as i64 as u64,
                    OperandSrc::Reg(r) => self.read_reg(r)?,
                };
                if eval_jmp(op, dst_val, src_val) {
                    self.pc = checked_forward_target(pc, off, program.len())?;
                } else {
                    self.pc = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
                }
                Ok(None)
            }
            DecodedInsn::LdxMem {
                size,
                dst,
                src,
                off,
            } => {
                let base = usize::try_from(self.read_reg(src)?).map_err(|_| {
                    BpfError::StackOutOfBounds {
                        pc,
                        offset: isize::MAX,
                        width: size.width_bytes(),
                    }
                })?;
                let byte_off = checked_stack_offset(pc, base, off, size.width_bytes())?;
                let val = self.load_stack_le(pc, byte_off, size)?;
                self.write_reg(pc, dst, val)?;
                self.pc = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
                Ok(None)
            }
            DecodedInsn::StxMem {
                size,
                dst,
                src,
                off,
            } => {
                let base = usize::try_from(self.read_reg(dst)?).map_err(|_| {
                    BpfError::StackOutOfBounds {
                        pc,
                        offset: isize::MAX,
                        width: size.width_bytes(),
                    }
                })?;
                let byte_off = checked_stack_offset(pc, base, off, size.width_bytes())?;
                let val = self.read_reg(src)?;
                self.store_stack_le(pc, byte_off, size, val)?;
                self.pc = pc.checked_add(1).ok_or(BpfError::MissingExit)?;
                Ok(None)
            }
            DecodedInsn::Exit => {
                let code = self.read_reg(0)?;
                self.halted = true;
                self.exit_code = Some(code);
                Ok(Some(code))
            }
        }
    }

    fn read_reg(&self, reg: u8) -> Result<u64, BpfError> {
        self.regs
            .get(usize::from(reg))
            .copied()
            .ok_or(BpfError::InvalidRegister(reg))
    }

    fn write_reg(&mut self, pc: usize, reg: u8, val: u64) -> Result<(), BpfError> {
        if reg == FRAME_POINTER_REG {
            return Err(BpfError::WriteToFramePointer { pc });
        }
        let slot = self
            .regs
            .get_mut(usize::from(reg))
            .ok_or(BpfError::InvalidRegister(reg))?;
        *slot = val;
        Ok(())
    }

    fn load_stack_le(&self, pc: usize, offset: usize, size: InsnSize) -> Result<u64, BpfError> {
        let width = size.width_bytes();
        let mut out = 0u64;
        let mut i = 0usize;
        while i < width {
            let idx = offset.checked_add(i).ok_or(BpfError::StackOutOfBounds {
                pc,
                offset: isize::MAX,
                width,
            })?;
            let byte = self
                .stack
                .get(idx)
                .copied()
                .ok_or(BpfError::StackOutOfBounds {
                    pc,
                    offset: isize::try_from(idx).unwrap_or(isize::MAX),
                    width,
                })?;
            let shift = (i.wrapping_mul(8)) as u32;
            out |= u64::from(byte).wrapping_shl(shift);
            i = i.saturating_add(1);
        }
        Ok(out)
    }

    fn store_stack_le(
        &mut self,
        pc: usize,
        offset: usize,
        size: InsnSize,
        val: u64,
    ) -> Result<(), BpfError> {
        let width = size.width_bytes();
        let bytes = val.to_le_bytes();
        let mut i = 0usize;
        while i < width {
            let idx = offset.checked_add(i).ok_or(BpfError::StackOutOfBounds {
                pc,
                offset: isize::MAX,
                width,
            })?;
            let src = bytes.get(i).copied().ok_or(BpfError::StackOutOfBounds {
                pc,
                offset: isize::try_from(idx).unwrap_or(isize::MAX),
                width,
            })?;
            let slot = self.stack.get_mut(idx).ok_or(BpfError::StackOutOfBounds {
                pc,
                offset: isize::try_from(idx).unwrap_or(isize::MAX),
                width,
            })?;
            *slot = src;
            i = i.saturating_add(1);
        }
        Ok(())
    }

    /// Checks all internal invariants of the VM state.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        let [.., r10] = self.regs;
        if r10 != STACK_SIZE as u64 {
            return Err(Errno::Efault);
        }
        if self.pc > MAX_INSNS {
            return Err(Errno::Erange);
        }
        match (self.halted, self.exit_code) {
            (true, Some(_)) | (false, None) => Ok(()),
            _ => Err(Errno::Einval),
        }
    }

    /// Feeds the complete canonical VM state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        for &r in &self.regs {
            hasher.write_u64(r);
        }
        hasher.write_bytes(&self.stack);
        hasher.write_u64(self.pc as u64);
        hasher.write_u64(self.fuel);
        hasher.write_bytes(&[u8::from(self.halted)]);
        match self.exit_code {
            Some(code) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(code);
            }
            None => hasher.write_bytes(&[0]),
        }
    }
}
