//! eBPF ISA constants, error types, instruction encoding, and decoding.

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
