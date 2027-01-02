//! Deterministic, fuel-bounded eBPF interpreter.

use ferrux_types::{DeterministicHasher, Errno};

use crate::insn::{
    AluOp, BpfError, DEFAULT_FUEL, DecodedInsn, FRAME_POINTER_REG, InsnSize, JmpOp, MAX_INSNS,
    NUM_REGS, OperandSrc, STACK_SIZE,
};
use crate::verifier::{VerifiedProgram, checked_forward_target, checked_stack_offset};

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
