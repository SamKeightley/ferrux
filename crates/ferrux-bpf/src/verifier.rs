//! Bounded single-pass DAG static verifier for eBPF programs.

use ferrux_types::DeterministicHasher;

use crate::insn::{
    AluOp, BpfError, BpfInsn, DecodedInsn, FRAME_POINTER_REG, MAX_INSNS, NUM_REGS, OperandSrc,
    STACK_SIZE,
};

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
pub(crate) fn checked_stack_offset(
    pc: usize,
    base: usize,
    off: i16,
    width: usize,
) -> Result<usize, BpfError> {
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
pub(crate) fn checked_forward_target(pc: usize, off: i16, len: usize) -> Result<usize, BpfError> {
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
